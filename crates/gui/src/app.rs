//! Application state, message handling, window lifecycle, and IPC orchestration for `bastion-gui`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use bastion_core::lock::{MAX_RANDOM_TEXT_LEN, MIN_RANDOM_TEXT_LEN};
use bastion_core::stats::MAX_DAILY_SECS;
use bastion_core::{
    AllowanceStatus, AppRule, BlockId, BlockSettings, BreakConfig, BreakStatus, DailyAllowance, DailyReport,
    DuplicateStrategy, FrozenMode, ImportMode, ImportPreview, MAX_WEEKLY_SECS, Mode, RefillPeriod, Schedule, WebRule,
    format_local_date, validate_date,
};
use bastion_ipc::{
    BlockInfo, BrowserExtensionPrompt, BrowserKind, ClientProof, FrozenStatus, LockInfo, LockSpec, Request, Response,
    SyncRunResult, SyncStatus,
};
use bastion_platform::{ActiveWindow, ActiveWindowTracker};
use iced::{Color, Size, Subscription, Task, Theme, window};
use jiff::tz::TimeZone;
use jiff::{Span, Timestamp, ZonedDateTime};
use uuid::Uuid;

use crate::extension_prompt;
use crate::ipc_client::{self, DaemonSnapshot, StatsSnapshot, UpdateBlockError, parse_duration_secs};
#[cfg(test)]
use crate::notification::escape_applescript_string;
use crate::notification::{self, ALLOWANCE_ICON, EXTENSION_ICON, REMINDER_ICON, Urgency};
use crate::reminder::{BlockStartReminder, ReminderTracker};
use crate::schedule_grid::{ScheduleGrid, SchedulePreset};
use crate::settings::{
    self, GuiSettings, ThemePreset, UiScale, is_valid_block_start_reminder_lead, parse_block_start_reminder_lead,
};
use crate::single_instance::{self, ActivationEvent, ActivationListener};
use crate::theme;
use crate::tray::{self, TrayEvent, TrayHandle, TraySummary};
use crate::views;

const POLL_INTERVAL: Duration = Duration::from_secs(3);
const WINDOW_POLL_INTERVAL: Duration = Duration::from_secs(5);
const WINDOW_POLL_SECS: u32 = 5;
const BANNER_SUCCESS_TTL: Duration = Duration::from_secs(5);
const BANNER_ERROR_TTL: Duration = Duration::from_secs(10);
const MAIN_WINDOW_SIZE: Size = Size::new(1080.0, 720.0);
const MAIN_WINDOW_MIN_SIZE: Size = Size::new(820.0, 560.0);
/// Default remaining-time thresholds (in seconds) that trigger allowance pre-exhaustion warnings.
pub const DEFAULT_ALLOWANCE_WARNING_THRESHOLDS_SECS: &[u32] = &[300, 60];
#[cfg(target_os = "linux")]
const LINUX_APP_ID: &str = "bastion";
#[cfg(target_os = "linux")]
const DESKTOP_IDLE_THRESHOLD: Duration = Duration::from_secs(180);

/// Active navigation destination in the main window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Page {
    #[default]
    Dashboard,
    Blocks,
    Editor,
    Stats,
    RuleTester,
    Frozen,
    Settings,
}

/// Severity of the transient top status banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerKind {
    Success,
    Error,
}

/// Stable key for one browser extension prompt episode (deadline plus browser).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExtensionEpisodeKey {
    pub browser: BrowserKind,
    pub deadline_at_secs: i64,
}

impl ExtensionEpisodeKey {
    /// Builds the episode key from a daemon prompt; prompts without a deadline use a state fallback.
    pub fn of(prompt: &BrowserExtensionPrompt) -> Self {
        let deadline_at_secs = prompt.deadline_at_secs.unwrap_or(if prompt.ever_connected { -2 } else { -1 });
        Self { browser: prompt.browser, deadline_at_secs }
    }
}

/// Top status or error notification banner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Banner {
    pub kind: BannerKind,
    pub message: String,
}

impl Banner {
    /// Creates a success banner.
    pub fn success(message: impl Into<String>) -> Self {
        Self { kind: BannerKind::Success, message: message.into() }
    }

    /// Creates an error/warning banner.
    pub fn error(message: impl Into<String>) -> Self {
        Self { kind: BannerKind::Error, message: message.into() }
    }
}

/// Pre-exhaustion warning emitted when an active block's daily allowance crosses a threshold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowanceWarning {
    pub block_id: BlockId,
    pub block_name: String,
    pub date: String,
    pub threshold_secs: u32,
    pub remaining_secs: u32,
}

impl AllowanceWarning {
    /// Short notification title for this warning.
    pub fn summary(&self) -> String {
        let remaining = format_remaining_brief(self.remaining_secs);
        format!("Bastion: {} ({remaining} left)", self.block_name)
    }

    /// Human-readable notification body describing the remaining allowance.
    pub fn body(&self) -> String {
        let remaining = format_remaining_brief(self.remaining_secs);
        format!("{} has {remaining} of allowance remaining before blocking starts.", self.block_name)
    }
}

fn format_remaining_brief(secs: u32) -> String {
    if secs < 60 {
        "<1 min".to_owned()
    } else if secs.is_multiple_of(60) {
        format!("{} min", secs / 60)
    } else {
        format!("{}m {}s", secs / 60, secs % 60)
    }
}

/// Deduplicates allowance pre-exhaustion warnings per `(block_id, date, threshold_secs)`.
#[derive(Debug, Clone)]
pub struct AllowanceWarningTracker {
    thresholds_secs: Vec<u32>,
    notified: BTreeSet<(BlockId, String, u32)>,
}

impl AllowanceWarningTracker {
    /// Creates a tracker with non-zero, deduplicated thresholds sorted ascending.
    pub fn new(mut thresholds_secs: Vec<u32>) -> Self {
        thresholds_secs.retain(|&t| t > 0);
        thresholds_secs.sort_unstable();
        thresholds_secs.dedup();
        Self { thresholds_secs, notified: BTreeSet::new() }
    }

    /// Evaluates block snapshots and returns at most one newly crossed warning per block (most urgent).
    pub fn evaluate(&mut self, blocks: &[BlockInfo]) -> Vec<AllowanceWarning> {
        let active_dates: BTreeSet<&str> =
            blocks.iter().filter_map(|b| b.allowance_status.as_ref().map(|s| s.date.as_str())).collect();
        if !active_dates.is_empty() {
            self.notified.retain(|(_, date, _)| active_dates.contains(date.as_str()));
        }

        let mut warnings = Vec::new();
        for block in blocks {
            if !block.active {
                continue;
            }
            let Some(status) = &block.allowance_status else {
                continue;
            };
            if status.exhausted || status.remaining_secs == 0 || status.used_secs == 0 {
                continue;
            }

            let crossed: Vec<u32> = self
                .thresholds_secs
                .iter()
                .copied()
                .filter(|&t| t < status.daily_limit_secs && status.remaining_secs <= t)
                .collect();
            let Some(&min_t) = crossed.first() else {
                continue;
            };

            // Mark every crossed threshold seen so jumping across multiple tiers only emits the most urgent one.
            let mut emit = false;
            for t in crossed {
                let inserted = self.notified.insert((block.id, status.date.clone(), t));
                if t == min_t && inserted {
                    emit = true;
                }
            }

            if emit {
                warnings.push(AllowanceWarning {
                    block_id: block.id,
                    block_name: block.settings.name.clone(),
                    date: status.date.clone(),
                    threshold_secs: min_t,
                    remaining_secs: status.remaining_secs,
                });
            }
        }

        warnings
    }
}

/// Builds the unchanged allowance warning notification payload.
fn allowance_notification(warning: &AllowanceWarning) -> (String, String, Urgency, &'static str) {
    let urgency = if warning.threshold_secs <= 60 { Urgency::Critical } else { Urgency::Normal };
    (warning.summary(), warning.body(), urgency, ALLOWANCE_ICON)
}

/// Refill period selector option in the block editor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AllowancePeriodChoice {
    #[default]
    Daily,
    Weekly,
    RollingWindow,
    PerBlockSession,
}

impl From<RefillPeriod> for AllowancePeriodChoice {
    fn from(period: RefillPeriod) -> Self {
        match period {
            RefillPeriod::Daily => Self::Daily,
            RefillPeriod::Weekly => Self::Weekly,
            RefillPeriod::RollingWindow { .. } => Self::RollingWindow,
            RefillPeriod::PerBlockSession => Self::PerBlockSession,
        }
    }
}

/// State for creating a new block or editing an existing one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools, reason = "form fields mirror BlockSettings boolean flags")]
pub struct EditorState {
    pub editing_id: Option<BlockId>,
    pub was_locked: bool,
    pub name: String,
    pub enabled: bool,
    pub mode: Mode,
    pub schedule_lock: bool,
    pub web_rule_input: String,
    pub web_rule_error: Option<String>,
    pub web_rules: Vec<WebRule>,
    pub app_rule_input: String,
    pub app_rule_error: Option<String>,
    pub app_rules: Vec<AppRule>,
    pub schedule_is_always: bool,
    pub schedule_grid: ScheduleGrid,
    pub custom_slot_input: String,
    pub custom_slot_error: Option<String>,
    pub allowance_mins: String,
    pub allowance_period: AllowancePeriodChoice,
    pub allowance_window_mins: String,
    pub allowance_count_background: bool,
    pub break_work_mins: String,
    pub break_break_mins: String,
    pub validation_error: Option<String>,
    pub saving: bool,
}

impl Default for EditorState {
    fn default() -> Self {
        Self::new_blank()
    }
}

impl EditorState {
    /// Creates a fresh editor state for a new block.
    pub fn new_blank() -> Self {
        Self {
            editing_id: None,
            was_locked: false,
            name: String::new(),
            enabled: true,
            mode: Mode::Blocklist,
            schedule_lock: false,
            web_rule_input: String::new(),
            web_rule_error: None,
            web_rules: Vec::new(),
            app_rule_input: String::new(),
            app_rule_error: None,
            app_rules: Vec::new(),
            schedule_is_always: true,
            schedule_grid: ScheduleGrid::from_schedule(&Schedule::Always),
            custom_slot_input: String::new(),
            custom_slot_error: None,
            allowance_mins: String::new(),
            allowance_period: AllowancePeriodChoice::default(),
            allowance_window_mins: String::new(),
            allowance_count_background: false,
            break_work_mins: String::new(),
            break_break_mins: String::new(),
            validation_error: None,
            saving: false,
        }
    }

    /// Populates editor fields from an existing [`BlockInfo`].
    pub fn from_block(block: &BlockInfo) -> Self {
        Self {
            editing_id: Some(block.id),
            was_locked: block.locked,
            name: block.settings.name.clone(),
            enabled: block.settings.enabled,
            mode: block.settings.mode,
            schedule_lock: block.settings.schedule_lock,
            web_rule_input: String::new(),
            web_rule_error: None,
            web_rules: block.settings.web_rules.clone(),
            app_rule_input: String::new(),
            app_rule_error: None,
            app_rules: block.settings.app_rules.clone(),
            schedule_is_always: matches!(block.settings.schedule, Schedule::Always),
            schedule_grid: ScheduleGrid::from_schedule(&block.settings.schedule),
            custom_slot_input: String::new(),
            custom_slot_error: None,
            allowance_mins: block
                .settings
                .allowance
                .map_or_else(String::new, |a| format_editor_duration(a.daily_limit_secs)),
            allowance_period: block
                .settings
                .allowance
                .map_or(AllowancePeriodChoice::Daily, |a| AllowancePeriodChoice::from(a.refill_period)),
            allowance_window_mins: block
                .settings
                .allowance
                .and_then(|a| match a.refill_period {
                    RefillPeriod::RollingWindow { window_secs } => Some(format_editor_duration(window_secs)),
                    _ => None,
                })
                .unwrap_or_default(),
            allowance_count_background: block.settings.allowance.is_some_and(|a| a.count_background),
            break_work_mins: block.settings.breaks.map_or_else(String::new, |b| format_editor_duration(b.work_secs)),
            break_break_mins: block.settings.breaks.map_or_else(String::new, |b| format_editor_duration(b.break_secs)),
            validation_error: None,
            saving: false,
        }
    }

    /// Parses `web_rule_input` (supporting comma, semicolon, newline, or whitespace separation)
    /// and appends all valid rules not already present.
    pub fn add_web_rule(&mut self) -> Result<(), String> {
        let entries = split_web_rule_entries(&self.web_rule_input);
        if entries.is_empty() {
            let err = "enter a website rule (e.g. reddit.com, *.x.com, youtube.com/shorts)".to_owned();
            self.web_rule_error = Some(err.clone());
            return Err(err);
        }
        let mut parsed = Vec::with_capacity(entries.len());
        for token in entries {
            match WebRule::from_str(token) {
                Ok(rule) => {
                    if !parsed.contains(&rule) {
                        parsed.push(rule);
                    }
                }
                Err(err) => {
                    let msg = format!("Invalid site rule `{token}`: {err}");
                    self.web_rule_error = Some(msg.clone());
                    return Err(msg);
                }
            }
        }
        for rule in parsed {
            if !self.web_rules.contains(&rule) {
                self.web_rules.push(rule);
            }
        }
        self.web_rule_input.clear();
        self.web_rule_error = None;
        Ok(())
    }

    /// Parses `app_rule_input` (supporting comma, semicolon, or newline separation)
    /// and appends all valid rules not already present.
    pub fn add_app_rule(&mut self) -> Result<(), String> {
        let entries = split_app_rule_entries(&self.app_rule_input);
        if entries.is_empty() {
            let err = "enter an application rule (e.g. steam, /usr/bin/steam, flatpak:...)".to_owned();
            self.app_rule_error = Some(err.clone());
            return Err(err);
        }
        let mut parsed = Vec::with_capacity(entries.len());
        for token in entries {
            match AppRule::from_str(token) {
                Ok(rule) => {
                    if !parsed.contains(&rule) {
                        parsed.push(rule);
                    }
                }
                Err(err) => {
                    let msg = format!("Invalid app rule `{token}`: {err}");
                    self.app_rule_error = Some(msg.clone());
                    return Err(msg);
                }
            }
        }
        for rule in parsed {
            if !self.app_rules.contains(&rule) {
                self.app_rules.push(rule);
            }
        }
        self.app_rule_input.clear();
        self.app_rule_error = None;
        Ok(())
    }

    /// Parses `custom_slot_input` and merges it into `schedule_grid`.
    pub fn add_custom_slot(&mut self) -> Result<(), String> {
        let trimmed = self.custom_slot_input.trim();
        if trimmed.is_empty() {
            let err = "enter a schedule slot (e.g. mon-fri 09:30-17:15)".to_owned();
            self.custom_slot_error = Some(err.clone());
            return Err(err);
        }
        match self.schedule_grid.add_slot_spec(trimmed) {
            Ok(()) => {
                self.custom_slot_input.clear();
                self.custom_slot_error = None;
                Ok(())
            }
            Err(err) => {
                self.custom_slot_error = Some(err.clone());
                Err(err)
            }
        }
    }

    /// Validates and builds normalized [`BlockSettings`] from the current form fields.
    pub fn build_settings(&self) -> Result<BlockSettings, String> {
        let schedule = if self.schedule_is_always { Schedule::Always } else { self.schedule_grid.to_schedule() };
        let allowance = parse_optional_allowance(
            &self.allowance_mins,
            self.allowance_period,
            &self.allowance_window_mins,
            self.allowance_count_background,
        )?;
        let breaks = parse_optional_breaks(&self.break_work_mins, &self.break_break_mins)?;
        let mut settings = BlockSettings {
            name: self.name.clone(),
            mode: self.mode,
            web_rules: self.web_rules.clone(),
            app_rules: self.app_rules.clone(),
            enabled: self.enabled,
            schedule,
            schedule_lock: self.schedule_lock,
            allowance,
            breaks,
        };
        settings.normalize();
        settings.validate().map_err(|err| err.to_string())?;
        Ok(settings)
    }
}

fn split_web_rule_entries(raw: &str) -> Vec<&str> {
    let mut entries = Vec::new();
    for segment in raw.split([',', ';', '\n']) {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_keyword = trimmed.get(..8).is_some_and(|prefix| prefix.eq_ignore_ascii_case("keyword:"));
        if !is_keyword && trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
            entries.extend(trimmed.split_ascii_whitespace());
        } else {
            entries.push(trimmed);
        }
    }
    entries
}

fn split_app_rule_entries(raw: &str) -> Vec<&str> {
    raw.split([',', ';', '\n']).map(str::trim).filter(|s| !s.is_empty()).collect()
}

fn format_editor_duration(secs: u32) -> String {
    if secs.is_multiple_of(60) { (secs / 60).to_string() } else { format!("{secs}s") }
}

fn parse_optional_duration_secs(label: &str, raw: &str, max_secs: u32) -> Result<Option<u32>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let (digits, multiplier) = if let Some(num) = trimmed.strip_suffix(['s', 'S']) {
        (num, 1u32)
    } else if let Some(num) = trimmed.strip_suffix(['m', 'M']) {
        (num, 60u32)
    } else if let Some(num) = trimmed.strip_suffix(['h', 'H']) {
        (num, 3600u32)
    } else if let Some(num) = trimmed.strip_suffix(['d', 'D']) {
        (num, MAX_DAILY_SECS)
    } else {
        (trimmed, 60u32)
    };
    let value: u32 = digits
        .trim()
        .parse()
        .map_err(|_| format!("{label} must be a whole number (minutes, or with s/m/h/d suffix)"))?;
    let range_msg = || {
        if max_secs < 60 {
            format!("{label} must be between 1s and {max_secs}s")
        } else {
            format!("{label} must be between 1s and {}m ({max_secs}s)", max_secs / 60)
        }
    };
    let secs = value.checked_mul(multiplier).ok_or_else(range_msg)?;
    if !(1..=max_secs).contains(&secs) {
        return Err(range_msg());
    }
    Ok(Some(secs))
}

fn parse_optional_allowance(
    raw: &str,
    period_choice: AllowancePeriodChoice,
    window_raw: &str,
    count_background: bool,
) -> Result<Option<DailyAllowance>, String> {
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let refill_period = match period_choice {
        AllowancePeriodChoice::Daily => RefillPeriod::Daily,
        AllowancePeriodChoice::Weekly => RefillPeriod::Weekly,
        AllowancePeriodChoice::RollingWindow => {
            let window_secs = parse_optional_duration_secs("Rolling window duration", window_raw, MAX_WEEKLY_SECS)?
                .ok_or_else(|| "enter a rolling window duration (e.g. 2h or 120m)".to_owned())?;
            RefillPeriod::RollingWindow { window_secs }
        }
        AllowancePeriodChoice::PerBlockSession => RefillPeriod::PerBlockSession,
    };
    let max_limit = refill_period.max_limit_secs();
    let Some(daily_limit_secs) = parse_optional_duration_secs("Allowance", raw, max_limit)? else {
        return Ok(None);
    };
    let allowance = DailyAllowance { daily_limit_secs, count_background, refill_period };
    allowance.validate().map_err(|err| err.to_string())?;
    Ok(Some(allowance))
}

fn parse_optional_breaks(work_raw: &str, break_raw: &str) -> Result<Option<BreakConfig>, String> {
    match (
        parse_optional_duration_secs("Pomodoro work duration", work_raw, MAX_DAILY_SECS)?,
        parse_optional_duration_secs("Pomodoro break duration", break_raw, MAX_DAILY_SECS)?,
    ) {
        (None, None) => Ok(None),
        (Some(work_secs), Some(break_secs)) => Ok(Some(BreakConfig { work_secs, break_secs })),
        (Some(_), None) | (None, Some(_)) => {
            Err("enter both Pomodoro work and break durations, or leave both empty".to_owned())
        }
    }
}

/// Lock mechanism choice in [`LockDialogState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LockKind {
    #[default]
    Timer,
    Until,
    RandomText,
    Restart,
    Password,
}

impl LockKind {
    pub const ALL: [Self; 5] = [Self::Timer, Self::Until, Self::RandomText, Self::Restart, Self::Password];

    /// Short display label for the lock kind selector.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Timer => "Timer",
            Self::Until => "Until",
            Self::RandomText => "Random Text",
            Self::Restart => "Restart",
            Self::Password => "Password",
        }
    }
}

/// Modal state for configuring a new lock on a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockDialogState {
    pub block_id: BlockId,
    pub block_name: String,
    pub kind: LockKind,
    pub duration_input: String,
    pub until_input: String,
    pub random_len_input: String,
    pub password_input: String,
    pub password_confirm: String,
    pub show_password: bool,
    pub submitting: bool,
    pub error: Option<String>,
}

impl LockDialogState {
    /// Creates a new lock dialog targeting `block_id` / `block_name`.
    pub fn new(block_id: BlockId, block_name: impl Into<String>) -> Self {
        Self {
            block_id,
            block_name: block_name.into(),
            kind: LockKind::Timer,
            duration_input: "30m".to_owned(),
            until_input: String::new(),
            random_len_input: "64".to_owned(),
            password_input: String::new(),
            password_confirm: String::new(),
            show_password: false,
            submitting: false,
            error: None,
        }
    }

    /// Live validation preview and [`LockSpec`] builder for the selected lock parameters.
    pub fn build_lock_spec(&self) -> Result<LockSpec, String> {
        match self.kind {
            LockKind::Timer => {
                let secs = parse_duration_secs(&self.duration_input)?;
                if secs <= 0 {
                    return Err("timer duration must be positive".to_owned());
                }
                Ok(LockSpec::Timer { duration_secs: secs })
            }
            LockKind::Until => {
                let trimmed = self.until_input.trim();
                if trimmed.is_empty() {
                    return Err("enter an RFC 3339 UTC timestamp (e.g. 2027-01-01T00:00:00Z)".to_owned());
                }
                let end = Timestamp::from_str(trimmed)
                    .map_err(|err| format!("invalid RFC 3339 timestamp `{trimmed}`: {err}"))?;
                Ok(LockSpec::Until { end })
            }
            LockKind::RandomText => {
                let trimmed = self.random_len_input.trim();
                let length: u16 = trimmed.parse().map_err(|_| {
                    format!("length must be an integer between {MIN_RANDOM_TEXT_LEN} and {MAX_RANDOM_TEXT_LEN}")
                })?;
                if !(MIN_RANDOM_TEXT_LEN..=MAX_RANDOM_TEXT_LEN).contains(&length) {
                    return Err(format!("length must be between {MIN_RANDOM_TEXT_LEN} and {MAX_RANDOM_TEXT_LEN}"));
                }
                Ok(LockSpec::RandomText { length })
            }
            LockKind::Restart => Ok(LockSpec::Restart),
            LockKind::Password => {
                if self.password_input.is_empty() {
                    return Err("password must not be empty".to_owned());
                }
                if self.password_input != self.password_confirm {
                    return Err("passwords do not match".to_owned());
                }
                Ok(LockSpec::Password { password: self.password_input.clone() })
            }
        }
    }

    /// Returns a live validation error message if the active inputs are currently invalid.
    pub fn validation_hint(&self) -> Option<String> {
        self.build_lock_spec().err()
    }
}

/// Protected operation awaiting confirmation or unlock proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofAction {
    Unlock,
    Disable,
    Delete,
    SaveWeakeningEdit(BlockSettings),
}

impl ProofAction {
    /// Human-readable title for the proof dialog.
    pub const fn title(&self) -> &'static str {
        match self {
            Self::Unlock => "Unlock Block",
            Self::Disable => "Disable Locked Block",
            Self::Delete => "Delete Block",
            Self::SaveWeakeningEdit(_) => "Confirm Weakening Edit",
        }
    }

    /// Primary action button label.
    pub const fn submit_label(&self) -> &'static str {
        match self {
            Self::Unlock => "Unlock",
            Self::Disable => "Disable",
            Self::Delete => "Delete",
            Self::SaveWeakeningEdit(_) => "Save Changes",
        }
    }
}

/// Modal state for providing unlock proof or confirming a protected action.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools, reason = "proof dialog UI flags")]
pub struct ProofDialogState {
    pub block_id: BlockId,
    pub block_name: String,
    pub lock: LockInfo,
    pub schedule_lock: bool,
    pub action: ProofAction,
    pub challenge: Option<(Uuid, String)>,
    pub challenge_loading: bool,
    pub typed_input: String,
    pub password_input: String,
    pub show_password: bool,
    pub submitting: bool,
    pub error: Option<String>,
}

impl ProofDialogState {
    /// Creates a proof dialog for `block` and `action`.
    pub fn new(block: &BlockInfo, action: ProofAction) -> Self {
        let needs_challenge = matches!(block.lock, LockInfo::RandomText { .. });
        Self {
            block_id: block.id,
            block_name: block.settings.name.clone(),
            lock: block.lock.clone(),
            schedule_lock: block.settings.schedule_lock,
            action,
            challenge: None,
            challenge_loading: needs_challenge,
            typed_input: String::new(),
            password_input: String::new(),
            show_password: false,
            submitting: false,
            error: None,
        }
    }

    /// Validates user input and builds a [`ClientProof`] matching `self.lock`.
    pub fn build_proof(&self) -> Result<ClientProof, String> {
        match &self.lock {
            LockInfo::None | LockInfo::Until { .. } | LockInfo::Restart { .. } => Ok(ClientProof::None),
            LockInfo::RandomText { .. } => {
                let Some((challenge_id, expected)) = &self.challenge else {
                    return Err("random-text challenge is not loaded yet".to_owned());
                };
                if self.typed_input != *expected {
                    return Err("typed text must match the challenge exactly".to_owned());
                }
                Ok(ClientProof::RandomText { challenge_id: *challenge_id, typed: self.typed_input.clone() })
            }
            LockInfo::Password => {
                if self.password_input.is_empty() {
                    return Err("enter the lock password".to_owned());
                }
                Ok(ClientProof::Password { password: self.password_input.clone() })
            }
        }
    }
}

/// Active sub-tab in the Rule Tester page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TesterTab {
    #[default]
    Domain,
    Url,
    App,
}

/// Result returned by a rule-tester IPC check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub query_label: String,
    pub blocked: bool,
    pub matched_blocks: Vec<BlockId>,
    pub matched_block_names: Vec<String>,
}

/// State for testing domains, URLs, and application identifiers against `bastiond`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TesterState {
    pub tab: TesterTab,
    pub domain_input: String,
    pub url_input: String,
    pub app_exe: String,
    pub app_name: String,
    pub app_sha256: String,
    pub app_flatpak_id: String,
    pub app_snap_name: String,
    pub app_appimage: String,
    pub app_desktop_id: String,
    pub running: bool,
    pub error: Option<String>,
    pub result: Option<CheckResult>,
}

impl TesterState {
    /// Builds a [`Request::CheckApp`] from the 7 application identifier fields.
    pub fn build_check_app_request(&self) -> Result<Request, String> {
        let exe = non_empty(&self.app_exe);
        let name = non_empty(&self.app_name);
        let sha256 = non_empty(&self.app_sha256);
        let flatpak_id = non_empty(&self.app_flatpak_id);
        let snap_name = non_empty(&self.app_snap_name);
        let appimage = non_empty(&self.app_appimage);
        let desktop_id = non_empty(&self.app_desktop_id);

        if [&exe, &name, &sha256, &flatpak_id, &snap_name, &appimage, &desktop_id].into_iter().all(Option::is_none) {
            return Err("provide at least one application identifier".to_owned());
        }

        Ok(Request::CheckApp { exe, name, sha256, flatpak_id, snap_name, appimage, desktop_id })
    }
}

fn non_empty(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() { None } else { Some(trimmed.to_owned()) }
}

/// Form state for configuring and confirming a Lockdown session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenFormState {
    pub mode: FrozenMode,
    pub duration_input: String,
    pub allow_app_input: String,
    pub allow_apps: Vec<AppRule>,
    pub allow_app_error: Option<String>,
    pub validation_error: Option<String>,
    pub confirm_armed: bool,
    pub submitting: bool,
}

impl Default for FrozenFormState {
    fn default() -> Self {
        Self {
            mode: FrozenMode::Lock,
            duration_input: "30m".to_owned(),
            allow_app_input: String::new(),
            allow_apps: Vec::new(),
            allow_app_error: None,
            validation_error: None,
            confirm_armed: false,
            submitting: false,
        }
    }
}

impl FrozenFormState {
    /// Parses `allow_app_input` (supporting comma, semicolon, or newline separation)
    /// and appends all valid rules not already present, disarming confirmation.
    pub fn add_allow_app(&mut self) -> Result<(), String> {
        let entries = split_app_rule_entries(&self.allow_app_input);
        if entries.is_empty() {
            let err = "enter an application rule (e.g. firefox, /usr/bin/firefox, flatpak:...)".to_owned();
            self.allow_app_error = Some(err.clone());
            return Err(err);
        }
        let mut parsed = Vec::with_capacity(entries.len());
        for token in entries {
            match AppRule::from_str(token) {
                Ok(rule) => {
                    if !parsed.contains(&rule) {
                        parsed.push(rule);
                    }
                }
                Err(err) => {
                    let msg = format!("Invalid app rule `{token}`: {err}");
                    self.allow_app_error = Some(msg.clone());
                    return Err(msg);
                }
            }
        }
        for rule in parsed {
            if !self.allow_apps.contains(&rule) {
                self.allow_apps.push(rule);
            }
        }
        self.allow_app_input.clear();
        self.allow_app_error = None;
        self.validation_error = None;
        self.confirm_armed = false;
        Ok(())
    }

    /// Removes the allowed-app rule at `index` if in bounds, disarming confirmation.
    pub fn remove_allow_app(&mut self, index: usize) {
        if index < self.allow_apps.len() {
            self.allow_apps.remove(index);
            self.validation_error = None;
            self.confirm_armed = false;
        }
    }

    /// Updates the selected [`FrozenMode`], clearing validation error and disarming confirmation.
    pub fn select_mode(&mut self, mode: FrozenMode) {
        self.mode = mode;
        self.validation_error = None;
        self.confirm_armed = false;
    }

    /// Updates `duration_input`, clearing validation error and disarming confirmation.
    pub fn set_duration(&mut self, value: String) {
        self.duration_input = value;
        self.validation_error = None;
        self.confirm_armed = false;
    }

    /// Sets `duration_input` to a preset string, clearing validation error and disarming confirmation.
    pub fn set_preset_duration(&mut self, preset: &str) {
        preset.clone_into(&mut self.duration_input);
        self.validation_error = None;
        self.confirm_armed = false;
    }

    /// Validates the form against an optional currently active [`FrozenStatus`].
    pub fn build_request_params(
        &self,
        active_frozen: Option<&FrozenStatus>,
    ) -> Result<(FrozenMode, i64, Vec<AppRule>), String> {
        let secs = parse_duration_secs(&self.duration_input)?;
        if secs <= 0 {
            return Err("lockdown duration must be positive".to_owned());
        }

        if let Some(active) = active_frozen.filter(|f| f.active) {
            if let Some(active_mode) = active.mode
                && self.mode != active_mode
            {
                return Err(format!(
                    "cannot change lockdown mode from `{active_mode}` to `{}` while active",
                    self.mode
                ));
            }
            if secs < active.remaining_secs {
                return Err(format!(
                    "cannot shorten active lockdown session (remaining: {}s, requested: {secs}s)",
                    active.remaining_secs
                ));
            }
            if self.mode == FrozenMode::Allowlist
                && self.allow_apps.iter().any(|rule| !active.allowed_apps.contains(rule))
            {
                return Err("cannot weaken active lockdown allowlist by adding allowed apps".to_owned());
            }
        }

        let allowed_apps = if self.mode == FrozenMode::Allowlist { self.allow_apps.clone() } else { Vec::new() };
        Ok((self.mode, secs, allowed_apps))
    }
}

/// Messages processed by [`BastionApp::update`].
#[derive(Debug, Clone)]
pub enum Message {
    WindowOpened(window::Id),
    WindowCloseRequested(window::Id),
    WindowClosed(window::Id),
    Tray(TrayEvent),
    Activation(ActivationEvent),
    PollTick,
    RefreshRequested,
    SnapshotLoaded(Result<DaemonSnapshot, String>),
    QuitRequested,

    Navigate(Page),
    DismissBanner,
    BannerExpired(u64),
    DismissExtensionPrompt { browser: BrowserKind, deadline_at_secs: i64 },
    ShowExtensionPrompt { browser: BrowserKind, deadline_at_secs: i64 },
    CopyExtensionSteps(String),
    ToggleShowExtensionInstallDialog(bool),

    ToggleBlockDetails(BlockId),
    ToggleBlockEnabled(BlockId),
    BlockToggled(Result<BlockInfo, String>),
    NewBlockPressed,
    EditBlockPressed(BlockId),
    OpenLockDialog(BlockId),
    OpenUnlockDialog(BlockId),
    OpenDeleteDialog(BlockId),

    EditorNameChanged(String),
    EditorEnabledToggled(bool),
    EditorModeChanged(Mode),
    EditorScheduleLockToggled(bool),
    EditorWebRuleInputChanged(String),
    EditorAddWebRule,
    EditorRemoveWebRule(usize),
    EditorAppRuleInputChanged(String),
    EditorAddAppRule,
    EditorRemoveAppRule(usize),
    EditorScheduleKindChanged(bool),
    EditorApplyPreset(SchedulePreset),
    EditorToggleScheduleCell(usize, usize),
    EditorToggleScheduleDay(usize),
    EditorCustomSlotInputChanged(String),
    EditorAddCustomSlot,
    EditorRemoveExtraSlot(usize),
    EditorAllowanceMinsChanged(String),
    EditorAllowancePeriodChanged(AllowancePeriodChoice),
    EditorAllowanceWindowMinsChanged(String),
    EditorAllowanceCountBackgroundToggled(bool),
    EditorBreakWorkMinsChanged(String),
    EditorBreakBreakMinsChanged(String),
    EditorSavePressed,
    EditorCancelPressed,
    BlockCreated(Result<BlockInfo, String>),
    BlockUpdated { id: BlockId, settings: BlockSettings, result: Result<BlockInfo, UpdateBlockError> },

    StatsPrevDay,
    StatsNextDay,
    StatsToday,
    StatsRefresh,
    StatsLoaded { date: String, result: Result<StatsSnapshot, String> },
    SkipBreak(BlockId),
    BreakSkipped { block_id: BlockId, result: Result<BreakStatus, String> },
    WindowPollTick,
    WindowUsageReported(Result<Vec<BlockId>, String>),

    LockKindChanged(LockKind),
    LockDurationChanged(String),
    LockDurationPreset(String),
    LockUntilChanged(String),
    LockRandomLenChanged(String),
    LockPasswordChanged(String),
    LockPasswordConfirmChanged(String),
    LockToggleShowPassword(bool),
    LockSubmitPressed,
    LockCancelPressed,
    LockApplied(Result<BlockInfo, String>),

    ProofRefreshChallenge,
    ProofChallengeLoaded { block_id: BlockId, result: Result<(Uuid, String), String> },
    ProofTypedChanged(String),
    ProofPasswordChanged(String),
    ProofToggleShowPassword(bool),
    ProofSubmitPressed,
    ProofCancelPressed,
    ProofActionCompleted(Result<String, String>),

    TesterTabChanged(TesterTab),
    TesterDomainInputChanged(String),
    TesterUrlInputChanged(String),
    TesterAppExeChanged(String),
    TesterAppNameChanged(String),
    TesterAppSha256Changed(String),
    TesterAppFlatpakChanged(String),
    TesterAppSnapChanged(String),
    TesterAppAppImageChanged(String),
    TesterAppDesktopChanged(String),
    TesterRunPressed,
    TesterCheckCompleted(Result<CheckResult, String>),

    FrozenModeSelected(FrozenMode),
    FrozenDurationChanged(String),
    FrozenPresetSelected(&'static str),
    FrozenAllowAppInputChanged(String),
    FrozenAllowAppAdd,
    FrozenAllowAppRemove(usize),
    FrozenArmPressed,
    FrozenCancelConfirmPressed,
    FrozenStartConfirmed,
    FrozenCancelSessionPressed,
    FrozenCompleted(Result<FrozenStatus, String>),

    SelectTheme(ThemePreset),
    SelectUiScale(UiScale),
    ToggleMatchSidebarMark(bool),
    ToggleLiveTrayEyeStatus(bool),
    ToggleBlockStartReminders(bool),
    SelectBlockReminderLead(u32),
    BlockReminderLeadInputChanged(String),
    BlockReminderLeadSubmitted,

    TransferExportPathChanged(String),
    TransferExportPressed,
    TransferExportCompleted(Result<String, String>),
    TransferImportPathChanged(String),
    TransferImportModeSelected(ImportMode),
    TransferDuplicateSelected(DuplicateStrategy),
    TransferPreviewPressed,
    TransferPreviewCompleted { seq: u64, raw_json: String, result: Result<ImportPreview, String> },
    TransferApplyPressed,
    TransferApplyCompleted(Result<ImportPreview, String>),
    TransferCancelPreview,

    SyncRefreshRequested,
    SyncStatusLoaded(Result<SyncStatus, String>),
    SyncEnabledToggled(bool),
    SyncListenAddrChanged(String),
    SyncDeviceNameChanged(String),
    SyncSaveConfigPressed,
    SyncCreatePairingPressed,
    SyncPairingCreated(Result<String, String>),
    SyncPairingUriChanged(String),
    SyncEndpointOverrideChanged(String),
    SyncPairPeerPressed,
    SyncRunPeerPressed(Uuid),
    SyncRemovePeerPressed(Uuid),
    SyncRunCompleted(Result<SyncRunResult, String>),
}

/// State for opt-in encrypted LAN sync controls in Settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncUiState {
    pub status: Option<SyncStatus>,
    pub listen_addr_input: String,
    pub listen_addr_dirty: bool,
    pub device_name_input: String,
    pub device_name_dirty: bool,
    pub pairing_uri_input: String,
    pub endpoint_override_input: String,
    pub active_pairing_uri: Option<String>,
    pub busy: bool,
    pub pending_status_note: Option<String>,
    pub status_message: Option<String>,
    pub error: Option<String>,
}

impl Default for SyncUiState {
    fn default() -> Self {
        Self {
            status: None,
            listen_addr_input: "127.0.0.1:45821".to_owned(),
            listen_addr_dirty: false,
            device_name_input: String::new(),
            device_name_dirty: false,
            pairing_uri_input: String::new(),
            endpoint_override_input: String::new(),
            active_pairing_uri: None,
            busy: false,
            pending_status_note: None,
            status_message: None,
            error: None,
        }
    }
}

/// Maximum export JSON file size accepted by `bastion-gui` (5 MiB).
const MAX_IMPORT_FILE_BYTES: u64 = 5 * 1024 * 1024;

/// State for JSON block export and import controls in Settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferState {
    pub export_path: String,
    pub import_path: String,
    pub import_mode: ImportMode,
    pub duplicate_strategy: DuplicateStrategy,
    pub import_json_cache: Option<String>,
    pub preview: Option<ImportPreview>,
    pub preview_seq: u64,
    pub busy: bool,
    pub status_message: Option<String>,
    pub error: Option<String>,
}

impl Default for TransferState {
    fn default() -> Self {
        Self {
            export_path: "bastion-blocks.json".to_owned(),
            import_path: String::new(),
            import_mode: ImportMode::Merge,
            duplicate_strategy: DuplicateStrategy::Skip,
            import_json_cache: None,
            preview: None,
            preview_seq: 0,
            busy: false,
            status_message: None,
            error: None,
        }
    }
}

/// Root `iced::daemon` application state for `bastion-gui`.
#[derive(Debug)]
#[expect(clippy::struct_excessive_bools, reason = "application lifecycle and async in-flight flags")]
pub struct BastionApp {
    pub socket_path: PathBuf,
    pub main_window: Option<window::Id>,
    pub page: Page,
    pub snapshot: Option<DaemonSnapshot>,
    pub connection_error: Option<String>,
    pub refreshing: bool,
    poll_in_flight: bool,
    pub tray_handle: Option<TrayHandle>,
    pub last_tray_summary: Option<TraySummary>,
    pub tray_available: bool,
    pub activation_listener: Option<ActivationListener>,
    pub start_minimized: bool,
    pub expanded_blocks: BTreeSet<BlockId>,
    pub editor: EditorState,
    pub lock_dialog: Option<LockDialogState>,
    pub proof_dialog: Option<ProofDialogState>,
    pub tester: TesterState,
    pub frozen_form: FrozenFormState,
    pub stats_date: String,
    pub daily_report: Option<DailyReport>,
    pub allowances: Vec<AllowanceStatus>,
    pub breaks: Vec<BreakStatus>,
    pub stats_loading: bool,
    stats_poll_in_flight: bool,
    pub stats_error: Option<String>,
    pub skipping_break: Option<BlockId>,
    pub window_tracker: Arc<dyn ActiveWindowTracker>,
    pub polling_window: bool,
    pub banner: Option<Banner>,
    banner_seq: u64,
    pub allowance_warnings: AllowanceWarningTracker,
    pub settings: GuiSettings,
    pub reminder_tracker: ReminderTracker,
    pub reminder_timezone: TimeZone,
    pub block_reminder_lead_input: String,
    pub block_reminder_lead_error: Option<String>,
    pub transfer: TransferState,
    pub sync_ui: SyncUiState,
    extension_dismissed: BTreeSet<ExtensionEpisodeKey>,
    extension_notified: BTreeSet<ExtensionEpisodeKey>,
}

fn detect_window_tracker() -> Arc<dyn ActiveWindowTracker> {
    #[cfg(target_os = "linux")]
    {
        Arc::new(bastion_platform_linux::LinuxWindowTracker::detect())
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(bastion_platform_macos::MacosWindowTracker::new())
    }
    #[cfg(target_os = "windows")]
    {
        Arc::new(bastion_platform_windows::WindowsWindowTracker::new())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Arc::new(bastion_platform::NoopWindowTracker::new())
    }
}

impl BastionApp {
    /// Initializes application state, opens the main window unless `start_minimized`, and fetches daemon status.
    pub fn boot(socket: PathBuf, start_minimized: bool) -> (Self, Task<Message>) {
        Self::boot_with_activation(socket, start_minimized, None)
    }

    /// Initializes application state with an optional single-instance [`ActivationListener`].
    pub fn boot_with_activation(
        socket: PathBuf,
        start_minimized: bool,
        activation_listener: Option<ActivationListener>,
    ) -> (Self, Task<Message>) {
        let tray_supported = tray::IS_SUPPORTED;
        let open_window = !start_minimized || !tray_supported;
        let loaded_settings = settings::load_settings();
        let block_reminder_lead_input = loaded_settings.block_start_reminder_lead_minutes.to_string();
        let mut app = Self {
            socket_path: socket,
            main_window: None,
            page: Page::Dashboard,
            snapshot: None,
            connection_error: None,
            refreshing: true,
            poll_in_flight: true,
            tray_handle: None,
            last_tray_summary: None,
            tray_available: tray_supported,
            activation_listener,
            start_minimized,
            expanded_blocks: BTreeSet::new(),
            editor: EditorState::new_blank(),
            lock_dialog: None,
            proof_dialog: None,
            tester: TesterState::default(),
            frozen_form: FrozenFormState::default(),
            stats_date: local_today_date(),
            daily_report: None,
            allowances: Vec::new(),
            breaks: Vec::new(),
            stats_loading: false,
            stats_poll_in_flight: false,
            stats_error: None,
            skipping_break: None,
            window_tracker: detect_window_tracker(),
            polling_window: false,
            banner: None,
            banner_seq: 0,
            allowance_warnings: AllowanceWarningTracker::new(loaded_settings.allowance_warning_thresholds_secs.clone()),
            settings: loaded_settings,
            reminder_tracker: ReminderTracker::load_default(),
            reminder_timezone: TimeZone::system(),
            block_reminder_lead_input,
            block_reminder_lead_error: None,
            transfer: TransferState::default(),
            sync_ui: SyncUiState::default(),
            extension_dismissed: BTreeSet::new(),
            extension_notified: BTreeSet::new(),
        };

        let mut tasks = vec![app.fetch_snapshot_task(), app.fetch_sync_status_task()];
        if start_minimized && !tray_supported {
            tasks.push(app.set_banner(
                BannerKind::Error,
                "System tray is not supported on this platform; opened main window instead.",
            ));
        }
        if open_window {
            let (id, open_task) = window::open(main_window_settings(app.settings.ui_scale.factor()));
            app.main_window = Some(id);
            tasks.push(open_task.map(Message::WindowOpened));
        }

        (app, Task::batch(tasks))
    }

    /// Window title for `iced::daemon`.
    pub fn title(&self, _window: window::Id) -> String {
        match &self.snapshot {
            Some(snap) if snap.status.frozen.active => {
                let mode = snap.status.frozen.mode.map_or_else(|| "unknown".to_owned(), |m| m.to_string());
                format!("Bastion (Lockdown: {mode})")
            }
            Some(snap) if snap.status.locked_block_count > 0 => {
                format!(
                    "Bastion ({} active, {} locked)",
                    snap.status.active_block_count, snap.status.locked_block_count
                )
            }
            Some(snap) if snap.status.active_block_count > 0 => {
                format!("Bastion ({} active)", snap.status.active_block_count)
            }
            Some(_) => "Bastion".to_owned(),
            None => "Bastion (Disconnected)".to_owned(),
        }
    }

    /// Active color palette derived from the selected [`ThemePreset`].
    pub fn palette(&self) -> theme::Palette {
        theme::palette(self.settings.theme)
    }

    /// Eye accent color for the sidebar fortress-badger emblem.
    pub fn sidebar_eye_color(&self) -> Color {
        if self.settings.match_sidebar_mark { self.palette().accent } else { Color::from_rgb8(0xE8, 0x50, 0x3A) }
    }

    /// Dark theme used for all windows.
    pub fn theme(&self, _window: window::Id) -> Theme {
        Theme::Dark
    }

    /// Display scale factor applied across all windows.
    pub fn scale_factor(&self, _window: window::Id) -> f32 {
        self.settings.ui_scale.factor()
    }

    /// Root window background and text style.
    pub fn style(&self, _theme: &Theme) -> iced::theme::Style {
        let p = self.palette();
        iced::theme::Style { background_color: p.bg_base, text_color: p.text_primary }
    }

    /// Background polling, system tray events, and window lifecycle subscriptions.
    pub fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            iced::time::every(POLL_INTERVAL).map(|_| Message::PollTick),
            tray::tray_subscription().map(Message::Tray),
            window::close_requests().map(Message::WindowCloseRequested),
            window::close_events().map(Message::WindowClosed),
        ];
        if let Some(listener) = self.activation_listener.clone() {
            subs.push(single_instance::activation_subscription(listener).map(Message::Activation));
        }
        if self.should_poll_window() {
            subs.push(iced::time::every(WINDOW_POLL_INTERVAL).map(|_| Message::WindowPollTick));
        }
        Subscription::batch(subs)
    }

    /// Whether the GUI should run fallback active-window polling (GUI tracker active and daemon tracker inactive).
    pub(crate) fn should_poll_window(&self) -> bool {
        self.window_tracker.status().active && !self.snapshot.as_ref().is_some_and(|s| s.status.window_tracker.active)
    }

    /// Top-level message dispatcher.
    #[expect(clippy::too_many_lines, reason = "flat dispatch over top-level app messages")]
    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::WindowOpened(_) => self.sync_tray_task(),
            Message::WindowCloseRequested(id) => self.handle_close_requested(id),
            Message::WindowClosed(id) => {
                if self.main_window == Some(id) {
                    self.main_window = None;
                }
                self.sync_tray_task()
            }
            Message::Tray(event) => self.handle_tray_event(event),
            Message::Activation(ActivationEvent::Show) => self.open_main_window(),
            Message::PollTick => self.refresh_all_for_active_page(false),
            Message::RefreshRequested => self.refresh_all_for_active_page(true),
            Message::SnapshotLoaded(result) => self.handle_snapshot_loaded(result),
            Message::QuitRequested => self.quit_task(),
            Message::Navigate(page) => {
                self.page = page;
                if page == Page::Stats && !self.stats_poll_in_flight {
                    self.fetch_stats_task(true)
                } else {
                    Task::none()
                }
            }
            Message::DismissBanner => {
                self.banner_seq = self.banner_seq.wrapping_add(1);
                self.banner = None;
                Task::none()
            }
            Message::BannerExpired(seq) => {
                if self.banner_seq == seq {
                    self.banner = None;
                }
                Task::none()
            }
            Message::DismissExtensionPrompt { browser, deadline_at_secs } => {
                self.extension_dismissed.insert(ExtensionEpisodeKey { browser, deadline_at_secs });
                Task::none()
            }
            Message::ShowExtensionPrompt { browser, deadline_at_secs } => {
                self.extension_dismissed.remove(&ExtensionEpisodeKey { browser, deadline_at_secs });
                Task::none()
            }
            Message::CopyExtensionSteps(text) => iced::clipboard::write(text),
            Message::ToggleShowExtensionInstallDialog(enabled) => {
                self.apply_settings_change(&Message::ToggleShowExtensionInstallDialog(enabled))
            }
            Message::ToggleBlockDetails(id) => {
                if !self.expanded_blocks.remove(&id) {
                    self.expanded_blocks.insert(id);
                }
                Task::none()
            }
            Message::ToggleBlockEnabled(id) => self.handle_toggle_block_enabled(id),
            Message::BlockToggled(result) => self.handle_block_mutated(result, "Updated block state."),
            Message::NewBlockPressed => {
                self.open_new_editor();
                Task::none()
            }
            Message::EditBlockPressed(id) => {
                if let Some(block) = self.find_block(id).cloned() {
                    self.open_edit_editor(&block);
                }
                Task::none()
            }
            Message::OpenLockDialog(id) => {
                if let Some(block) = self.find_block(id) {
                    let mut dialog = LockDialogState::new(block.id, &block.settings.name);
                    match &block.lock {
                        LockInfo::RandomText { length } => {
                            dialog.kind = LockKind::RandomText;
                            dialog.random_len_input = length.to_string();
                        }
                        LockInfo::Until { end } => {
                            dialog.until_input = end.to_string();
                        }
                        LockInfo::None | LockInfo::Restart { .. } | LockInfo::Password => {}
                    }
                    self.lock_dialog = Some(dialog);
                }
                Task::none()
            }
            Message::OpenUnlockDialog(id) => self.open_proof_dialog(id, ProofAction::Unlock),
            Message::OpenDeleteDialog(id) => self.open_proof_dialog(id, ProofAction::Delete),
            Message::SelectTheme(preset) => self.apply_settings_change(&Message::SelectTheme(preset)),
            Message::SelectUiScale(scale) => self.apply_settings_change(&Message::SelectUiScale(scale)),
            Message::ToggleMatchSidebarMark(enabled) => {
                self.apply_settings_change(&Message::ToggleMatchSidebarMark(enabled))
            }
            Message::ToggleLiveTrayEyeStatus(enabled) => {
                self.apply_settings_change(&Message::ToggleLiveTrayEyeStatus(enabled))
            }
            Message::ToggleBlockStartReminders(enabled) => {
                self.apply_settings_change(&Message::ToggleBlockStartReminders(enabled))
            }
            Message::SelectBlockReminderLead(minutes) => {
                self.apply_settings_change(&Message::SelectBlockReminderLead(minutes))
            }
            Message::BlockReminderLeadInputChanged(input) => {
                self.block_reminder_lead_input = input;
                self.block_reminder_lead_error = None;
                Task::none()
            }
            Message::BlockReminderLeadSubmitted => {
                if self.submit_block_reminder_lead().is_ok() {
                    self.persist_settings()
                } else {
                    Task::none()
                }
            }
            other => self.update_subsystems(other),
        }
    }

    fn handle_snapshot_loaded(&mut self, result: Result<DaemonSnapshot, String>) -> Task<Message> {
        self.apply_snapshot(result);
        let mut tasks = Vec::new();
        for (block_id, title, body) in self.collect_extension_notifications() {
            tasks.push(
                Task::future(async move {
                    notification::send_desktop_notification(block_id, &title, &body, Urgency::Critical, EXTENSION_ICON)
                        .await;
                })
                .discard(),
            );
        }
        if self.settings.allowance_notifications_enabled
            && let Some(snap) = &self.snapshot
        {
            for warning in self.allowance_warnings.evaluate(&snap.blocks) {
                let (title, body, urgency, icon) = allowance_notification(&warning);
                let block_id = warning.block_id;
                tasks.push(
                    Task::future(async move {
                        notification::send_desktop_notification(block_id, &title, &body, urgency, icon).await;
                    })
                    .discard(),
                );
            }
        }
        if let Some(snap) = &self.snapshot {
            let reminders = self.reminder_tracker.evaluate(
                snap.status.now,
                &self.reminder_timezone,
                &snap.blocks,
                self.settings.block_start_reminders_enabled,
                self.settings.block_start_reminder_lead_minutes,
            );
            for reminder in reminders {
                let BlockStartReminder { block_id, title, body, .. } = reminder;
                tasks.push(
                    Task::future(async move {
                        notification::send_desktop_notification(
                            block_id,
                            &title,
                            &body,
                            Urgency::Normal,
                            REMINDER_ICON,
                        )
                        .await;
                    })
                    .discard(),
                );
            }
        }
        tasks.push(self.sync_tray_task());
        Task::batch(tasks)
    }

    #[expect(clippy::too_many_lines, reason = "routes messages across subsystem handlers")]
    fn update_subsystems(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::EditorNameChanged(_)
            | Message::EditorEnabledToggled(_)
            | Message::EditorModeChanged(_)
            | Message::EditorScheduleLockToggled(_)
            | Message::EditorWebRuleInputChanged(_)
            | Message::EditorAddWebRule
            | Message::EditorRemoveWebRule(_)
            | Message::EditorAppRuleInputChanged(_)
            | Message::EditorAddAppRule
            | Message::EditorRemoveAppRule(_)
            | Message::EditorScheduleKindChanged(_)
            | Message::EditorApplyPreset(_)
            | Message::EditorToggleScheduleCell(_, _)
            | Message::EditorToggleScheduleDay(_)
            | Message::EditorCustomSlotInputChanged(_)
            | Message::EditorAddCustomSlot
            | Message::EditorRemoveExtraSlot(_)
            | Message::EditorAllowanceMinsChanged(_)
            | Message::EditorAllowancePeriodChanged(_)
            | Message::EditorAllowanceWindowMinsChanged(_)
            | Message::EditorAllowanceCountBackgroundToggled(_)
            | Message::EditorBreakWorkMinsChanged(_)
            | Message::EditorBreakBreakMinsChanged(_)
            | Message::EditorSavePressed
            | Message::EditorCancelPressed
            | Message::BlockCreated(_)
            | Message::BlockUpdated { .. } => self.handle_editor_message(message),

            Message::StatsPrevDay
            | Message::StatsNextDay
            | Message::StatsToday
            | Message::StatsRefresh
            | Message::StatsLoaded { .. }
            | Message::SkipBreak(_)
            | Message::BreakSkipped { .. }
            | Message::WindowPollTick
            | Message::WindowUsageReported(_) => self.handle_stats_and_tracking_message(message),

            Message::LockKindChanged(_)
            | Message::LockDurationChanged(_)
            | Message::LockDurationPreset(_)
            | Message::LockUntilChanged(_)
            | Message::LockRandomLenChanged(_)
            | Message::LockPasswordChanged(_)
            | Message::LockPasswordConfirmChanged(_)
            | Message::LockToggleShowPassword(_)
            | Message::LockSubmitPressed
            | Message::LockCancelPressed
            | Message::LockApplied(_) => self.handle_lock_message(message),

            Message::ProofRefreshChallenge
            | Message::ProofChallengeLoaded { .. }
            | Message::ProofTypedChanged(_)
            | Message::ProofPasswordChanged(_)
            | Message::ProofToggleShowPassword(_)
            | Message::ProofSubmitPressed
            | Message::ProofCancelPressed
            | Message::ProofActionCompleted(_) => self.handle_proof_message(message),

            Message::TesterTabChanged(_)
            | Message::TesterDomainInputChanged(_)
            | Message::TesterUrlInputChanged(_)
            | Message::TesterAppExeChanged(_)
            | Message::TesterAppNameChanged(_)
            | Message::TesterAppSha256Changed(_)
            | Message::TesterAppFlatpakChanged(_)
            | Message::TesterAppSnapChanged(_)
            | Message::TesterAppAppImageChanged(_)
            | Message::TesterAppDesktopChanged(_)
            | Message::TesterRunPressed
            | Message::TesterCheckCompleted(_) => self.handle_tester_message(message),

            Message::FrozenModeSelected(_)
            | Message::FrozenDurationChanged(_)
            | Message::FrozenPresetSelected(_)
            | Message::FrozenAllowAppInputChanged(_)
            | Message::FrozenAllowAppAdd
            | Message::FrozenAllowAppRemove(_)
            | Message::FrozenArmPressed
            | Message::FrozenCancelConfirmPressed
            | Message::FrozenStartConfirmed
            | Message::FrozenCancelSessionPressed
            | Message::FrozenCompleted(_) => self.handle_frozen_message(message),

            Message::TransferExportPathChanged(_)
            | Message::TransferExportPressed
            | Message::TransferExportCompleted(_)
            | Message::TransferImportPathChanged(_)
            | Message::TransferImportModeSelected(_)
            | Message::TransferDuplicateSelected(_)
            | Message::TransferPreviewPressed
            | Message::TransferPreviewCompleted { .. }
            | Message::TransferApplyPressed
            | Message::TransferApplyCompleted(_)
            | Message::TransferCancelPreview => self.handle_transfer_message(message),

            Message::SyncRefreshRequested
            | Message::SyncStatusLoaded(_)
            | Message::SyncEnabledToggled(_)
            | Message::SyncListenAddrChanged(_)
            | Message::SyncDeviceNameChanged(_)
            | Message::SyncSaveConfigPressed
            | Message::SyncCreatePairingPressed
            | Message::SyncPairingCreated(_)
            | Message::SyncPairingUriChanged(_)
            | Message::SyncEndpointOverrideChanged(_)
            | Message::SyncPairPeerPressed
            | Message::SyncRunPeerPressed(_)
            | Message::SyncRemovePeerPressed(_)
            | Message::SyncRunCompleted(_) => self.handle_sync_message(message),

            _ => Task::none(),
        }
    }

    fn fetch_sync_status_task(&self) -> Task<Message> {
        let socket = self.socket_path.clone();
        Task::perform(async move { ipc_client::get_sync_status(&socket).await }, Message::SyncStatusLoaded)
    }

    #[expect(clippy::too_many_lines, reason = "flat dispatch over LAN sync messages")]
    fn handle_sync_message(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::SyncRefreshRequested => {
                self.sync_ui.busy = true;
                self.sync_ui.error = None;
                self.fetch_sync_status_task()
            }
            Message::SyncStatusLoaded(result) => {
                self.sync_ui.busy = false;
                let note = self.sync_ui.pending_status_note.take();
                match result {
                    Ok(status) => {
                        if !self.sync_ui.listen_addr_dirty {
                            self.sync_ui.listen_addr_input.clone_from(&status.listen_addr);
                        }
                        if !self.sync_ui.device_name_dirty {
                            self.sync_ui.device_name_input.clone_from(&status.device_name);
                        }
                        self.sync_ui.active_pairing_uri.clone_from(&status.active_pairing_uri);
                        self.sync_ui.error.clone_from(&status.last_sync_error);
                        if note.is_some() {
                            self.sync_ui.status_message = note;
                        }
                        self.sync_ui.status = Some(status);
                    }
                    Err(err) => {
                        self.sync_ui.error = Some(err);
                    }
                }
                Task::none()
            }
            Message::SyncEnabledToggled(enabled) => {
                self.sync_ui.busy = true;
                self.sync_ui.error = None;
                self.sync_ui.status_message = None;
                self.sync_ui.pending_status_note = Some(if enabled {
                    "Encrypted LAN sync enabled.".to_owned()
                } else {
                    "Encrypted LAN sync turned off.".to_owned()
                });
                let socket = self.socket_path.clone();
                let listen = (!self.sync_ui.listen_addr_input.trim().is_empty())
                    .then(|| self.sync_ui.listen_addr_input.trim().to_owned());
                let name = (!self.sync_ui.device_name_input.trim().is_empty())
                    .then(|| self.sync_ui.device_name_input.trim().to_owned());
                self.sync_ui.listen_addr_dirty = false;
                self.sync_ui.device_name_dirty = false;
                Task::perform(
                    async move { ipc_client::configure_sync(&socket, enabled, listen, name).await },
                    Message::SyncStatusLoaded,
                )
            }
            Message::SyncListenAddrChanged(addr) => {
                self.sync_ui.listen_addr_input = addr;
                self.sync_ui.listen_addr_dirty = true;
                self.sync_ui.error = None;
                Task::none()
            }
            Message::SyncDeviceNameChanged(name) => {
                self.sync_ui.device_name_input = name;
                self.sync_ui.device_name_dirty = true;
                self.sync_ui.error = None;
                Task::none()
            }
            Message::SyncSaveConfigPressed => {
                let enabled = self.sync_ui.status.as_ref().is_some_and(|s| s.enabled);
                self.sync_ui.busy = true;
                self.sync_ui.error = None;
                self.sync_ui.status_message = None;
                self.sync_ui.pending_status_note = Some("Saved LAN sync settings.".to_owned());
                let socket = self.socket_path.clone();
                let listen = Some(self.sync_ui.listen_addr_input.trim().to_owned());
                let name = (!self.sync_ui.device_name_input.trim().is_empty())
                    .then(|| self.sync_ui.device_name_input.trim().to_owned());
                self.sync_ui.listen_addr_dirty = false;
                self.sync_ui.device_name_dirty = false;
                Task::perform(
                    async move { ipc_client::configure_sync(&socket, enabled, listen, name).await },
                    Message::SyncStatusLoaded,
                )
            }
            Message::SyncCreatePairingPressed => {
                self.sync_ui.busy = true;
                self.sync_ui.error = None;
                self.sync_ui.status_message = None;
                let socket = self.socket_path.clone();
                let endpoint = (!self.sync_ui.endpoint_override_input.trim().is_empty())
                    .then(|| self.sync_ui.endpoint_override_input.trim().to_owned());
                Task::perform(
                    async move { ipc_client::create_sync_pairing(&socket, endpoint, None).await },
                    Message::SyncPairingCreated,
                )
            }
            Message::SyncPairingCreated(result) => {
                self.sync_ui.busy = false;
                match result {
                    Ok(uri) => {
                        self.sync_ui.active_pairing_uri = Some(uri);
                        self.sync_ui.status_message =
                            Some("Pairing code ready. Paste or scan on your other device.".to_owned());
                        self.fetch_sync_status_task()
                    }
                    Err(err) => {
                        self.sync_ui.error = Some(err);
                        Task::none()
                    }
                }
            }
            Message::SyncPairingUriChanged(uri) => {
                self.sync_ui.pairing_uri_input = uri;
                self.sync_ui.error = None;
                Task::none()
            }
            Message::SyncEndpointOverrideChanged(ep) => {
                self.sync_ui.endpoint_override_input = ep;
                self.sync_ui.error = None;
                Task::none()
            }
            Message::SyncPairPeerPressed => {
                let uri = self.sync_ui.pairing_uri_input.trim().to_owned();
                if uri.is_empty() {
                    self.sync_ui.error = Some("Paste a pairing URI from the other device first.".to_owned());
                    return Task::none();
                }
                self.sync_ui.busy = true;
                self.sync_ui.error = None;
                self.sync_ui.status_message = None;
                let socket = self.socket_path.clone();
                let endpoint = (!self.sync_ui.endpoint_override_input.trim().is_empty())
                    .then(|| self.sync_ui.endpoint_override_input.trim().to_owned());
                Task::perform(
                    async move { ipc_client::pair_sync_peer(&socket, uri, endpoint).await },
                    Message::SyncRunCompleted,
                )
            }
            Message::SyncRunPeerPressed(peer_id) => {
                self.sync_ui.busy = true;
                self.sync_ui.error = None;
                self.sync_ui.status_message = None;
                let socket = self.socket_path.clone();
                Task::perform(
                    async move { ipc_client::sync_with_peer(&socket, Some(peer_id), None).await },
                    Message::SyncRunCompleted,
                )
            }
            Message::SyncRemovePeerPressed(peer_id) => {
                self.sync_ui.busy = true;
                self.sync_ui.error = None;
                self.sync_ui.status_message = None;
                self.sync_ui.pending_status_note = Some("Removed paired device.".to_owned());
                let socket = self.socket_path.clone();
                Task::perform(
                    async move { ipc_client::remove_sync_peer(&socket, peer_id).await },
                    Message::SyncStatusLoaded,
                )
            }
            Message::SyncRunCompleted(result) => {
                self.sync_ui.busy = false;
                match result {
                    Ok(run) => {
                        let summary = format!(
                            "Synced with {} (code {}): {} created, {} updated, {} lock(s) preserved.",
                            run.peer_name, run.sas, run.created_count, run.updated_count, run.preserved_lock_count
                        );
                        self.sync_ui.pairing_uri_input.clear();
                        self.sync_ui.status_message = Some(summary.clone());
                        Task::batch([
                            self.fetch_snapshot_task(),
                            self.fetch_sync_status_task(),
                            self.set_banner(BannerKind::Success, summary),
                        ])
                    }
                    Err(err) => {
                        self.sync_ui.error = Some(err.clone());
                        self.set_banner(BannerKind::Error, err)
                    }
                }
            }
            _ => Task::none(),
        }
    }

    #[expect(clippy::too_many_lines, reason = "flat dispatch over export/import messages")]
    fn handle_transfer_message(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::TransferExportPathChanged(path) => {
                self.transfer.export_path = path;
                self.transfer.error = None;
                self.transfer.status_message = None;
                Task::none()
            }
            Message::TransferExportPressed => {
                let target = self.transfer.export_path.trim().to_owned();
                if target.is_empty() {
                    self.transfer.error = Some("Enter a destination JSON file path.".to_owned());
                    return Task::none();
                }
                self.transfer.busy = true;
                self.transfer.error = None;
                self.transfer.status_message = None;
                let socket = self.socket_path.clone();
                Task::perform(
                    async move {
                        let envelope = ipc_client::export_blocks(&socket).await?;
                        let text = serde_json::to_string_pretty(&envelope)
                            .map_err(|e| format!("Failed to serialize export: {e}"))?;
                        std::fs::write(&target, format!("{text}\n"))
                            .map_err(|e| format!("Failed to write `{target}`: {e}"))?;
                        Ok(format!("Exported {} block(s) to {target}.", envelope.blocks.len()))
                    },
                    Message::TransferExportCompleted,
                )
            }
            Message::TransferExportCompleted(result) => {
                self.transfer.busy = false;
                match result {
                    Ok(msg) => {
                        self.transfer.status_message = Some(msg.clone());
                        self.set_banner(BannerKind::Success, msg)
                    }
                    Err(err) => {
                        self.transfer.error = Some(err.clone());
                        self.set_banner(BannerKind::Error, err)
                    }
                }
            }
            Message::TransferImportPathChanged(path) => {
                self.transfer.preview_seq = self.transfer.preview_seq.wrapping_add(1);
                self.transfer.import_path = path;
                self.transfer.import_json_cache = None;
                self.transfer.preview = None;
                self.transfer.error = None;
                self.transfer.status_message = None;
                Task::none()
            }
            Message::TransferImportModeSelected(mode) => {
                self.transfer.import_mode = mode;
                self.rerun_transfer_preview_if_loaded()
            }
            Message::TransferDuplicateSelected(strategy) => {
                self.transfer.duplicate_strategy = strategy;
                self.rerun_transfer_preview_if_loaded()
            }
            Message::TransferPreviewPressed => {
                let source = self.transfer.import_path.trim().to_owned();
                if source.is_empty() {
                    self.transfer.error = Some("Enter a JSON export file path to import.".to_owned());
                    return Task::none();
                }
                self.transfer.preview_seq = self.transfer.preview_seq.wrapping_add(1);
                let seq = self.transfer.preview_seq;
                self.transfer.busy = true;
                self.transfer.error = None;
                self.transfer.status_message = None;
                let socket = self.socket_path.clone();
                let mode = self.transfer.import_mode;
                let strategy = self.transfer.duplicate_strategy;
                Task::perform(
                    async move {
                        let meta = std::fs::metadata(&source)
                            .map_err(|e| (String::new(), format!("Failed to read `{source}`: {e}")))?;
                        if meta.len() > MAX_IMPORT_FILE_BYTES {
                            return Err((String::new(), "Export file exceeds the 5 MiB size limit.".to_owned()));
                        }
                        let raw_json = std::fs::read_to_string(&source)
                            .map_err(|e| (String::new(), format!("Failed to read `{source}`: {e}")))?;
                        let preview = ipc_client::preview_import_blocks(&socket, raw_json.clone(), mode, strategy)
                            .await
                            .map_err(|e| (raw_json.clone(), e))?;
                        Ok((raw_json, preview))
                    },
                    move |res| match res {
                        Ok((raw_json, preview)) => {
                            Message::TransferPreviewCompleted { seq, raw_json, result: Ok(preview) }
                        }
                        Err((raw_json, err)) => Message::TransferPreviewCompleted { seq, raw_json, result: Err(err) },
                    },
                )
            }
            Message::TransferPreviewCompleted { seq, raw_json, result } => {
                if seq != self.transfer.preview_seq {
                    return Task::none();
                }
                self.transfer.busy = false;
                match result {
                    Ok(preview) => {
                        self.transfer.import_json_cache = Some(raw_json);
                        self.transfer.preview = Some(preview);
                        self.transfer.error = None;
                    }
                    Err(err) => {
                        self.transfer.import_json_cache = (!raw_json.is_empty()).then_some(raw_json);
                        self.transfer.preview = None;
                        self.transfer.error = Some(err);
                    }
                }
                Task::none()
            }
            Message::TransferApplyPressed => {
                let Some(raw_json) = self.transfer.import_json_cache.clone() else {
                    self.transfer.error = Some("Preview an import file first.".to_owned());
                    return Task::none();
                };
                if self.transfer.preview.as_ref().is_none_or(|p| !p.can_apply) {
                    self.transfer.error =
                        Some("Import is blocked by lock protection; resolve rejected blocks first.".to_owned());
                    return Task::none();
                }
                self.transfer.preview_seq = self.transfer.preview_seq.wrapping_add(1);
                self.transfer.busy = true;
                self.transfer.error = None;
                let socket = self.socket_path.clone();
                let mode = self.transfer.import_mode;
                let strategy = self.transfer.duplicate_strategy;
                Task::perform(
                    async move { ipc_client::import_blocks(&socket, raw_json, mode, strategy).await },
                    Message::TransferApplyCompleted,
                )
            }
            Message::TransferApplyCompleted(result) => {
                self.transfer.busy = false;
                match result {
                    Ok(preview) => {
                        let summary = format!(
                            "Imported blocks: {} created, {} updated, {} renamed, {} skipped, {} deleted.",
                            preview.create_count,
                            preview.update_count,
                            preview.rename_count,
                            preview.skip_count,
                            preview.delete_count
                        );
                        self.transfer.preview = None;
                        self.transfer.import_json_cache = None;
                        self.transfer.status_message = Some(summary.clone());
                        Task::batch([self.fetch_snapshot_task(), self.set_banner(BannerKind::Success, summary)])
                    }
                    Err(err) => {
                        self.transfer.error = Some(err.clone());
                        self.set_banner(BannerKind::Error, err)
                    }
                }
            }
            Message::TransferCancelPreview => {
                self.transfer.preview_seq = self.transfer.preview_seq.wrapping_add(1);
                self.transfer.preview = None;
                self.transfer.import_json_cache = None;
                self.transfer.error = None;
                Task::none()
            }
            _ => Task::none(),
        }
    }

    fn rerun_transfer_preview_if_loaded(&mut self) -> Task<Message> {
        let Some(raw_json) = self.transfer.import_json_cache.clone() else {
            self.transfer.preview_seq = self.transfer.preview_seq.wrapping_add(1);
            return Task::none();
        };
        self.transfer.preview_seq = self.transfer.preview_seq.wrapping_add(1);
        let seq = self.transfer.preview_seq;
        self.transfer.busy = true;
        self.transfer.error = None;
        let socket = self.socket_path.clone();
        let mode = self.transfer.import_mode;
        let strategy = self.transfer.duplicate_strategy;
        Task::perform(
            async move {
                let result = ipc_client::preview_import_blocks(&socket, raw_json.clone(), mode, strategy).await;
                (raw_json, result)
            },
            move |(raw_json, result)| Message::TransferPreviewCompleted { seq, raw_json, result },
        )
    }

    /// Renders the view for `window`.
    pub fn view(&self, _window: window::Id) -> iced::Element<'_, Message> {
        views::view(self)
    }

    /// Applies a fetched snapshot or connection error and trims stale expanded-block state.
    pub fn apply_snapshot(&mut self, result: Result<DaemonSnapshot, String>) {
        self.refreshing = false;
        self.poll_in_flight = false;
        let was_frozen_active = self.snapshot.as_ref().is_some_and(|s| s.status.frozen.active);
        match result {
            Ok(snapshot) => {
                self.expanded_blocks.retain(|id| snapshot.blocks.iter().any(|b| b.id == *id));
                if !was_frozen_active && snapshot.status.frozen.active {
                    if let Some(mode) = snapshot.status.frozen.mode {
                        self.frozen_form.mode = mode;
                        if mode == FrozenMode::Allowlist {
                            self.frozen_form.allow_apps.clone_from(&snapshot.status.frozen.allowed_apps);
                        }
                    }
                    self.frozen_form.allow_app_error = None;
                    self.frozen_form.validation_error = None;
                    self.frozen_form.confirm_armed = false;
                }
                self.snapshot = Some(snapshot);
                self.connection_error = None;
            }
            Err(err) => {
                self.snapshot = None;
                self.connection_error = Some(err);
            }
        }
    }

    /// Opens the block editor in create mode and navigates to [`Page::Editor`].
    pub fn open_new_editor(&mut self) {
        self.editor = EditorState::new_blank();
        self.page = Page::Editor;
    }

    /// Opens the block editor pre-populated with `block` and navigates to [`Page::Editor`].
    pub fn open_edit_editor(&mut self, block: &BlockInfo) {
        self.editor = EditorState::from_block(block);
        self.page = Page::Editor;
    }

    /// Validates and adds the current `editor.web_rule_input`.
    pub fn add_web_rule(&mut self) -> Result<(), String> {
        self.editor.add_web_rule()
    }

    /// Validates and adds the current `editor.app_rule_input`.
    pub fn add_app_rule(&mut self) -> Result<(), String> {
        self.editor.add_app_rule()
    }

    /// Builds a [`LockSpec`] from the active lock dialog state.
    pub fn build_lock_spec(&self) -> Result<LockSpec, String> {
        let dialog = self.lock_dialog.as_ref().ok_or_else(|| "no lock dialog is open".to_owned())?;
        dialog.build_lock_spec()
    }

    /// Builds a [`Request::CheckApp`] from the active rule-tester inputs.
    pub fn build_check_app_request(&self) -> Result<Request, String> {
        self.tester.build_check_app_request()
    }

    /// Computes the current [`TraySummary`] from daemon connectivity and window visibility.
    pub fn tray_summary(&self) -> TraySummary {
        match &self.snapshot {
            Some(snap) => TraySummary {
                connected: true,
                active_blocks: snap.status.active_block_count,
                locked_blocks: snap.status.locked_block_count,
                total_blocks: snap.status.block_count,
                frozen_mode: snap.status.frozen.active.then_some(snap.status.frozen.mode).flatten(),
                window_visible: self.main_window.is_some(),
            },
            None => TraySummary {
                connected: false,
                active_blocks: 0,
                locked_blocks: 0,
                total_blocks: 0,
                frozen_mode: None,
                window_visible: self.main_window.is_some(),
            },
        }
    }

    /// Finds a block by `id` in the most recent daemon snapshot.
    pub fn find_block(&self, id: BlockId) -> Option<&BlockInfo> {
        self.snapshot.as_ref()?.blocks.iter().find(|b| b.id == id)
    }

    /// Extension prompts reported by the daemon for active website blocks.
    pub fn extension_prompts(&self) -> &[BrowserExtensionPrompt] {
        self.snapshot.as_ref().map_or(&[], |snapshot| snapshot.status.browser_enforcer.extension_prompts.as_slice())
    }

    /// Prompt whose dialog should be shown: the first undismissed episode when the dialog setting is on.
    pub fn active_extension_prompt(&self) -> Option<&BrowserExtensionPrompt> {
        if !self.settings.show_extension_install_dialog {
            return None;
        }
        self.extension_prompts()
            .iter()
            .find(|prompt| !self.extension_dismissed.contains(&ExtensionEpisodeKey::of(prompt)))
    }

    fn collect_extension_notifications(&mut self) -> Vec<(BlockId, String, String)> {
        let prompts: Vec<BrowserExtensionPrompt> = self.extension_prompts().to_vec();
        let mut notifications = Vec::new();
        for prompt in prompts {
            if self.extension_notified.insert(ExtensionEpisodeKey::of(&prompt)) {
                let (title, body) = extension_prompt::prompt_notification(&prompt);
                notifications.push((BlockId::nil(), title, body));
            }
        }
        notifications
    }

    fn set_banner(&mut self, kind: BannerKind, text: impl Into<String>) -> Task<Message> {
        self.banner_seq = self.banner_seq.wrapping_add(1);
        let seq = self.banner_seq;
        let ttl = match kind {
            BannerKind::Success => BANNER_SUCCESS_TTL,
            BannerKind::Error => BANNER_ERROR_TTL,
        };
        self.banner = Some(Banner { kind, message: text.into() });
        Task::perform(
            async move {
                tokio::time::sleep(ttl).await;
                seq
            },
            Message::BannerExpired,
        )
    }

    fn fetch_snapshot_task(&self) -> Task<Message> {
        let socket = self.socket_path.clone();
        Task::perform(async move { ipc_client::fetch_snapshot(&socket).await }, Message::SnapshotLoaded)
    }

    fn fetch_stats_task(&mut self, show_loading: bool) -> Task<Message> {
        if show_loading {
            self.stats_loading = true;
            self.stats_error = None;
        }
        self.stats_poll_in_flight = true;
        let socket = self.socket_path.clone();
        let date = self.stats_date.clone();
        let query_date = Some(date.clone());
        Task::perform(async move { ipc_client::fetch_stats(&socket, query_date).await }, move |result| {
            Message::StatsLoaded { date, result }
        })
    }

    fn refresh_all_for_active_page(&mut self, show_loading: bool) -> Task<Message> {
        let mut tasks = Vec::new();
        let snapshot_blocked = if show_loading { self.refreshing } else { self.poll_in_flight };
        if !snapshot_blocked {
            if show_loading {
                self.refreshing = true;
            }
            self.poll_in_flight = true;
            tasks.push(self.fetch_snapshot_task());
        }
        let stats_blocked = if show_loading { self.stats_loading } else { self.stats_poll_in_flight };
        if self.page == Page::Stats && !stats_blocked {
            tasks.push(self.fetch_stats_task(show_loading));
        }
        Task::batch(tasks)
    }

    fn apply_settings_state(&mut self, message: &Message) -> Option<bool> {
        match message {
            Message::SelectTheme(preset) => {
                self.settings.theme = *preset;
                None
            }
            Message::SelectUiScale(scale) => {
                self.settings.ui_scale = *scale;
                None
            }
            Message::ToggleMatchSidebarMark(enabled) => {
                self.settings.match_sidebar_mark = *enabled;
                None
            }
            Message::ToggleLiveTrayEyeStatus(enabled) => {
                self.settings.live_tray_eye_status = *enabled;
                Some(*enabled)
            }
            Message::ToggleBlockStartReminders(enabled) => {
                self.settings.block_start_reminders_enabled = *enabled;
                None
            }
            Message::SelectBlockReminderLead(minutes) => {
                if is_valid_block_start_reminder_lead(*minutes) {
                    self.set_block_reminder_lead(*minutes);
                }
                None
            }
            Message::ToggleShowExtensionInstallDialog(enabled) => {
                self.settings.show_extension_install_dialog = *enabled;
                None
            }
            _ => None,
        }
    }

    fn set_block_reminder_lead(&mut self, minutes: u32) {
        self.settings.block_start_reminder_lead_minutes = minutes;
        self.block_reminder_lead_input = minutes.to_string();
        self.block_reminder_lead_error = None;
    }

    /// Validates the custom reminder lead input, updating settings on success or the inline
    /// error on failure while keeping the previous saved value.
    pub fn submit_block_reminder_lead(&mut self) -> Result<u32, String> {
        match parse_block_start_reminder_lead(&self.block_reminder_lead_input) {
            Ok(minutes) => {
                self.set_block_reminder_lead(minutes);
                Ok(minutes)
            }
            Err(err) => {
                self.block_reminder_lead_error = Some(err.clone());
                Err(err)
            }
        }
    }

    fn apply_settings_change(&mut self, message: &Message) -> Task<Message> {
        let tray_eye_update = self.apply_settings_state(message);
        let mut tasks = vec![self.persist_settings()];
        if matches!(message, Message::SelectUiScale(_))
            && let Some(id) = self.main_window
        {
            tasks.push(window::set_min_size(id, Some(MAIN_WINDOW_MIN_SIZE)));
        }
        if let Some(enabled) = tray_eye_update
            && let Some(handle) = self.tray_handle.clone()
        {
            tasks.push(
                Task::future(async move {
                    handle.set_live_eye_status(enabled).await;
                })
                .discard(),
            );
        }
        Task::batch(tasks)
    }

    fn persist_settings(&mut self) -> Task<Message> {
        if let Err(err) = settings::save_settings(&self.settings) {
            return self.set_banner(BannerKind::Error, format!("Failed to save settings: {err}"));
        }
        Task::none()
    }

    fn sync_tray_task(&mut self) -> Task<Message> {
        let Some(handle) = self.tray_handle.clone() else {
            return Task::none();
        };
        let summary = self.tray_summary();
        if self.last_tray_summary.as_ref() == Some(&summary) {
            return Task::none();
        }
        self.last_tray_summary = Some(summary.clone());
        Task::future(async move {
            handle.update_summary(summary).await;
        })
        .discard()
    }

    fn quit_task(&mut self) -> Task<Message> {
        if let Some(handle) = self.tray_handle.take() {
            Task::future(async move {
                handle.shutdown().await;
            })
            .discard()
            .chain(iced::exit())
        } else {
            iced::exit()
        }
    }

    fn open_main_window(&mut self) -> Task<Message> {
        if let Some(id) = self.main_window {
            return window::gain_focus(id);
        }
        let (id, open_task) = window::open(main_window_settings(self.settings.ui_scale.factor()));
        self.main_window = Some(id);
        Task::batch([open_task.map(Message::WindowOpened), window::gain_focus(id), self.sync_tray_task()])
    }

    fn handle_close_requested(&mut self, id: window::Id) -> Task<Message> {
        if self.tray_available { window::close(id) } else { self.quit_task() }
    }

    fn handle_tray_event(&mut self, event: TrayEvent) -> Task<Message> {
        match event {
            TrayEvent::Ready(handle) => {
                self.tray_available = true;
                self.tray_handle = Some(handle.clone());
                self.last_tray_summary = None;
                let live_eyes = self.settings.live_tray_eye_status;
                let eye_task = Task::future(async move {
                    handle.set_live_eye_status(live_eyes).await;
                })
                .discard();
                Task::batch([eye_task, self.sync_tray_task()])
            }
            TrayEvent::ToggleWindow => {
                if let Some(id) = self.main_window {
                    window::close(id)
                } else {
                    self.open_main_window()
                }
            }
            TrayEvent::Refresh => {
                if self.refreshing {
                    return Task::none();
                }
                self.refreshing = true;
                self.poll_in_flight = true;
                self.fetch_snapshot_task()
            }
            TrayEvent::Quit => self.quit_task(),
            TrayEvent::Unavailable(reason) => {
                tracing::warn!(%reason, "system tray unavailable");
                self.tray_available = false;
                self.tray_handle = None;
                self.last_tray_summary = None;
                if self.start_minimized && self.main_window.is_none() {
                    let banner_task = self.set_banner(
                        BannerKind::Error,
                        format!("System tray unavailable ({reason}); opened main window instead."),
                    );
                    Task::batch([banner_task, self.open_main_window()])
                } else {
                    Task::none()
                }
            }
        }
    }

    fn handle_toggle_block_enabled(&mut self, id: BlockId) -> Task<Message> {
        let Some(block) = self.find_block(id).cloned() else {
            return Task::none();
        };
        if block.settings.enabled && block.locked {
            return self.open_proof_dialog(id, ProofAction::Disable);
        }
        let mut settings = block.settings;
        settings.enabled = !settings.enabled;
        let socket = self.socket_path.clone();
        Task::perform(
            async move {
                ipc_client::update_block(&socket, id, settings, ClientProof::None).await.map_err(|e| e.to_string())
            },
            Message::BlockToggled,
        )
    }

    fn handle_block_mutated(&mut self, result: Result<BlockInfo, String>, verb: &str) -> Task<Message> {
        match result {
            Ok(info) => {
                let state_word = if info.settings.enabled { "enabled" } else { "disabled" };
                let banner_task = self
                    .set_banner(BannerKind::Success, format!("{verb} `{}` is now {state_word}.", info.settings.name));
                self.refreshing = true;
                self.poll_in_flight = true;
                Task::batch([banner_task, self.fetch_snapshot_task()])
            }
            Err(err) => self.set_banner(BannerKind::Error, err),
        }
    }

    #[expect(clippy::too_many_lines, reason = "flat dispatch over editor form messages")]
    fn handle_editor_message(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::EditorNameChanged(name) => {
                self.editor.name = name;
                self.editor.validation_error = None;
            }
            Message::EditorEnabledToggled(enabled) => self.editor.enabled = enabled,
            Message::EditorModeChanged(mode) => {
                self.editor.mode = mode;
                self.editor.validation_error = None;
            }
            Message::EditorScheduleLockToggled(lock) => {
                self.editor.schedule_lock = lock;
                self.editor.validation_error = None;
            }
            Message::EditorWebRuleInputChanged(input) => {
                self.editor.web_rule_input = input;
                self.editor.web_rule_error = None;
            }
            Message::EditorAddWebRule => {
                let _ = self.add_web_rule();
            }
            Message::EditorRemoveWebRule(idx) => {
                if idx < self.editor.web_rules.len() {
                    self.editor.web_rules.remove(idx);
                }
            }
            Message::EditorAppRuleInputChanged(input) => {
                self.editor.app_rule_input = input;
                self.editor.app_rule_error = None;
            }
            Message::EditorAddAppRule => {
                let _ = self.add_app_rule();
            }
            Message::EditorRemoveAppRule(idx) => {
                if idx < self.editor.app_rules.len() {
                    self.editor.app_rules.remove(idx);
                }
            }
            Message::EditorScheduleKindChanged(is_always) => {
                self.editor.schedule_is_always = is_always;
                self.editor.validation_error = None;
            }
            Message::EditorApplyPreset(preset) => {
                self.editor.schedule_grid.apply_preset(preset);
                self.editor.custom_slot_error = None;
                self.editor.validation_error = None;
            }
            Message::EditorToggleScheduleCell(day, hour) => {
                self.editor.schedule_grid.toggle_cell(day, hour);
                self.editor.validation_error = None;
            }
            Message::EditorToggleScheduleDay(day) => {
                self.editor.schedule_grid.toggle_day(day);
                self.editor.validation_error = None;
            }
            Message::EditorCustomSlotInputChanged(input) => {
                self.editor.custom_slot_input = input;
                self.editor.custom_slot_error = None;
            }
            Message::EditorAddCustomSlot => {
                let _ = self.editor.add_custom_slot();
            }
            Message::EditorRemoveExtraSlot(idx) => {
                self.editor.schedule_grid.remove_extra_slot(idx);
            }
            Message::EditorAllowanceMinsChanged(value) => {
                self.editor.allowance_mins = value;
                self.editor.validation_error = None;
            }
            Message::EditorAllowancePeriodChanged(period) => {
                self.editor.allowance_period = period;
                self.editor.validation_error = None;
            }
            Message::EditorAllowanceWindowMinsChanged(value) => {
                self.editor.allowance_window_mins = value;
                self.editor.validation_error = None;
            }
            Message::EditorAllowanceCountBackgroundToggled(value) => {
                self.editor.allowance_count_background = value;
                self.editor.validation_error = None;
            }
            Message::EditorBreakWorkMinsChanged(value) => {
                self.editor.break_work_mins = value;
                self.editor.validation_error = None;
            }
            Message::EditorBreakBreakMinsChanged(value) => {
                self.editor.break_break_mins = value;
                self.editor.validation_error = None;
            }
            Message::EditorCancelPressed => {
                self.editor = EditorState::new_blank();
                self.page = Page::Blocks;
            }
            Message::EditorSavePressed => return self.submit_editor_save(),
            Message::BlockCreated(result) => return self.handle_block_created(result),
            Message::BlockUpdated { id, settings, result } => {
                return self.handle_block_updated(id, settings, result);
            }
            _ => {}
        }
        Task::none()
    }

    fn handle_block_created(&mut self, result: Result<BlockInfo, String>) -> Task<Message> {
        self.editor.saving = false;
        match result {
            Ok(info) => {
                let banner_task =
                    self.set_banner(BannerKind::Success, format!("Created block `{}`.", info.settings.name));
                self.editor = EditorState::new_blank();
                self.page = Page::Blocks;
                self.refreshing = true;
                self.poll_in_flight = true;
                Task::batch([banner_task, self.fetch_snapshot_task()])
            }
            Err(err) => {
                self.editor.validation_error = Some(err);
                Task::none()
            }
        }
    }

    fn submit_editor_save(&mut self) -> Task<Message> {
        if self.editor.saving {
            return Task::none();
        }
        if !self.editor.web_rule_input.trim().is_empty()
            && let Err(err) = self.editor.add_web_rule()
        {
            self.editor.validation_error = Some(err);
            return Task::none();
        }
        if !self.editor.app_rule_input.trim().is_empty()
            && let Err(err) = self.editor.add_app_rule()
        {
            self.editor.validation_error = Some(err);
            return Task::none();
        }
        let settings = match self.editor.build_settings() {
            Ok(settings) => settings,
            Err(err) => {
                self.editor.validation_error = Some(err);
                return Task::none();
            }
        };
        self.editor.validation_error = None;
        self.editor.saving = true;
        let socket = self.socket_path.clone();

        if let Some(id) = self.editor.editing_id {
            let settings_for_msg = settings.clone();
            Task::perform(
                async move { ipc_client::update_block(&socket, id, settings, ClientProof::None).await },
                move |result| Message::BlockUpdated { id, settings: settings_for_msg, result },
            )
        } else {
            Task::perform(async move { ipc_client::create_block(&socket, settings).await }, Message::BlockCreated)
        }
    }

    fn handle_block_updated(
        &mut self,
        id: BlockId,
        settings: BlockSettings,
        result: Result<BlockInfo, UpdateBlockError>,
    ) -> Task<Message> {
        self.editor.saving = false;
        match result {
            Ok(info) => {
                let banner_task =
                    self.set_banner(BannerKind::Success, format!("Saved changes to `{}`.", info.settings.name));
                self.editor = EditorState::new_blank();
                self.page = Page::Blocks;
                self.refreshing = true;
                self.poll_in_flight = true;
                Task::batch([banner_task, self.fetch_snapshot_task()])
            }
            Err(UpdateBlockError::ProofRequired(err)) => {
                let requires_interactive_proof = self
                    .find_block(id)
                    .is_some_and(|block| matches!(block.lock, LockInfo::Password | LockInfo::RandomText { .. }));
                if requires_interactive_proof {
                    return self.open_proof_dialog(id, ProofAction::SaveWeakeningEdit(settings));
                }
                self.editor.validation_error = Some(err);
                Task::none()
            }
            Err(UpdateBlockError::Other(err)) => {
                self.editor.validation_error = Some(err);
                Task::none()
            }
        }
    }

    fn handle_lock_message(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::LockKindChanged(kind) => {
                if let Some(dialog) = &mut self.lock_dialog {
                    dialog.kind = kind;
                    dialog.error = None;
                }
            }
            Message::LockDurationChanged(value) => {
                if let Some(dialog) = &mut self.lock_dialog {
                    dialog.duration_input = value;
                    dialog.error = None;
                }
            }
            Message::LockDurationPreset(preset) => {
                if let Some(dialog) = &mut self.lock_dialog {
                    dialog.kind = LockKind::Timer;
                    dialog.duration_input = preset;
                    dialog.error = None;
                }
            }
            Message::LockUntilChanged(value) => {
                if let Some(dialog) = &mut self.lock_dialog {
                    dialog.until_input = value;
                    dialog.error = None;
                }
            }
            Message::LockRandomLenChanged(value) => {
                if let Some(dialog) = &mut self.lock_dialog {
                    dialog.random_len_input = value;
                    dialog.error = None;
                }
            }
            Message::LockPasswordChanged(value) => {
                if let Some(dialog) = &mut self.lock_dialog {
                    dialog.password_input = value;
                    dialog.error = None;
                }
            }
            Message::LockPasswordConfirmChanged(value) => {
                if let Some(dialog) = &mut self.lock_dialog {
                    dialog.password_confirm = value;
                    dialog.error = None;
                }
            }
            Message::LockToggleShowPassword(show) => {
                if let Some(dialog) = &mut self.lock_dialog {
                    dialog.show_password = show;
                }
            }
            Message::LockCancelPressed => {
                self.lock_dialog = None;
            }
            Message::LockSubmitPressed => return self.submit_lock_dialog(),
            Message::LockApplied(result) => match result {
                Ok(info) => {
                    self.lock_dialog = None;
                    let banner_task =
                        self.set_banner(BannerKind::Success, format!("Locked block `{}`.", info.settings.name));
                    self.refreshing = true;
                    self.poll_in_flight = true;
                    return Task::batch([banner_task, self.fetch_snapshot_task()]);
                }
                Err(err) => {
                    if let Some(dialog) = &mut self.lock_dialog {
                        dialog.submitting = false;
                        dialog.error = Some(err);
                    }
                }
            },
            _ => {}
        }
        Task::none()
    }

    fn submit_lock_dialog(&mut self) -> Task<Message> {
        if self.lock_dialog.as_ref().is_some_and(|d| d.submitting) {
            return Task::none();
        }
        let spec = match self.build_lock_spec() {
            Ok(spec) => spec,
            Err(err) => {
                if let Some(dialog) = &mut self.lock_dialog {
                    dialog.error = Some(err);
                }
                return Task::none();
            }
        };
        let Some(dialog) = &mut self.lock_dialog else {
            return Task::none();
        };
        dialog.submitting = true;
        dialog.error = None;
        let block_id = dialog.block_id;
        let socket = self.socket_path.clone();
        Task::perform(
            async move { ipc_client::set_lock(&socket, block_id, spec, ClientProof::None).await },
            Message::LockApplied,
        )
    }

    fn open_proof_dialog(&mut self, id: BlockId, action: ProofAction) -> Task<Message> {
        let Some(block) = self.find_block(id) else {
            return Task::none();
        };
        let dialog = ProofDialogState::new(block, action);
        let load_challenge = dialog.challenge_loading;
        self.proof_dialog = Some(dialog);
        if load_challenge { self.request_challenge_task(id) } else { Task::none() }
    }

    fn request_challenge_task(&self, block_id: BlockId) -> Task<Message> {
        let socket = self.socket_path.clone();
        Task::perform(
            async move { ipc_client::request_random_text_challenge(&socket, block_id).await },
            move |result| Message::ProofChallengeLoaded { block_id, result },
        )
    }

    fn handle_proof_message(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::ProofRefreshChallenge => {
                let Some(dialog) = &mut self.proof_dialog else {
                    return Task::none();
                };
                dialog.challenge_loading = true;
                dialog.error = None;
                dialog.typed_input.clear();
                let block_id = dialog.block_id;
                return self.request_challenge_task(block_id);
            }
            Message::ProofChallengeLoaded { block_id, result } => {
                if let Some(dialog) = &mut self.proof_dialog
                    && dialog.block_id == block_id
                {
                    dialog.challenge_loading = false;
                    match result {
                        Ok((cid, text)) => {
                            dialog.challenge = Some((cid, text));
                            dialog.error = None;
                        }
                        Err(err) => {
                            dialog.error = Some(err);
                        }
                    }
                }
            }
            Message::ProofTypedChanged(typed) => {
                if let Some(dialog) = &mut self.proof_dialog {
                    dialog.typed_input = typed;
                    dialog.error = None;
                }
            }
            Message::ProofPasswordChanged(pw) => {
                if let Some(dialog) = &mut self.proof_dialog {
                    dialog.password_input = pw;
                    dialog.error = None;
                }
            }
            Message::ProofToggleShowPassword(show) => {
                if let Some(dialog) = &mut self.proof_dialog {
                    dialog.show_password = show;
                }
            }
            Message::ProofCancelPressed => {
                self.proof_dialog = None;
            }
            Message::ProofSubmitPressed => return self.submit_proof_dialog(),
            Message::ProofActionCompleted(result) => match result {
                Ok(msg) => {
                    let was_editor_save = self
                        .proof_dialog
                        .as_ref()
                        .is_some_and(|d| matches!(d.action, ProofAction::SaveWeakeningEdit(_)));
                    self.proof_dialog = None;
                    if was_editor_save {
                        self.editor = EditorState::new_blank();
                        self.page = Page::Blocks;
                    }
                    let banner_task = self.set_banner(BannerKind::Success, msg);
                    self.refreshing = true;
                    self.poll_in_flight = true;
                    return Task::batch([banner_task, self.fetch_snapshot_task()]);
                }
                Err(err) => {
                    if let Some(dialog) = &mut self.proof_dialog {
                        dialog.submitting = false;
                        dialog.error = Some(err);
                    }
                }
            },
            _ => {}
        }
        Task::none()
    }

    fn submit_proof_dialog(&mut self) -> Task<Message> {
        let Some(dialog) = &self.proof_dialog else {
            return Task::none();
        };
        if dialog.submitting {
            return Task::none();
        }
        let proof = match dialog.build_proof() {
            Ok(proof) => proof,
            Err(err) => {
                if let Some(d) = &mut self.proof_dialog {
                    d.error = Some(err);
                }
                return Task::none();
            }
        };

        let block_id = dialog.block_id;
        let block_name = dialog.block_name.clone();
        let action = dialog.action.clone();
        let disable_settings = if matches!(action, ProofAction::Disable) {
            let Some(mut settings) = self.find_block(block_id).map(|b| b.settings.clone()) else {
                if let Some(d) = &mut self.proof_dialog {
                    d.error = Some("block no longer exists in snapshot".to_owned());
                }
                return Task::none();
            };
            settings.enabled = false;
            Some(settings)
        } else {
            None
        };

        if let Some(d) = &mut self.proof_dialog {
            d.submitting = true;
            d.error = None;
        }
        let socket = self.socket_path.clone();

        Task::perform(
            async move {
                match action {
                    ProofAction::Unlock => {
                        let info = ipc_client::unlock_block(&socket, block_id, proof).await?;
                        Ok(format!("Unlocked block `{}`.", info.settings.name))
                    }
                    ProofAction::Disable => {
                        let settings = disable_settings.expect("present for Disable");
                        let info = ipc_client::update_block(&socket, block_id, settings, proof)
                            .await
                            .map_err(|e| e.to_string())?;
                        Ok(format!("Disabled block `{}`.", info.settings.name))
                    }
                    ProofAction::Delete => {
                        let deleted_id = ipc_client::delete_block(&socket, block_id, proof).await?;
                        Ok(format!("Deleted block `{block_name}` ({deleted_id})."))
                    }
                    ProofAction::SaveWeakeningEdit(settings) => {
                        let info = ipc_client::update_block(&socket, block_id, settings, proof)
                            .await
                            .map_err(|e| e.to_string())?;
                        Ok(format!("Saved changes to `{}`.", info.settings.name))
                    }
                }
            },
            Message::ProofActionCompleted,
        )
    }

    fn handle_tester_message(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::TesterTabChanged(tab) => {
                self.tester.tab = tab;
                self.tester.error = None;
                self.tester.result = None;
            }
            Message::TesterDomainInputChanged(v) => self.tester.domain_input = v,
            Message::TesterUrlInputChanged(v) => self.tester.url_input = v,
            Message::TesterAppExeChanged(v) => self.tester.app_exe = v,
            Message::TesterAppNameChanged(v) => self.tester.app_name = v,
            Message::TesterAppSha256Changed(v) => self.tester.app_sha256 = v,
            Message::TesterAppFlatpakChanged(v) => self.tester.app_flatpak_id = v,
            Message::TesterAppSnapChanged(v) => self.tester.app_snap_name = v,
            Message::TesterAppAppImageChanged(v) => self.tester.app_appimage = v,
            Message::TesterAppDesktopChanged(v) => self.tester.app_desktop_id = v,
            Message::TesterRunPressed => return self.submit_tester_check(),
            Message::TesterCheckCompleted(result) => {
                self.tester.running = false;
                match result {
                    Ok(check) => {
                        self.tester.error = None;
                        self.tester.result = Some(check);
                    }
                    Err(err) => {
                        self.tester.error = Some(err);
                    }
                }
            }
            _ => {}
        }
        Task::none()
    }

    fn submit_tester_check(&mut self) -> Task<Message> {
        if self.tester.running {
            return Task::none();
        }
        let socket = self.socket_path.clone();
        self.tester.error = None;

        match self.tester.tab {
            TesterTab::Domain => {
                let host = self.tester.domain_input.trim().to_owned();
                if host.is_empty() {
                    self.tester.error = Some("enter a domain host to test".to_owned());
                    return Task::none();
                }
                let block_names: Vec<(BlockId, String)> = self
                    .snapshot
                    .as_ref()
                    .map(|s| s.blocks.iter().map(|b| (b.id, b.settings.name.clone())).collect())
                    .unwrap_or_default();
                self.tester.running = true;
                Task::perform(
                    async move {
                        let resp = ipc_client::check_domain(&socket, host).await?;
                        match resp {
                            Response::DomainCheck { host, blocked, matched_blocks } => {
                                let matched_block_names = matched_blocks
                                    .iter()
                                    .filter_map(|id| {
                                        block_names.iter().find(|(bid, _)| bid == id).map(|(_, n)| n.clone())
                                    })
                                    .collect();
                                Ok(CheckResult {
                                    query_label: format!("Domain: {host}"),
                                    blocked,
                                    matched_blocks,
                                    matched_block_names,
                                })
                            }
                            other => Err(format!("unexpected response: {other:?}")),
                        }
                    },
                    Message::TesterCheckCompleted,
                )
            }
            TesterTab::Url => {
                let url = self.tester.url_input.trim().to_owned();
                if url.is_empty() {
                    self.tester.error = Some("enter a URL to test".to_owned());
                    return Task::none();
                }
                self.tester.running = true;
                Task::perform(
                    async move {
                        let resp = ipc_client::check_url(&socket, url).await?;
                        match resp {
                            Response::UrlCheck { url, blocked, matched_blocks, matched_block_names, .. } => {
                                Ok(CheckResult {
                                    query_label: format!("URL: {url}"),
                                    blocked,
                                    matched_blocks,
                                    matched_block_names,
                                })
                            }
                            other => Err(format!("unexpected response: {other:?}")),
                        }
                    },
                    Message::TesterCheckCompleted,
                )
            }
            TesterTab::App => {
                let req = match self.build_check_app_request() {
                    Ok(req) => req,
                    Err(err) => {
                        self.tester.error = Some(err);
                        return Task::none();
                    }
                };
                self.tester.running = true;
                Task::perform(
                    async move {
                        let resp = ipc_client::check_app(&socket, req).await?;
                        match resp {
                            Response::AppCheck { blocked, matched_blocks, matched_block_names } => Ok(CheckResult {
                                query_label: "Application check".to_owned(),
                                blocked,
                                matched_blocks,
                                matched_block_names,
                            }),
                            other => Err(format!("unexpected response: {other:?}")),
                        }
                    },
                    Message::TesterCheckCompleted,
                )
            }
        }
    }

    fn active_frozen_status(&self) -> Option<&FrozenStatus> {
        self.snapshot.as_ref().map(|s| &s.status.frozen).filter(|f| f.active)
    }

    fn handle_frozen_message(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::FrozenModeSelected(mode) => {
                if let Some(active) = self.active_frozen_status()
                    && active.mode.is_some_and(|m| m != mode)
                {
                    return Task::none();
                }
                self.frozen_form.select_mode(mode);
            }
            Message::FrozenDurationChanged(value) => self.frozen_form.set_duration(value),
            Message::FrozenPresetSelected(preset) => self.frozen_form.set_preset_duration(preset),
            Message::FrozenAllowAppInputChanged(value) => {
                self.frozen_form.allow_app_input = value;
                self.frozen_form.allow_app_error = None;
                self.frozen_form.confirm_armed = false;
            }
            Message::FrozenAllowAppAdd => {
                let _ = self.frozen_form.add_allow_app();
            }
            Message::FrozenAllowAppRemove(index) => self.frozen_form.remove_allow_app(index),
            Message::FrozenArmPressed => {
                if self.frozen_form.submitting {
                    return Task::none();
                }
                let active = self.active_frozen_status();
                match self.frozen_form.build_request_params(active) {
                    Ok(_) => {
                        self.frozen_form.validation_error = None;
                        self.frozen_form.confirm_armed = true;
                    }
                    Err(err) => {
                        self.frozen_form.validation_error = Some(err);
                        self.frozen_form.confirm_armed = false;
                    }
                }
            }
            Message::FrozenCancelConfirmPressed => {
                self.frozen_form.confirm_armed = false;
            }
            Message::FrozenStartConfirmed => return self.submit_frozen_start(),
            Message::FrozenCancelSessionPressed => return self.submit_frozen_cancel(),
            Message::FrozenCompleted(result) => {
                self.frozen_form.submitting = false;
                self.frozen_form.confirm_armed = false;
                match result {
                    Ok(status) => {
                        self.frozen_form.validation_error = None;
                        let banner_task = if status.active {
                            let mode_str = status.mode.map_or_else(|| "unknown".to_owned(), |m| m.to_string());
                            self.set_banner(
                                BannerKind::Success,
                                format!("Lockdown ({mode_str}) active for {}s.", status.remaining_secs),
                            )
                        } else {
                            self.set_banner(BannerKind::Success, "Cleared Lockdown session.")
                        };
                        if let Some(snap) = &mut self.snapshot {
                            snap.status.frozen = status;
                        }
                        self.refreshing = true;
                        self.poll_in_flight = true;
                        return Task::batch([banner_task, self.fetch_snapshot_task()]);
                    }
                    Err(err) => {
                        self.frozen_form.validation_error = Some(err.clone());
                        return self.set_banner(BannerKind::Error, err);
                    }
                }
            }
            _ => {}
        }
        Task::none()
    }

    fn submit_frozen_start(&mut self) -> Task<Message> {
        if self.frozen_form.submitting {
            return Task::none();
        }
        let active = self.active_frozen_status();
        let (mode, duration_secs, allowed_apps) = match self.frozen_form.build_request_params(active) {
            Ok(params) => params,
            Err(err) => {
                self.frozen_form.validation_error = Some(err);
                self.frozen_form.confirm_armed = false;
                return Task::none();
            }
        };
        self.frozen_form.submitting = true;
        self.frozen_form.validation_error = None;
        let socket = self.socket_path.clone();
        Task::perform(
            async move { ipc_client::start_frozen(&socket, mode, duration_secs, allowed_apps).await },
            Message::FrozenCompleted,
        )
    }

    fn submit_frozen_cancel(&mut self) -> Task<Message> {
        if self.frozen_form.submitting {
            return Task::none();
        }
        self.frozen_form.submitting = true;
        self.frozen_form.validation_error = None;
        self.frozen_form.confirm_armed = false;
        let socket = self.socket_path.clone();
        Task::perform(async move { ipc_client::cancel_frozen(&socket).await }, Message::FrozenCompleted)
    }

    fn handle_stats_and_tracking_message(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::StatsPrevDay => {
                self.stats_date = prev_date_str(&self.stats_date);
                self.fetch_stats_task(true)
            }
            Message::StatsNextDay => {
                let today = local_today_date();
                let next = next_date_clamped(&self.stats_date, &today);
                if next == self.stats_date {
                    Task::none()
                } else {
                    self.stats_date = next;
                    self.fetch_stats_task(true)
                }
            }
            Message::StatsToday => {
                self.stats_date = local_today_date();
                self.fetch_stats_task(true)
            }
            Message::StatsRefresh => {
                if self.stats_loading {
                    Task::none()
                } else {
                    self.fetch_stats_task(true)
                }
            }
            Message::StatsLoaded { date, result } => {
                self.stats_loading = false;
                self.stats_poll_in_flight = false;
                if date == self.stats_date {
                    match result {
                        Ok(stats) => {
                            self.daily_report = Some(stats.report);
                            self.allowances = stats.allowances;
                            self.breaks = stats.breaks;
                            self.stats_error = None;
                        }
                        Err(err) => {
                            self.stats_error = Some(err);
                        }
                    }
                }
                Task::none()
            }
            Message::SkipBreak(id) => self.submit_skip_break(id),
            Message::BreakSkipped { block_id, result } => {
                if self.skipping_break == Some(block_id) {
                    self.skipping_break = None;
                }
                match result {
                    Ok(status) => {
                        let banner_task =
                            self.set_banner(BannerKind::Success, format!("Skipped break for `{}`.", status.block_name));
                        if let Some(existing) = self.breaks.iter_mut().find(|b| b.block_id == status.block_id) {
                            *existing = status;
                        }
                        Task::batch([banner_task, self.refresh_all_for_active_page(true)])
                    }
                    Err(err) => self.set_banner(BannerKind::Error, err),
                }
            }
            Message::WindowPollTick => self.poll_active_window_task(),
            Message::WindowUsageReported(result) => {
                self.polling_window = false;
                match result {
                    Ok(triggered) if !triggered.is_empty() => self.refresh_all_for_active_page(false),
                    Ok(_) => Task::none(),
                    Err(err) => {
                        tracing::debug!(%err, "active window usage poll failed");
                        Task::none()
                    }
                }
            }
            _ => Task::none(),
        }
    }

    fn submit_skip_break(&mut self, block_id: BlockId) -> Task<Message> {
        if self.skipping_break == Some(block_id) {
            return Task::none();
        }
        self.skipping_break = Some(block_id);
        let socket = self.socket_path.clone();
        Task::perform(async move { ipc_client::skip_break(&socket, block_id).await }, move |result| {
            Message::BreakSkipped { block_id, result }
        })
    }

    fn poll_active_window_task(&mut self) -> Task<Message> {
        enum WindowPollOutcome {
            #[cfg(target_os = "linux")]
            Idle,
            Window(Option<ActiveWindow>),
        }

        if self.polling_window
            || self.snapshot.as_ref().is_none_or(|s| s.status.window_tracker.active)
            || !self.window_tracker.status().active
        {
            return Task::none();
        }
        self.polling_window = true;
        let tracker = Arc::clone(&self.window_tracker);
        let socket = self.socket_path.clone();
        Task::perform(
            async move {
                let outcome = tokio::task::spawn_blocking(move || {
                    #[cfg(target_os = "linux")]
                    if bastion_platform_linux::window_tracker::query_desktop_idle_duration()
                        .is_some_and(|idle| idle >= DESKTOP_IDLE_THRESHOLD)
                    {
                        return Ok(WindowPollOutcome::Idle);
                    }
                    tracker.active_window().map(WindowPollOutcome::Window)
                })
                .await
                .map_err(|err| format!("active window poll panicked: {err}"))?
                .map_err(|err| err.to_string())?;
                match outcome {
                    #[cfg(target_os = "linux")]
                    WindowPollOutcome::Idle => {
                        let idle_window =
                            ActiveWindow { app_id: String::new(), process_name: None, exe_path: None, title: None };
                        let (_recorded_secs, triggered_blocks) =
                            ipc_client::report_window_usage(&socket, idle_window, 0).await?;
                        Ok(triggered_blocks)
                    }
                    WindowPollOutcome::Window(win) => {
                        let Some(win) = win.filter(|w| active_window_target(w).is_some()) else {
                            return Ok(Vec::new());
                        };
                        let (_recorded_secs, triggered_blocks) =
                            ipc_client::report_window_usage(&socket, win, WINDOW_POLL_SECS).await?;
                        Ok(triggered_blocks)
                    }
                }
            },
            Message::WindowUsageReported,
        )
    }
}

/// Returns today's local calendar date formatted as `YYYY-MM-DD`.
pub fn local_today_date() -> String {
    format_local_date(ZonedDateTime::now().datetime())
}

/// Shifts a `YYYY-MM-DD` date string by `delta_days`, returning `None` if invalid or out of range.
pub fn step_date_str(date_str: &str, delta_days: i64) -> Option<String> {
    let date = validate_date(date_str).ok()?;
    let stepped = date.checked_add(Span::new().days(delta_days)).ok()?;
    Some(format!("{:04}-{:02}-{:02}", stepped.year(), stepped.month(), stepped.day()))
}

/// Steps `date_str` back by one calendar day (falling back to `date_str` if malformed).
pub fn prev_date_str(date_str: &str) -> String {
    step_date_str(date_str, -1).unwrap_or_else(|| date_str.to_owned())
}

/// Steps `date_str` forward by one calendar day, clamping at `today`.
pub fn next_date_clamped(date_str: &str, today: &str) -> String {
    if date_str >= today {
        return today.to_owned();
    }
    match step_date_str(date_str, 1) {
        Some(next) if next.as_str() <= today => next,
        _ => today.to_owned(),
    }
}

/// Extracts a non-empty usage target from an [`ActiveWindow`], preferring `process_name` then `app_id`.
pub fn active_window_target(window: &ActiveWindow) -> Option<String> {
    window
        .process_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let app_id = window.app_id.trim();
            (!app_id.is_empty()).then_some(app_id)
        })
        .map(ToOwned::to_owned)
}

fn main_window_settings(scale_factor: f32) -> window::Settings {
    #[cfg(target_os = "linux")]
    let platform_specific = window::settings::PlatformSpecific {
        application_id: LINUX_APP_ID.to_owned(),
        ..window::settings::PlatformSpecific::default()
    };
    #[cfg(not(target_os = "linux"))]
    let platform_specific = window::settings::PlatformSpecific::default();

    window::Settings {
        size: MAIN_WINDOW_SIZE,
        min_size: Some(Size::new(
            MAIN_WINDOW_MIN_SIZE.width * scale_factor,
            MAIN_WINDOW_MIN_SIZE.height * scale_factor,
        )),
        icon: crate::icon::window_icon(),
        exit_on_close_request: false,
        platform_specific,
        ..window::Settings::default()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use bastion_core::schedule::{TimeSlot, Weekday, parse_slots};
    use bastion_ipc::{
        AppEnforcerStatus, BrowserEnforcerStatus, ClockGuardStatus, DaemonStatus, PROTOCOL_VERSION,
        SessionLockerStatus, TamperGuardStatus, WebEnforcerStatus, WindowTrackerKind, WindowTrackerStatus,
    };
    use bastion_platform::{NoopWindowTracker, PlatformError};

    use super::*;
    use crate::settings::BLOCK_START_REMINDER_LEAD_ERROR;

    #[derive(Debug)]
    struct ActiveMockWindowTracker;

    impl ActiveWindowTracker for ActiveMockWindowTracker {
        fn active_window(&self) -> Result<Option<ActiveWindow>, PlatformError> {
            Ok(None)
        }

        fn status(&self) -> WindowTrackerStatus {
            WindowTrackerStatus { kind: WindowTrackerKind::Hyprland, active: true, detail: None }
        }
    }

    fn test_app() -> BastionApp {
        BastionApp {
            socket_path: PathBuf::from("/tmp/bastion-gui-test.sock"),
            main_window: Some(window::Id::unique()),
            page: Page::Dashboard,
            snapshot: None,
            connection_error: None,
            refreshing: false,
            poll_in_flight: false,
            tray_handle: None,
            last_tray_summary: None,
            tray_available: true,
            activation_listener: None,
            start_minimized: false,
            expanded_blocks: BTreeSet::new(),
            editor: EditorState::new_blank(),
            lock_dialog: None,
            proof_dialog: None,
            tester: TesterState::default(),
            frozen_form: FrozenFormState::default(),
            stats_date: "2026-12-18".to_owned(),
            daily_report: None,
            allowances: Vec::new(),
            breaks: Vec::new(),
            stats_loading: false,
            stats_poll_in_flight: false,
            stats_error: None,
            skipping_break: None,
            window_tracker: Arc::new(NoopWindowTracker::new()),
            polling_window: false,
            banner: None,
            banner_seq: 0,
            allowance_warnings: AllowanceWarningTracker::new(DEFAULT_ALLOWANCE_WARNING_THRESHOLDS_SECS.to_vec()),
            settings: GuiSettings::default(),
            reminder_tracker: ReminderTracker::ephemeral(),
            reminder_timezone: TimeZone::fixed(jiff::tz::offset(0)),
            block_reminder_lead_input: "5".to_owned(),
            block_reminder_lead_error: None,
            transfer: TransferState::default(),
            sync_ui: SyncUiState::default(),
            extension_dismissed: BTreeSet::new(),
            extension_notified: BTreeSet::new(),
        }
    }

    fn sample_status(block_count: usize, active_block_count: usize, locked_block_count: usize) -> DaemonStatus {
        DaemonStatus {
            daemon_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "boot-test".to_owned(),
            now: Timestamp::UNIX_EPOCH,
            block_count,
            active_block_count,
            locked_block_count,
            web_enforcer: WebEnforcerStatus::default(),
            browser_enforcer: BrowserEnforcerStatus::default(),
            app_enforcer: AppEnforcerStatus::default(),
            clock_guard: ClockGuardStatus::default(),
            tamper_guard: TamperGuardStatus::default(),
            frozen: FrozenStatus::default(),
            session_locker: SessionLockerStatus::default(),
            window_tracker: WindowTrackerStatus::default(),
            app_allowance_tracking_mode: bastion_ipc::AppAllowanceTrackingMode::ForegroundOnly,
            active_allowance_count: 0,
            active_break_count: 0,
        }
    }

    fn sample_block(id: BlockId, name: &str, lock: LockInfo, active: bool, locked: bool) -> BlockInfo {
        BlockInfo {
            id,
            settings: BlockSettings { mode: Mode::Blocklist, ..BlockSettings::new(name) },
            lock,
            active,
            locked,
            allowance_status: None,
            break_status: None,
        }
    }

    #[test]
    fn open_new_editor_resets_state_and_navigates() {
        let mut app = test_app();
        app.editor.editing_id = Some(Uuid::from_u128(1));
        app.editor.was_locked = true;
        app.editor.name = "Stale".to_owned();
        app.editor.validation_error = Some("old error".to_owned());

        app.open_new_editor();

        assert_eq!(app.page, Page::Editor);
        assert_eq!(app.editor, EditorState::new_blank());
        assert_eq!(app.editor.editing_id, None);
        assert!(!app.editor.was_locked);
        assert!(app.editor.schedule_is_always);
    }

    #[test]
    fn open_edit_editor_populates_always_and_weekly_schedules() {
        let mut app = test_app();
        let web_rule = WebRule::from_str("reddit.com").unwrap();
        let app_rule = AppRule::from_str("steam").unwrap();

        let always_id = Uuid::from_u128(10);
        let always_block = BlockInfo {
            id: always_id,
            settings: BlockSettings {
                name: "Always Focus".to_owned(),
                mode: Mode::Allowlist,
                web_rules: vec![web_rule.clone()],
                app_rules: vec![app_rule.clone()],
                enabled: false,
                schedule: Schedule::Always,
                schedule_lock: false,
                allowance: None,
                breaks: None,
            },
            lock: LockInfo::None,
            active: false,
            locked: false,
            allowance_status: None,
            break_status: None,
        };

        app.open_edit_editor(&always_block);
        assert_eq!(app.page, Page::Editor);
        assert_eq!(app.editor.editing_id, Some(always_id));
        assert!(!app.editor.was_locked);
        assert_eq!(app.editor.name, "Always Focus");
        assert!(!app.editor.enabled);
        assert_eq!(app.editor.mode, Mode::Allowlist);
        assert!(app.editor.schedule_is_always);
        assert_eq!(app.editor.web_rules, vec![web_rule.clone()]);
        assert_eq!(app.editor.app_rules, vec![app_rule.clone()]);
        assert_eq!(app.editor.schedule_grid.extra_slots, []);
        assert_eq!(app.editor.allowance_mins, "");
        assert_eq!(app.editor.break_work_mins, "");
        assert_eq!(app.editor.break_break_mins, "");

        let weekly_id = Uuid::from_u128(11);
        let hour_slot = TimeSlot::new(Weekday::Mon, 9 * 60, 11 * 60).unwrap();
        let extra_slot = TimeSlot::new(Weekday::Tue, 10 * 60 + 30, 11 * 60 + 45).unwrap();
        let weekly_block = BlockInfo {
            id: weekly_id,
            settings: BlockSettings {
                name: "Work Hours".to_owned(),
                mode: Mode::Blocklist,
                web_rules: vec![web_rule.clone()],
                app_rules: vec![app_rule.clone()],
                enabled: true,
                schedule: Schedule::Weekly(vec![hour_slot, extra_slot]),
                schedule_lock: true,
                allowance: Some(DailyAllowance {
                    daily_limit_secs: 45 * 60,
                    count_background: false,
                    refill_period: RefillPeriod::Daily,
                }),
                breaks: Some(BreakConfig { work_secs: 25 * 60, break_secs: 5 * 60 }),
            },
            lock: LockInfo::Password,
            active: true,
            locked: true,
            allowance_status: None,
            break_status: None,
        };

        app.open_edit_editor(&weekly_block);
        assert_eq!(app.page, Page::Editor);
        assert_eq!(app.editor.editing_id, Some(weekly_id));
        assert!(app.editor.was_locked);
        assert!(app.editor.schedule_lock);
        assert!(!app.editor.schedule_is_always);
        assert_eq!(app.editor.web_rules, vec![web_rule]);
        assert_eq!(app.editor.app_rules, vec![app_rule]);
        assert!(app.editor.schedule_grid.cells[0][9]);
        assert!(app.editor.schedule_grid.cells[0][10]);
        assert!(!app.editor.schedule_grid.cells[0][11]);
        assert_eq!(app.editor.schedule_grid.extra_slots, vec![extra_slot]);
        assert_eq!(app.editor.allowance_mins, "45");
        assert_eq!(app.editor.break_work_mins, "25");
        assert_eq!(app.editor.break_break_mins, "5");
    }

    #[test]
    fn add_and_remove_web_and_app_rules() {
        let mut app = test_app();

        // Empty web rule sets error without clearing whitespace input.
        app.editor.web_rule_input = "   ".to_owned();
        assert!(app.add_web_rule().is_err());
        assert!(app.editor.web_rule_error.is_some());
        assert_eq!(app.editor.web_rule_input, "   ");
        assert_eq!(app.editor.web_rules, []);

        // Invalid syntax preserves input and sets error.
        app.editor.web_rule_input = "foo.*.com".to_owned();
        assert!(app.add_web_rule().is_err());
        assert!(app.editor.web_rule_error.is_some());
        assert_eq!(app.editor.web_rule_input, "foo.*.com");
        assert_eq!(app.editor.web_rules, []);

        // Valid web rules append, normalize/dedup, and clear input/error.
        app.editor.web_rule_input = " reddit.com ".to_owned();
        assert!(app.add_web_rule().is_ok());
        assert_eq!(app.editor.web_rule_error, None);
        assert_eq!(app.editor.web_rule_input, "");
        assert_eq!(app.editor.web_rules, vec![WebRule::from_str("reddit.com").unwrap()]);

        app.editor.web_rule_input = "REDDIT.COM".to_owned();
        assert!(app.add_web_rule().is_ok());
        assert_eq!(app.editor.web_rules.len(), 1);

        // Removing web rules via update handles valid and out-of-bounds indices.
        let _ = app.update(Message::EditorRemoveWebRule(5));
        assert_eq!(app.editor.web_rules.len(), 1);
        let _ = app.update(Message::EditorRemoveWebRule(0));
        assert_eq!(app.editor.web_rules, []);

        // Empty app rule sets error without clearing input.
        app.editor.app_rule_input = "  ".to_owned();
        assert!(app.add_app_rule().is_err());
        assert!(app.editor.app_rule_error.is_some());
        assert_eq!(app.editor.app_rule_input, "  ");

        // Invalid app rule syntax preserves input and sets error.
        app.editor.app_rule_input = "flatpak:bad".to_owned();
        assert!(app.add_app_rule().is_err());
        assert!(app.editor.app_rule_error.is_some());
        assert_eq!(app.editor.app_rule_input, "flatpak:bad");
        assert_eq!(app.editor.app_rules, []);

        // Valid app rule appends and clears input/error.
        app.editor.app_rule_input = " /usr/bin/steam ".to_owned();
        assert!(app.add_app_rule().is_ok());
        assert_eq!(app.editor.app_rule_error, None);
        assert_eq!(app.editor.app_rule_input, "");
        assert_eq!(app.editor.app_rules, vec![AppRule::from_str("/usr/bin/steam").unwrap()]);

        let _ = app.update(Message::EditorRemoveAppRule(3));
        assert_eq!(app.editor.app_rules.len(), 1);
        let _ = app.update(Message::EditorRemoveAppRule(0));
        assert_eq!(app.editor.app_rules, []);
    }

    #[test]
    fn editor_build_settings_validates_and_normalizes() {
        let mut editor = EditorState::new_blank();
        editor.name = "   ".to_owned();
        let err = editor.build_settings().unwrap_err();
        assert!(err.contains("name"), "unexpected error: {err}");

        editor.name = "  Deep Work  ".to_owned();
        editor.mode = Mode::Blocklist;
        editor.enabled = true;
        let rule = WebRule::from_str("news.ycombinator.com").unwrap();
        editor.web_rules = vec![rule.clone(), rule.clone()];
        editor.schedule_is_always = false;
        editor.schedule_grid = ScheduleGrid::default();
        editor.schedule_grid.toggle_cell(0, 9);

        let settings = editor.build_settings().expect("valid settings");
        assert_eq!(settings.name, "Deep Work");
        assert_eq!(settings.web_rules, vec![rule]);
        assert_eq!(settings.schedule, Schedule::Weekly(vec![TimeSlot::new(Weekday::Mon, 9 * 60, 10 * 60).unwrap()]));
    }

    #[test]
    fn lock_dialog_build_lock_spec_covers_all_kinds_valid_and_invalid() {
        let id = Uuid::from_u128(5);
        let mut dialog = LockDialogState::new(id, "Focus");

        // Timer: valid & invalid
        dialog.kind = LockKind::Timer;
        dialog.duration_input = "1h30m".to_owned();
        assert_eq!(dialog.build_lock_spec().unwrap(), LockSpec::Timer { duration_secs: 5400 });

        dialog.duration_input = "0s".to_owned();
        assert!(dialog.build_lock_spec().is_err());
        dialog.duration_input = "not-a-duration".to_owned();
        assert!(dialog.build_lock_spec().is_err());

        // Until: valid & invalid
        dialog.kind = LockKind::Until;
        dialog.until_input = "   ".to_owned();
        assert!(dialog.build_lock_spec().is_err());
        dialog.until_input = "not-a-timestamp".to_owned();
        assert!(dialog.build_lock_spec().is_err());
        dialog.until_input = "2027-01-01T00:00:00Z".to_owned();
        assert_eq!(
            dialog.build_lock_spec().unwrap(),
            LockSpec::Until { end: Timestamp::from_str("2027-01-01T00:00:00Z").unwrap() }
        );

        // RandomText: valid & out-of-range / non-numeric
        dialog.kind = LockKind::RandomText;
        dialog.random_len_input = "64".to_owned();
        assert_eq!(dialog.build_lock_spec().unwrap(), LockSpec::RandomText { length: 64 });
        dialog.random_len_input = (MIN_RANDOM_TEXT_LEN - 1).to_string();
        assert!(dialog.build_lock_spec().is_err());
        dialog.random_len_input = (MAX_RANDOM_TEXT_LEN + 1).to_string();
        assert!(dialog.build_lock_spec().is_err());
        dialog.random_len_input = "abc".to_owned();
        assert!(dialog.build_lock_spec().is_err());

        // Restart: always valid
        dialog.kind = LockKind::Restart;
        assert_eq!(dialog.build_lock_spec().unwrap(), LockSpec::Restart);

        // Password: empty, mismatched, valid
        dialog.kind = LockKind::Password;
        dialog.password_input = String::new();
        dialog.password_confirm = String::new();
        assert!(dialog.build_lock_spec().is_err());

        dialog.password_input = "secret".to_owned();
        dialog.password_confirm = "different".to_owned();
        assert!(dialog.build_lock_spec().is_err());

        dialog.password_confirm = "secret".to_owned();
        assert_eq!(dialog.build_lock_spec().unwrap(), LockSpec::Password { password: "secret".to_owned() });
    }

    #[test]
    fn proof_dialog_build_proof_covers_all_lock_variants() {
        let id = Uuid::from_u128(9);

        // Password
        let pw_block = sample_block(id, "PW", LockInfo::Password, true, true);
        let mut pw_dialog = ProofDialogState::new(&pw_block, ProofAction::Unlock);
        assert!(pw_dialog.build_proof().is_err());
        pw_dialog.password_input = "hunter2".to_owned();
        assert_eq!(pw_dialog.build_proof().unwrap(), ClientProof::Password { password: "hunter2".to_owned() });

        // RandomText: missing challenge, empty/mismatched typed text, valid typed text
        let rt_block = sample_block(id, "RT", LockInfo::RandomText { length: 16 }, true, true);
        let mut rt_dialog = ProofDialogState::new(&rt_block, ProofAction::Delete);
        assert!(rt_dialog.challenge_loading);
        assert!(rt_dialog.build_proof().is_err());

        let cid = Uuid::from_u128(99);
        rt_dialog.challenge = Some((cid, "AbCd1234".to_owned()));
        rt_dialog.typed_input = String::new();
        assert!(rt_dialog.build_proof().is_err());

        rt_dialog.typed_input = "AbCd1234".to_owned();
        assert_eq!(
            rt_dialog.build_proof().unwrap(),
            ClientProof::RandomText { challenge_id: cid, typed: "AbCd1234".to_owned() }
        );

        // Until, Restart, None -> ClientProof::None
        let until_block = sample_block(id, "Until", LockInfo::Until { end: Timestamp::UNIX_EPOCH }, true, true);
        assert_eq!(ProofDialogState::new(&until_block, ProofAction::Unlock).build_proof().unwrap(), ClientProof::None);

        let restart_block = sample_block(id, "Restart", LockInfo::Restart { boot_id: "boot-1".to_owned() }, true, true);
        assert_eq!(
            ProofDialogState::new(&restart_block, ProofAction::Disable).build_proof().unwrap(),
            ClientProof::None
        );

        let none_block = sample_block(id, "None", LockInfo::None, false, false);
        assert_eq!(ProofDialogState::new(&none_block, ProofAction::Delete).build_proof().unwrap(), ClientProof::None);
    }

    #[test]
    fn tester_build_check_app_request_rejects_blank_and_trims_fields() {
        let mut tester = TesterState { app_exe: "   ".to_owned(), app_name: "\t".to_owned(), ..TesterState::default() };
        assert!(tester.build_check_app_request().is_err());

        tester.app_exe = " /usr/bin/steam ".to_owned();
        tester.app_name = " steam ".to_owned();
        tester.app_sha256 = "  ".to_owned();
        tester.app_flatpak_id = " com.valvesoftware.Steam ".to_owned();
        tester.app_snap_name = String::new();
        tester.app_appimage = " Steam.AppImage ".to_owned();
        tester.app_desktop_id = " steam.desktop ".to_owned();

        assert_eq!(
            tester.build_check_app_request().unwrap(),
            Request::CheckApp {
                exe: Some("/usr/bin/steam".to_owned()),
                name: Some("steam".to_owned()),
                sha256: None,
                flatpak_id: Some("com.valvesoftware.Steam".to_owned()),
                snap_name: None,
                appimage: Some("Steam.AppImage".to_owned()),
                desktop_id: Some("steam.desktop".to_owned()),
            }
        );
    }

    #[test]
    fn apply_snapshot_updates_state_clears_error_and_derives_tray_summary() {
        let mut app = test_app();
        let stale_id = Uuid::from_u128(100);
        let kept_id = Uuid::from_u128(101);
        app.expanded_blocks.insert(stale_id);
        app.expanded_blocks.insert(kept_id);
        app.connection_error = Some("connection refused".to_owned());
        app.refreshing = true;

        assert_eq!(
            app.tray_summary(),
            TraySummary {
                connected: false,
                active_blocks: 0,
                locked_blocks: 0,
                total_blocks: 0,
                frozen_mode: None,
                window_visible: true,
            }
        );

        let block = sample_block(kept_id, "Social", LockInfo::Password, true, true);
        let snapshot = DaemonSnapshot { status: sample_status(3, 2, 1), blocks: vec![block.clone()] };
        app.apply_snapshot(Ok(snapshot.clone()));

        assert!(!app.refreshing);
        assert_eq!(app.connection_error, None);
        assert_eq!(app.snapshot, Some(snapshot));
        assert!(app.expanded_blocks.contains(&kept_id));
        assert!(!app.expanded_blocks.contains(&stale_id));
        assert_eq!(
            app.tray_summary(),
            TraySummary {
                connected: true,
                active_blocks: 2,
                locked_blocks: 1,
                total_blocks: 3,
                frozen_mode: None,
                window_visible: true,
            }
        );

        app.apply_snapshot(Err("socket gone".to_owned()));
        assert_eq!(app.snapshot, None);
        assert_eq!(app.connection_error.as_deref(), Some("socket gone"));
        assert!(!app.tray_summary().connected);
    }

    #[test]
    fn weakening_edit_on_password_or_random_text_block_opens_proof_dialog() {
        for (id_num, lock) in [(201_u128, LockInfo::Password), (202_u128, LockInfo::RandomText { length: 32 })] {
            let mut app = test_app();
            let id = Uuid::from_u128(id_num);
            let block = sample_block(id, "Locked", lock.clone(), true, true);
            app.snapshot = Some(DaemonSnapshot { status: sample_status(1, 1, 1), blocks: vec![block] });
            let new_settings = BlockSettings { enabled: false, ..BlockSettings::new("Locked") };

            let _ = app.handle_block_updated(
                id,
                new_settings.clone(),
                Err(UpdateBlockError::ProofRequired("unlock proof required".to_owned())),
            );

            let dialog = app.proof_dialog.as_ref().expect("proof dialog opened");
            assert_eq!(dialog.block_id, id);
            assert_eq!(dialog.lock, lock);
            assert_eq!(dialog.action, ProofAction::SaveWeakeningEdit(new_settings));
            assert_eq!(app.editor.validation_error, None);
        }

        // Non-proof errors (ScheduleLock, connection failure, NotFound, Validation) stay on the editor
        // even when the block has a Password lock.
        for err_msg in [
            "disabling the block is not allowed: the block is schedule-locked and its schedule is active",
            "failed to connect to bastiond at `/tmp/test.sock`: connection refused",
            "block `00000000-0000-0000-0000-0000000000cb` not found",
            "validation error: block name must not be empty",
        ] {
            let mut app = test_app();
            let id = Uuid::from_u128(203);
            let block = sample_block(id, "SchedLocked", LockInfo::Password, true, true);
            app.snapshot = Some(DaemonSnapshot { status: sample_status(1, 1, 1), blocks: vec![block] });
            let settings = BlockSettings::new("SchedLocked");

            let _ = app.handle_block_updated(id, settings, Err(UpdateBlockError::Other(err_msg.to_owned())));
            assert!(app.proof_dialog.is_none(), "must not open proof dialog for Other error: {err_msg}");
            assert_eq!(app.editor.validation_error.as_deref(), Some(err_msg));
        }

        // ProofRequired when snapshot block has non-interactive lock does not open a bogus modal.
        let mut app = test_app();
        let id = Uuid::from_u128(204);
        let block = sample_block(id, "UnlockedInSnapshot", LockInfo::None, true, false);
        app.snapshot = Some(DaemonSnapshot { status: sample_status(1, 1, 0), blocks: vec![block] });
        let settings = BlockSettings::new("UnlockedInSnapshot");
        let _ = app.handle_block_updated(
            id,
            settings,
            Err(UpdateBlockError::ProofRequired("password required".to_owned())),
        );
        assert!(app.proof_dialog.is_none());
        assert_eq!(app.editor.validation_error.as_deref(), Some("password required"));
    }

    #[test]
    fn in_flight_submission_guards_prevent_double_submit() {
        let mut app = test_app();
        let id = Uuid::from_u128(301);
        let block = sample_block(id, "Guarded", LockInfo::Password, true, true);
        app.snapshot = Some(DaemonSnapshot { status: sample_status(1, 1, 1), blocks: vec![block.clone()] });

        // 1. submit_editor_save while editor.saving == true
        app.editor.name = String::new(); // invalid, would set validation_error if not guarded
        app.editor.saving = true;
        app.editor.validation_error = Some("sentinel-editor".to_owned());
        let _ = app.submit_editor_save();
        assert!(app.editor.saving);
        assert_eq!(app.editor.validation_error.as_deref(), Some("sentinel-editor"));

        // 2. submit_lock_dialog while dialog.submitting == true
        let mut lock_dialog = LockDialogState::new(id, "Guarded");
        lock_dialog.kind = LockKind::Password; // invalid empty password, would overwrite error if not guarded
        lock_dialog.submitting = true;
        lock_dialog.error = Some("sentinel-lock".to_owned());
        app.lock_dialog = Some(lock_dialog);
        let _ = app.submit_lock_dialog();
        let ld = app.lock_dialog.as_ref().unwrap();
        assert!(ld.submitting);
        assert_eq!(ld.error.as_deref(), Some("sentinel-lock"));

        // 3. submit_proof_dialog while dialog.submitting == true
        let mut proof_dialog = ProofDialogState::new(&block, ProofAction::Unlock);
        proof_dialog.submitting = true;
        proof_dialog.error = Some("sentinel-proof".to_owned());
        app.proof_dialog = Some(proof_dialog);
        let _ = app.submit_proof_dialog();
        let pd = app.proof_dialog.as_ref().unwrap();
        assert!(pd.submitting);
        assert_eq!(pd.error.as_deref(), Some("sentinel-proof"));

        // 4. submit_tester_check while tester.running == true
        app.tester.tab = TesterTab::Domain;
        app.tester.domain_input = String::new(); // invalid empty host, would set error if not guarded
        app.tester.running = true;
        app.tester.error = Some("sentinel-tester".to_owned());
        let _ = app.submit_tester_check();
        assert!(app.tester.running);
        assert_eq!(app.tester.error.as_deref(), Some("sentinel-tester"));

        // 5. TrayEvent::Refresh while refreshing == true
        app.refreshing = true;
        let _ = app.update(Message::Tray(TrayEvent::Refresh));
        assert!(app.refreshing);
    }

    #[test]
    fn tray_summary_cache_tracks_handle_availability() {
        let mut app = test_app();
        assert_eq!(app.last_tray_summary, None);

        // Without a tray handle, sync_tray_task does not record a cached summary.
        let _ = app.sync_tray_task();
        assert_eq!(app.last_tray_summary, None);

        // TrayEvent::Unavailable clears cached summary.
        app.last_tray_summary = Some(app.tray_summary());
        let _ = app.update(Message::Tray(TrayEvent::Unavailable("no dbus".to_owned())));
        assert_eq!(app.last_tray_summary, None);
    }

    #[test]
    fn window_close_and_tray_unavailability_transitions() {
        // Tray unavailable while window is already open just marks tray_available = false.
        let mut app = test_app();
        let win_id = app.main_window.unwrap();
        let _ = app.update(Message::Tray(TrayEvent::Unavailable("no StatusNotifierWatcher".to_owned())));
        assert!(!app.tray_available);
        assert!(app.tray_handle.is_none());
        assert_eq!(app.main_window, Some(win_id));
        assert!(app.banner.is_none());

        // WindowClosed clears main_window when matching id closes.
        let other_id = window::Id::unique();
        let _ = app.update(Message::WindowClosed(other_id));
        assert_eq!(app.main_window, Some(win_id));
        let _ = app.update(Message::WindowClosed(win_id));
        assert_eq!(app.main_window, None);
        assert!(!app.tray_summary().window_visible);

        // Tray unavailable when start_minimized and main_window is None opens fallback window + error banner.
        let mut minimized_app = test_app();
        minimized_app.main_window = None;
        minimized_app.start_minimized = true;
        let _ = minimized_app.update(Message::Tray(TrayEvent::Unavailable("dbus offline".to_owned())));
        assert!(!minimized_app.tray_available);
        assert!(minimized_app.main_window.is_some());
        let banner = minimized_app.banner.as_ref().expect("fallback banner");
        assert_eq!(banner.kind, BannerKind::Error);
        assert!(banner.message.contains("dbus offline"));
    }

    #[test]
    fn frozen_form_state_mode_apps_validation_and_confirmation_flow() {
        let mut form = FrozenFormState::default();
        assert_eq!(form.mode, FrozenMode::Lock);
        assert_eq!(form.duration_input, "30m");
        assert!(!form.confirm_armed);

        // Add invalid / empty allow-app sets allow_app_error and leaves allow_apps empty.
        form.allow_app_input = "   ".to_owned();
        assert!(form.add_allow_app().is_err());
        assert!(form.allow_app_error.is_some());
        assert_eq!(form.allow_apps, []);

        form.allow_app_input = "flatpak:bad".to_owned();
        assert!(form.add_allow_app().is_err());
        assert!(form.allow_app_error.is_some());
        assert_eq!(form.allow_apps, []);

        // Valid app rules append, dedup, clear input/error, and disarm confirmation.
        form.confirm_armed = true;
        form.allow_app_input = " firefox ".to_owned();
        assert!(form.add_allow_app().is_ok());
        assert_eq!(form.allow_app_input, "");
        assert_eq!(form.allow_app_error, None);
        assert!(!form.confirm_armed);
        assert_eq!(form.allow_apps, vec![AppRule::from_str("firefox").unwrap()]);

        form.allow_app_input = "firefox".to_owned();
        assert!(form.add_allow_app().is_ok());
        assert_eq!(form.allow_apps.len(), 1);

        // Mode selection disarms confirmation and clears validation errors.
        form.confirm_armed = true;
        form.validation_error = Some("stale".to_owned());
        form.select_mode(FrozenMode::Allowlist);
        assert_eq!(form.mode, FrozenMode::Allowlist);
        assert!(!form.confirm_armed);
        assert_eq!(form.validation_error, None);

        // Remove out-of-bounds is a no-op; valid index removes and disarms.
        form.confirm_armed = true;
        form.remove_allow_app(5);
        assert!(form.confirm_armed);
        assert_eq!(form.allow_apps.len(), 1);
        form.remove_allow_app(0);
        assert!(!form.confirm_armed);
        assert_eq!(form.allow_apps, []);

        // Duration validation: empty, invalid, zero/negative rejected; presets and valid strings succeed.
        form.set_duration("0s".to_owned());
        assert!(form.build_request_params(None).is_err());
        form.set_duration("not-a-dur".to_owned());
        assert!(form.build_request_params(None).is_err());
        form.confirm_armed = true;
        form.set_preset_duration("1h");
        assert!(!form.confirm_armed);
        assert_eq!(form.duration_input, "1h");
        assert_eq!(form.build_request_params(None).unwrap(), (FrozenMode::Allowlist, 3600, vec![]));

        // Non-allowlist modes ignore leftover allow_apps so daemon won't reject with AllowedAppsOnlyForAllowlist.
        form.allow_app_input = "alacritty".to_owned();
        form.add_allow_app().unwrap();
        form.select_mode(FrozenMode::Logout);
        assert_eq!(form.build_request_params(None).unwrap(), (FrozenMode::Logout, 3600, vec![]));
    }

    #[test]
    fn frozen_app_flow_arm_disarm_active_constraints_and_double_submit_guard() {
        let mut app = test_app();

        // Arming with invalid duration sets validation_error and keeps confirm_armed false.
        let _ = app.update(Message::FrozenDurationChanged("0m".to_owned()));
        let _ = app.update(Message::FrozenArmPressed);
        assert!(!app.frozen_form.confirm_armed);
        assert!(app.frozen_form.validation_error.is_some());

        // Arming with valid duration clears validation_error and arms confirmation.
        let _ = app.update(Message::FrozenPresetSelected("1h"));
        let _ = app.update(Message::FrozenArmPressed);
        assert!(app.frozen_form.confirm_armed);
        assert_eq!(app.frozen_form.validation_error, None);

        // Editing duration or cancelling confirmation disarms.
        let _ = app.update(Message::FrozenCancelConfirmPressed);
        assert!(!app.frozen_form.confirm_armed);
        let _ = app.update(Message::FrozenArmPressed);
        assert!(app.frozen_form.confirm_armed);
        let _ = app.update(Message::FrozenDurationChanged("45m".to_owned()));
        assert!(!app.frozen_form.confirm_armed);

        // Snapshot with active Allowlist session syncs form mode and allowed apps and updates tray summary.
        let firefox: AppRule = "firefox".parse().unwrap();
        let alacritty: AppRule = "alacritty".parse().unwrap();
        let mut active_status = sample_status(0, 0, 0);
        active_status.frozen = FrozenStatus {
            active: true,
            mode: Some(FrozenMode::Allowlist),
            started_at: Some(Timestamp::from_second(100).unwrap()),
            end: Some(Timestamp::from_second(3700).unwrap()),
            remaining_secs: 3600,
            allowed_apps: vec![firefox.clone(), alacritty.clone()],
        };
        app.apply_snapshot(Ok(DaemonSnapshot { status: active_status, blocks: vec![] }));
        assert_eq!(app.frozen_form.mode, FrozenMode::Allowlist);
        assert_eq!(app.frozen_form.allow_apps, vec![firefox.clone(), alacritty]);
        assert_eq!(app.tray_summary().frozen_mode, Some(FrozenMode::Allowlist));

        // While active, mode selection away from active mode is ignored.
        let _ = app.update(Message::FrozenModeSelected(FrozenMode::Lock));
        assert_eq!(app.frozen_form.mode, FrozenMode::Allowlist);

        // Shortening duration while active fails validation on arm.
        let _ = app.update(Message::FrozenPresetSelected("30m"));
        let _ = app.update(Message::FrozenArmPressed);
        assert!(!app.frozen_form.confirm_armed);
        assert!(app.frozen_form.validation_error.as_deref().unwrap().contains("cannot shorten"));

        // Tightening allowlist (removing alacritty) + extending (2h) succeeds validation on arm.
        let _ = app.update(Message::FrozenAllowAppRemove(1));
        let _ = app.update(Message::FrozenPresetSelected("2h"));
        let _ = app.update(Message::FrozenArmPressed);
        assert!(app.frozen_form.confirm_armed);
        assert_eq!(app.frozen_form.validation_error, None);

        // Adding a new app rule not in active allowlist fails validation on arm.
        let _ = app.update(Message::FrozenAllowAppInputChanged("steam".to_owned()));
        let _ = app.update(Message::FrozenAllowAppAdd);
        let _ = app.update(Message::FrozenArmPressed);
        assert!(!app.frozen_form.confirm_armed);
        assert!(app.frozen_form.validation_error.as_deref().unwrap().contains("cannot weaken"));

        // In-flight guard prevents double submit.
        app.frozen_form.submitting = true;
        app.frozen_form.validation_error = Some("sentinel".to_owned());
        let _ = app.submit_frozen_start();
        assert_eq!(app.frozen_form.validation_error.as_deref(), Some("sentinel"));
        let _ = app.submit_frozen_cancel();
        assert_eq!(app.frozen_form.validation_error.as_deref(), Some("sentinel"));
    }

    #[test]
    fn editor_allowance_and_break_form_parsing_and_validation() {
        let mut editor = EditorState::new_blank();
        editor.name = "Focus".to_owned();
        editor.mode = Mode::Blocklist;

        // Blank fields produce None for both allowance and breaks.
        let base = editor.build_settings().expect("blank allowance/breaks valid");
        assert_eq!(base.allowance, None);
        assert_eq!(base.breaks, None);

        // Valid allowance and break fields parse to seconds.
        editor.allowance_mins = " 45 ".to_owned();
        editor.break_work_mins = "25".to_owned();
        editor.break_break_mins = " 5 ".to_owned();
        let populated = editor.build_settings().expect("valid allowance & breaks");
        assert_eq!(
            populated.allowance,
            Some(DailyAllowance {
                daily_limit_secs: 45 * 60,
                count_background: false,
                refill_period: RefillPeriod::Daily,
            })
        );
        assert_eq!(populated.breaks, Some(BreakConfig { work_secs: 25 * 60, break_secs: 5 * 60 }));

        // Boundary 1 and 1440 minutes accepted.
        editor.allowance_mins = "1440".to_owned();
        editor.break_work_mins = "1".to_owned();
        editor.break_break_mins = "1440".to_owned();
        assert!(editor.build_settings().is_ok());

        // Non-numeric, zero, and >1440 rejected for allowance.
        for bad in ["abc", "-5", "12.5", "0", "1441"] {
            editor.allowance_mins = bad.to_owned();
            assert!(editor.build_settings().is_err(), "allowance `{bad}` should fail");
        }
        editor.allowance_mins.clear();

        // Half-filled break fields rejected.
        editor.break_work_mins = "25".to_owned();
        editor.break_break_mins = "   ".to_owned();
        let err = editor.build_settings().unwrap_err();
        assert!(err.contains("both"), "unexpected half-filled error: {err}");

        editor.break_work_mins.clear();
        editor.break_break_mins = "5".to_owned();
        assert!(editor.build_settings().is_err());

        // Invalid break durations rejected.
        for (w, b) in [("0", "5"), ("25", "0"), ("1441", "5"), ("25", "1441"), ("abc", "5"), ("25", "xyz")] {
            editor.break_work_mins = w.to_owned();
            editor.break_break_mins = b.to_owned();
            assert!(editor.build_settings().is_err(), "breaks ({w}, {b}) should fail");
        }
        editor.break_work_mins.clear();
        editor.break_break_mins.clear();

        // Allowlist + allowance rejected via BlockSettings::validate(), and submit sets validation_error.
        editor.mode = Mode::Allowlist;
        editor.allowance_mins = "30".to_owned();
        let mut app = test_app();
        app.editor = editor;
        let _ = app.update(Message::EditorSavePressed);
        assert!(!app.editor.saving);
        assert!(app.editor.validation_error.as_deref().unwrap().contains("allowlist"));
    }

    #[test]
    fn editor_preserves_sub_minute_durations_on_round_trip() {
        let mut block = sample_block(Uuid::from_u128(55), "SubMinute", LockInfo::None, false, false);
        block.settings.mode = Mode::Blocklist;
        block.settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 30, count_background: false, refill_period: RefillPeriod::Daily });
        block.settings.breaks = Some(BreakConfig { work_secs: 90, break_secs: 15 });

        let editor = EditorState::from_block(&block);
        assert_eq!(editor.allowance_mins, "30s");
        assert!(!editor.allowance_count_background);
        assert_eq!(editor.break_work_mins, "90s");
        assert_eq!(editor.break_break_mins, "15s");

        let rebuilt = editor.build_settings().expect("sub-minute settings should round-trip");
        assert_eq!(
            rebuilt.allowance,
            Some(DailyAllowance { daily_limit_secs: 30, count_background: false, refill_period: RefillPeriod::Daily })
        );
        assert_eq!(rebuilt.breaks, Some(BreakConfig { work_secs: 90, break_secs: 15 }));

        // Unit suffixes (s/m/h) and whole-minute formatting work as expected.
        let mut unit_editor = EditorState::new_blank();
        unit_editor.name = "Units".to_owned();
        unit_editor.allowance_mins = "1H".to_owned();
        unit_editor.break_work_mins = "2M".to_owned();
        unit_editor.break_break_mins = "30S".to_owned();
        let unit_settings = unit_editor.build_settings().expect("unit suffixes should parse");
        assert_eq!(
            unit_settings.allowance,
            Some(DailyAllowance {
                daily_limit_secs: 3600,
                count_background: false,
                refill_period: RefillPeriod::Daily,
            })
        );
        assert_eq!(unit_settings.breaks, Some(BreakConfig { work_secs: 120, break_secs: 30 }));

        let mut unit_block = sample_block(Uuid::from_u128(56), "Units", LockInfo::None, false, false);
        unit_block.settings = unit_settings;
        let round_editor = EditorState::from_block(&unit_block);
        assert_eq!(round_editor.allowance_mins, "60");
        assert_eq!(round_editor.break_work_mins, "2");
        assert_eq!(round_editor.break_break_mins, "30s");

        for bad in ["0s", "86401s", "1441m", "25h", "s", "30x"] {
            unit_editor.allowance_mins = bad.to_owned();
            assert!(unit_editor.build_settings().is_err(), "allowance `{bad}` should fail");
        }
    }

    #[test]
    fn editor_allowance_count_background_round_trips_and_toggles() {
        let mut block = sample_block(Uuid::from_u128(57), "BgAllowance", LockInfo::None, false, false);
        block.settings.mode = Mode::Blocklist;
        block.settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 1800, count_background: true, refill_period: RefillPeriod::Daily });

        let editor = EditorState::from_block(&block);
        assert!(editor.allowance_count_background);
        let rebuilt = editor.build_settings().expect("background allowance should round-trip");
        assert_eq!(
            rebuilt.allowance,
            Some(DailyAllowance { daily_limit_secs: 1800, count_background: true, refill_period: RefillPeriod::Daily })
        );

        let mut app = test_app();
        app.editor = editor;
        app.editor.validation_error = Some("stale".to_owned());
        let _ = app.update(Message::EditorAllowanceCountBackgroundToggled(false));
        assert!(!app.editor.allowance_count_background);
        assert_eq!(app.editor.validation_error, None);
        let toggled_off = app.editor.build_settings().expect("toggled-off allowance should build");
        assert_eq!(
            toggled_off.allowance,
            Some(DailyAllowance {
                daily_limit_secs: 1800,
                count_background: false,
                refill_period: RefillPeriod::Daily,
            })
        );
    }

    #[test]
    fn editor_refill_periods_round_trip_and_validate() {
        let mut app = test_app();
        app.editor.name = "Flexible".to_owned();
        app.editor.mode = Mode::Blocklist;

        // Weekly with day suffix.
        let _ = app.update(Message::EditorAllowancePeriodChanged(AllowancePeriodChoice::Weekly));
        let _ = app.update(Message::EditorAllowanceMinsChanged("2d".to_owned()));
        let weekly = app.editor.build_settings().expect("weekly allowance should build");
        assert_eq!(
            weekly.allowance,
            Some(DailyAllowance {
                daily_limit_secs: 2 * MAX_DAILY_SECS,
                count_background: false,
                refill_period: RefillPeriod::Weekly,
            })
        );
        let mut block = sample_block(Uuid::from_u128(58), "Flexible", LockInfo::None, false, false);
        block.settings = weekly;
        let round_weekly = EditorState::from_block(&block);
        assert_eq!(round_weekly.allowance_period, AllowancePeriodChoice::Weekly);
        assert_eq!(round_weekly.allowance_window_mins, "");

        // Weekly rejects > MAX_WEEKLY_SECS.
        app.editor.allowance_mins = "8d".to_owned();
        assert!(app.editor.build_settings().is_err());

        // Rolling window requires window duration and enforces limit <= window.
        let _ = app.update(Message::EditorAllowancePeriodChanged(AllowancePeriodChoice::RollingWindow));
        app.editor.allowance_mins = "30m".to_owned();
        app.editor.allowance_window_mins.clear();
        assert!(app.editor.build_settings().is_err());

        let _ = app.update(Message::EditorAllowanceWindowMinsChanged("20m".to_owned()));
        assert!(app.editor.build_settings().is_err());

        let _ = app.update(Message::EditorAllowanceWindowMinsChanged("2h".to_owned()));
        let rolling = app.editor.build_settings().expect("rolling allowance should build");
        assert_eq!(
            rolling.allowance,
            Some(DailyAllowance {
                daily_limit_secs: 1800,
                count_background: false,
                refill_period: RefillPeriod::RollingWindow { window_secs: 7200 },
            })
        );
        block.settings = rolling;
        let round_rolling = EditorState::from_block(&block);
        assert_eq!(round_rolling.allowance_period, AllowancePeriodChoice::RollingWindow);
        assert_eq!(round_rolling.allowance_window_mins, "120");

        // Per-block session allows up to MAX_WEEKLY_SECS.
        let _ = app.update(Message::EditorAllowancePeriodChanged(AllowancePeriodChoice::PerBlockSession));
        app.editor.allowance_mins = "7d".to_owned();
        let session = app.editor.build_settings().expect("per-session allowance should build");
        assert_eq!(
            session.allowance,
            Some(DailyAllowance {
                daily_limit_secs: MAX_WEEKLY_SECS,
                count_background: false,
                refill_period: RefillPeriod::PerBlockSession,
            })
        );
        block.settings = session;
        assert_eq!(EditorState::from_block(&block).allowance_period, AllowancePeriodChoice::PerBlockSession);

        // Daily still caps at MAX_DAILY_SECS.
        let _ = app.update(Message::EditorAllowancePeriodChanged(AllowancePeriodChoice::Daily));
        app.editor.allowance_mins = "2d".to_owned();
        assert!(app.editor.build_settings().is_err());
    }

    #[test]
    fn stats_date_stepping_handles_boundaries_and_clamps_to_today() {
        // Month, year, and leap-year stepping.
        assert_eq!(prev_date_str("2026-03-01"), "2026-02-28");
        assert_eq!(prev_date_str("2024-03-01"), "2024-02-29");
        assert_eq!(prev_date_str("2026-01-01"), "2025-12-31");
        assert_eq!(step_date_str("2026-12-31", 1), Some("2027-01-01".to_owned()));
        assert_eq!(step_date_str("invalid", -1), None);

        // Next clamps at today.
        assert_eq!(next_date_clamped("2026-12-16", "2026-12-18"), "2026-12-17");
        assert_eq!(next_date_clamped("2026-12-17", "2026-12-18"), "2026-12-18");
        assert_eq!(next_date_clamped("2026-12-18", "2026-12-18"), "2026-12-18");
        assert_eq!(next_date_clamped("2026-12-20", "2026-12-18"), "2026-12-18");

        // BastionApp Prev / Next / Today message flow.
        let mut app = test_app();
        let today = local_today_date();
        app.stats_date = today.clone();

        let _ = app.update(Message::StatsPrevDay);
        assert_eq!(app.stats_date, prev_date_str(&today));
        assert!(app.stats_loading);

        let _ = app.update(Message::StatsNextDay);
        assert_eq!(app.stats_date, today);

        // Pressing Next on today is a no-op.
        app.stats_loading = false;
        let _ = app.update(Message::StatsNextDay);
        assert_eq!(app.stats_date, today);
        assert!(!app.stats_loading);

        // Jumping to Today from a past date resets stats_date.
        app.stats_date = "2020-01-15".to_owned();
        let _ = app.update(Message::StatsToday);
        assert_eq!(app.stats_date, today);
    }

    #[test]
    fn active_window_target_and_polling_guards() {
        let win_with_proc = ActiveWindow {
            app_id: "firefox".to_owned(),
            process_name: Some("  firefox-bin ".to_owned()),
            exe_path: None,
            title: None,
        };
        assert_eq!(active_window_target(&win_with_proc), Some("firefox-bin".to_owned()));

        let win_app_id_only = ActiveWindow {
            app_id: " org.kde.kate ".to_owned(),
            process_name: Some("   ".to_owned()),
            exe_path: None,
            title: None,
        };
        assert_eq!(active_window_target(&win_app_id_only), Some("org.kde.kate".to_owned()));

        let win_empty = ActiveWindow { app_id: "  ".to_owned(), process_name: None, exe_path: None, title: None };
        assert_eq!(active_window_target(&win_empty), None);

        // WindowPollTick is guarded when disconnected, inactive tracker, or already polling.
        let mut app = test_app();
        assert!(!app.should_poll_window());
        let _ = app.update(Message::WindowPollTick);
        assert!(!app.polling_window);

        // When GUI tracker is active, should_poll_window depends on daemon's window_tracker.active.
        app.window_tracker = Arc::new(ActiveMockWindowTracker);

        let mut active_daemon_status = sample_status(0, 0, 0);
        active_daemon_status.window_tracker =
            WindowTrackerStatus { kind: WindowTrackerKind::Hyprland, active: true, detail: None };
        app.snapshot = Some(DaemonSnapshot { status: active_daemon_status, blocks: Vec::new() });
        assert!(!app.should_poll_window());
        let _ = app.update(Message::WindowPollTick);
        assert!(!app.polling_window);

        let mut inactive_daemon_status = sample_status(0, 0, 0);
        inactive_daemon_status.window_tracker =
            WindowTrackerStatus { kind: WindowTrackerKind::None, active: false, detail: None };
        app.snapshot = Some(DaemonSnapshot { status: inactive_daemon_status, blocks: Vec::new() });
        assert!(app.should_poll_window());

        app.polling_window = true;
        let _ = app.update(Message::WindowUsageReported(Ok(vec![])));
        assert!(!app.polling_window);
    }

    #[test]
    fn poll_tick_does_not_flicker_while_manual_refresh_sets_loading() {
        let mut app = test_app();
        app.page = Page::Stats;
        app.stats_error = Some("transient error".to_owned());

        // Background poll sets internal in-flight flags without touching UI loading flags or stats_error.
        let _ = app.update(Message::PollTick);
        assert!(!app.refreshing);
        assert!(!app.stats_loading);
        assert!(app.poll_in_flight);
        assert!(app.stats_poll_in_flight);
        assert_eq!(app.stats_error.as_deref(), Some("transient error"));

        // Completing snapshot and stats clears in-flight flags and clears stats_error on Ok.
        let snap = DaemonSnapshot { status: sample_status(0, 0, 0), blocks: vec![] };
        app.apply_snapshot(Ok(snap));
        assert!(!app.poll_in_flight);
        assert!(!app.refreshing);

        let date = app.stats_date.clone();
        let _ = app.update(Message::StatsLoaded {
            date: date.clone(),
            result: Ok(StatsSnapshot {
                report: DailyReport {
                    date,
                    total_site_secs: 0,
                    total_app_secs: 0,
                    sites: Vec::new(),
                    apps: Vec::new(),
                },
                allowances: vec![],
                breaks: vec![],
            }),
        });
        assert!(!app.stats_poll_in_flight);
        assert!(!app.stats_loading);
        assert_eq!(app.stats_error, None);

        // Manual RefreshRequested sets both UI loading flags and internal in-flight flags.
        let _ = app.update(Message::RefreshRequested);
        assert!(app.refreshing);
        assert!(app.stats_loading);
        assert!(app.poll_in_flight);
        assert!(app.stats_poll_in_flight);
    }

    #[test]
    fn multi_entry_web_and_app_rules_and_auto_flush_on_save() {
        // Web rule splitting: comma, semicolon, newline, whitespace; preserves spaces in `keyword:`.
        assert_eq!(
            split_web_rule_entries(
                "reddit.com, youtube.com; x.com\nnews.ycombinator.com\nkeyword:social media, foo.bar baz.org"
            ),
            vec![
                "reddit.com",
                "youtube.com",
                "x.com",
                "news.ycombinator.com",
                "keyword:social media",
                "foo.bar",
                "baz.org",
            ]
        );

        let mut editor = EditorState::new_blank();
        editor.web_rule_input = "reddit.com, YOUTUBE.COM; reddit.com\nkeyword:social media".to_owned();
        assert!(editor.add_web_rule().is_ok());
        assert_eq!(editor.web_rule_input, "");
        assert_eq!(editor.web_rule_error, None);
        assert_eq!(
            editor.web_rules,
            vec![
                WebRule::from_str("reddit.com").unwrap(),
                WebRule::from_str("youtube.com").unwrap(),
                WebRule::from_str("keyword:social media").unwrap(),
            ]
        );

        // Invalid entry in batch fails without clearing input or appending partial rules.
        editor.web_rule_input = "example.com, foo.*.com".to_owned();
        let err = editor.add_web_rule().unwrap_err();
        assert!(err.contains("foo.*.com"), "unexpected error: {err}");
        assert_eq!(editor.web_rule_input, "example.com, foo.*.com");
        assert_eq!(editor.web_rules.len(), 3);

        // App rule splitting preserves spaces inside entries.
        assert_eq!(
            split_app_rule_entries("steam, /usr/bin/my app; discord\nslack"),
            vec!["steam", "/usr/bin/my app", "discord", "slack"]
        );

        editor.app_rule_input = "steam, discord; steam".to_owned();
        assert!(editor.add_app_rule().is_ok());
        assert_eq!(editor.app_rule_input, "");
        assert_eq!(editor.app_rules, vec![AppRule::from_str("steam").unwrap(), AppRule::from_str("discord").unwrap()]);

        // FrozenFormState multi-app adding.
        let mut frozen =
            FrozenFormState { allow_app_input: "firefox, alacritty; firefox".to_owned(), ..FrozenFormState::default() };
        assert!(frozen.add_allow_app().is_ok());
        assert_eq!(
            frozen.allow_apps,
            vec![AppRule::from_str("firefox").unwrap(), AppRule::from_str("alacritty").unwrap()]
        );

        // Auto-flush on submit_editor_save: valid pending input is parsed before saving.
        let mut app = test_app();
        app.editor.name = "Focus".to_owned();
        app.editor.web_rule_input = "reddit.com, x.com".to_owned();
        app.editor.app_rule_input = "steam, discord".to_owned();
        let _ = app.submit_editor_save();
        assert!(app.editor.saving);
        assert_eq!(app.editor.web_rule_input, "");
        assert_eq!(app.editor.app_rule_input, "");
        assert_eq!(app.editor.web_rules.len(), 2);
        assert_eq!(app.editor.app_rules.len(), 2);

        // Auto-flush aborts save if pending rule input is invalid.
        let mut bad_app = test_app();
        bad_app.editor.name = "Focus".to_owned();
        bad_app.editor.web_rule_input = "foo.*.com".to_owned();
        let _ = bad_app.submit_editor_save();
        assert!(!bad_app.editor.saving);
        assert!(bad_app.editor.validation_error.as_deref().unwrap().contains("foo.*.com"));
    }

    #[test]
    fn banner_expired_clears_only_matching_sequence() {
        let mut app = test_app();
        let _ = app.set_banner(BannerKind::Success, "first");
        let seq1 = app.banner_seq;
        assert!(app.banner.is_some());

        let _ = app.set_banner(BannerKind::Error, "second");
        let seq2 = app.banner_seq;
        assert_ne!(seq1, seq2);

        // Stale expiration for first banner is ignored.
        let _ = app.update(Message::BannerExpired(seq1));
        assert_eq!(app.banner.as_ref().map(|b| b.message.as_str()), Some("second"));

        // Matching expiration clears the active banner.
        let _ = app.update(Message::BannerExpired(seq2));
        assert!(app.banner.is_none());

        // DismissBanner bumps banner_seq so an in-flight expiration cannot clear a newer banner.
        let _ = app.set_banner(BannerKind::Success, "third");
        let seq3 = app.banner_seq;
        let _ = app.update(Message::DismissBanner);
        assert!(app.banner.is_none());
        assert_ne!(app.banner_seq, seq3);
        let _ = app.update(Message::BannerExpired(seq3));
        assert!(app.banner.is_none());
    }

    #[test]
    fn activation_show_opens_window_when_hidden_and_focuses_when_open() {
        let mut app = test_app();
        app.main_window = None;
        assert!(app.main_window.is_none());

        let _ = app.update(Message::Activation(ActivationEvent::Show));
        let opened_id = app.main_window.expect("ActivationEvent::Show should open main window");

        // When already open, ActivationEvent::Show keeps the existing window id and focuses it.
        let _ = app.update(Message::Activation(ActivationEvent::Show));
        assert_eq!(app.main_window, Some(opened_id));
    }

    #[test]
    fn settings_navigation_and_theme_toggles_update_state() {
        let mut app = test_app();
        let win_id = app.main_window.expect("test window id");
        assert_eq!(app.settings.theme, ThemePreset::ObsidianEmber);
        assert_eq!(app.settings.ui_scale, UiScale::Default);
        assert!((app.scale_factor(win_id) - 1.0).abs() < f32::EPSILON);
        assert!(app.settings.match_sidebar_mark);
        assert!(app.settings.live_tray_eye_status);

        let _ = app.update(Message::Navigate(Page::Settings));
        assert_eq!(app.page, Page::Settings);

        let ember_eye = app.sidebar_eye_color();
        assert_eq!(app.apply_settings_state(&Message::SelectTheme(ThemePreset::ColdSteel)), None);
        assert_eq!(app.palette(), theme::palette(ThemePreset::ColdSteel));
        assert_ne!(app.sidebar_eye_color(), ember_eye);

        assert_eq!(app.apply_settings_state(&Message::SelectUiScale(UiScale::Large)), None);
        assert_eq!(app.settings.ui_scale, UiScale::Large);
        assert!((app.scale_factor(win_id) - 1.15).abs() < f32::EPSILON);

        assert_eq!(app.apply_settings_state(&Message::ToggleMatchSidebarMark(false)), None);
        assert_eq!(app.sidebar_eye_color(), ember_eye);

        assert_eq!(app.apply_settings_state(&Message::ToggleLiveTrayEyeStatus(false)), Some(false));
        assert!(!app.settings.live_tray_eye_status);
    }

    #[test]
    fn main_window_settings_sets_icon() {
        assert!(main_window_settings(UiScale::Default.factor()).icon.is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn main_window_settings_sets_linux_application_id() {
        assert_eq!(main_window_settings(UiScale::Default.factor()).platform_specific.application_id, "bastion");
    }

    #[test]
    fn main_window_settings_scales_min_size() {
        let cases = [
            (UiScale::Compact, Size::new(738.0, 504.0)),
            (UiScale::Default, Size::new(820.0, 560.0)),
            (UiScale::ExtraLarge, Size::new(1025.0, 700.0)),
        ];
        for (scale, expected_min) in cases {
            let settings = main_window_settings(scale.factor());
            let min = settings.min_size.expect("min_size should be set");
            assert!((min.width - expected_min.width).abs() < 1e-3, "{scale:?} width: {}", min.width);
            assert!((min.height - expected_min.height).abs() < 1e-3, "{scale:?} height: {}", min.height);
            assert_eq!(settings.size, MAIN_WINDOW_SIZE);
        }
    }

    fn allowance_block(
        id: BlockId,
        name: &str,
        active: bool,
        date: &str,
        daily_limit_secs: u32,
        used_secs: u32,
        remaining_secs: u32,
    ) -> BlockInfo {
        let mut block = sample_block(id, name, LockInfo::None, active, false);
        block.allowance_status = Some(AllowanceStatus {
            block_id: id,
            block_name: name.to_owned(),
            date: date.to_owned(),
            daily_limit_secs,
            used_secs,
            remaining_secs,
            exhausted: false,
            count_background: false,
            refill_period: RefillPeriod::Daily,
        });
        block
    }

    #[test]
    fn allowance_warning_tracker_fires_thresholds_once_and_deduplicates() {
        let id = Uuid::from_u128(101);
        let mut tracker = AllowanceWarningTracker::new(vec![300, 60, 300, 0]);

        let above = [allowance_block(id, "Social", true, "2026-12-20", 1800, 1400, 400)];
        assert_eq!(tracker.evaluate(&above), []);

        let five_min = [allowance_block(id, "Social", true, "2026-12-20", 1800, 1500, 300)];
        let w = tracker.evaluate(&five_min);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].threshold_secs, 300);
        assert_eq!(w[0].remaining_secs, 300);
        assert_eq!(tracker.evaluate(&five_min), []);

        let four_min = [allowance_block(id, "Social", true, "2026-12-20", 1800, 1560, 240)];
        assert_eq!(tracker.evaluate(&four_min), []);

        let one_min = [allowance_block(id, "Social", true, "2026-12-20", 1800, 1740, 60)];
        let w = tracker.evaluate(&one_min);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].threshold_secs, 60);
        assert_eq!(w[0].remaining_secs, 60);
        assert_eq!(tracker.evaluate(&one_min), []);
    }

    #[test]
    fn allowance_warning_tracker_skips_inactive_unused_exhausted_and_short_limits() {
        let id = Uuid::from_u128(102);
        let mut tracker = AllowanceWarningTracker::new(DEFAULT_ALLOWANCE_WARNING_THRESHOLDS_SECS.to_vec());

        let mut exhausted = allowance_block(id, "Social", true, "2026-12-20", 1800, 1800, 0);
        exhausted.allowance_status.as_mut().unwrap().exhausted = true;
        let cases = [
            allowance_block(id, "Social", false, "2026-12-20", 1800, 1600, 200),
            allowance_block(id, "Social", true, "2026-12-20", 1800, 0, 200),
            exhausted,
            allowance_block(id, "Social", true, "2026-12-20", 1800, 1700, 0),
        ];
        for block in cases {
            assert_eq!(tracker.evaluate(&[block]), []);
        }

        // Daily limit <= 300s should skip the 5m threshold and only fire the 1m warning.
        let short_high = [allowance_block(id, "Short", true, "2026-12-20", 300, 100, 200)];
        assert_eq!(tracker.evaluate(&short_high), []);
        let short_low = [allowance_block(id, "Short", true, "2026-12-20", 300, 250, 50)];
        let w = tracker.evaluate(&short_low);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].threshold_secs, 60);
    }

    #[test]
    fn allowance_warning_tracker_handles_multi_threshold_jump_rollover_and_multiple_blocks() {
        let id_a = Uuid::from_u128(103);
        let id_b = Uuid::from_u128(104);
        let mut tracker = AllowanceWarningTracker::new(DEFAULT_ALLOWANCE_WARNING_THRESHOLDS_SECS.to_vec());

        // Jump straight from >300s to 45s: emit only 1m and mark 5m seen.
        let before_jump = [allowance_block(id_a, "A", true, "2026-12-20", 1800, 1440, 360)];
        assert_eq!(tracker.evaluate(&before_jump), []);
        let jumped = [
            allowance_block(id_a, "A", true, "2026-12-20", 1800, 1755, 45),
            allowance_block(id_b, "B", true, "2026-12-20", 1800, 1550, 250),
        ];
        let w = tracker.evaluate(&jumped);
        assert_eq!(w.len(), 2);
        assert_eq!(w[0].block_id, id_a);
        assert_eq!(w[0].threshold_secs, 60);
        assert_eq!(w[1].block_id, id_b);
        assert_eq!(w[1].threshold_secs, 300);

        // If A somehow reports 240s remaining on the same date, 5m must stay suppressed.
        let higher_same_day = [allowance_block(id_a, "A", true, "2026-12-20", 1800, 1560, 240)];
        assert_eq!(tracker.evaluate(&higher_same_day), []);

        // Date rollover prunes stale dates and re-arms warnings.
        let next_day = [allowance_block(id_a, "A", true, "2026-12-21", 1800, 1550, 250)];
        let w = tracker.evaluate(&next_day);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].block_id, id_a);
        assert_eq!(w[0].date, "2026-12-21");
        assert_eq!(w[0].threshold_secs, 300);
        assert!(tracker.notified.iter().all(|(_, d, _)| d == "2026-12-21"));
    }

    #[test]
    fn allowance_warning_formatting() {
        let id = Uuid::from_u128(105);
        let make = |remaining_secs| AllowanceWarning {
            block_id: id,
            block_name: "News".to_owned(),
            date: "2026-12-20".to_owned(),
            threshold_secs: 300,
            remaining_secs,
        };
        assert_eq!(make(300).summary(), "Bastion: News (5 min left)");
        assert_eq!(make(300).body(), "News has 5 min of allowance remaining before blocking starts.");
        assert_eq!(make(60).summary(), "Bastion: News (1 min left)");
        assert_eq!(make(150).summary(), "Bastion: News (2m 30s left)");
        assert_eq!(make(45).summary(), "Bastion: News (<1 min left)");
    }

    #[test]
    fn escape_applescript_string_sanitizes_quotes_backslashes_and_newlines() {
        assert_eq!(escape_applescript_string("simple text"), "simple text");
        assert_eq!(escape_applescript_string("a\\b\"c"), "a\\\\b\\\"c");
        assert_eq!(escape_applescript_string("line1\r\nline2\rline3\nline4"), "line1 line2 line3 line4");
        assert_eq!(escape_applescript_string("say \"hi\"\r\n\\done\\"), "say \\\"hi\\\" \\\\done\\\\");
    }

    #[test]
    fn parse_optional_duration_secs_formats_sub_minute_max_without_zero_minutes() {
        let err = parse_optional_duration_secs("Allowance", "60s", 45).unwrap_err();
        assert_eq!(err, "Allowance must be between 1s and 45s");
        assert!(!err.contains("0m"));

        let err_min = parse_optional_duration_secs("Allowance", "120s", 60).unwrap_err();
        assert_eq!(err_min, "Allowance must be between 1s and 1m (60s)");
    }

    #[test]
    fn settings_block_reminder_controls_update_state_and_validate() {
        let mut app = test_app();
        assert!(app.settings.block_start_reminders_enabled);
        assert_eq!(app.settings.block_start_reminder_lead_minutes, 5);
        assert_eq!(app.block_reminder_lead_input, "5");

        assert_eq!(app.apply_settings_state(&Message::ToggleBlockStartReminders(false)), None);
        assert!(!app.settings.block_start_reminders_enabled);

        assert_eq!(app.apply_settings_state(&Message::SelectBlockReminderLead(15)), None);
        assert_eq!(app.settings.block_start_reminder_lead_minutes, 15);
        assert_eq!(app.block_reminder_lead_input, "15");
        app.block_reminder_lead_error = Some("stale".to_owned());
        assert_eq!(app.apply_settings_state(&Message::SelectBlockReminderLead(30)), None);
        assert_eq!(app.settings.block_start_reminder_lead_minutes, 30);
        assert_eq!(app.block_reminder_lead_input, "30");
        assert_eq!(app.block_reminder_lead_error, None);

        app.block_reminder_lead_input = " 7 ".to_owned();
        assert_eq!(app.submit_block_reminder_lead(), Ok(7));
        assert_eq!(app.settings.block_start_reminder_lead_minutes, 7);
        assert_eq!(app.block_reminder_lead_input, "7");
        assert_eq!(app.block_reminder_lead_error, None);

        for input in ["0", "1441", "", "   ", "abc", "-5", "7.5"] {
            app.block_reminder_lead_input = input.to_owned();
            assert_eq!(
                app.submit_block_reminder_lead(),
                Err(BLOCK_START_REMINDER_LEAD_ERROR.to_owned()),
                "input {input:?}"
            );
            assert_eq!(app.settings.block_start_reminder_lead_minutes, 7);
            assert_eq!(app.block_reminder_lead_error.as_deref(), Some(BLOCK_START_REMINDER_LEAD_ERROR));
            assert_eq!(app.block_reminder_lead_input, input);
        }

        let _ = app.update(Message::BlockReminderLeadInputChanged("9".to_owned()));
        assert_eq!(app.block_reminder_lead_error, None);
        assert_eq!(app.block_reminder_lead_input, "9");
        assert_eq!(app.settings.block_start_reminder_lead_minutes, 7);
    }

    #[test]
    fn allowance_notification_preserves_urgency_icon_and_text() {
        let id = Uuid::from_u128(106);
        let warning = |threshold_secs, remaining_secs| AllowanceWarning {
            block_id: id,
            block_name: "Social".to_owned(),
            date: "2026-12-20".to_owned(),
            threshold_secs,
            remaining_secs,
        };

        let (title, body, urgency, icon) = allowance_notification(&warning(300, 300));
        assert_eq!(title, "Bastion: Social (5 min left)");
        assert_eq!(body, "Social has 5 min of allowance remaining before blocking starts.");
        assert_eq!(urgency, Urgency::Normal);
        assert_eq!(icon, ALLOWANCE_ICON);
        assert_eq!(
            notification::linux_notify_args(&title, &body, urgency, icon),
            vec![
                "--app-name=Bastion",
                "--urgency=normal",
                "--icon=dialog-warning",
                "--",
                "Bastion: Social (5 min left)",
                "Social has 5 min of allowance remaining before blocking starts.",
            ]
        );

        let (title, body, urgency, icon) = allowance_notification(&warning(60, 60));
        assert_eq!(title, "Bastion: Social (1 min left)");
        assert_eq!(body, "Social has 1 min of allowance remaining before blocking starts.");
        assert_eq!(urgency, Urgency::Critical);
        assert_eq!(icon, ALLOWANCE_ICON);
        assert_eq!(
            notification::linux_notify_args(&title, &body, urgency, icon),
            vec![
                "--app-name=Bastion",
                "--urgency=critical",
                "--icon=dialog-warning",
                "--",
                "Bastion: Social (1 min left)",
                "Social has 1 min of allowance remaining before blocking starts.",
            ]
        );
    }

    #[test]
    fn snapshot_evaluates_block_reminders_once_and_respects_settings() {
        let tz = TimeZone::fixed(jiff::tz::offset(0));
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bastion").join("reminder-state.json");
        let mut app = test_app();
        app.reminder_timezone = tz.clone();
        app.reminder_tracker = ReminderTracker::load_from(path.clone());

        let mut status = sample_status(1, 0, 0);
        status.now = jiff::civil::date(2026, 12, 14).at(8, 55, 0, 0).to_zoned_datetime(tz.clone()).unwrap().timestamp();
        let mut focus = sample_block(Uuid::from_u128(501), "Focus", LockInfo::None, false, false);
        focus.settings.schedule = Schedule::Weekly(parse_slots("mon 09:00-10:00").unwrap());
        let snapshot = DaemonSnapshot { status, blocks: vec![focus] };

        let _ = app.update(Message::SnapshotLoaded(Ok(snapshot.clone())));
        let state: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).expect("state written")).expect("valid state json");
        assert_eq!(state["fired"].as_array().map(Vec::len), Some(1));

        let _ = app.update(Message::SnapshotLoaded(Ok(snapshot.clone())));
        let state: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).expect("state written")).expect("valid state json");
        assert_eq!(state["fired"].as_array().map(Vec::len), Some(1));

        let path_off = dir.path().join("bastion").join("reminder-state-off.json");
        app.reminder_tracker = ReminderTracker::load_from(path_off.clone());
        app.settings.block_start_reminders_enabled = false;
        let mut disabled_snapshot = snapshot.clone();
        disabled_snapshot.status.now =
            jiff::civil::date(2026, 12, 14).at(8, 56, 0, 0).to_zoned_datetime(tz.clone()).unwrap().timestamp();
        disabled_snapshot.blocks[0].settings.schedule = Schedule::Weekly(parse_slots("mon 09:01-10:00").unwrap());
        let _ = app.update(Message::SnapshotLoaded(Ok(disabled_snapshot.clone())));
        assert!(!path_off.exists(), "reminders off must not persist a key");

        app.settings.block_start_reminders_enabled = true;
        let _ = app.update(Message::SnapshotLoaded(Ok(disabled_snapshot)));
        let state: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path_off).expect("state written")).expect("valid state json");
        assert_eq!(
            state["fired"][0]["start"],
            jiff::civil::date(2026, 12, 14).at(9, 1, 0, 0).to_zoned_datetime(tz).unwrap().timestamp().as_second()
        );
    }

    fn sample_extension_prompt(
        browser: BrowserKind,
        state: bastion_ipc::ExtensionPromptState,
        remaining: u64,
        deadline: i64,
    ) -> BrowserExtensionPrompt {
        BrowserExtensionPrompt {
            browser,
            state,
            ever_connected: state != bastion_ipc::ExtensionPromptState::Missing,
            grace_total_secs: if state == bastion_ipc::ExtensionPromptState::Disabled { 60 } else { 300 },
            grace_remaining_secs: remaining,
            deadline_at_secs: Some(deadline),
            locked_block_active: false,
            heartbeat_age_secs: None,
            profiles: Vec::new(),
        }
    }

    fn snapshot_with_prompts(prompts: Vec<BrowserExtensionPrompt>) -> DaemonSnapshot {
        let mut status = sample_status(1, 1, 0);
        status.browser_enforcer.extension_prompts = prompts;
        DaemonSnapshot { status, blocks: Vec::new() }
    }

    #[test]
    fn extension_dialog_is_shown_per_episode_and_dismissal_only_hides_the_dialog() {
        let mut app = test_app();
        app.apply_snapshot(Ok(snapshot_with_prompts(vec![sample_extension_prompt(
            BrowserKind::Chrome,
            bastion_ipc::ExtensionPromptState::Missing,
            298,
            1_800_000_300,
        )])));
        assert!(app.active_extension_prompt().is_some());
        assert_eq!(app.extension_prompts().len(), 1);

        let _ = app
            .update(Message::DismissExtensionPrompt { browser: BrowserKind::Chrome, deadline_at_secs: 1_800_000_300 });
        assert!(app.active_extension_prompt().is_none());
        assert_eq!(app.extension_prompts().len(), 1, "warning banner data remains while blocking is active");

        app.apply_snapshot(Ok(snapshot_with_prompts(vec![sample_extension_prompt(
            BrowserKind::Chrome,
            bastion_ipc::ExtensionPromptState::Expired,
            0,
            1_800_000_300,
        )])));
        assert!(app.active_extension_prompt().is_none(), "same episode stays dismissed across state changes");

        app.apply_snapshot(Ok(snapshot_with_prompts(vec![sample_extension_prompt(
            BrowserKind::Chrome,
            bastion_ipc::ExtensionPromptState::Missing,
            300,
            1_800_001_000,
        )])));
        assert!(app.active_extension_prompt().is_some(), "a new episode shows the dialog again");

        let _ =
            app.update(Message::ShowExtensionPrompt { browser: BrowserKind::Chrome, deadline_at_secs: 1_800_000_300 });
        app.apply_snapshot(Ok(snapshot_with_prompts(vec![sample_extension_prompt(
            BrowserKind::Chrome,
            bastion_ipc::ExtensionPromptState::Missing,
            250,
            1_800_000_300,
        )])));
        assert!(app.active_extension_prompt().is_some(), "warning banner action reopens a dismissed dialog");
    }

    #[test]
    fn extension_dialog_setting_hides_the_dialog_but_keeps_prompts_active() {
        let mut app = test_app();
        app.apply_snapshot(Ok(snapshot_with_prompts(vec![sample_extension_prompt(
            BrowserKind::Firefox,
            bastion_ipc::ExtensionPromptState::Disabled,
            59,
            1_800_000_060,
        )])));
        assert!(app.active_extension_prompt().is_some());
        let _ = app.update(Message::ToggleShowExtensionInstallDialog(false));
        assert!(!app.settings.show_extension_install_dialog);
        assert!(app.active_extension_prompt().is_none());
        assert_eq!(app.extension_prompts().len(), 1);
        let _ = app.update(Message::ToggleShowExtensionInstallDialog(true));
        assert!(app.settings.show_extension_install_dialog);
        assert!(app.active_extension_prompt().is_some());
    }

    #[test]
    fn extension_notifications_fire_once_per_episode_and_not_per_poll() {
        let mut app = test_app();
        app.apply_snapshot(Ok(snapshot_with_prompts(vec![sample_extension_prompt(
            BrowserKind::Chrome,
            bastion_ipc::ExtensionPromptState::Missing,
            298,
            1_800_000_300,
        )])));
        let first = app.collect_extension_notifications();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].1, "Bastion: install the extension for Chrome");
        assert!(first[0].2.contains("4:58"));
        assert!(app.collect_extension_notifications().is_empty(), "same poll episode must not notify again");

        app.apply_snapshot(Ok(snapshot_with_prompts(vec![sample_extension_prompt(
            BrowserKind::Chrome,
            bastion_ipc::ExtensionPromptState::Expired,
            0,
            1_800_000_300,
        )])));
        assert!(app.collect_extension_notifications().is_empty(), "expiry in same episode must not notify again");

        app.apply_snapshot(Ok(snapshot_with_prompts(vec![
            sample_extension_prompt(
                BrowserKind::Chrome,
                bastion_ipc::ExtensionPromptState::Missing,
                300,
                1_800_001_000,
            ),
            sample_extension_prompt(
                BrowserKind::Firefox,
                bastion_ipc::ExtensionPromptState::Disabled,
                59,
                1_800_002_000,
            ),
        ])));
        let next = app.collect_extension_notifications();
        assert_eq!(next.len(), 2, "one notification per browser episode");
        assert_eq!(next[1].1, "Bastion: re-enable the extension in Firefox");
        assert_eq!(app.collect_extension_notifications(), Vec::new());
    }

    #[test]
    fn transfer_apply_is_blocked_when_preview_cannot_apply() {
        let mut app = test_app();
        app.transfer.import_json_cache = Some(r#"{"format":"bastion.blocks","version":1,"blocks":[]}"#.to_owned());
        app.transfer.preview = Some(ImportPreview {
            mode: ImportMode::Replace,
            duplicate_strategy: DuplicateStrategy::Skip,
            total_in_file: 0,
            create_count: 0,
            update_count: 0,
            rename_count: 0,
            skip_count: 0,
            delete_count: 0,
            rejected_count: 1,
            can_apply: false,
            warnings: Vec::new(),
            items: Vec::new(),
        });

        let _ = app.update(Message::TransferApplyPressed);
        assert!(!app.transfer.busy);
        assert!(app.transfer.error.as_deref().is_some_and(|m| m.contains("lock protection")));

        let _ = app.update(Message::TransferCancelPreview);
        assert!(app.transfer.preview.is_none());
        assert!(app.transfer.import_json_cache.is_none());
        assert!(app.transfer.error.is_none());
    }

    #[test]
    fn stale_transfer_preview_response_is_ignored_after_edit() {
        let mut app = test_app();
        app.transfer.preview_seq = 2;
        let stale_preview = ImportPreview {
            mode: ImportMode::Merge,
            duplicate_strategy: DuplicateStrategy::Skip,
            total_in_file: 1,
            create_count: 1,
            update_count: 0,
            rename_count: 0,
            skip_count: 0,
            delete_count: 0,
            rejected_count: 0,
            can_apply: true,
            warnings: Vec::new(),
            items: Vec::new(),
        };

        let _ = app.update(Message::TransferPreviewCompleted {
            seq: 1,
            raw_json: r#"{"format":"bastion.blocks","version":1,"blocks":[]}"#.to_owned(),
            result: Ok(stale_preview),
        });
        assert!(app.transfer.preview.is_none());
        assert!(app.transfer.import_json_cache.is_none());
    }

    #[test]
    fn sync_ui_preserves_unsaved_edits_and_waits_for_ok_before_success_text() {
        let mut app = test_app();
        let _ = app.update(Message::SyncListenAddrChanged("192.168.1.20:45821".to_owned()));
        let _ = app.update(Message::SyncDeviceNameChanged("My Laptop".to_owned()));

        let status = SyncStatus {
            enabled: true,
            listening: true,
            listen_addr: "127.0.0.1:45821".to_owned(),
            device_id: Uuid::from_u128(1),
            device_name: "Old Name".to_owned(),
            local_revision: 1,
            active_pairing_uri: None,
            active_pairing_expires_at: None,
            last_sync_error: None,
            peers: Vec::new(),
        };
        let _ = app.update(Message::SyncStatusLoaded(Ok(status.clone())));
        assert_eq!(app.sync_ui.listen_addr_input, "192.168.1.20:45821");
        assert_eq!(app.sync_ui.device_name_input, "My Laptop");

        let _ = app.update(Message::SyncSaveConfigPressed);
        assert!(app.sync_ui.status_message.is_none(), "must not show success before IPC completes");
        assert_eq!(app.sync_ui.pending_status_note.as_deref(), Some("Saved LAN sync settings."));

        let _ = app.update(Message::SyncStatusLoaded(Err("connection failed".to_owned())));
        assert!(app.sync_ui.status_message.is_none());
        assert_eq!(app.sync_ui.error.as_deref(), Some("connection failed"));

        let _ = app.update(Message::SyncRemovePeerPressed(Uuid::from_u128(2)));
        assert!(app.sync_ui.status_message.is_none());
        let _ = app.update(Message::SyncStatusLoaded(Ok(status)));
        assert_eq!(app.sync_ui.status_message.as_deref(), Some("Removed paired device."));
    }
}
