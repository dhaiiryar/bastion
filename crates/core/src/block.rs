//! Blocks: a named set of rules with a schedule and a lock.

use std::path::Path;

use jiff::civil::DateTime;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::lock::Lock;
use crate::rules::{AppIdentity, AppRule, WebRule};
use crate::schedule::Schedule;
use crate::stats::{BreakConfig, DailyAllowance};

pub type BlockId = Uuid;

pub const MAX_NAME_LEN: usize = 128;

/// How website rules are interpreted.
/// Application rules are always a blocklist; "only these apps" belongs to Frozen Turkey mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Block what the rules match.
    #[default]
    Blocklist,
    /// Block every website except what the rules match.
    Allowlist,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ValidationError {
    #[error("name must not be empty")]
    EmptyName,
    #[error("name must be at most {MAX_NAME_LEN} characters")]
    NameTooLong,
    #[error("a weekly schedule needs at least one time slot")]
    EmptySchedule,
    #[error("schedule lock needs a weekly schedule; with `always` it could never be lifted")]
    ScheduleLockWithoutWeeklySchedule,
    #[error("invalid allowance configuration: limit and refill window must be within allowed bounds")]
    InvalidAllowance,
    #[error("daily allowance cannot be combined with allowlist mode")]
    AllowanceWithAllowlist,
    #[error("break work and break durations must be between 1 and 86400 seconds")]
    InvalidBreakConfig,
    #[error("invalid lock: {0}")]
    Lock(#[from] crate::lock::LockError),
}

/// Everything about a block a client may set directly. The lock is managed separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockSettings {
    pub name: String,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub web_rules: Vec<WebRule>,
    #[serde(default)]
    pub app_rules: Vec<AppRule>,
    pub enabled: bool,
    #[serde(default)]
    pub schedule: Schedule,
    /// Forbid weakening edits while any schedule slot is active.
    #[serde(default)]
    pub schedule_lock: bool,
    /// Optional daily time allowance before the block activates.
    #[serde(default)]
    pub allowance: Option<DailyAllowance>,
    /// Optional recurring work/break cycle.
    #[serde(default)]
    pub breaks: Option<BreakConfig>,
}

impl BlockSettings {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            mode: Mode::default(),
            web_rules: Vec::new(),
            app_rules: Vec::new(),
            enabled: true,
            schedule: Schedule::Always,
            schedule_lock: false,
            allowance: None,
            breaks: None,
        }
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(ValidationError::EmptyName);
        }
        if name.chars().count() > MAX_NAME_LEN {
            return Err(ValidationError::NameTooLong);
        }
        match &self.schedule {
            Schedule::Weekly(slots) if slots.is_empty() => return Err(ValidationError::EmptySchedule),
            Schedule::Always if self.schedule_lock => {
                return Err(ValidationError::ScheduleLockWithoutWeeklySchedule);
            }
            _ => {}
        }
        if let Some(allowance) = &self.allowance {
            if self.mode == Mode::Allowlist {
                return Err(ValidationError::AllowanceWithAllowlist);
            }
            if allowance.validate().is_err() {
                return Err(ValidationError::InvalidAllowance);
            }
        }
        if let Some(breaks) = &self.breaks
            && breaks.validate().is_err()
        {
            return Err(ValidationError::InvalidBreakConfig);
        }
        Ok(())
    }

    /// Trims the name and removes duplicate rules, keeping first occurrences.
    pub fn normalize(&mut self) {
        self.name = self.name.trim().to_owned();
        dedup_in_order(&mut self.web_rules);
        dedup_in_order(&mut self.app_rules);
    }

    pub fn is_active(&self, at: DateTime) -> bool {
        self.enabled && self.schedule.is_active(at)
    }

    /// Ignores enabled state and schedule; see [`Block::is_active`].
    pub fn blocks_domain(&self, host: &str) -> bool {
        match self.mode {
            Mode::Blocklist => self.web_rules.iter().any(|r| r.matches_domain(host)),
            Mode::Allowlist => !self.web_rules.iter().any(|r| r.touches_domain(host)),
        }
    }

    pub fn blocks_url(&self, url: &str) -> bool {
        let matched = self.web_rules.iter().any(|r| r.matches_url(url));
        match self.mode {
            Mode::Blocklist => matched,
            Mode::Allowlist => !matched,
        }
    }

    pub fn blocks_app_identity(&self, id: &AppIdentity<'_>) -> bool {
        self.app_rules.iter().any(|r| r.matches_identity(id))
    }

    pub fn blocks_app(&self, exe: Option<&Path>, name: &str) -> bool {
        self.blocks_app_identity(&AppIdentity { exe, comm: name, ..AppIdentity::default() })
    }
}

pub(crate) fn dedup_in_order<T: PartialEq + Clone>(items: &mut Vec<T>) {
    let mut seen: Vec<T> = Vec::with_capacity(items.len());
    items.retain(|item| {
        if seen.contains(item) {
            false
        } else {
            seen.push(item.clone());
            true
        }
    });
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub id: BlockId,
    pub settings: BlockSettings,
    #[serde(default)]
    pub lock: Lock,
}

impl Block {
    pub fn new(id: BlockId, settings: BlockSettings) -> Self {
        Self { id, settings, lock: Lock::None }
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        self.settings.validate()?;
        self.lock.validate()?;
        Ok(())
    }

    pub fn is_active(&self, at: DateTime) -> bool {
        self.settings.is_active(at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schedule::parse_slots;

    fn settings(mode: Mode, rules: &[&str]) -> BlockSettings {
        BlockSettings {
            mode,
            web_rules: rules.iter().map(|r| r.parse().unwrap()).collect(),
            ..BlockSettings::new("test")
        }
    }

    #[test]
    fn validation() {
        assert_eq!(BlockSettings::new("  ").validate(), Err(ValidationError::EmptyName));
        assert_eq!(BlockSettings::new("x".repeat(129)).validate(), Err(ValidationError::NameTooLong));
        let mut s = BlockSettings::new("ok");
        s.schedule_lock = true;
        assert_eq!(s.validate(), Err(ValidationError::ScheduleLockWithoutWeeklySchedule));
        s.schedule = Schedule::Weekly(vec![]);
        assert_eq!(s.validate(), Err(ValidationError::EmptySchedule));
        s.schedule = Schedule::Weekly(parse_slots("mon 09:00-10:00").unwrap());
        assert_eq!(s.validate(), Ok(()));
        let block = Block { lock: Lock::RandomText { length: 0 }, ..Block::new(Uuid::nil(), s) };
        assert!(matches!(block.validate(), Err(ValidationError::Lock(_))));
    }

    #[test]
    fn normalize_dedups_rules() {
        let mut s = settings(Mode::Blocklist, &["a.com", "www.a.com", "b.com", "A.com."]);
        s.name = " name ".into();
        s.normalize();
        assert_eq!(s.name, "name");
        let rules: Vec<String> = s.web_rules.iter().map(ToString::to_string).collect();
        assert_eq!(rules, ["a.com", "b.com"]);
    }

    #[test]
    fn blocklist_mode() {
        let s = settings(Mode::Blocklist, &["reddit.com", "youtube.com/shorts"]);
        assert!(s.blocks_domain("www.reddit.com"));
        assert!(!s.blocks_domain("youtube.com"), "path rules never block the host");
        assert!(s.blocks_url("https://youtube.com/shorts/x"));
        assert!(!s.blocks_url("https://youtube.com/watch"));
        assert!(!s.blocks_domain("example.com"));
    }

    #[test]
    fn allowlist_mode() {
        let s = settings(Mode::Allowlist, &["docs.rs", "youtube.com/feed/subscriptions"]);
        assert!(!s.blocks_domain("docs.rs"));
        assert!(!s.blocks_domain("youtube.com"), "host stays resolvable for its allowed path");
        assert!(s.blocks_domain("reddit.com"));
        assert!(s.blocks_url("https://youtube.com/watch?v=1"));
        assert!(!s.blocks_url("https://youtube.com/feed/subscriptions"));
        assert!(!s.blocks_url("https://docs.rs/serde"));
    }

    #[test]
    fn app_rules_ignore_mode() {
        let mut s = settings(Mode::Allowlist, &[]);
        s.app_rules = vec!["steam".parse().unwrap(), "flatpak:com.valvesoftware.Steam".parse().unwrap()];
        assert!(s.blocks_app(None, "steam"));
        assert!(!s.blocks_app(None, "firefox"));
        assert!(
            s.blocks_app_identity(&AppIdentity { flatpak_id: Some("com.valvesoftware.Steam"), ..Default::default() })
        );
    }

    #[test]
    fn serde_defaults() {
        let s: BlockSettings = serde_json::from_str(r#"{"name":"x","enabled":true}"#).unwrap();
        assert_eq!(s, BlockSettings::new("x"));
    }

    #[test]
    fn allowance_and_break_validation() {
        use crate::stats::{MAX_WEEKLY_SECS, RefillPeriod};

        let mut s = BlockSettings::new("social");
        s.allowance =
            Some(DailyAllowance { daily_limit_secs: 0, count_background: false, refill_period: RefillPeriod::Daily });
        assert_eq!(s.validate(), Err(ValidationError::InvalidAllowance));

        s.allowance = Some(DailyAllowance {
            daily_limit_secs: 86_401,
            count_background: false,
            refill_period: RefillPeriod::Daily,
        });
        assert_eq!(s.validate(), Err(ValidationError::InvalidAllowance));

        s.allowance = Some(DailyAllowance {
            daily_limit_secs: 1800,
            count_background: false,
            refill_period: RefillPeriod::Daily,
        });
        assert_eq!(s.validate(), Ok(()));

        for period in [
            RefillPeriod::Daily,
            RefillPeriod::Weekly,
            RefillPeriod::RollingWindow { window_secs: 3_600 },
            RefillPeriod::PerBlockSession,
        ] {
            s.mode = Mode::Allowlist;
            s.allowance =
                Some(DailyAllowance { daily_limit_secs: 1800, count_background: false, refill_period: period });
            assert_eq!(s.validate(), Err(ValidationError::AllowanceWithAllowlist));

            s.mode = Mode::Blocklist;
            assert_eq!(s.validate(), Ok(()));
        }

        s.allowance = Some(DailyAllowance {
            daily_limit_secs: MAX_WEEKLY_SECS + 1,
            count_background: false,
            refill_period: RefillPeriod::Weekly,
        });
        assert_eq!(s.validate(), Err(ValidationError::InvalidAllowance));

        s.allowance = Some(DailyAllowance {
            daily_limit_secs: 3_601,
            count_background: false,
            refill_period: RefillPeriod::RollingWindow { window_secs: 3_600 },
        });
        assert_eq!(s.validate(), Err(ValidationError::InvalidAllowance));

        s.allowance = Some(DailyAllowance {
            daily_limit_secs: MAX_WEEKLY_SECS + 1,
            count_background: false,
            refill_period: RefillPeriod::PerBlockSession,
        });
        assert_eq!(s.validate(), Err(ValidationError::InvalidAllowance));

        let mut b = BlockSettings::new("pomodoro");
        b.breaks = Some(BreakConfig { work_secs: 0, break_secs: 300 });
        assert_eq!(b.validate(), Err(ValidationError::InvalidBreakConfig));

        b.breaks = Some(BreakConfig { work_secs: 1500, break_secs: 86_401 });
        assert_eq!(b.validate(), Err(ValidationError::InvalidBreakConfig));

        b.breaks = Some(BreakConfig { work_secs: 1500, break_secs: 300 });
        assert_eq!(b.validate(), Ok(()));
    }

    #[test]
    fn serde_legacy_allowance_defaults_count_background_false() {
        use crate::stats::RefillPeriod;

        let s: BlockSettings =
            serde_json::from_str(r#"{"name":"social","enabled":true,"allowance":{"daily_limit_secs":1800}}"#).unwrap();
        assert_eq!(
            s.allowance,
            Some(DailyAllowance {
                daily_limit_secs: 1800,
                count_background: false,
                refill_period: RefillPeriod::Daily
            })
        );

        let mut with_bg = s;
        with_bg.allowance =
            Some(DailyAllowance { daily_limit_secs: 1800, count_background: true, refill_period: RefillPeriod::Daily });
        let json = serde_json::to_string(&with_bg).unwrap();
        assert_eq!(serde_json::from_str::<BlockSettings>(&json).unwrap(), with_bg);
    }
}
