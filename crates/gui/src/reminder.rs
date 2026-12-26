//! Block-start reminder tracking and persisted deduplication.
//!
//! A reminder is keyed by `(block id, start instant)` so repeated polls, edits that keep the
//! start, and app restarts cannot send the same occurrence twice. Fired keys are stored under
//! `$XDG_CONFIG_HOME/bastion/reminder-state.json` before any notification is dispatched.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bastion_core::{BlockId, Schedule};
use bastion_ipc::BlockInfo;
use jiff::civil::Weekday;
use jiff::tz::TimeZone;
use jiff::{Timestamp, ZonedDateTime};
use serde::{Deserialize, Serialize};

use crate::settings::is_valid_block_start_reminder_lead;

const STATE_VERSION: u32 = 1;

/// One reminder to dispatch for a block whose start just entered the lead window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockStartReminder {
    pub block_id: BlockId,
    pub block_name: String,
    pub start: Timestamp,
    pub title: String,
    pub body: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ReminderStateFile {
    version: u32,
    fired: Vec<FiredEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct FiredEntry {
    block_id: BlockId,
    start: i64,
}

/// Resolves `$XDG_CONFIG_HOME/bastion/reminder-state.json`, falling back to `$HOME/.config/...`.
pub fn reminder_state_path() -> Option<PathBuf> {
    reminder_state_path_from(std::env::var_os("XDG_CONFIG_HOME").as_deref(), std::env::var_os("HOME").as_deref())
}

fn reminder_state_path_from(xdg_config_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    if let Some(xdg) = xdg_config_home.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("bastion").join("reminder-state.json"));
    }
    let home = home.filter(|v| !v.is_empty())?;
    Some(PathBuf::from(home).join(".config").join("bastion").join("reminder-state.json"))
}

/// Tracks fired block-start keys and persists them atomically across restarts.
#[derive(Debug)]
pub struct ReminderTracker {
    state_path: Option<PathBuf>,
    fired: BTreeSet<(BlockId, i64)>,
}

impl ReminderTracker {
    /// Loads persisted state from the default config path; missing or corrupt files start empty.
    pub fn load_default() -> Self {
        match reminder_state_path() {
            Some(path) => Self::load_from(path),
            None => Self::ephemeral(),
        }
    }

    /// Creates a tracker that keeps fired keys in memory only (no persistence).
    pub fn ephemeral() -> Self {
        Self { state_path: None, fired: BTreeSet::new() }
    }

    /// Loads persisted state from `path`. A missing file starts empty; a corrupt or unreadable
    /// file logs a warning and also starts empty rather than blocking reminders.
    pub fn load_from(path: PathBuf) -> Self {
        let fired = match load_state_file(&path) {
            Ok(fired) => fired,
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "ignoring unreadable reminder state");
                BTreeSet::new()
            }
        };
        Self { state_path: Some(path), fired }
    }

    /// Evaluates a daemon snapshot and returns reminders that should be sent once.
    ///
    /// Prunes fired keys whose start has passed, skips ineligible blocks, marks and persists
    /// each unseen `(block id, start)` key before returning it, and dedupes across blocks and
    /// polls. The returned reminders are ready to dispatch; the caller sends them after this
    /// method returns so persistence always happens first.
    pub fn evaluate(
        &mut self,
        now: Timestamp,
        tz: &TimeZone,
        blocks: &[BlockInfo],
        enabled: bool,
        lead_minutes: u32,
    ) -> Vec<BlockStartReminder> {
        let now_secs = now.as_second();
        let before = self.fired.len();
        self.fired.retain(|&(_, start)| start > now_secs);
        let mut changed = self.fired.len() != before;

        let mut reminders = Vec::new();
        if enabled && is_valid_block_start_reminder_lead(lead_minutes) {
            let lead_secs = i64::from(lead_minutes) * 60;
            let lead = Duration::from_secs(u64::from(lead_minutes) * 60);
            let now_local = now.to_zoned_datetime(tz.clone());
            for block in blocks {
                if !block.settings.enabled || block.active || matches!(block.settings.schedule, Schedule::Always) {
                    continue;
                }
                let Some(start) = block.settings.schedule.next_start_within(now, tz, lead) else {
                    continue;
                };
                // The core helper already enforces this window; the guard keeps the fire-once
                // lifecycle correct if the helper's boundary semantics ever change.
                let start_secs = start.as_second();
                if !(start_secs - lead_secs <= now_secs && now_secs < start_secs) {
                    continue;
                }
                if !self.fired.insert((block.id, start_secs)) {
                    continue;
                }
                changed = true;

                let start_local = start.to_zoned_datetime(tz.clone());
                let remaining_secs = u64::try_from(start_secs - now_secs).unwrap_or(0);
                let minutes = remaining_secs.div_ceil(60).max(1);
                reminders.push(BlockStartReminder {
                    block_id: block.id,
                    block_name: block.settings.name.clone(),
                    start,
                    title: format!("Bastion: {} starts in {minutes} min", block.settings.name),
                    body: format_reminder_body(&start_local, &now_local),
                });
            }
        }
        if changed {
            self.persist();
        }
        reminders
    }

    fn persist(&self) {
        let Some(path) = &self.state_path else {
            return;
        };
        if let Err(err) = save_state_to(path, &self.fired) {
            tracing::warn!(path = %path.display(), error = %err, "failed to persist reminder state");
        }
    }
}

fn format_reminder_body(start_local: &ZonedDateTime, now_local: &ZonedDateTime) -> String {
    let start = start_local.datetime();
    let time = format!("{:02}:{:02}", start.hour(), start.minute());
    if start_local.date() == now_local.date() {
        format!("Scheduled to start at {time}.")
    } else {
        format!("Scheduled to start at {time} on {}.", weekday_name(start_local.date().weekday()))
    }
}

fn weekday_name(day: Weekday) -> &'static str {
    match day {
        Weekday::Monday => "Monday",
        Weekday::Tuesday => "Tuesday",
        Weekday::Wednesday => "Wednesday",
        Weekday::Thursday => "Thursday",
        Weekday::Friday => "Friday",
        Weekday::Saturday => "Saturday",
        Weekday::Sunday => "Sunday",
    }
}

fn load_state_file(path: &Path) -> Result<BTreeSet<(BlockId, i64)>, String> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(err) => return Err(err.to_string()),
    };
    let file: ReminderStateFile = serde_json::from_str(&raw).map_err(|err| err.to_string())?;
    if file.version != STATE_VERSION {
        return Err(format!("unsupported reminder state version {}", file.version));
    }
    Ok(file.fired.into_iter().map(|entry| (entry.block_id, entry.start)).collect())
}

fn save_state_to(path: &Path, fired: &BTreeSet<(BlockId, i64)>) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = ReminderStateFile {
        version: STATE_VERSION,
        fired: fired.iter().map(|&(block_id, start)| FiredEntry { block_id, start }).collect(),
    };
    let json = serde_json::to_string_pretty(&file).map_err(io::Error::other)?;
    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, json)?;
    fs::rename(&tmp_path, path)
}

#[cfg(test)]
mod tests {
    use bastion_core::BlockSettings;
    use bastion_ipc::LockInfo;
    use jiff::civil::date;
    use uuid::Uuid;

    use super::*;

    fn utc() -> TimeZone {
        TimeZone::fixed(jiff::tz::offset(0))
    }

    fn schedule(spec: &str) -> Schedule {
        Schedule::Weekly(bastion_core::schedule::parse_slots(spec).unwrap())
    }

    fn schedules(specs: &[&str]) -> Schedule {
        Schedule::Weekly(specs.iter().flat_map(|spec| bastion_core::schedule::parse_slots(spec).unwrap()).collect())
    }

    fn ts(day: i8, hour: i8, minute: i8, second: i8) -> Timestamp {
        // 2026-12-14 is a Monday.
        date(2026, 12, 14 + day).at(hour, minute, second, 0).to_zoned_datetime(utc()).unwrap().timestamp()
    }

    fn block(id: u128, name: &str, sched: Schedule, enabled: bool, active: bool) -> BlockInfo {
        BlockInfo {
            id: Uuid::from_u128(id),
            settings: BlockSettings { enabled, schedule: sched, ..BlockSettings::new(name) },
            lock: LockInfo::None,
            active,
            locked: false,
            allowance_status: None,
            break_status: None,
        }
    }

    #[test]
    fn reminder_state_path_uses_xdg_then_home() {
        assert_eq!(
            reminder_state_path_from(Some(OsStr::new("/tmp/xdg")), Some(OsStr::new("/home/me"))),
            Some(PathBuf::from("/tmp/xdg/bastion/reminder-state.json"))
        );
        assert_eq!(
            reminder_state_path_from(Some(OsStr::new("")), Some(OsStr::new("/home/me"))),
            Some(PathBuf::from("/home/me/.config/bastion/reminder-state.json"))
        );
        assert_eq!(reminder_state_path_from(None, None), None);
    }

    #[test]
    fn fires_once_on_window_entry_and_never_before_or_at_start() {
        let tz = utc();
        let mut tracker = ReminderTracker::ephemeral();
        let focus = block(1, "Focus", schedule("mon 09:00-10:00"), true, false);

        // One second before the lead window opens.
        assert_eq!(tracker.evaluate(ts(0, 8, 54, 59), &tz, std::slice::from_ref(&focus), true, 5), []);
        // First poll inside the window.
        let reminders = tracker.evaluate(ts(0, 8, 55, 0), &tz, std::slice::from_ref(&focus), true, 5);
        assert_eq!(reminders.len(), 1);
        assert_eq!(reminders[0].title, "Bastion: Focus starts in 5 min");
        assert_eq!(reminders[0].body, "Scheduled to start at 09:00.");
        assert_eq!(reminders[0].start, ts(0, 9, 0, 0));
        // Repeated polls inside the window stay silent.
        assert_eq!(tracker.evaluate(ts(0, 8, 55, 3), &tz, std::slice::from_ref(&focus), true, 5), []);
        assert_eq!(tracker.evaluate(ts(0, 8, 59, 59), &tz, std::slice::from_ref(&focus), true, 5), []);
        // At the start instant itself the reminder is skipped.
        assert_eq!(tracker.evaluate(ts(0, 9, 0, 0), &tz, &[focus], true, 5), []);
    }

    #[test]
    fn custom_seven_minute_lead_and_lead_changes_do_not_repeat() {
        let tz = utc();
        let focus = block(2, "Focus", schedule("mon 09:00-10:00"), true, false);
        let mut tracker = ReminderTracker::ephemeral();

        // Five-minute lead is not yet in its window at 08:53.
        assert_eq!(tracker.evaluate(ts(0, 8, 53, 0), &tz, std::slice::from_ref(&focus), true, 5), []);
        let reminders = tracker.evaluate(ts(0, 8, 53, 0), &tz, std::slice::from_ref(&focus), true, 7);
        assert_eq!(reminders.len(), 1);
        assert_eq!(reminders[0].title, "Bastion: Focus starts in 7 min");

        // Changing the lead afterwards must not repeat the fired occurrence.
        assert_eq!(tracker.evaluate(ts(0, 8, 54, 0), &tz, std::slice::from_ref(&focus), true, 10), []);
        assert_eq!(tracker.evaluate(ts(0, 8, 58, 0), &tz, &[focus], true, 5), []);
    }

    #[test]
    fn skips_disabled_active_always_and_adjacent_slots() {
        let tz = utc();
        let mut tracker = ReminderTracker::ephemeral();
        let disabled = block(3, "Disabled", schedule("mon 09:00-10:00"), false, false);
        let active = block(4, "Active", schedule("mon 09:00-10:00"), true, true);
        let always = block(5, "Always", Schedule::Always, true, false);
        assert_eq!(tracker.evaluate(ts(0, 8, 55, 0), &tz, &[disabled, active, always], true, 5), []);

        // Disabling before start and re-enabling inside the window fires once, and a later
        // disable/re-enable before start does not repeat it.
        let focus = block(6, "Focus", schedule("mon 09:00-10:00"), true, false);
        let disabled_focus = block(6, "Focus", schedule("mon 09:00-10:00"), false, false);
        assert_eq!(tracker.evaluate(ts(0, 8, 55, 0), &tz, std::slice::from_ref(&disabled_focus), true, 5), []);
        assert_eq!(tracker.evaluate(ts(0, 8, 56, 0), &tz, std::slice::from_ref(&focus), true, 5).len(), 1);
        assert_eq!(tracker.evaluate(ts(0, 8, 57, 0), &tz, &[disabled_focus, focus.clone()], true, 5), []);

        // Adjacent slots form one active interval, so there is no reminder at the 10:00 join.
        let adjacent = block(7, "Adjacent", schedules(&["mon 09:00-10:00", "mon 10:00-11:00"]), true, false);
        let mut adjacent_tracker = ReminderTracker::ephemeral();
        assert_eq!(adjacent_tracker.evaluate(ts(0, 8, 55, 0), &tz, std::slice::from_ref(&adjacent), true, 5).len(), 1);
        assert_eq!(adjacent_tracker.evaluate(ts(0, 9, 55, 0), &tz, &[adjacent], true, 5), []);

        // Reminders switched off send nothing even inside the window.
        let mut off_tracker = ReminderTracker::ephemeral();
        assert_eq!(off_tracker.evaluate(ts(0, 8, 55, 0), &tz, &[focus], false, 5), []);
    }

    #[test]
    fn multiple_blocks_starting_together_each_fire_once() {
        let tz = utc();
        let mut tracker = ReminderTracker::ephemeral();
        let a = block(10, "Work", schedule("mon 09:00-10:00"), true, false);
        let b = block(11, "News", schedule("mon 09:00-10:00"), true, false);
        let reminders = tracker.evaluate(ts(0, 8, 55, 0), &tz, &[a.clone(), b.clone()], true, 5);
        assert_eq!(reminders.len(), 2);
        assert_eq!(reminders[0].block_id, a.id);
        assert_eq!(reminders[1].block_id, b.id);
        assert_eq!(tracker.evaluate(ts(0, 8, 56, 0), &tz, &[a, b], true, 5), []);
    }

    #[test]
    fn end_name_and_rule_edits_keep_key_while_moved_start_gets_new_key() {
        let tz = utc();
        let mut tracker = ReminderTracker::ephemeral();
        let focus = block(12, "Focus", schedule("mon 09:00-10:00"), true, false);
        assert_eq!(tracker.evaluate(ts(0, 8, 55, 0), &tz, &[focus], true, 5).len(), 1);

        // End-time and name edits keep the same start instant and stay silent.
        let longer = block(12, "Renamed", schedule("mon 09:00-11:00"), true, false);
        assert_eq!(tracker.evaluate(ts(0, 8, 56, 0), &tz, std::slice::from_ref(&longer), true, 5), []);

        // Moving the start to a new instant inside the window fires one new reminder.
        let moved_in_window = block(12, "Renamed", schedule("mon 09:01-11:00"), true, false);
        let reminders = tracker.evaluate(ts(0, 8, 56, 30), &tz, std::slice::from_ref(&moved_in_window), true, 5);
        assert_eq!(reminders.len(), 1);
        assert_eq!(reminders[0].start, ts(0, 9, 1, 0));
        assert_eq!(tracker.evaluate(ts(0, 8, 57, 0), &tz, &[moved_in_window], true, 5), []);

        // Moving the start outside the window waits until its window opens.
        let mut wait_tracker = ReminderTracker::ephemeral();
        let nine = block(13, "Wait", schedule("mon 09:00-10:00"), true, false);
        assert_eq!(wait_tracker.evaluate(ts(0, 8, 55, 0), &tz, &[nine], true, 5).len(), 1);
        let ten = block(13, "Wait", schedule("mon 10:00-11:00"), true, false);
        assert_eq!(wait_tracker.evaluate(ts(0, 8, 56, 0), &tz, std::slice::from_ref(&ten), true, 5), []);
        assert_eq!(wait_tracker.evaluate(ts(0, 9, 54, 59), &tz, std::slice::from_ref(&ten), true, 5), []);
        assert_eq!(wait_tracker.evaluate(ts(0, 9, 55, 0), &tz, &[ten], true, 5).len(), 1);

        // Moving the start to now or the past skips the reminder.
        let mut past_tracker = ReminderTracker::ephemeral();
        let started = block(14, "Started", schedule("mon 08:55-10:00"), true, false);
        assert_eq!(past_tracker.evaluate(ts(0, 8, 55, 0), &tz, &[started], true, 5), []);
        let past = block(14, "Started", schedule("mon 08:00-10:00"), true, false);
        assert_eq!(past_tracker.evaluate(ts(0, 8, 55, 0), &tz, &[past], true, 5), []);
    }

    #[test]
    fn state_reload_suppresses_repeats_and_prunes_past_keys() {
        let tz = utc();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bastion").join("reminder-state.json");
        let focus = block(20, "Focus", schedule("mon 09:00-10:00"), true, false);

        let mut tracker = ReminderTracker::load_from(path.clone());
        assert_eq!(tracker.evaluate(ts(0, 8, 55, 0), &tz, std::slice::from_ref(&focus), true, 5).len(), 1);

        // Persisted before any notification is sent, so a restart in the window stays silent.
        let raw = fs::read_to_string(&path).expect("state persisted");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid state json");
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["fired"][0]["start"], ts(0, 9, 0, 0).as_second());

        let mut restarted = ReminderTracker::load_from(path.clone());
        assert_eq!(restarted.evaluate(ts(0, 8, 56, 0), &tz, std::slice::from_ref(&focus), true, 5), []);

        // Once the start passes, the key is pruned and the file is rewritten without it.
        assert_eq!(restarted.evaluate(ts(0, 9, 0, 1), &tz, &[focus], true, 5), []);
        let raw = fs::read_to_string(&path).expect("state rewritten after prune");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid state json");
        assert_eq!(parsed["fired"].as_array().expect("fired array").len(), 0);
    }

    #[test]
    fn corrupt_state_is_tolerated_and_rewritten_on_next_fire() {
        let tz = utc();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bastion").join("reminder-state.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "{not valid json").unwrap();

        let focus = block(21, "Focus", schedule("mon 09:00-10:00"), true, false);
        let mut tracker = ReminderTracker::load_from(path.clone());
        assert_eq!(tracker.evaluate(ts(0, 8, 55, 0), &tz, &[focus], true, 5).len(), 1);
        let raw = fs::read_to_string(&path).expect("corrupt state rewritten on fire");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid state json after fire");
        assert_eq!(parsed["fired"][0]["start"], ts(0, 9, 0, 0).as_second());
        let mut reloaded = ReminderTracker::load_from(path);
        let again = block(21, "Focus", schedule("mon 09:00-10:00"), true, false);
        assert_eq!(reloaded.evaluate(ts(0, 8, 56, 0), &tz, &[again], true, 5), []);
    }

    #[test]
    fn sleep_jump_in_window_fires_once_and_jump_across_start_sends_nothing() {
        let tz = utc();
        let focus = block(22, "Focus", schedule("mon 09:00-10:00"), true, false);

        let mut before_start = ReminderTracker::ephemeral();
        assert_eq!(before_start.evaluate(ts(0, 8, 40, 0), &tz, std::slice::from_ref(&focus), true, 5), []);
        assert_eq!(before_start.evaluate(ts(0, 8, 57, 0), &tz, std::slice::from_ref(&focus), true, 5).len(), 1);
        assert_eq!(before_start.evaluate(ts(0, 8, 58, 0), &tz, std::slice::from_ref(&focus), true, 5), []);

        let mut after_start = ReminderTracker::ephemeral();
        assert_eq!(after_start.evaluate(ts(0, 8, 40, 0), &tz, std::slice::from_ref(&focus), true, 5), []);
        assert_eq!(after_start.evaluate(ts(0, 9, 0, 1), &tz, &[focus], true, 5), []);
    }

    #[test]
    fn wording_rounds_minutes_up_and_adds_weekday_when_not_today() {
        let tz = utc();
        let mut tracker = ReminderTracker::ephemeral();
        let focus = block(23, "Focus", schedule("mon 09:00-10:00"), true, false);

        // 08:59:59 leaves one second, rounded up to a minimum of one minute.
        let reminders = tracker.evaluate(ts(0, 8, 59, 59), &tz, std::slice::from_ref(&focus), true, 5);
        assert_eq!(reminders.len(), 1);
        assert_eq!(reminders[0].title, "Bastion: Focus starts in 1 min");

        // 08:55:30 leaves four and a half minutes, rounded up to five.
        let mut rounding = ReminderTracker::ephemeral();
        let reminders = rounding.evaluate(ts(0, 8, 55, 30), &tz, &[focus], true, 5);
        assert_eq!(reminders[0].title, "Bastion: Focus starts in 5 min");

        // Start after midnight is not today, so the weekday is added.
        let mut midnight = ReminderTracker::ephemeral();
        let night = block(24, "Night", schedule("daily 00:00-01:00"), true, false);
        let sunday_late = date(2026, 12, 20).at(23, 50, 0, 0).to_zoned_datetime(tz.clone()).unwrap().timestamp();
        let reminders = midnight.evaluate(sunday_late, &tz, &[night], true, 15);
        assert_eq!(reminders.len(), 1);
        assert_eq!(reminders[0].title, "Bastion: Night starts in 10 min");
        assert_eq!(reminders[0].body, "Scheduled to start at 00:00 on Monday.");
    }
}
