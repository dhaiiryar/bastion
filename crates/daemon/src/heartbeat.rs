//! Browser extension heartbeat tracking, persisted install/re-enable windows and process enforcement.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use bastion_platform::{
    BrowserEnforcerStatus, BrowserExtensionPrompt, BrowserHeartbeatInfo, BrowserKind, BrowserPolicyStatus,
    BrowserProcessController, ExtensionPromptState, PlatformError,
};
use serde::{Deserialize, Serialize};

/// Default heartbeat staleness and startup/reconnect wait in seconds.
pub const DEFAULT_HEARTBEAT_TIMEOUT_SECS: u64 = 15;
/// Default re-enable window in seconds for a previously connected extension.
pub const DEFAULT_RE_ENABLE_GRACE_SECS: u64 = 60;
/// Default first-install window in seconds for a browser that never connected the extension.
pub const DEFAULT_INSTALL_GRACE_SECS: u64 = 300;
/// Default delay in seconds between SIGTERM and SIGKILL at expiry.
pub const DEFAULT_SIGKILL_DELAY_SECS: u64 = 2;

/// Configuration for [`HeartbeatTracker`].
#[derive(Debug, Clone)]
pub struct HeartbeatConfig {
    /// Heartbeat staleness threshold and startup/reconnect wait.
    pub timeout: Duration,
    /// Re-enable window for a previously connected browser extension.
    pub grace: Duration,
    /// First-install window for a browser whose extension has never connected.
    pub install_grace: Duration,
    pub recommended_interval_secs: u64,
    pub sigkill_delay: Duration,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(DEFAULT_HEARTBEAT_TIMEOUT_SECS),
            grace: Duration::from_secs(DEFAULT_RE_ENABLE_GRACE_SECS),
            install_grace: Duration::from_secs(DEFAULT_INSTALL_GRACE_SECS),
            recommended_interval_secs: 5,
            sigkill_delay: Duration::from_secs(DEFAULT_SIGKILL_DELAY_SECS),
        }
    }
}

/// Persisted per-`(uid, browser)` extension episode state.
///
/// Deadlines are wall-clock epoch seconds from the daemon's clock guard, so daemon restarts
/// resume the same clock instead of starting a fresh window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserExtensionState {
    pub uid: u32,
    pub browser: BrowserKind,
    pub ever_connected: bool,
    #[serde(default)]
    pub install_deadline_at: Option<i64>,
    #[serde(default)]
    pub re_enable_deadline_at: Option<i64>,
    #[serde(default)]
    pub re_enable_exhausted: bool,
    #[serde(default)]
    pub last_active_web_block_at: Option<i64>,
    #[serde(default)]
    pub inactive_observed: bool,
    #[serde(default)]
    pub last_heartbeat_at: Option<i64>,
    #[serde(default)]
    pub profiles: BTreeMap<String, i64>,
}

impl BrowserExtensionState {
    fn new(uid: u32, browser: BrowserKind) -> Self {
        Self {
            uid,
            browser,
            ever_connected: false,
            install_deadline_at: None,
            re_enable_deadline_at: None,
            re_enable_exhausted: false,
            last_active_web_block_at: None,
            inactive_observed: false,
            last_heartbeat_at: None,
            profiles: BTreeMap::new(),
        }
    }

    fn is_fresh(&self, now: i64, timeout_secs: i64) -> bool {
        self.profiles.values().any(|&last_seen| now.saturating_sub(last_seen) <= timeout_secs)
    }

    fn mark_expired(&mut self, now: i64) -> bool {
        if self.ever_connected {
            if self.re_enable_deadline_at.is_some_and(|deadline| now >= deadline) {
                self.re_enable_exhausted = true;
            }
            let expired = self.re_enable_exhausted || self.re_enable_deadline_at.is_none_or(|deadline| now >= deadline);
            if expired {
                self.re_enable_exhausted = true;
            }
            expired
        } else {
            self.install_deadline_at.is_some_and(|deadline| now >= deadline)
        }
    }
}

#[derive(Debug, Clone)]
struct ObservedBrowser {
    /// Wall-clock second when the startup/reconnect wait ends for this running browser.
    /// Reaching it before or during an active poll declares missing/stale on that poll.
    wait_until: i64,
    sigterm_sent_at: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignalAction {
    Sigterm,
    Sigkill,
    Wait,
}

/// Tracks browser extension heartbeats per `(uid, browser)` and enforces persisted install and
/// re-enable windows when active web blocks are present without a healthy extension heartbeat.
#[derive(Debug)]
pub struct HeartbeatTracker {
    config: HeartbeatConfig,
    records: BTreeMap<(u32, BrowserKind), BrowserExtensionState>,
    observed: HashMap<(u32, BrowserKind), ObservedBrowser>,
    versions: HashMap<(u32, BrowserKind), String>,
}

impl Default for HeartbeatTracker {
    fn default() -> Self {
        Self::new(HeartbeatConfig::default())
    }
}

impl HeartbeatTracker {
    /// Creates a new [`HeartbeatTracker`] with the given configuration.
    pub fn new(config: HeartbeatConfig) -> Self {
        Self { config, records: BTreeMap::new(), observed: HashMap::new(), versions: HashMap::new() }
    }

    /// Creates a tracker restoring persisted extension state from SQLite.
    pub fn with_persisted(config: HeartbeatConfig, states: Vec<BrowserExtensionState>) -> Self {
        let mut tracker = Self::new(config);
        for state in states {
            tracker.records.insert((state.uid, state.browser), state);
        }
        tracker
    }

    /// Returns persisted extension records for saving to SQLite.
    pub fn persisted_states(&self) -> Vec<BrowserExtensionState> {
        self.records.values().cloned().collect()
    }

    /// Recommended heartbeat cadence (in seconds) advertised in `HeartbeatAck`.
    pub const fn recommended_interval_secs(&self) -> u64 {
        self.config.recommended_interval_secs
    }

    /// Records a heartbeat for `(uid, browser)` at wall-clock second `now`, marking the extension
    /// as connected and clearing any pending install/re-enable window or termination state.
    pub fn record_heartbeat(
        &mut self,
        now: i64,
        uid: u32,
        browser: BrowserKind,
        extension_version: String,
        profile_id: Option<String>,
    ) {
        let key = (uid, browser);
        let profile = profile_id.filter(|id| !id.trim().is_empty()).unwrap_or_else(|| "default".to_owned());
        let record = self.records.entry(key).or_insert_with(|| BrowserExtensionState::new(uid, browser));
        record.ever_connected = true;
        record.last_heartbeat_at = Some(record.last_heartbeat_at.map_or(now, |previous| previous.max(now)));
        record.profiles.insert(profile, now);
        record.install_deadline_at = None;
        record.re_enable_deadline_at = None;
        record.re_enable_exhausted = false;
        record.inactive_observed = false;
        self.versions.insert(key, extension_version);
        if let Some(observed) = self.observed.get_mut(&key) {
            observed.sigterm_sent_at = None;
        }
    }

    /// Evaluates running browsers against recorded heartbeats and persisted windows.
    ///
    /// Returns `(uid, browser)` keys for which a termination signal was sent on this poll.
    /// Running browsers are observed even while no web block is active so an active block
    /// arriving later declares a pre-existing browser missing on its first poll.
    pub fn evaluate_and_enforce(
        &mut self,
        now: i64,
        active_web_blocks: bool,
        controller: &dyn BrowserProcessController,
    ) -> Result<Vec<(u32, BrowserKind)>, PlatformError> {
        let running = controller.list_running_browsers()?;
        let mut grouped: BTreeMap<(u32, BrowserKind), Vec<u32>> = BTreeMap::new();
        for proc_info in running {
            grouped.entry((proc_info.uid, proc_info.browser)).or_default().push(proc_info.pid);
        }

        let timeout_secs = duration_secs_i64(self.config.timeout);
        let keys: Vec<(u32, BrowserKind)> = grouped.keys().copied().collect();
        self.observed.retain(|key, _| grouped.contains_key(key));
        for &key in &keys {
            self.observed.entry(key).or_insert(ObservedBrowser {
                wait_until: if active_web_blocks { now.saturating_add(timeout_secs) } else { now },
                sigterm_sent_at: None,
            });
        }

        if !active_web_blocks {
            // While no web block is active, hide prompts, do not enforce, and leave windows paused.
            for observed in self.observed.values_mut() {
                observed.sigterm_sent_at = None;
            }
            for record in self.records.values_mut() {
                record.inactive_observed = true;
            }
            return Ok(Vec::new());
        }

        let grace_secs = duration_secs_i64(self.config.grace);
        let install_grace_secs = duration_secs_i64(self.config.install_grace);
        let sigkill_delay_secs = duration_secs_i64(self.config.sigkill_delay);

        // A gap of at least the install window with no active web block grants a fresh window.
        for record in self.records.values_mut() {
            if record.inactive_observed {
                if let Some(last_active) = record.last_active_web_block_at
                    && now.saturating_sub(last_active) >= install_grace_secs
                {
                    record.install_deadline_at = None;
                    record.re_enable_deadline_at = None;
                    record.re_enable_exhausted = false;
                }
                record.inactive_observed = false;
            }
            record.last_active_web_block_at = Some(now);
            if record.re_enable_deadline_at.is_some_and(|deadline| now >= deadline) {
                record.re_enable_exhausted = true;
            }
        }

        let mut terminated = Vec::new();
        for (key, pids) in grouped {
            let record = self.records.entry(key).or_insert_with(|| BrowserExtensionState::new(key.0, key.1));
            record.last_active_web_block_at = Some(now);

            if record.is_fresh(now, timeout_secs) {
                record.install_deadline_at = None;
                record.re_enable_deadline_at = None;
                record.re_enable_exhausted = false;
                if let Some(observed) = self.observed.get_mut(&key) {
                    observed.sigterm_sent_at = None;
                }
                continue;
            }

            let wait_until = self.observed.get(&key).map_or(now, |observed| observed.wait_until);
            if now < wait_until {
                continue;
            }

            if record.ever_connected {
                if record.re_enable_deadline_at.is_none() && !record.re_enable_exhausted {
                    record.re_enable_deadline_at = Some(now.saturating_add(grace_secs));
                }
            } else if record.install_deadline_at.is_none() {
                record.install_deadline_at = Some(now.saturating_add(install_grace_secs));
            }

            if !record.mark_expired(now) {
                continue;
            }

            let action =
                signal_action(self.observed.get(&key).expect("observed running browser"), now, sigkill_delay_secs);
            match action {
                SignalAction::Sigterm => {
                    for pid in &pids {
                        controller.terminate_process(*pid, false)?;
                    }
                    if let Some(observed) = self.observed.get_mut(&key) {
                        observed.sigterm_sent_at = Some(now);
                    }
                    terminated.push(key);
                }
                SignalAction::Sigkill => {
                    for pid in &pids {
                        controller.terminate_process(*pid, true)?;
                    }
                    terminated.push(key);
                }
                SignalAction::Wait => {}
            }
        }

        Ok(terminated)
    }

    /// Builds a [`BrowserEnforcerStatus`] snapshot at wall-clock second `now`.
    ///
    /// Prompts are emitted only while extension enforcement is active; expired deadlines stay
    /// in the persisted records and remain visible until a heartbeat clears them or a five-minute
    /// gap with no active web blocks resets the episode.
    pub fn status_snapshot(
        &self,
        now: i64,
        policy_status: BrowserPolicyStatus,
        enforcement_active: bool,
        locked_block_active: bool,
    ) -> BrowserEnforcerStatus {
        let timeout_secs = duration_secs_i64(self.config.timeout);
        let mut active_heartbeats = Vec::new();
        for (&(uid, browser), record) in &self.records {
            let extension_version = self.versions.get(&(uid, browser)).cloned().unwrap_or_default();
            for (profile_id, last_seen) in &record.profiles {
                let age_secs = elapsed_secs(now, *last_seen);
                active_heartbeats.push(BrowserHeartbeatInfo {
                    browser,
                    extension_version: extension_version.clone(),
                    profile_id: Some(profile_id.clone()),
                    age_secs,
                    healthy: now.saturating_sub(*last_seen) <= timeout_secs,
                });
            }
        }
        active_heartbeats.sort_by(|a, b| a.browser.cmp(&b.browser).then_with(|| a.profile_id.cmp(&b.profile_id)));

        let mut extension_prompts = if enforcement_active {
            self.records
                .values()
                .filter_map(|record| {
                    let (state, grace_total_secs, grace_remaining_secs) = prompt_state(record, now, &self.config)?;
                    Some(BrowserExtensionPrompt {
                        browser: record.browser,
                        state,
                        ever_connected: record.ever_connected,
                        grace_total_secs,
                        grace_remaining_secs,
                        deadline_at_secs: record.install_deadline_at.or(record.re_enable_deadline_at),
                        locked_block_active,
                        heartbeat_age_secs: record.last_heartbeat_at.map(|at| elapsed_secs(now, at)),
                        profiles: record.profiles.keys().cloned().collect(),
                    })
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        extension_prompts.sort_by(|a, b| {
            a.browser.cmp(&b.browser).then_with(|| a.grace_remaining_secs.cmp(&b.grace_remaining_secs))
        });

        BrowserEnforcerStatus {
            policy_active: policy_status.active,
            heartbeat_enforcement_active: enforcement_active,
            managed_browsers: policy_status.managed_browsers,
            active_heartbeats,
            extension_prompts,
            detail: policy_status.detail,
        }
    }
}

fn signal_action(observed: &ObservedBrowser, now: i64, sigkill_delay_secs: i64) -> SignalAction {
    match observed.sigterm_sent_at {
        None => SignalAction::Sigterm,
        Some(sent_at) if now.saturating_sub(sent_at) >= sigkill_delay_secs => SignalAction::Sigkill,
        Some(_) => SignalAction::Wait,
    }
}

fn duration_secs_i64(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

fn elapsed_secs(now: i64, then: i64) -> u64 {
    u64::try_from(now.saturating_sub(then).max(0)).unwrap_or(0)
}

fn prompt_state(
    record: &BrowserExtensionState,
    now: i64,
    config: &HeartbeatConfig,
) -> Option<(ExtensionPromptState, u64, u64)> {
    if let Some(deadline) = record.install_deadline_at {
        let total = config.install_grace.as_secs();
        let state = if now >= deadline { ExtensionPromptState::Expired } else { ExtensionPromptState::Missing };
        let remaining = elapsed_secs(deadline, now);
        return Some((state, total, remaining));
    }
    if record.re_enable_exhausted || record.re_enable_deadline_at.is_some() {
        let total = config.grace.as_secs();
        let expired = record.re_enable_exhausted || record.re_enable_deadline_at.is_none_or(|deadline| now >= deadline);
        if expired {
            return Some((ExtensionPromptState::Expired, total, 0));
        }
        let remaining = record.re_enable_deadline_at.map_or(0, |deadline| elapsed_secs(deadline, now));
        return Some((ExtensionPromptState::Disabled, total, remaining));
    }
    None
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use bastion_platform::RunningBrowser;

    use super::*;

    const T0: i64 = 1_800_000_000;

    #[derive(Debug, Default)]
    struct MockBrowserProcessController {
        running: Mutex<Vec<RunningBrowser>>,
        terminated: Mutex<Vec<(u32, bool)>>,
    }

    impl MockBrowserProcessController {
        fn with_running(running: Vec<RunningBrowser>) -> Self {
            Self { running: Mutex::new(running), terminated: Mutex::new(Vec::new()) }
        }

        fn take_terminated(&self) -> Vec<(u32, bool)> {
            std::mem::take(&mut *self.terminated.lock().expect("mock lock"))
        }

        fn clear_running(&self) {
            self.running.lock().expect("mock lock").clear();
        }
    }

    impl BrowserProcessController for MockBrowserProcessController {
        fn list_running_browsers(&self) -> Result<Vec<RunningBrowser>, PlatformError> {
            Ok(self.running.lock().expect("mock lock").clone())
        }

        fn terminate_process(&self, pid: u32, force: bool) -> Result<(), PlatformError> {
            self.terminated.lock().expect("mock lock").push((pid, force));
            Ok(())
        }
    }

    fn running(pid: u32, uid: u32, browser: BrowserKind) -> RunningBrowser {
        RunningBrowser { pid, uid, browser, comm: browser.to_string() }
    }

    fn status_at(
        tracker: &HeartbeatTracker,
        now: i64,
        enforcement_active: bool,
        locked_block_active: bool,
    ) -> BrowserEnforcerStatus {
        tracker.status_snapshot(now, BrowserPolicyStatus::default(), enforcement_active, locked_block_active)
    }

    #[test]
    fn default_config_matches_spec() {
        let config = HeartbeatConfig::default();
        assert_eq!(config.timeout, Duration::from_secs(15));
        assert_eq!(config.grace, Duration::from_secs(60));
        assert_eq!(config.install_grace, Duration::from_secs(300));
        assert_eq!(config.recommended_interval_secs, 5);
        assert_eq!(config.sigkill_delay, Duration::from_secs(2));
    }

    #[test]
    fn browser_with_fresh_heartbeat_is_never_terminated() {
        let controller = MockBrowserProcessController::with_running(vec![running(101, 1000, BrowserKind::Chrome)]);
        let mut tracker = HeartbeatTracker::new(HeartbeatConfig::default());

        tracker.record_heartbeat(T0, 1000, BrowserKind::Chrome, "0.1.0".to_owned(), None);
        assert_eq!(
            tracker.evaluate_and_enforce(T0 + 15, true, &controller).expect("evaluate"),
            Vec::<(u32, BrowserKind)>::new()
        );
        assert_eq!(controller.take_terminated(), Vec::new());

        let status = status_at(&tracker, T0 + 5, true, false);
        assert_eq!(status.active_heartbeats.len(), 1);
        assert_eq!(status.active_heartbeats[0].browser, BrowserKind::Chrome);
        assert_eq!(status.active_heartbeats[0].extension_version, "0.1.0");
        assert_eq!(status.active_heartbeats[0].profile_id.as_deref(), Some("default"));
        assert_eq!(status.active_heartbeats[0].age_secs, 5);
        assert!(status.active_heartbeats[0].healthy);
        assert_eq!(status.extension_prompts, Vec::new());
    }

    #[test]
    fn never_connected_install_prompt_and_signals_after_300s_window() {
        let controller = MockBrowserProcessController::with_running(vec![
            running(201, 1000, BrowserKind::Chrome),
            running(202, 1000, BrowserKind::Chrome),
            running(301, 1000, BrowserKind::Firefox),
            running(401, 2000, BrowserKind::Chrome),
        ]);
        let mut tracker = HeartbeatTracker::new(HeartbeatConfig::default());
        let keep_healthy = |tracker: &mut HeartbeatTracker, now: i64| {
            tracker.record_heartbeat(now, 1000, BrowserKind::Firefox, "0.1.0".to_owned(), Some("firefox".to_owned()));
            tracker.record_heartbeat(now, 2000, BrowserKind::Chrome, "0.1.0".to_owned(), Some("other".to_owned()));
        };
        keep_healthy(&mut tracker, T0);

        // During the 15-second startup wait there is no prompt or deadline.
        assert_eq!(tracker.evaluate_and_enforce(T0, true, &controller).expect("t0"), Vec::new());
        assert_eq!(status_at(&tracker, T0, true, false).extension_prompts, Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 14, true, &controller).expect("t+14"), Vec::new());
        assert_eq!(status_at(&tracker, T0 + 14, true, false).extension_prompts, Vec::new());

        // First poll after the wait declares the missing extension and a 300-second install window.
        keep_healthy(&mut tracker, T0 + 15);
        assert_eq!(tracker.evaluate_and_enforce(T0 + 15, true, &controller).expect("t+15"), Vec::new());
        assert_eq!(controller.take_terminated(), Vec::new());
        let status = status_at(&tracker, T0 + 15, true, true);
        assert_eq!(status.extension_prompts.len(), 1);
        let prompt = &status.extension_prompts[0];
        assert_eq!(prompt.browser, BrowserKind::Chrome);
        assert_eq!(prompt.state, ExtensionPromptState::Missing);
        assert!(!prompt.ever_connected);
        assert_eq!(prompt.grace_total_secs, 300);
        assert_eq!(prompt.grace_remaining_secs, 300);
        assert!(prompt.locked_block_active);
        assert_eq!(prompt.heartbeat_age_secs, None);
        assert_eq!(prompt.profiles, Vec::<String>::new());

        keep_healthy(&mut tracker, T0 + 314);
        assert_eq!(tracker.evaluate_and_enforce(T0 + 314, true, &controller).expect("t+314"), Vec::new());
        assert_eq!(controller.take_terminated(), Vec::new());
        assert_eq!(status_at(&tracker, T0 + 314, true, false).extension_prompts[0].grace_remaining_secs, 1);

        // At expiry only Chrome for uid 1000 is signaled with SIGTERM.
        keep_healthy(&mut tracker, T0 + 315);
        let terminated = tracker.evaluate_and_enforce(T0 + 315, true, &controller).expect("t+315");
        assert_eq!(terminated, vec![(1000, BrowserKind::Chrome)]);
        assert_eq!(controller.take_terminated(), vec![(201, false), (202, false)]);
        let status = status_at(&tracker, T0 + 315, true, false);
        assert_eq!(status.extension_prompts.len(), 1);
        assert_eq!(status.extension_prompts[0].state, ExtensionPromptState::Expired);
        assert_eq!(status.extension_prompts[0].grace_total_secs, 300);
        assert_eq!(status.extension_prompts[0].grace_remaining_secs, 0);

        // SIGKILL follows two seconds later.
        keep_healthy(&mut tracker, T0 + 316);
        assert_eq!(tracker.evaluate_and_enforce(T0 + 316, true, &controller).expect("t+316"), Vec::new());
        assert_eq!(controller.take_terminated(), Vec::new());
        keep_healthy(&mut tracker, T0 + 317);
        let terminated = tracker.evaluate_and_enforce(T0 + 317, true, &controller).expect("t+317");
        assert_eq!(terminated, vec![(1000, BrowserKind::Chrome)]);
        assert_eq!(controller.take_terminated(), vec![(201, true), (202, true)]);
    }

    #[test]
    fn heartbeat_before_expiry_clears_prompt_and_prevents_termination() {
        let controller = MockBrowserProcessController::with_running(vec![running(501, 1000, BrowserKind::Chrome)]);
        let mut tracker = HeartbeatTracker::new(HeartbeatConfig::default());

        assert_eq!(tracker.evaluate_and_enforce(T0, true, &controller).expect("t0"), Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 15, true, &controller).expect("t+15"), Vec::new());
        let status = status_at(&tracker, T0 + 100, true, false);
        assert_eq!(status.extension_prompts[0].grace_remaining_secs, 215);

        // Heartbeat before the install deadline clears the prompt and keeps the browser healthy
        // through the original deadline.
        for offset in (101..=315).step_by(10) {
            let now = T0 + offset;
            tracker.record_heartbeat(now, 1000, BrowserKind::Chrome, "0.1.0".to_owned(), Some("Default".to_owned()));
            assert_eq!(tracker.evaluate_and_enforce(now, true, &controller).expect("healthy poll"), Vec::new());
            assert_eq!(status_at(&tracker, now, true, false).extension_prompts, Vec::new());
            assert_eq!(controller.take_terminated(), Vec::new());
        }
        let state = &tracker.persisted_states()[0];
        assert!(state.ever_connected);
        assert_eq!(state.install_deadline_at, None);
        assert_eq!(state.re_enable_deadline_at, None);
    }

    #[test]
    fn previously_connected_re_enable_window_is_60s_and_expiry_closes_browser() {
        let controller = MockBrowserProcessController::with_running(vec![running(601, 1000, BrowserKind::Chrome)]);
        let mut tracker = HeartbeatTracker::new(HeartbeatConfig::default());
        tracker.record_heartbeat(T0, 1000, BrowserKind::Chrome, "0.1.0".to_owned(), Some("Default".to_owned()));

        assert_eq!(tracker.evaluate_and_enforce(T0, true, &controller).expect("healthy t0"), Vec::new());
        // Exactly 15 seconds old is still fresh; 16 seconds is stale.
        assert_eq!(tracker.evaluate_and_enforce(T0 + 15, true, &controller).expect("fresh at timeout"), Vec::new());

        assert_eq!(tracker.evaluate_and_enforce(T0 + 16, true, &controller).expect("stale"), Vec::new());
        let status = status_at(&tracker, T0 + 16, true, false);
        assert_eq!(status.extension_prompts.len(), 1);
        let prompt = &status.extension_prompts[0];
        assert_eq!(prompt.state, ExtensionPromptState::Disabled);
        assert!(prompt.ever_connected);
        assert_eq!(prompt.grace_total_secs, 60);
        assert_eq!(prompt.grace_remaining_secs, 60);
        assert_eq!(prompt.heartbeat_age_secs, Some(16));
        assert_eq!(prompt.profiles, vec!["Default".to_owned()]);

        assert_eq!(tracker.evaluate_and_enforce(T0 + 75, true, &controller).expect("t+75"), Vec::new());
        assert_eq!(status_at(&tracker, T0 + 75, true, false).extension_prompts[0].grace_remaining_secs, 1);
        assert_eq!(controller.take_terminated(), Vec::new());

        assert_eq!(
            tracker.evaluate_and_enforce(T0 + 76, true, &controller).expect("t+76"),
            vec![(1000, BrowserKind::Chrome)]
        );
        assert_eq!(controller.take_terminated(), vec![(601, false)]);
        let status = status_at(&tracker, T0 + 76, true, false);
        assert_eq!(status.extension_prompts[0].state, ExtensionPromptState::Expired);
        assert_eq!(status.extension_prompts[0].grace_total_secs, 60);
        assert_eq!(status.extension_prompts[0].grace_remaining_secs, 0);

        assert_eq!(
            tracker.evaluate_and_enforce(T0 + 78, true, &controller).expect("t+78"),
            vec![(1000, BrowserKind::Chrome)]
        );
        assert_eq!(controller.take_terminated(), vec![(601, true)]);
    }

    #[test]
    fn returning_heartbeat_clears_re_enable_window() {
        let controller = MockBrowserProcessController::with_running(vec![running(602, 1000, BrowserKind::Chrome)]);
        let mut tracker = HeartbeatTracker::new(HeartbeatConfig::default());
        tracker.record_heartbeat(T0, 1000, BrowserKind::Chrome, "0.1.0".to_owned(), Some("Default".to_owned()));

        assert_eq!(tracker.evaluate_and_enforce(T0, true, &controller).expect("t0"), Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 16, true, &controller).expect("stale"), Vec::new());
        assert_eq!(
            status_at(&tracker, T0 + 16, true, false).extension_prompts[0].state,
            ExtensionPromptState::Disabled
        );

        tracker.record_heartbeat(T0 + 50, 1000, BrowserKind::Chrome, "0.1.0".to_owned(), Some("Default".to_owned()));
        assert_eq!(status_at(&tracker, T0 + 55, true, false).extension_prompts, Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 55, true, &controller).expect("healthy after return"), Vec::new());
        assert_eq!(controller.take_terminated(), Vec::new());

        // Once stale again during the same active block, a new 60-second re-enable window starts
        // instead of immediately enforcing the old expired deadline.
        assert_eq!(tracker.evaluate_and_enforce(T0 + 66, true, &controller).expect("stale again"), Vec::new());
        let status = status_at(&tracker, T0 + 66, true, false);
        assert_eq!(status.extension_prompts[0].state, ExtensionPromptState::Disabled);
        assert_eq!(status.extension_prompts[0].grace_remaining_secs, 60);
    }

    #[test]
    fn persisted_deadline_survives_restart_and_browser_relaunch() {
        let controller = MockBrowserProcessController::with_running(vec![running(701, 1000, BrowserKind::Chrome)]);
        let mut tracker = HeartbeatTracker::new(HeartbeatConfig::default());
        assert_eq!(tracker.evaluate_and_enforce(T0, true, &controller).expect("t0"), Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 15, true, &controller).expect("declare"), Vec::new());
        let persisted = tracker.persisted_states();
        assert_eq!(persisted[0].install_deadline_at, Some(T0 + 315));

        // Daemon restart: same stored deadline, 15-second reconnect wait before enforcement.
        let mut restarted = HeartbeatTracker::with_persisted(HeartbeatConfig::default(), persisted);
        assert_eq!(restarted.evaluate_and_enforce(T0 + 100, true, &controller).expect("restart eval"), Vec::new());
        let status = status_at(&restarted, T0 + 100, true, false);
        assert_eq!(status.extension_prompts[0].state, ExtensionPromptState::Missing);
        assert_eq!(status.extension_prompts[0].grace_remaining_secs, 215);

        // Polls, browser close and relaunch never extend the deadline.
        assert_eq!(restarted.evaluate_and_enforce(T0 + 114, true, &controller).expect("restart wait"), Vec::new());
        assert_eq!(restarted.evaluate_and_enforce(T0 + 200, true, &controller).expect("poll"), Vec::new());
        assert_eq!(status_at(&restarted, T0 + 200, true, false).extension_prompts[0].grace_remaining_secs, 115);

        controller.clear_running();
        assert_eq!(restarted.evaluate_and_enforce(T0 + 250, true, &controller).expect("closed"), Vec::new());
        assert_eq!(status_at(&restarted, T0 + 250, true, false).extension_prompts[0].grace_remaining_secs, 65);
        assert_eq!(restarted.persisted_states()[0].install_deadline_at, Some(T0 + 315));

        let relaunch = MockBrowserProcessController::with_running(vec![running(702, 1000, BrowserKind::Chrome)]);
        assert_eq!(restarted.evaluate_and_enforce(T0 + 270, true, &relaunch).expect("relaunch"), Vec::new());
        assert_eq!(restarted.evaluate_and_enforce(T0 + 310, true, &relaunch).expect("relaunch poll"), Vec::new());
        assert_eq!(relaunch.take_terminated(), Vec::new());
        assert_eq!(
            restarted.evaluate_and_enforce(T0 + 315, true, &relaunch).expect("expiry"),
            vec![(1000, BrowserKind::Chrome)]
        );
        assert_eq!(relaunch.take_terminated(), vec![(702, false)]);
        assert_eq!(restarted.persisted_states()[0].install_deadline_at, Some(T0 + 315));
    }

    #[test]
    fn expired_relaunch_gets_only_15s_wait_until_heartbeat_returns() {
        let controller = MockBrowserProcessController::with_running(vec![running(801, 1000, BrowserKind::Chrome)]);
        let mut tracker = HeartbeatTracker::new(HeartbeatConfig::default());
        assert_eq!(tracker.evaluate_and_enforce(T0, true, &controller).expect("t0"), Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 15, true, &controller).expect("declare"), Vec::new());
        assert_eq!(
            tracker.evaluate_and_enforce(T0 + 315, true, &controller).expect("sigterm"),
            vec![(1000, BrowserKind::Chrome)]
        );
        assert_eq!(controller.take_terminated(), vec![(801, false)]);
        assert_eq!(
            tracker.evaluate_and_enforce(T0 + 317, true, &controller).expect("sigkill"),
            vec![(1000, BrowserKind::Chrome)]
        );
        assert_eq!(controller.take_terminated(), vec![(801, true)]);

        // The expired prompt stays visible after the browser process closes.
        controller.clear_running();
        assert_eq!(tracker.evaluate_and_enforce(T0 + 320, true, &controller).expect("closed"), Vec::new());
        let status = status_at(&tracker, T0 + 320, true, false);
        assert_eq!(status.extension_prompts.len(), 1);
        assert_eq!(status.extension_prompts[0].state, ExtensionPromptState::Expired);
        assert_eq!(status.extension_prompts[0].grace_remaining_secs, 0);

        // Relaunch grants only the 15-second startup reconnect wait, then signals again.
        let relaunch = MockBrowserProcessController::with_running(vec![running(802, 1000, BrowserKind::Chrome)]);
        assert_eq!(tracker.evaluate_and_enforce(T0 + 330, true, &relaunch).expect("relaunch t0"), Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 344, true, &relaunch).expect("relaunch wait"), Vec::new());
        assert_eq!(relaunch.take_terminated(), Vec::new());
        assert_eq!(
            tracker.evaluate_and_enforce(T0 + 345, true, &relaunch).expect("relaunch expiry"),
            vec![(1000, BrowserKind::Chrome)]
        );
        assert_eq!(relaunch.take_terminated(), vec![(802, false)]);

        // Returning heartbeat clears the expired episode and starts a fresh healthy state.
        tracker.record_heartbeat(T0 + 350, 1000, BrowserKind::Chrome, "0.1.0".to_owned(), Some("Default".to_owned()));
        assert_eq!(status_at(&tracker, T0 + 350, true, false).extension_prompts, Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 360, true, &relaunch).expect("healthy"), Vec::new());
        assert_eq!(relaunch.take_terminated(), Vec::new());
        let state = &tracker.persisted_states()[0];
        assert!(state.ever_connected);
        assert_eq!(state.install_deadline_at, None);
        assert_eq!(state.re_enable_deadline_at, None);
        assert!(!state.re_enable_exhausted);
    }

    #[test]
    fn inactive_gap_of_300s_grants_fresh_window_but_shorter_gap_does_not() {
        // Five-minute gap resets the expired episode and grants a fresh 300-second window.
        let controller = MockBrowserProcessController::with_running(vec![running(901, 1000, BrowserKind::Chrome)]);
        let mut tracker = HeartbeatTracker::new(HeartbeatConfig::default());
        assert_eq!(tracker.evaluate_and_enforce(T0, true, &controller).expect("t0"), Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 15, true, &controller).expect("declare"), Vec::new());
        assert_eq!(
            tracker.evaluate_and_enforce(T0 + 315, true, &controller).expect("expiry"),
            vec![(1000, BrowserKind::Chrome)]
        );
        assert!(controller.take_terminated().contains(&(901, false)));

        // Inactive polls hide prompts and keep windows paused.
        assert_eq!(tracker.evaluate_and_enforce(T0 + 320, false, &controller).expect("inactive 1"), Vec::new());
        assert_eq!(status_at(&tracker, T0 + 400, false, false).extension_prompts, Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 400, false, &controller).expect("inactive 2"), Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 616, false, &controller).expect("inactive 3"), Vec::new());
        assert_eq!(tracker.persisted_states()[0].install_deadline_at, Some(T0 + 315));

        // Last active poll was T0+315; T0+616 is a 301-second gap, so a fresh window starts now.
        assert_eq!(tracker.evaluate_and_enforce(T0 + 616, true, &controller).expect("active after gap"), Vec::new());
        let _ = controller.take_terminated();
        let status = status_at(&tracker, T0 + 616, true, false);
        assert_eq!(status.extension_prompts.len(), 1);
        assert_eq!(status.extension_prompts[0].state, ExtensionPromptState::Missing);
        assert_eq!(status.extension_prompts[0].grace_remaining_secs, 300);
        assert_eq!(tracker.persisted_states()[0].install_deadline_at, Some(T0 + 616 + 300));

        // A shorter inactive gap does not reset an expired episode.
        let controller_short =
            MockBrowserProcessController::with_running(vec![running(902, 1000, BrowserKind::Chrome)]);
        let mut short = HeartbeatTracker::new(HeartbeatConfig::default());
        assert_eq!(short.evaluate_and_enforce(T0, true, &controller_short).expect("short t0"), Vec::new());
        assert_eq!(short.evaluate_and_enforce(T0 + 15, true, &controller_short).expect("short declare"), Vec::new());
        assert_eq!(
            short.evaluate_and_enforce(T0 + 315, true, &controller_short).expect("short expiry"),
            vec![(1000, BrowserKind::Chrome)]
        );
        let _ = controller_short.take_terminated();
        assert_eq!(short.evaluate_and_enforce(T0 + 320, false, &controller_short).expect("short inactive"), Vec::new());
        assert_eq!(
            short.evaluate_and_enforce(T0 + 500, true, &controller_short).expect("short active"),
            vec![(1000, BrowserKind::Chrome)]
        );
        assert_eq!(controller_short.take_terminated(), vec![(902, false)]);
        assert_eq!(status_at(&short, T0 + 500, true, false).extension_prompts[0].state, ExtensionPromptState::Expired);
    }

    #[test]
    fn browser_running_without_active_blocks_is_untouched_until_block_starts() {
        let controller = MockBrowserProcessController::with_running(vec![running(1001, 1000, BrowserKind::Chrome)]);
        let mut tracker = HeartbeatTracker::new(HeartbeatConfig::default());

        assert_eq!(tracker.evaluate_and_enforce(T0, false, &controller).expect("inactive t0"), Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 100, false, &controller).expect("inactive t+100"), Vec::new());
        assert_eq!(controller.take_terminated(), Vec::new());
        assert_eq!(tracker.persisted_states().len(), 0);
        assert_eq!(status_at(&tracker, T0 + 100, false, false).extension_prompts, Vec::new());

        // When the block starts, a browser already running is declared missing within one poll.
        assert_eq!(tracker.evaluate_and_enforce(T0 + 100, true, &controller).expect("active start"), Vec::new());
        assert_eq!(controller.take_terminated(), Vec::new());
        let status = status_at(&tracker, T0 + 100, true, false);
        assert_eq!(status.extension_prompts.len(), 1);
        assert_eq!(status.extension_prompts[0].state, ExtensionPromptState::Missing);
        assert_eq!(status.extension_prompts[0].grace_remaining_secs, 300);
        assert_eq!(tracker.persisted_states()[0].install_deadline_at, Some(T0 + 400));

        assert_eq!(tracker.evaluate_and_enforce(T0 + 399, true, &controller).expect("before deadline"), Vec::new());
        assert_eq!(
            tracker.evaluate_and_enforce(T0 + 400, true, &controller).expect("deadline"),
            vec![(1000, BrowserKind::Chrome)]
        );
        assert_eq!(controller.take_terminated(), vec![(1001, false)]);
    }

    #[test]
    fn daemon_restart_allows_15s_reconnect_wait_without_extending_deadline() {
        let first = MockBrowserProcessController::with_running(vec![running(1101, 1000, BrowserKind::Chrome)]);
        let mut tracker = HeartbeatTracker::new(HeartbeatConfig::default());
        assert_eq!(tracker.evaluate_and_enforce(T0, true, &first).expect("t0"), Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 15, true, &first).expect("declare"), Vec::new());
        let persisted = tracker.persisted_states();
        assert_eq!(persisted[0].install_deadline_at, Some(T0 + 315));

        let restarted_controller =
            MockBrowserProcessController::with_running(vec![running(1102, 1000, BrowserKind::Chrome)]);
        let mut restarted = HeartbeatTracker::with_persisted(HeartbeatConfig::default(), persisted);
        // Restart at T0+310, only 5 seconds before the stored deadline: wait 15 seconds from first
        // observation before signaling, and leave the stored deadline unchanged.
        assert_eq!(restarted.evaluate_and_enforce(T0 + 310, true, &restarted_controller).expect("restart"), Vec::new());
        assert_eq!(restarted.evaluate_and_enforce(T0 + 324, true, &restarted_controller).expect("wait"), Vec::new());
        assert_eq!(restarted_controller.take_terminated(), Vec::new());
        assert_eq!(
            restarted.evaluate_and_enforce(T0 + 325, true, &restarted_controller).expect("signal"),
            vec![(1000, BrowserKind::Chrome)]
        );
        assert_eq!(restarted_controller.take_terminated(), vec![(1102, false)]);
        assert_eq!(restarted.persisted_states()[0].install_deadline_at, Some(T0 + 315));
        assert_eq!(
            status_at(&restarted, T0 + 325, true, false).extension_prompts[0].state,
            ExtensionPromptState::Expired
        );
    }

    #[test]
    fn profiles_are_retained_and_one_fresh_profile_keeps_browser_healthy() {
        let controller = MockBrowserProcessController::with_running(vec![running(1201, 1000, BrowserKind::Chrome)]);
        let mut tracker = HeartbeatTracker::new(HeartbeatConfig::default());
        tracker.record_heartbeat(T0, 1000, BrowserKind::Chrome, "0.1.0".to_owned(), Some("Default".to_owned()));
        tracker.record_heartbeat(T0 + 10, 1000, BrowserKind::Chrome, "0.1.0".to_owned(), Some("Profile 1".to_owned()));

        // Default is stale at T0+20, but Profile 1 is fresh and keeps the browser healthy.
        assert_eq!(tracker.evaluate_and_enforce(T0 + 10, true, &controller).expect("t+10"), Vec::new());
        assert_eq!(tracker.evaluate_and_enforce(T0 + 20, true, &controller).expect("t+20"), Vec::new());
        assert_eq!(controller.take_terminated(), Vec::new());
        assert_eq!(status_at(&tracker, T0 + 20, true, false).extension_prompts, Vec::new());

        let status = status_at(&tracker, T0 + 20, true, false);
        assert_eq!(status.active_heartbeats.len(), 2);
        let default = status
            .active_heartbeats
            .iter()
            .find(|hb| hb.profile_id.as_deref() == Some("Default"))
            .expect("Default profile exposed");
        assert_eq!(default.age_secs, 20);
        assert!(!default.healthy);
        let profile_one = status
            .active_heartbeats
            .iter()
            .find(|hb| hb.profile_id.as_deref() == Some("Profile 1"))
            .expect("Profile 1 exposed");
        assert_eq!(profile_one.age_secs, 10);
        assert!(profile_one.healthy);

        // Once every profile is stale, the browser enters the 60-second re-enable window.
        assert_eq!(tracker.evaluate_and_enforce(T0 + 26, true, &controller).expect("t+26"), Vec::new());
        let status = status_at(&tracker, T0 + 26, true, false);
        assert_eq!(status.extension_prompts.len(), 1);
        let prompt = &status.extension_prompts[0];
        assert_eq!(prompt.state, ExtensionPromptState::Disabled);
        assert_eq!(prompt.profiles, vec!["Default".to_owned(), "Profile 1".to_owned()]);
        assert_eq!(prompt.heartbeat_age_secs, Some(16));
        assert_eq!(prompt.grace_remaining_secs, 60);
        assert_eq!(controller.take_terminated(), Vec::new());
    }
}
