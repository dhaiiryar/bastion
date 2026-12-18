//! Browser extension heartbeat tracking and missing-extension process enforcement.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use bastion_platform::{
    BrowserEnforcerStatus, BrowserHeartbeatInfo, BrowserKind, BrowserPolicyStatus, BrowserProcessController,
    PlatformError,
};

/// Configuration for [`HeartbeatTracker`].
#[derive(Debug, Clone)]
pub struct HeartbeatConfig {
    pub timeout: Duration,
    pub grace: Duration,
    pub recommended_interval_secs: u64,
    pub sigkill_delay: Duration,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(15),
            grace: Duration::from_secs(10),
            recommended_interval_secs: 5,
            sigkill_delay: Duration::from_secs(2),
        }
    }
}

#[derive(Debug, Clone)]
struct HeartbeatEntry {
    last_seen: Instant,
    extension_version: String,
    #[expect(dead_code, reason = "retained for diagnostics and future per-profile tracking")]
    profile_id: Option<String>,
}

/// Tracks browser extension heartbeats per `(uid, browser)` and enforces browser termination
/// when active web blocks are present without a healthy extension heartbeat.
#[derive(Debug)]
pub struct HeartbeatTracker {
    config: HeartbeatConfig,
    heartbeats: HashMap<(u32, BrowserKind), HeartbeatEntry>,
    unhealthy_since: HashMap<(u32, BrowserKind), Instant>,
    sigterm_sent: HashMap<(u32, BrowserKind), Instant>,
}

impl Default for HeartbeatTracker {
    fn default() -> Self {
        Self::new(HeartbeatConfig::default())
    }
}

impl HeartbeatTracker {
    /// Creates a new [`HeartbeatTracker`] with the given configuration.
    pub fn new(config: HeartbeatConfig) -> Self {
        Self { config, heartbeats: HashMap::new(), unhealthy_since: HashMap::new(), sigterm_sent: HashMap::new() }
    }

    /// Recommended heartbeat cadence (in seconds) advertised in `HeartbeatAck`.
    pub const fn recommended_interval_secs(&self) -> u64 {
        self.config.recommended_interval_secs
    }

    /// Records a heartbeat for `(uid, browser)` at `now`, clearing any pending grace or termination state.
    pub fn record_heartbeat(
        &mut self,
        now: Instant,
        uid: u32,
        browser: BrowserKind,
        extension_version: String,
        profile_id: Option<String>,
    ) {
        let key = (uid, browser);
        self.heartbeats.insert(key, HeartbeatEntry { last_seen: now, extension_version, profile_id });
        self.unhealthy_since.remove(&key);
        self.sigterm_sent.remove(&key);
    }

    /// Evaluates running browsers against recorded heartbeats and terminates any `(uid, browser)`
    /// that lacks a fresh heartbeat past the configured grace period while web blocks are active.
    pub fn evaluate_and_enforce(
        &mut self,
        now: Instant,
        active_web_blocks: bool,
        controller: &dyn BrowserProcessController,
    ) -> Result<Vec<(u32, BrowserKind)>, PlatformError> {
        if !active_web_blocks {
            self.unhealthy_since.clear();
            self.sigterm_sent.clear();
            return Ok(Vec::new());
        }

        let running = controller.list_running_browsers()?;
        let mut grouped: BTreeMap<(u32, BrowserKind), Vec<u32>> = BTreeMap::new();
        for proc_info in running {
            grouped.entry((proc_info.uid, proc_info.browser)).or_default().push(proc_info.pid);
        }

        self.unhealthy_since.retain(|key, _| grouped.contains_key(key));
        self.sigterm_sent.retain(|key, _| grouped.contains_key(key));

        let mut terminated = Vec::new();
        for (key, pids) in grouped {
            let fresh = self
                .heartbeats
                .get(&key)
                .is_some_and(|hb| now.saturating_duration_since(hb.last_seen) <= self.config.timeout);
            if fresh {
                self.unhealthy_since.remove(&key);
                self.sigterm_sent.remove(&key);
                continue;
            }

            let first_unhealthy = *self.unhealthy_since.entry(key).or_insert(now);
            if now.saturating_duration_since(first_unhealthy) < self.config.grace {
                continue;
            }

            match self.sigterm_sent.get(&key).copied() {
                Some(sent_at) if now.saturating_duration_since(sent_at) >= self.config.sigkill_delay => {
                    for pid in pids {
                        controller.terminate_process(pid, true)?;
                    }
                    terminated.push(key);
                }
                Some(_) => {
                    // Wait for sigkill_delay to elapse before escalating from SIGTERM to SIGKILL.
                }
                None => {
                    for pid in pids {
                        controller.terminate_process(pid, false)?;
                    }
                    self.sigterm_sent.insert(key, now);
                    terminated.push(key);
                }
            }
        }

        Ok(terminated)
    }

    /// Builds a [`BrowserEnforcerStatus`] snapshot at `now`.
    pub fn status_snapshot(
        &self,
        now: Instant,
        policy_status: BrowserPolicyStatus,
        enforcement_active: bool,
    ) -> BrowserEnforcerStatus {
        let mut active_heartbeats: Vec<BrowserHeartbeatInfo> = self
            .heartbeats
            .iter()
            .map(|((_, browser), entry)| {
                let age = now.saturating_duration_since(entry.last_seen);
                BrowserHeartbeatInfo {
                    browser: *browser,
                    extension_version: entry.extension_version.clone(),
                    age_secs: age.as_secs(),
                    healthy: age <= self.config.timeout,
                }
            })
            .collect();
        active_heartbeats.sort_by(|a, b| a.browser.cmp(&b.browser).then_with(|| a.age_secs.cmp(&b.age_secs)));

        BrowserEnforcerStatus {
            policy_active: policy_status.active,
            heartbeat_enforcement_active: enforcement_active,
            managed_browsers: policy_status.managed_browsers,
            active_heartbeats,
            detail: policy_status.detail,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use bastion_platform::RunningBrowser;

    use super::*;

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

    fn config() -> HeartbeatConfig {
        HeartbeatConfig {
            timeout: Duration::from_secs(15),
            grace: Duration::from_secs(10),
            recommended_interval_secs: 5,
            sigkill_delay: Duration::from_secs(2),
        }
    }

    fn running_chrome(pid: u32) -> RunningBrowser {
        RunningBrowser { pid, uid: 1000, browser: BrowserKind::Chrome, comm: "chrome".to_owned() }
    }

    #[test]
    fn browser_with_fresh_heartbeat_is_never_terminated() {
        let controller = MockBrowserProcessController::with_running(vec![running_chrome(101)]);
        let mut tracker = HeartbeatTracker::new(config());
        let t0 = Instant::now();

        tracker.record_heartbeat(t0, 1000, BrowserKind::Chrome, "0.1.0".to_owned(), None);
        let terminated =
            tracker.evaluate_and_enforce(t0 + Duration::from_secs(15), true, &controller).expect("evaluate");
        assert_eq!(terminated, vec![]);
        assert_eq!(controller.take_terminated(), vec![]);

        let status = tracker.status_snapshot(
            t0 + Duration::from_secs(5),
            BrowserPolicyStatus { active: true, managed_browsers: vec![BrowserKind::Chrome], detail: None },
            true,
        );
        assert!(status.policy_active);
        assert!(status.heartbeat_enforcement_active);
        assert_eq!(status.active_heartbeats.len(), 1);
        assert_eq!(status.active_heartbeats[0].age_secs, 5);
        assert!(status.active_heartbeats[0].healthy);
    }

    #[test]
    fn browser_without_heartbeat_escalates_grace_to_sigterm_then_sigkill() {
        let controller = MockBrowserProcessController::with_running(vec![running_chrome(201), running_chrome(202)]);
        let mut tracker = HeartbeatTracker::new(config());
        let t0 = Instant::now();

        // First unhealthy observation starts grace period without terminating.
        let terminated = tracker.evaluate_and_enforce(t0, true, &controller).expect("evaluate t0");
        assert_eq!(terminated, vec![]);
        assert_eq!(controller.take_terminated(), vec![]);

        // Still inside 10s grace period.
        let terminated =
            tracker.evaluate_and_enforce(t0 + Duration::from_secs(9), true, &controller).expect("evaluate t+9");
        assert_eq!(terminated, vec![]);
        assert_eq!(controller.take_terminated(), vec![]);

        // Grace period elapsed -> sends SIGTERM (force = false) to all PIDs of (uid, browser).
        let terminated =
            tracker.evaluate_and_enforce(t0 + Duration::from_secs(10), true, &controller).expect("evaluate t+10");
        assert_eq!(terminated, vec![(1000, BrowserKind::Chrome)]);
        assert_eq!(controller.take_terminated(), vec![(201, false), (202, false)]);

        // Inside sigkill_delay (2s) -> waits without sending SIGKILL yet.
        let terminated =
            tracker.evaluate_and_enforce(t0 + Duration::from_secs(11), true, &controller).expect("evaluate t+11");
        assert_eq!(terminated, vec![]);
        assert_eq!(controller.take_terminated(), vec![]);

        // After sigkill_delay -> escalates to SIGKILL (force = true).
        let terminated =
            tracker.evaluate_and_enforce(t0 + Duration::from_secs(12), true, &controller).expect("evaluate t+12");
        assert_eq!(terminated, vec![(1000, BrowserKind::Chrome)]);
        assert_eq!(controller.take_terminated(), vec![(201, true), (202, true)]);
    }

    #[test]
    fn browser_without_heartbeat_is_not_terminated_when_no_active_web_blocks() {
        let controller = MockBrowserProcessController::with_running(vec![running_chrome(301)]);
        let mut tracker = HeartbeatTracker::new(config());
        let t0 = Instant::now();

        assert_eq!(tracker.evaluate_and_enforce(t0, false, &controller).expect("eval inactive 1"), vec![]);
        assert_eq!(
            tracker.evaluate_and_enforce(t0 + Duration::from_secs(30), false, &controller).expect("eval inactive 2"),
            vec![]
        );
        assert_eq!(controller.take_terminated(), vec![]);
    }

    #[test]
    fn receiving_heartbeat_cancels_pending_grace_and_termination() {
        let controller = MockBrowserProcessController::with_running(vec![running_chrome(401)]);
        let mut tracker = HeartbeatTracker::new(config());
        let t0 = Instant::now();

        // Start grace and escalate to SIGTERM.
        assert_eq!(tracker.evaluate_and_enforce(t0, true, &controller).expect("start grace"), vec![]);
        assert_eq!(
            tracker.evaluate_and_enforce(t0 + Duration::from_secs(10), true, &controller).expect("sigterm"),
            vec![(1000, BrowserKind::Chrome)]
        );
        assert_eq!(controller.take_terminated(), vec![(401, false)]);

        // Heartbeat arrives before SIGKILL delay elapses -> clears unhealthy/sigterm state.
        tracker.record_heartbeat(
            t0 + Duration::from_secs(11),
            1000,
            BrowserKind::Chrome,
            "0.1.0".to_owned(),
            Some("Default".to_owned()),
        );
        assert_eq!(
            tracker
                .evaluate_and_enforce(t0 + Duration::from_secs(13), true, &controller)
                .expect("healthy after heartbeat"),
            vec![]
        );
        assert_eq!(controller.take_terminated(), vec![]);

        // Also verify exited browsers clear stale unhealthy state.
        controller.clear_running();
        assert_eq!(
            tracker.evaluate_and_enforce(t0 + Duration::from_secs(40), true, &controller).expect("exited browser"),
            vec![]
        );
    }
}
