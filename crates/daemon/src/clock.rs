//! Monotonic clock anchor and tamper-resistant time evaluation for `bastiond`.

use std::sync::{Arc, Mutex, PoisonError};

use bastion_platform::{ClockGuard, ClockGuardStatus, PlatformError};
use jiff::Timestamp;

use crate::store::PersistedClockAnchor;

/// Maximum tolerated divergence between wall clock and `CLOCK_BOOTTIME` anchor before tamper mode engages.
pub const DEFAULT_DRIFT_TOLERANCE_SECS: i64 = 120;

#[derive(Debug, Clone)]
struct ClockAnchorState {
    wall_anchor_secs: i64,
    boottime_anchor_secs: i64,
    high_water_wall_secs: i64,
    last_skew_secs: i64,
    tamper_detected: bool,
}

/// Evaluates tamper-resistant wall and local timestamps from a monotonic [`ClockGuard`] anchor.
#[derive(Debug)]
pub struct ClockTracker {
    guard: Arc<dyn ClockGuard>,
    boot_id: String,
    anchor: Mutex<ClockAnchorState>,
    drift_tolerance_secs: i64,
}

impl ClockTracker {
    /// Creates a [`ClockTracker`] using [`DEFAULT_DRIFT_TOLERANCE_SECS`].
    pub fn new(guard: Arc<dyn ClockGuard>, boot_id: String, persisted: Option<PersistedClockAnchor>) -> Self {
        Self::with_tolerance(guard, boot_id, persisted, DEFAULT_DRIFT_TOLERANCE_SECS)
    }

    /// Creates a [`ClockTracker`] with a custom drift tolerance in seconds (useful in tests).
    pub fn with_tolerance(
        guard: Arc<dyn ClockGuard>,
        boot_id: String,
        persisted: Option<PersistedClockAnchor>,
        drift_tolerance_secs: i64,
    ) -> Self {
        let wall_now = guard.wall_now_secs();
        let boottime_secs = read_boottime_secs(guard.as_ref());
        let tolerance = drift_tolerance_secs.max(0);

        let initial = match persisted {
            Some(prev) if prev.boot_id == boot_id => ClockAnchorState {
                wall_anchor_secs: prev.wall_anchor_secs,
                boottime_anchor_secs: prev.boottime_anchor_secs,
                high_water_wall_secs: prev.high_water_wall_secs,
                last_skew_secs: 0,
                tamper_detected: false,
            },
            Some(prev) if wall_now < prev.high_water_wall_secs.saturating_sub(tolerance) => ClockAnchorState {
                wall_anchor_secs: prev.high_water_wall_secs,
                boottime_anchor_secs: boottime_secs,
                high_water_wall_secs: prev.high_water_wall_secs,
                last_skew_secs: wall_now.saturating_sub(prev.high_water_wall_secs),
                tamper_detected: true,
            },
            Some(_) | None => ClockAnchorState {
                wall_anchor_secs: wall_now,
                boottime_anchor_secs: boottime_secs,
                high_water_wall_secs: wall_now,
                last_skew_secs: 0,
                tamper_detected: false,
            },
        };

        Self { guard, boot_id, anchor: Mutex::new(initial), drift_tolerance_secs: tolerance }
    }

    /// Returns the tamper-resistant current UTC timestamp.
    pub fn effective_now(&self) -> Timestamp {
        let wall_now = self.guard.wall_now_secs();
        let boottime_secs = read_boottime_secs(self.guard.as_ref());
        let jump_count = self.guard.jump_count();

        let effective_secs = {
            let mut state = self.anchor.lock().unwrap_or_else(PoisonError::into_inner);
            let monotonic_now_secs =
                state.wall_anchor_secs.saturating_add(boottime_secs.saturating_sub(state.boottime_anchor_secs));
            let skew = wall_now.saturating_sub(monotonic_now_secs);
            state.last_skew_secs = skew;

            if skew.abs() > self.drift_tolerance_secs || jump_count > 0 {
                state.tamper_detected = true;
            }

            let effective =
                if state.tamper_detected { monotonic_now_secs.max(state.high_water_wall_secs) } else { wall_now };
            state.high_water_wall_secs = state.high_water_wall_secs.max(effective);
            effective
        };

        Timestamp::from_second(effective_secs).unwrap_or_else(|_| Timestamp::now())
    }

    /// Returns the tamper-resistant current local civil datetime.
    pub fn effective_local(&self) -> jiff::civil::DateTime {
        self.effective_now().to_zoned_datetime(jiff::tz::TimeZone::system()).datetime()
    }

    /// Returns the combined [`ClockGuardStatus`] reflecting guard health, skew, and tamper state.
    pub fn status(&self) -> ClockGuardStatus {
        let _ = self.effective_now();
        let guard_status = self.guard.status();
        let state = self.anchor.lock().unwrap_or_else(PoisonError::into_inner);
        ClockGuardStatus {
            active: guard_status.active,
            clock_jump_count: guard_status.clock_jump_count.max(self.guard.jump_count()),
            clock_skew_secs: state.last_skew_secs,
            tamper_detected: state.tamper_detected || guard_status.tamper_detected,
            detail: guard_status.detail,
        }
    }

    /// Returns the anchor and high-water mark suitable for SQLite persistence.
    pub fn persisted_anchor(&self) -> PersistedClockAnchor {
        let state = self.anchor.lock().unwrap_or_else(PoisonError::into_inner);
        PersistedClockAnchor {
            boot_id: self.boot_id.clone(),
            wall_anchor_secs: state.wall_anchor_secs,
            boottime_anchor_secs: state.boottime_anchor_secs,
            high_water_wall_secs: state.high_water_wall_secs,
        }
    }

    /// Shuts down the underlying [`ClockGuard`].
    pub fn shutdown(&self) -> Result<(), PlatformError> {
        self.guard.shutdown()
    }
}

fn read_boottime_secs(guard: &dyn ClockGuard) -> i64 {
    i64::try_from(guard.boottime().map_or(0, |d| d.as_secs())).unwrap_or(i64::MAX)
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
    use std::time::Duration;

    use bastion_platform::{ClockGuard, ClockGuardStatus, PlatformError};

    #[derive(Debug)]
    pub(crate) struct MockClockGuard {
        pub(crate) wall_secs: AtomicI64,
        pub(crate) boottime_secs: AtomicI64,
        pub(crate) jump_count: AtomicU64,
    }

    impl MockClockGuard {
        pub(crate) fn new(wall_secs: i64, boottime_secs: i64) -> Self {
            Self {
                wall_secs: AtomicI64::new(wall_secs),
                boottime_secs: AtomicI64::new(boottime_secs),
                jump_count: AtomicU64::new(0),
            }
        }
    }

    impl ClockGuard for MockClockGuard {
        fn boottime(&self) -> Result<Duration, PlatformError> {
            let secs = u64::try_from(self.boottime_secs.load(Ordering::Acquire).max(0)).unwrap_or(0);
            Ok(Duration::from_secs(secs))
        }

        fn wall_now_secs(&self) -> i64 {
            self.wall_secs.load(Ordering::Acquire)
        }

        fn jump_count(&self) -> u64 {
            self.jump_count.load(Ordering::Acquire)
        }

        fn shutdown(&self) -> Result<(), PlatformError> {
            Ok(())
        }

        fn status(&self) -> ClockGuardStatus {
            let jumps = self.jump_count();
            ClockGuardStatus {
                active: true,
                clock_jump_count: jumps,
                clock_skew_secs: 0,
                tamper_detected: jumps > 0,
                detail: Some("mock clock guard".to_owned()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::test_support::MockClockGuard;
    use super::*;

    const BASE_WALL: i64 = 1_800_000_000;

    #[test]
    fn normal_progression_tracks_wall_clock() {
        let guard = Arc::new(MockClockGuard::new(BASE_WALL, 100));
        let tracker = ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-1".to_owned(), None);

        assert_eq!(tracker.effective_now().as_second(), BASE_WALL);

        guard.wall_secs.store(BASE_WALL + 45, Ordering::Release);
        guard.boottime_secs.store(145, Ordering::Release);

        assert_eq!(tracker.effective_now().as_second(), BASE_WALL + 45);
        let status = tracker.status();
        assert!(status.active);
        assert!(!status.tamper_detected);
        assert_eq!(status.clock_skew_secs, 0);
        assert_eq!(status.clock_jump_count, 0);
    }

    #[test]
    fn forward_wall_clock_jump_engages_monotonic_tracking() {
        let guard = Arc::new(MockClockGuard::new(BASE_WALL, 100));
        let tracker = ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-1".to_owned(), None);
        assert_eq!(tracker.effective_now().as_second(), BASE_WALL);

        // Wall clock jumps +3h forward while boottime stays at 100.
        guard.wall_secs.store(BASE_WALL + 10_800, Ordering::Release);

        assert_eq!(tracker.effective_now().as_second(), BASE_WALL);
        let status = tracker.status();
        assert!(status.tamper_detected);
        assert_eq!(status.clock_skew_secs, 10_800);

        // Advancing boottime by 30s advances effective_now by 30s.
        guard.boottime_secs.store(130, Ordering::Release);
        assert_eq!(tracker.effective_now().as_second(), BASE_WALL + 30);
    }

    #[test]
    fn backward_wall_clock_jump_engages_monotonic_tracking() {
        let guard = Arc::new(MockClockGuard::new(BASE_WALL, 100));
        let tracker = ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-1".to_owned(), None);
        assert_eq!(tracker.effective_now().as_second(), BASE_WALL);

        // Wall clock jumps -3h backward while boottime stays at 100.
        guard.wall_secs.store(BASE_WALL - 10_800, Ordering::Release);

        assert_eq!(tracker.effective_now().as_second(), BASE_WALL);
        let status = tracker.status();
        assert!(status.tamper_detected);
        assert_eq!(status.clock_skew_secs, -10_800);
    }

    #[test]
    fn same_boot_reload_defeats_wall_clock_jump_across_restart() {
        let guard1 = Arc::new(MockClockGuard::new(BASE_WALL, 100));
        let tracker1 = ClockTracker::new(Arc::clone(&guard1) as Arc<dyn ClockGuard>, "boot-1".to_owned(), None);
        guard1.wall_secs.store(BASE_WALL + 60, Ordering::Release);
        guard1.boottime_secs.store(160, Ordering::Release);
        assert_eq!(tracker1.effective_now().as_second(), BASE_WALL + 60);
        let persisted = tracker1.persisted_anchor();

        // Daemon restarts in the same boot after wall clock was jumped +3h.
        let guard2 = Arc::new(MockClockGuard::new(BASE_WALL + 10_865, 165));
        let tracker2 =
            ClockTracker::new(Arc::clone(&guard2) as Arc<dyn ClockGuard>, "boot-1".to_owned(), Some(persisted));

        assert_eq!(tracker2.effective_now().as_second(), BASE_WALL + 65);
        let status = tracker2.status();
        assert!(status.tamper_detected);
        assert_eq!(status.clock_skew_secs, 10_800);
    }

    #[test]
    fn reboot_with_backward_rtc_clamps_to_high_water_wall_secs() {
        let persisted = PersistedClockAnchor {
            boot_id: "boot-1".to_owned(),
            wall_anchor_secs: BASE_WALL,
            boottime_anchor_secs: 100,
            high_water_wall_secs: BASE_WALL + 5_000,
        };

        let guard = Arc::new(MockClockGuard::new(BASE_WALL - 10_000, 10));
        let tracker =
            ClockTracker::new(Arc::clone(&guard) as Arc<dyn ClockGuard>, "boot-2".to_owned(), Some(persisted));

        assert_eq!(tracker.effective_now().as_second(), BASE_WALL + 5_000);
        let status = tracker.status();
        assert!(status.tamper_detected);

        guard.boottime_secs.store(70, Ordering::Release);
        assert_eq!(tracker.effective_now().as_second(), BASE_WALL + 5_060);
    }
}
