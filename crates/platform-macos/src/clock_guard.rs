//! macOS clock guard comparing `Instant` monotonic elapsed time against `SystemTime` wall clock.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bastion_platform::{ClockGuard, ClockGuardStatus, PlatformError};
use tracing::warn;

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_JUMP_THRESHOLD: Duration = Duration::from_secs(5);

/// Callback invoked when a backward or anomalous wall-clock jump is detected.
pub type JumpCallback = Arc<dyn Fn() + Send + Sync>;

trait ClockSource: Send + Sync {
    fn mono_now(&self) -> Instant;
    fn wall_now(&self) -> SystemTime;
}

#[derive(Debug, Default)]
struct SystemClockSource;

impl ClockSource for SystemClockSource {
    fn mono_now(&self) -> Instant {
        Instant::now()
    }

    fn wall_now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// Computes signed wall-clock skew in seconds when `|wall_delta - mono_elapsed| > threshold`.
///
/// Returns `Some(skew_secs)` (negative for backward jumps, positive for forward jumps)
/// when an anomalous jump is detected, or `None` when wall clock tracks monotonic time within `threshold`.
pub fn detect_clock_jump(
    mono_elapsed: Duration,
    prev_wall: SystemTime,
    now_wall: SystemTime,
    threshold: Duration,
) -> Option<i64> {
    let wall_ms: i128 = match now_wall.duration_since(prev_wall) {
        Ok(forward) => i128::try_from(forward.as_millis()).unwrap_or(i128::MAX),
        Err(err) => -i128::try_from(err.duration().as_millis()).unwrap_or(i128::MAX),
    };
    let mono_ms = i128::try_from(mono_elapsed.as_millis()).unwrap_or(i128::MAX);
    let skew_ms = wall_ms - mono_ms;
    let threshold_ms = i128::try_from(threshold.as_millis()).unwrap_or(i128::MAX);

    if skew_ms.abs() > threshold_ms {
        let secs = skew_ms / 1000;
        if secs == 0 {
            Some(if skew_ms < 0 { -1 } else { 1 })
        } else {
            Some(i64::try_from(secs).unwrap_or(if skew_ms < 0 { i64::MIN } else { i64::MAX }))
        }
    } else {
        None
    }
}

#[derive(Debug)]
struct ShutdownSignal {
    shut_down: Mutex<bool>,
    cvar: Condvar,
}

impl ShutdownSignal {
    fn new() -> Self {
        Self { shut_down: Mutex::new(false), cvar: Condvar::new() }
    }

    fn wait_timeout(&self, dur: Duration) -> bool {
        let guard = self.shut_down.lock().unwrap_or_else(PoisonError::into_inner);
        if *guard {
            return true;
        }
        let (guard, _) = self.cvar.wait_timeout(guard, dur).unwrap_or_else(PoisonError::into_inner);
        *guard
    }

    fn trigger(&self) {
        let mut guard = self.shut_down.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = true;
        self.cvar.notify_all();
    }

    fn is_shut_down(&self) -> bool {
        *self.shut_down.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// macOS [`ClockGuard`] monitoring `Instant` vs `SystemTime` for wall-clock tampering.
pub struct MacosClockGuard {
    clock: Arc<dyn ClockSource>,
    started_mono: Instant,
    signal: Arc<ShutdownSignal>,
    worker: Mutex<Option<JoinHandle<()>>>,
    shut_down: Arc<AtomicBool>,
    jump_count: Arc<AtomicU64>,
    last_skew_secs: Arc<AtomicI64>,
}

impl fmt::Debug for MacosClockGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacosClockGuard")
            .field("active", &!self.shut_down.load(Ordering::Acquire))
            .field("jump_count", &self.jump_count.load(Ordering::Relaxed))
            .field("last_skew_secs", &self.last_skew_secs.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl MacosClockGuard {
    /// Starts the macOS clock guard with default polling (`1s`) and jump threshold (`5s`).
    pub fn start(on_jump: Option<JumpCallback>) -> Result<Self, PlatformError> {
        Self::start_with_config(on_jump, DEFAULT_POLL_INTERVAL, DEFAULT_JUMP_THRESHOLD)
    }

    /// Starts the macOS clock guard with explicit `poll_interval` and `jump_threshold`.
    pub fn start_with_config(
        on_jump: Option<JumpCallback>,
        poll_interval: Duration,
        jump_threshold: Duration,
    ) -> Result<Self, PlatformError> {
        Self::start_with_source(Arc::new(SystemClockSource), on_jump, poll_interval, jump_threshold)
    }

    fn start_with_source(
        clock: Arc<dyn ClockSource>,
        on_jump: Option<JumpCallback>,
        poll_interval: Duration,
        jump_threshold: Duration,
    ) -> Result<Self, PlatformError> {
        let started_mono = clock.mono_now();
        let initial_wall = clock.wall_now();

        let signal = Arc::new(ShutdownSignal::new());
        let shut_down = Arc::new(AtomicBool::new(false));
        let jump_count = Arc::new(AtomicU64::new(0));
        let last_skew_secs = Arc::new(AtomicI64::new(0));

        let thread_clock = Arc::clone(&clock);
        let thread_signal = Arc::clone(&signal);
        let thread_jumps = Arc::clone(&jump_count);
        let thread_skew = Arc::clone(&last_skew_secs);

        let handle = thread::Builder::new()
            .name("bastion-macos-clock-guard".to_owned())
            .spawn(move || {
                run_clock_loop(
                    &*thread_clock,
                    started_mono,
                    initial_wall,
                    poll_interval,
                    jump_threshold,
                    &thread_signal,
                    &thread_jumps,
                    &thread_skew,
                    on_jump.as_ref(),
                );
            })
            .map_err(PlatformError::Io)?;

        Ok(Self {
            clock,
            started_mono,
            signal,
            worker: Mutex::new(Some(handle)),
            shut_down,
            jump_count,
            last_skew_secs,
        })
    }

    fn shutdown_inner(&self) {
        self.shut_down.store(true, Ordering::Release);
        self.signal.trigger();
        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }
    }
}

impl ClockGuard for MacosClockGuard {
    fn boottime(&self) -> Result<Duration, PlatformError> {
        Ok(self.clock.mono_now().saturating_duration_since(self.started_mono))
    }

    fn wall_now_secs(&self) -> i64 {
        self.clock.wall_now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }

    fn jump_count(&self) -> u64 {
        self.jump_count.load(Ordering::Relaxed)
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        self.shutdown_inner();
        Ok(())
    }

    fn status(&self) -> ClockGuardStatus {
        let jumps = self.jump_count.load(Ordering::Relaxed);
        let active = !self.shut_down.load(Ordering::Acquire);
        ClockGuardStatus {
            active,
            clock_jump_count: jumps,
            clock_skew_secs: self.last_skew_secs.load(Ordering::Relaxed),
            tamper_detected: jumps > 0,
            detail: Some("Instant monotonic vs SystemTime monitor".to_owned()),
        }
    }
}

impl Drop for MacosClockGuard {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

#[expect(clippy::too_many_arguments, reason = "Internal worker thread loop arguments")]
fn run_clock_loop(
    clock: &dyn ClockSource,
    mut prev_mono: Instant,
    mut prev_wall: SystemTime,
    poll_interval: Duration,
    jump_threshold: Duration,
    signal: &ShutdownSignal,
    jump_count: &AtomicU64,
    last_skew_secs: &AtomicI64,
    on_jump: Option<&JumpCallback>,
) {
    while !signal.is_shut_down() {
        if signal.wait_timeout(poll_interval) {
            break;
        }

        let now_mono = clock.mono_now();
        let now_wall = clock.wall_now();
        let mono_elapsed = now_mono.saturating_duration_since(prev_mono);

        if let Some(skew_secs) = detect_clock_jump(mono_elapsed, prev_wall, now_wall, jump_threshold) {
            let count = jump_count.fetch_add(1, Ordering::Relaxed) + 1;
            last_skew_secs.store(skew_secs, Ordering::Relaxed);
            warn!(clock_jump_count = count, clock_skew_secs = skew_secs, "macOS wall-clock jump detected");
            if let Some(cb) = on_jump {
                cb();
            }
        }

        prev_mono = now_mono;
        prev_wall = now_wall;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    #[derive(Debug)]
    struct MockClockState {
        base_mono: Instant,
        mono_offset: Duration,
        wall: SystemTime,
    }

    #[derive(Debug, Clone)]
    struct MockClockSource {
        state: Arc<Mutex<MockClockState>>,
    }

    impl MockClockSource {
        fn new(wall: SystemTime) -> Self {
            Self {
                state: Arc::new(Mutex::new(MockClockState {
                    base_mono: Instant::now(),
                    mono_offset: Duration::ZERO,
                    wall,
                })),
            }
        }

        fn advance_normal(&self, delta: Duration) {
            let mut guard = self.state.lock().expect("lock");
            guard.mono_offset += delta;
            guard.wall += delta;
        }

        fn jump_wall_backward(&self, delta: Duration) {
            let mut guard = self.state.lock().expect("lock");
            guard.wall -= delta;
        }

        fn jump_wall_forward(&self, delta: Duration) {
            let mut guard = self.state.lock().expect("lock");
            guard.wall += delta;
        }
    }

    impl ClockSource for MockClockSource {
        fn mono_now(&self) -> Instant {
            let guard = self.state.lock().expect("lock");
            guard.base_mono + guard.mono_offset
        }

        fn wall_now(&self) -> SystemTime {
            self.state.lock().expect("lock").wall
        }
    }

    #[test]
    fn detect_clock_jump_identifies_backward_forward_and_normal_ticks() {
        let base = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let threshold = Duration::from_secs(5);

        // Normal 1s progression -> None.
        assert_eq!(detect_clock_jump(Duration::from_secs(1), base, base + Duration::from_secs(1), threshold), None);
        // Minor 2s NTP slew within 5s threshold -> None.
        assert_eq!(detect_clock_jump(Duration::from_secs(1), base, base + Duration::from_secs(3), threshold), None);
        // Backward 30s jump -> Some(-31) (wall -30s, mono +1s).
        assert_eq!(
            detect_clock_jump(Duration::from_secs(1), base, base - Duration::from_secs(30), threshold),
            Some(-31)
        );
        // Forward 120s jump -> Some(119).
        assert_eq!(
            detect_clock_jump(Duration::from_secs(1), base, base + Duration::from_secs(120), threshold),
            Some(119)
        );
    }

    #[test]
    fn clock_guard_starts_reads_boottime_and_shuts_down_promptly() {
        let guard = MacosClockGuard::start_with_config(None, Duration::from_millis(20), Duration::from_secs(5))
            .expect("start clock guard");

        let status = guard.status();
        assert!(status.active);
        assert_eq!(status.clock_jump_count, 0);
        assert!(!status.tamper_detected);

        let t1 = guard.boottime().expect("boottime 1");
        thread::sleep(Duration::from_millis(10));
        let t2 = guard.boottime().expect("boottime 2");
        assert!(t2 >= t1);
        assert!(guard.wall_now_secs() > 0);

        let start = Instant::now();
        guard.shutdown().expect("shutdown");
        assert!(start.elapsed() < Duration::from_secs(2));
        guard.shutdown().expect("idempotent shutdown");
        assert!(!guard.status().active);
    }

    #[test]
    fn clock_guard_detects_backward_and_forward_jumps_and_invokes_callback() {
        let clock = MockClockSource::new(UNIX_EPOCH + Duration::from_secs(1_800_000_000));
        let (tx, rx) = mpsc::channel();
        let cb: JumpCallback = Arc::new(move || {
            let _ = tx.send(());
        });

        let guard = MacosClockGuard::start_with_source(
            Arc::new(clock.clone()),
            Some(cb),
            Duration::from_millis(15),
            Duration::from_secs(5),
        )
        .expect("start");

        // Normal advance does not fire.
        clock.advance_normal(Duration::from_secs(1));
        assert!(rx.recv_timeout(Duration::from_millis(60)).is_err());
        assert_eq!(guard.jump_count(), 0);

        // Backward wall jump triggers callback and updates status.
        clock.jump_wall_backward(Duration::from_secs(45));
        rx.recv_timeout(Duration::from_secs(2)).expect("backward jump callback");
        assert_eq!(guard.jump_count(), 1);
        let status = guard.status();
        assert!(status.tamper_detected);
        assert_eq!(status.clock_jump_count, 1);
        assert!(status.clock_skew_secs <= -45);

        // Forward wall jump triggers callback.
        clock.jump_wall_forward(Duration::from_secs(300));
        rx.recv_timeout(Duration::from_secs(2)).expect("forward jump callback");
        assert_eq!(guard.jump_count(), 2);
        assert!(guard.status().clock_skew_secs >= 300);

        guard.shutdown().expect("shutdown");
    }
}
