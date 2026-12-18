//! Windows monotonic vs. wall-clock tamper guard.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bastion_platform::{ClockGuard, ClockGuardStatus, PlatformError};
use tracing::warn;

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_JUMP_THRESHOLD: Duration = Duration::from_secs(30);

/// Callback invoked when a backward or anomalous wall-clock jump is detected.
pub type JumpCallback = Arc<dyn Fn() + Send + Sync>;

/// Clock source abstraction for deterministic testing of wall-clock jumps.
pub trait ClockSource: Send + Sync + fmt::Debug {
    /// Returns elapsed monotonic time from a fixed reference point.
    fn monotonic_elapsed(&self) -> Duration;

    /// Returns the current wall-clock time.
    fn wall_now(&self) -> SystemTime;
}

/// Default [`ClockSource`] backed by `std::time::Instant` and `std::time::SystemTime`.
#[derive(Debug)]
pub struct SystemClockSource {
    started_at: Instant,
}

impl SystemClockSource {
    /// Creates a [`SystemClockSource`] anchored at `Instant::now()`.
    pub fn new() -> Self {
        Self { started_at: Instant::now() }
    }
}

impl Default for SystemClockSource {
    fn default() -> Self {
        Self::new()
    }
}

impl ClockSource for SystemClockSource {
    fn monotonic_elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }

    fn wall_now(&self) -> SystemTime {
        SystemTime::now()
    }
}

#[derive(Debug, Default)]
struct GuardState {
    shut_down: bool,
}

#[derive(Debug)]
struct SharedState {
    state: Mutex<GuardState>,
    cvar: Condvar,
}

/// Windows [`ClockGuard`] comparing monotonic elapsed time against `SystemTime` to detect jumps.
pub struct WindowsClockGuard {
    clock: Arc<dyn ClockSource>,
    shared: Arc<SharedState>,
    worker: Mutex<Option<JoinHandle<()>>>,
    shut_down: Arc<AtomicBool>,
    jump_count: Arc<AtomicU64>,
    clock_skew_secs: Arc<AtomicI64>,
}

impl fmt::Debug for WindowsClockGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsClockGuard")
            .field("active", &!self.shut_down.load(Ordering::Acquire))
            .field("jump_count", &self.jump_count.load(Ordering::Relaxed))
            .field("clock_skew_secs", &self.clock_skew_secs.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl WindowsClockGuard {
    /// Starts the Windows clock guard with [`SystemClockSource`] and spawns the monitor thread.
    pub fn start(on_jump: Option<JumpCallback>) -> Result<Self, PlatformError> {
        Self::start_with_clock(
            Arc::new(SystemClockSource::new()),
            DEFAULT_POLL_INTERVAL,
            DEFAULT_JUMP_THRESHOLD,
            on_jump,
        )
    }

    /// Starts the Windows clock guard with a custom [`ClockSource`], poll interval, and jump threshold.
    pub fn start_with_clock(
        clock: Arc<dyn ClockSource>,
        poll_interval: Duration,
        jump_threshold: Duration,
        on_jump: Option<JumpCallback>,
    ) -> Result<Self, PlatformError> {
        let shared = Arc::new(SharedState { state: Mutex::new(GuardState::default()), cvar: Condvar::new() });
        let shut_down = Arc::new(AtomicBool::new(false));
        let jump_count = Arc::new(AtomicU64::new(0));
        let clock_skew_secs = Arc::new(AtomicI64::new(0));

        let thread_clock = Arc::clone(&clock);
        let thread_shared = Arc::clone(&shared);
        let thread_shutdown = Arc::clone(&shut_down);
        let thread_jumps = Arc::clone(&jump_count);
        let thread_skew = Arc::clone(&clock_skew_secs);

        let handle = thread::Builder::new()
            .name("bastion-win-clock-guard".to_owned())
            .spawn(move || {
                run_clock_loop(
                    &*thread_clock,
                    &thread_shared,
                    &thread_shutdown,
                    &thread_jumps,
                    &thread_skew,
                    poll_interval,
                    jump_threshold,
                    on_jump.as_ref(),
                );
            })
            .map_err(PlatformError::Io)?;

        Ok(Self { clock, shared, worker: Mutex::new(Some(handle)), shut_down, jump_count, clock_skew_secs })
    }

    fn shutdown_inner(&self) {
        self.shut_down.store(true, Ordering::Release);
        {
            let mut guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.shut_down = true;
            self.shared.cvar.notify_all();
        }
        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }
    }
}

impl ClockGuard for WindowsClockGuard {
    fn boottime(&self) -> Result<Duration, PlatformError> {
        Ok(self.clock.monotonic_elapsed())
    }

    fn wall_now_secs(&self) -> i64 {
        system_time_secs(self.clock.wall_now())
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
        let skew = self.clock_skew_secs.load(Ordering::Relaxed);
        let active = !self.shut_down.load(Ordering::Acquire);
        ClockGuardStatus {
            active,
            clock_jump_count: jumps,
            clock_skew_secs: skew,
            tamper_detected: jumps > 0,
            detail: Some("Instant monotonic vs SystemTime wall clock".to_owned()),
        }
    }
}

impl Drop for WindowsClockGuard {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn system_time_secs(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(err) => -i64::try_from(err.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

fn signed_wall_delta_ms(prev: SystemTime, curr: SystemTime) -> i128 {
    match curr.duration_since(prev) {
        Ok(d) => i128::try_from(d.as_millis()).unwrap_or(i128::MAX),
        Err(err) => -i128::try_from(err.duration().as_millis()).unwrap_or(i128::MAX),
    }
}

#[expect(clippy::too_many_arguments, reason = "Background clock monitor loop coordinates shared atomic state")]
fn run_clock_loop(
    clock: &dyn ClockSource,
    shared: &SharedState,
    shut_down: &AtomicBool,
    jump_count: &AtomicU64,
    clock_skew_secs: &AtomicI64,
    poll_interval: Duration,
    jump_threshold: Duration,
    on_jump: Option<&JumpCallback>,
) {
    let threshold_ms = i128::try_from(jump_threshold.as_millis()).unwrap_or(i128::MAX);
    let mut prev_mono = clock.monotonic_elapsed();
    let mut prev_wall = clock.wall_now();

    let mut guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
    while !guard.shut_down && !shut_down.load(Ordering::Acquire) {
        let (next_guard, wait_res) =
            shared.cvar.wait_timeout(guard, poll_interval).unwrap_or_else(PoisonError::into_inner);
        guard = next_guard;
        if guard.shut_down || shut_down.load(Ordering::Acquire) {
            break;
        }
        if !wait_res.timed_out() {
            continue;
        }
        drop(guard);

        let curr_mono = clock.monotonic_elapsed();
        let curr_wall = clock.wall_now();

        let mono_delta_ms = i128::try_from(curr_mono.saturating_sub(prev_mono).as_millis()).unwrap_or(i128::MAX);
        let wall_delta_ms = signed_wall_delta_ms(prev_wall, curr_wall);
        let skew_ms = wall_delta_ms.saturating_sub(mono_delta_ms);

        if skew_ms.abs() >= threshold_ms {
            let skew_secs = i64::try_from(skew_ms / 1000).unwrap_or(if skew_ms < 0 { i64::MIN } else { i64::MAX });
            clock_skew_secs.store(skew_secs, Ordering::Relaxed);
            let count = jump_count.fetch_add(1, Ordering::Relaxed) + 1;
            warn!(clock_jump_count = count, clock_skew_secs = skew_secs, "Windows wall-clock discontinuity detected");
            if let Some(cb) = on_jump {
                cb();
            }
        }

        prev_mono = curr_mono;
        prev_wall = curr_wall;
        guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    #[derive(Debug)]
    struct MockClockState {
        mono: Duration,
        wall: SystemTime,
    }

    #[derive(Debug)]
    struct MockClockSource {
        state: Mutex<MockClockState>,
    }

    impl MockClockSource {
        fn new(mono: Duration, wall: SystemTime) -> Self {
            Self { state: Mutex::new(MockClockState { mono, wall }) }
        }

        fn advance_mono(&self, delta: Duration) {
            self.state.lock().expect("lock").mono += delta;
        }

        fn shift_wall_back(&self, delta: Duration) {
            let mut guard = self.state.lock().expect("lock");
            guard.wall -= delta;
        }

        fn shift_wall_forward(&self, delta: Duration) {
            let mut guard = self.state.lock().expect("lock");
            guard.wall += delta;
        }
    }

    impl ClockSource for MockClockSource {
        fn monotonic_elapsed(&self) -> Duration {
            self.state.lock().expect("lock").mono
        }

        fn wall_now(&self) -> SystemTime {
            self.state.lock().expect("lock").wall
        }
    }

    #[test]
    fn system_clock_guard_tracks_monotonic_time_and_shuts_down_promptly() {
        let guard = WindowsClockGuard::start(None).expect("start clock guard");
        let status = guard.status();
        assert!(status.active);
        assert_eq!(status.clock_jump_count, 0);
        assert!(!status.tamper_detected);

        let t1 = guard.boottime().expect("t1");
        thread::sleep(Duration::from_millis(10));
        let t2 = guard.boottime().expect("t2");
        assert!(t2 >= t1);
        assert!(guard.wall_now_secs() > 0);

        let started = Instant::now();
        guard.shutdown().expect("shutdown");
        assert!(started.elapsed() < Duration::from_secs(2));
        guard.shutdown().expect("idempotent second shutdown");
        assert!(!guard.status().active);
    }

    #[test]
    fn detects_backward_and_anomalous_forward_wall_clock_jumps() {
        let base_wall = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let clock = Arc::new(MockClockSource::new(Duration::from_secs(100), base_wall));
        let (tx, rx) = mpsc::channel();
        let cb: JumpCallback = Arc::new(move || {
            let _ = tx.send(());
        });

        let guard = WindowsClockGuard::start_with_clock(
            Arc::clone(&clock) as Arc<dyn ClockSource>,
            Duration::from_millis(15),
            Duration::from_secs(10),
            Some(cb),
        )
        .expect("start mock clock guard");

        // Normal small tick should NOT trigger a jump.
        clock.advance_mono(Duration::from_millis(20));
        clock.shift_wall_forward(Duration::from_millis(20));
        assert!(rx.recv_timeout(Duration::from_millis(60)).is_err());
        assert_eq!(guard.jump_count(), 0);

        // Backward wall-clock jump of 120 seconds triggers callback and skew tracking.
        clock.shift_wall_back(Duration::from_secs(120));
        rx.recv_timeout(Duration::from_secs(2)).expect("backward jump must trigger callback");
        assert_eq!(guard.jump_count(), 1);
        let status = guard.status();
        assert!(status.tamper_detected);
        assert_eq!(status.clock_jump_count, 1);
        assert!(status.clock_skew_secs <= -120);

        // Anomalous forward wall-clock jump of 300 seconds also triggers callback.
        clock.shift_wall_forward(Duration::from_secs(300));
        rx.recv_timeout(Duration::from_secs(2)).expect("forward jump must trigger callback");
        assert_eq!(guard.jump_count(), 2);
        assert!(guard.status().clock_skew_secs >= 300);

        guard.shutdown().expect("shutdown");
    }
}
