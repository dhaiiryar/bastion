//! Linux clock guard using `CLOCK_BOOTTIME` and `timerfd` `TFD_TIMER_CANCEL_ON_SET`.

use std::fmt;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bastion_platform::{ClockGuard, ClockGuardStatus, PlatformError};
use tracing::{debug, warn};

use crate::sys_poll;

const TEN_YEARS_SECS: i64 = 10 * 365 * 86_400;

/// Callback invoked when a wall-clock discontinuity (`ECANCELED`) is detected.
pub type JumpCallback = Arc<dyn Fn() + Send + Sync>;

/// Linux [`ClockGuard`] tracking `CLOCK_BOOTTIME` and watching `CLOCK_REALTIME` jumps via `timerfd`.
pub struct LinuxClockGuard {
    wakeup_write: OwnedFd,
    worker: Mutex<Option<JoinHandle<()>>>,
    shut_down: Arc<AtomicBool>,
    jump_count: Arc<AtomicU64>,
}

impl fmt::Debug for LinuxClockGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxClockGuard")
            .field("active", &!self.shut_down.load(Ordering::Acquire))
            .field("jump_count", &self.jump_count.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl LinuxClockGuard {
    /// Creates the `timerfd`, arms it with `TFD_TIMER_CANCEL_ON_SET`, and spawns the monitor thread.
    pub fn start(on_jump: Option<JumpCallback>) -> Result<Self, PlatformError> {
        let timer_fd = sys::create_realtime_timerfd().map_err(map_timerfd_err)?;
        sys::arm_cancel_on_set(timer_fd.as_fd(), current_wall_secs())?;
        let (wakeup_read, wakeup_write) = sys_poll::create_wakeup_pipe()?;

        let shut_down = Arc::new(AtomicBool::new(false));
        let jump_count = Arc::new(AtomicU64::new(0));

        let thread_shutdown = Arc::clone(&shut_down);
        let thread_jumps = Arc::clone(&jump_count);

        let handle = thread::Builder::new()
            .name("bastion-clock-guard".to_owned())
            .spawn(move || {
                run_clock_loop(&timer_fd, wakeup_read.as_fd(), &thread_shutdown, &thread_jumps, on_jump.as_ref());
            })
            .map_err(PlatformError::Io)?;

        Ok(Self { wakeup_write, worker: Mutex::new(Some(handle)), shut_down, jump_count })
    }

    fn shutdown_inner(&self) {
        self.shut_down.store(true, Ordering::Release);
        sys_poll::write_wakeup(self.wakeup_write.as_fd());
        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }
    }
}

impl ClockGuard for LinuxClockGuard {
    fn boottime(&self) -> Result<Duration, PlatformError> {
        sys::read_boottime().map_err(PlatformError::Io)
    }

    fn wall_now_secs(&self) -> i64 {
        current_wall_secs()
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
            clock_skew_secs: 0,
            tamper_detected: jumps > 0,
            detail: Some("CLOCK_BOOTTIME + TFD_TIMER_CANCEL_ON_SET".to_owned()),
        }
    }
}

impl Drop for LinuxClockGuard {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Read-only [`ClockGuard`] reading `CLOCK_BOOTTIME` without spawning a `timerfd` monitor thread.
#[derive(Debug, Default)]
pub struct BoottimeClockGuard;

impl BoottimeClockGuard {
    /// Creates a [`BoottimeClockGuard`].
    pub fn new() -> Self {
        Self
    }
}

impl ClockGuard for BoottimeClockGuard {
    fn boottime(&self) -> Result<Duration, PlatformError> {
        sys::read_boottime().map_err(PlatformError::Io)
    }

    fn wall_now_secs(&self) -> i64 {
        current_wall_secs()
    }

    fn jump_count(&self) -> u64 {
        0
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        Ok(())
    }

    fn status(&self) -> ClockGuardStatus {
        ClockGuardStatus {
            active: false,
            detail: Some("read-only CLOCK_BOOTTIME guard".to_owned()),
            ..ClockGuardStatus::default()
        }
    }
}

fn current_wall_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn map_timerfd_err(err: io::Error) -> PlatformError {
    if matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES | libc::ENOSYS | libc::EOPNOTSUPP)) {
        PlatformError::Unavailable(format!("timerfd unavailable: {err}"))
    } else {
        PlatformError::Io(err)
    }
}

fn run_clock_loop(
    timer_fd: &OwnedFd,
    wakeup_read: BorrowedFd<'_>,
    shut_down: &AtomicBool,
    jump_count: &AtomicU64,
    on_jump: Option<&JumpCallback>,
) {
    while !shut_down.load(Ordering::Acquire) {
        let (timer_ready, wake_ready) = match sys_poll::poll_two(timer_fd.as_fd(), wakeup_read) {
            Ok(flags) => flags,
            Err(err) => {
                warn!(%err, "clock guard poll failed");
                break;
            }
        };

        if wake_ready {
            sys_poll::drain_pipe(wakeup_read);
        }
        if shut_down.load(Ordering::Acquire) {
            break;
        }
        if !timer_ready {
            continue;
        }

        match sys::read_timerfd(timer_fd.as_fd()) {
            Ok(_expirations) => {
                debug!("clock guard timerfd expired; re-arming");
                if let Err(err) = sys::arm_cancel_on_set(timer_fd.as_fd(), current_wall_secs()) {
                    warn!(%err, "failed to re-arm clock guard timerfd");
                }
            }
            Err(err) if err.raw_os_error() == Some(libc::ECANCELED) => {
                let count = jump_count.fetch_add(1, Ordering::Relaxed) + 1;
                warn!(clock_jump_count = count, "wall-clock jump detected via TFD_TIMER_CANCEL_ON_SET");
                if let Some(cb) = on_jump {
                    cb();
                }
                if let Err(arm_err) = sys::arm_cancel_on_set(timer_fd.as_fd(), current_wall_secs()) {
                    warn!(err = %arm_err, "failed to re-arm clock guard timerfd after ECANCELED");
                }
            }
            Err(err) if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
            Err(err) => {
                warn!(%err, "clock guard timerfd read failed");
                break;
            }
        }
    }
}

mod sys {
    use super::{AsRawFd, BorrowedFd, Duration, FromRawFd, OwnedFd, TEN_YEARS_SECS, io};

    pub(super) fn read_boottime() -> io::Result<Duration> {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        #[expect(unsafe_code, reason = "Read monotonic CLOCK_BOOTTIME via clock_gettime")]
        // SAFETY: `ts` is a valid writable `libc::timespec`.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut ts) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let secs = u64::try_from(ts.tv_sec)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative CLOCK_BOOTTIME seconds"))?;
        let nanos = u32::try_from(ts.tv_nsec)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid CLOCK_BOOTTIME nanoseconds"))?;
        Ok(Duration::new(secs, nanos))
    }

    pub(super) fn create_realtime_timerfd() -> io::Result<OwnedFd> {
        #[expect(unsafe_code, reason = "Create non-blocking CLOCK_REALTIME timerfd")]
        // SAFETY: `timerfd_create` takes clockid and flags and returns a new fd or -1 on error.
        let fd = unsafe { libc::timerfd_create(libc::CLOCK_REALTIME, libc::TFD_CLOEXEC | libc::TFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        #[expect(unsafe_code, reason = "Take ownership of freshly created timerfd")]
        // SAFETY: `fd` is a valid open descriptor returned by `timerfd_create`.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub(super) fn arm_cancel_on_set(timer_fd: BorrowedFd<'_>, now_secs: i64) -> io::Result<()> {
        let target_secs = now_secs.saturating_add(TEN_YEARS_SECS);
        let tv_sec = libc::time_t::try_from(target_secs).unwrap_or(libc::time_t::MAX);
        let new_value = libc::itimerspec {
            it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 },
            it_value: libc::timespec { tv_sec, tv_nsec: 0 },
        };

        #[expect(unsafe_code, reason = "Arm timerfd with TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET")]
        // SAFETY: `timer_fd` is valid, `new_value` is initialized, and `old_value` is null.
        let rc = unsafe {
            libc::timerfd_settime(
                timer_fd.as_raw_fd(),
                libc::TFD_TIMER_ABSTIME | libc::TFD_TIMER_CANCEL_ON_SET,
                &raw const new_value,
                std::ptr::null_mut(),
            )
        };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub(super) fn read_timerfd(timer_fd: BorrowedFd<'_>) -> io::Result<u64> {
        let mut expirations: u64 = 0;
        let len = std::mem::size_of::<u64>();
        #[expect(unsafe_code, reason = "Read u64 expiration count from timerfd")]
        // SAFETY: `timer_fd` is valid and `expirations` provides 8 writable bytes.
        let rc = unsafe { libc::read(timer_fd.as_raw_fd(), (&raw mut expirations).cast(), len) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(expirations) }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn clock_guard_starts_reports_monotonic_boottime_and_shuts_down_promptly() {
        let guard = LinuxClockGuard::start(None).expect("start clock guard");

        let status = guard.status();
        assert!(status.active);
        assert_eq!(status.clock_jump_count, 0);
        assert!(!status.tamper_detected);
        assert_eq!(guard.jump_count(), 0);

        let t1 = guard.boottime().expect("first boottime");
        std::thread::sleep(Duration::from_millis(10));
        let t2 = guard.boottime().expect("second boottime");
        assert!(t2 >= t1);
        assert!(guard.wall_now_secs() > 0);

        let started = Instant::now();
        guard.shutdown().expect("shutdown");
        assert!(started.elapsed() < Duration::from_secs(2));
        // Idempotent second shutdown.
        guard.shutdown().expect("second shutdown");

        let after = guard.status();
        assert!(!after.active);
        assert_eq!(after.clock_jump_count, 0);
    }

    #[test]
    fn boottime_clock_guard_reads_monotonic_boottime_and_reports_read_only_status() {
        let guard = BoottimeClockGuard::new();
        assert_eq!(guard.jump_count(), 0);
        assert!(guard.wall_now_secs() > 0);

        let status = guard.status();
        assert!(!status.active);
        assert_eq!(status.clock_jump_count, 0);
        assert!(!status.tamper_detected);
        assert_eq!(status.detail.as_deref(), Some("read-only CLOCK_BOOTTIME guard"));

        let t1 = guard.boottime().expect("first boottime");
        std::thread::sleep(Duration::from_millis(10));
        let t2 = guard.boottime().expect("second boottime");
        assert!(t2 >= t1);

        guard.shutdown().expect("shutdown");
        let default_guard = BoottimeClockGuard;
        assert!(default_guard.boottime().is_ok());
    }
}
