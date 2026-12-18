//! macOS file tamper guard using SHA-256 content polling and `chflags schg` immutability.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bastion_platform::{PlatformError, TamperGuard, TamperGuardStatus};
use bastion_platform_common::sha256::hash_file_sha256;
use tracing::{debug, warn};

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Callback invoked when a watched file experiences an unsuppressed modification or deletion.
pub type TamperCallback = Arc<dyn Fn() + Send + Sync>;

/// Abstraction over macOS `chflags` (`schg` / `noschg`) so tamper protection can be unit-tested.
pub trait MacosFlagsRunner: Send + Sync + fmt::Debug {
    /// Sets (`immutable == true`) or clears (`immutable == false`) the system immutable flag (`schg`) on `path`.
    fn set_immutable(&self, path: &Path, immutable: bool) -> Result<(), PlatformError>;
}

/// Default [`MacosFlagsRunner`] invoking `/usr/bin/chflags`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemMacosFlagsRunner;

impl MacosFlagsRunner for SystemMacosFlagsRunner {
    fn set_immutable(&self, path: &Path, immutable: bool) -> Result<(), PlatformError> {
        let flag = if immutable { "schg" } else { "noschg" };
        let output = match Command::new("chflags").arg(flag).arg(path).output() {
            Ok(output) => output,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(PlatformError::Unavailable("`chflags` binary not found".to_owned()));
            }
            Err(err) => return Err(PlatformError::Io(err)),
        };

        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(PlatformError::CommandFailed { command: format!("chflags {flag} {}", path.display()), stderr })
    }
}

fn set_immutable_best_effort<R: MacosFlagsRunner>(runner: &R, path: &Path, immutable: bool) -> bool {
    match runner.set_immutable(path, immutable) {
        Ok(()) => true,
        Err(PlatformError::Unavailable(msg)) => {
            debug!(path = %path.display(), immutable, reason = %msg, "chflags unavailable; skipping");
            false
        }
        Err(err) => {
            debug!(path = %path.display(), immutable, %err, "chflags update skipped");
            false
        }
    }
}

/// Clears the macOS system immutable flag (`chflags noschg`) on `path` best-effort.
///
/// Ignores missing files and errors so daemon-driven updates and removals do not fail
/// with `EPERM` when `schg` is active.
pub fn clear_immutable_best_effort(path: &Path) {
    if path.symlink_metadata().is_err() {
        return;
    }
    let _ = set_immutable_best_effort(&SystemMacosFlagsRunner, path, false);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FileFingerprint {
    Missing,
    Present(String),
}

impl FileFingerprint {
    fn measure(path: &Path) -> Self {
        match hash_file_sha256(path) {
            Some(digest) => Self::Present(digest),
            None => Self::Missing,
        }
    }

    fn is_tampered(&self, current: &Self) -> bool {
        match (self, current) {
            (Self::Present(prev), Self::Present(next)) => prev != next,
            (Self::Present(_), Self::Missing) => true,
            (Self::Missing, _) => false,
        }
    }
}

#[derive(Debug, Default)]
struct WatchedTargets {
    baselines: HashMap<PathBuf, FileFingerprint>,
    immutable_paths: Vec<PathBuf>,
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
}

/// macOS [`TamperGuard`] polling managed file SHA-256 digests and enforcing `chflags schg`.
pub struct MacosTamperGuard<R: MacosFlagsRunner = SystemMacosFlagsRunner> {
    runner: R,
    targets: Arc<Mutex<WatchedTargets>>,
    op_lock: Mutex<()>,
    signal: Arc<ShutdownSignal>,
    worker: Mutex<Option<JoinHandle<()>>>,
    suppressed: Arc<AtomicBool>,
    shut_down: Arc<AtomicBool>,
    watched_paths: AtomicUsize,
    immutable_paths: AtomicUsize,
    repair_count: AtomicU64,
}

impl<R: MacosFlagsRunner> fmt::Debug for MacosTamperGuard<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacosTamperGuard")
            .field("active", &!self.shut_down.load(Ordering::Acquire))
            .field("watched_paths", &self.watched_paths.load(Ordering::Relaxed))
            .field("immutable_paths", &self.immutable_paths.load(Ordering::Relaxed))
            .field("repair_count", &self.repair_count.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl MacosTamperGuard<SystemMacosFlagsRunner> {
    /// Starts the tamper guard using [`SystemMacosFlagsRunner`] and default `250ms` polling.
    pub fn start(on_tamper: Option<TamperCallback>) -> Result<Self, PlatformError> {
        Self::start_with_runner(SystemMacosFlagsRunner, on_tamper, DEFAULT_POLL_INTERVAL)
    }
}

impl<R: MacosFlagsRunner> MacosTamperGuard<R> {
    /// Starts the tamper guard using a custom `runner`, optional `on_tamper` callback, and `poll_interval`.
    pub fn start_with_runner(
        runner: R,
        on_tamper: Option<TamperCallback>,
        poll_interval: Duration,
    ) -> Result<Self, PlatformError> {
        let targets = Arc::new(Mutex::new(WatchedTargets::default()));
        let signal = Arc::new(ShutdownSignal::new());
        let suppressed = Arc::new(AtomicBool::new(false));
        let shut_down = Arc::new(AtomicBool::new(false));

        let thread_targets = Arc::clone(&targets);
        let thread_signal = Arc::clone(&signal);
        let thread_suppressed = Arc::clone(&suppressed);
        let thread_shutdown = Arc::clone(&shut_down);

        let handle = thread::Builder::new()
            .name("bastion-macos-tamper-guard".to_owned())
            .spawn(move || {
                run_tamper_loop(
                    &thread_targets,
                    &thread_signal,
                    &thread_suppressed,
                    &thread_shutdown,
                    on_tamper.as_ref(),
                    poll_interval,
                );
            })
            .map_err(PlatformError::Io)?;

        Ok(Self {
            runner,
            targets,
            op_lock: Mutex::new(()),
            signal,
            worker: Mutex::new(Some(handle)),
            suppressed,
            shut_down,
            watched_paths: AtomicUsize::new(0),
            immutable_paths: AtomicUsize::new(0),
            repair_count: AtomicU64::new(0),
        })
    }

    fn shutdown_inner(&self, preserve_immutable: bool) {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.shut_down.store(true, Ordering::Release);
        self.signal.trigger();

        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }

        let to_unprotect = {
            let mut targets = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
            targets.baselines.clear();
            self.watched_paths.store(0, Ordering::Release);

            if preserve_immutable {
                Vec::new()
            } else {
                self.immutable_paths.store(0, Ordering::Release);
                std::mem::take(&mut targets.immutable_paths)
            }
        };

        for path in to_unprotect {
            let _ = set_immutable_best_effort(&self.runner, &path, false);
        }
    }
}

impl<R: MacosFlagsRunner> TamperGuard for MacosTamperGuard<R> {
    fn update_targets(&self, paths: &[PathBuf], enforce_immutable: bool) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.shut_down.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable("macOS tamper guard is shut down".to_owned()));
        }

        let mut unique_paths = Vec::new();
        let mut seen = HashSet::new();
        for path in paths {
            if path.file_name().is_none() {
                continue;
            }
            let parent_exists = path.parent().is_some_and(|p| p.as_os_str().is_empty() || p.exists());
            if !parent_exists {
                debug!(path = %path.display(), "skipping tamper watch for missing parent directory");
                continue;
            }
            if seen.insert(path.clone()) {
                unique_paths.push(path.clone());
            }
        }

        // Clear `schg` on paths that were removed or when immutability is disabled.
        let prev_immutable = {
            let mut targets = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut targets.immutable_paths)
        };
        for old_path in prev_immutable {
            if !enforce_immutable || !seen.contains(&old_path) {
                let _ = set_immutable_best_effort(&self.runner, &old_path, false);
            }
        }

        let mut next_immutable = Vec::new();
        if enforce_immutable {
            for path in &unique_paths {
                if path.exists() && set_immutable_best_effort(&self.runner, path, true) {
                    next_immutable.push(path.clone());
                }
            }
        }

        let mut next_baselines = HashMap::with_capacity(unique_paths.len());
        for path in unique_paths {
            next_baselines.insert(path.clone(), FileFingerprint::measure(&path));
        }

        let mut targets = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
        targets.baselines = next_baselines;
        targets.immutable_paths = next_immutable;
        let watched_count = targets.baselines.len();
        let immutable_count = targets.immutable_paths.len();

        self.watched_paths.store(watched_count, Ordering::Release);
        self.immutable_paths.store(immutable_count, Ordering::Release);
        Ok(())
    }

    fn set_suppressed(&self, suppressed: bool) {
        if suppressed {
            self.suppressed.store(true, Ordering::Release);
            return;
        }

        // Refresh baselines before lifting suppression so daemon-driven writes do not trigger tamper alerts.
        let mut targets = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
        let paths: Vec<PathBuf> = targets.baselines.keys().cloned().collect();
        for path in paths {
            targets.baselines.insert(path.clone(), FileFingerprint::measure(&path));
        }
        self.suppressed.store(false, Ordering::Release);
    }

    fn record_repair(&self) {
        self.repair_count.fetch_add(1, Ordering::Relaxed);
    }

    fn shutdown(&self, preserve_immutable: bool) -> Result<(), PlatformError> {
        self.shutdown_inner(preserve_immutable);
        Ok(())
    }

    fn status(&self) -> TamperGuardStatus {
        TamperGuardStatus {
            active: !self.shut_down.load(Ordering::Acquire),
            watched_paths: self.watched_paths.load(Ordering::Relaxed),
            immutable_paths: self.immutable_paths.load(Ordering::Relaxed),
            repair_count: self.repair_count.load(Ordering::Relaxed),
            detail: Some("SHA-256 polling + chflags schg".to_owned()),
        }
    }
}

impl<R: MacosFlagsRunner> Drop for MacosTamperGuard<R> {
    fn drop(&mut self) {
        self.shutdown_inner(true);
    }
}

fn run_tamper_loop(
    targets: &Mutex<WatchedTargets>,
    signal: &ShutdownSignal,
    suppressed: &AtomicBool,
    shut_down: &AtomicBool,
    on_tamper: Option<&TamperCallback>,
    poll_interval: Duration,
) {
    while !shut_down.load(Ordering::Acquire) {
        if signal.wait_timeout(poll_interval) || shut_down.load(Ordering::Acquire) {
            break;
        }

        let tampered = {
            let mut guard = targets.lock().unwrap_or_else(PoisonError::into_inner);
            if suppressed.load(Ordering::Acquire) {
                false
            } else {
                let mut found_tamper = false;
                for (path, baseline) in &mut guard.baselines {
                    let current = FileFingerprint::measure(path);
                    if baseline.is_tampered(&current) {
                        found_tamper = true;
                        *baseline = current;
                    } else if matches!(baseline, FileFingerprint::Missing)
                        && matches!(current, FileFingerprint::Present(_))
                    {
                        *baseline = current;
                    }
                }
                found_tamper
            }
        };

        if tampered && let Some(cb) = on_tamper {
            warn!("macOS tamper guard detected managed file modification or deletion");
            cb();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write as _;
    use std::sync::mpsc;
    use std::time::Instant;

    use tempfile::{NamedTempFile, TempDir};

    use super::*;

    #[derive(Debug, Clone, Default)]
    struct MockFlagsRunner {
        calls: Arc<Mutex<Vec<(PathBuf, bool)>>>,
        fail: Arc<AtomicBool>,
    }

    impl MacosFlagsRunner for MockFlagsRunner {
        fn set_immutable(&self, path: &Path, immutable: bool) -> Result<(), PlatformError> {
            if self.fail.load(Ordering::Acquire) {
                return Err(PlatformError::CommandFailed {
                    command: "chflags".to_owned(),
                    stderr: "mock chflags failure".to_owned(),
                });
            }
            self.calls.lock().expect("lock").push((path.to_path_buf(), immutable));
            Ok(())
        }
    }

    #[test]
    fn direct_edit_atomic_replace_and_deletion_trigger_tamper_callback() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("hosts");
        fs::write(&target, "initial\n").expect("seed");

        let (tx, rx) = mpsc::channel();
        let cb: TamperCallback = Arc::new(move || {
            let _ = tx.send(());
        });

        let guard =
            MacosTamperGuard::start_with_runner(MockFlagsRunner::default(), Some(cb), Duration::from_millis(20))
                .expect("start tamper guard");

        guard
            .update_targets(&[target.clone(), dir.path().join("nonexistent-dir/file")], false)
            .expect("update targets");
        let status = guard.status();
        assert!(status.active);
        assert_eq!(status.watched_paths, 1);
        assert_eq!(status.immutable_paths, 0);

        // 1. Direct edit.
        fs::write(&target, "edited\n").expect("direct edit");
        rx.recv_timeout(Duration::from_secs(2)).expect("direct edit must trigger");
        while rx.try_recv().is_ok() {}

        // 2. Atomic replace via NamedTempFile::persist.
        let mut temp = NamedTempFile::new_in(dir.path()).expect("temp");
        temp.write_all(b"replaced\n").expect("write temp");
        temp.persist(&target).expect("persist");
        rx.recv_timeout(Duration::from_secs(2)).expect("atomic replace must trigger");
        while rx.try_recv().is_ok() {}

        // 3. Deletion.
        fs::remove_file(&target).expect("delete");
        rx.recv_timeout(Duration::from_secs(2)).expect("deletion must trigger");

        guard.record_repair();
        assert_eq!(guard.status().repair_count, 1);

        let start = Instant::now();
        guard.shutdown(false).expect("shutdown");
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(!guard.status().active);
    }

    #[test]
    fn suppressed_mode_ignores_self_writes_until_unsuppressed() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("policy.json");
        fs::write(&target, "{}\n").expect("seed");

        let (tx, rx) = mpsc::channel();
        let cb: TamperCallback = Arc::new(move || {
            let _ = tx.send(());
        });

        let guard =
            MacosTamperGuard::start_with_runner(MockFlagsRunner::default(), Some(cb), Duration::from_millis(20))
                .expect("start");
        guard.update_targets(std::slice::from_ref(&target), false).expect("update targets");

        guard.set_suppressed(true);
        fs::write(&target, "{\"self\":true}\n").expect("suppressed write");
        assert!(
            rx.recv_timeout(Duration::from_millis(120)).is_err(),
            "suppressed write must not trigger tamper callback"
        );

        guard.set_suppressed(false);
        assert!(
            rx.recv_timeout(Duration::from_millis(100)).is_err(),
            "unsuppressing after self-write must refresh baseline without firing"
        );

        fs::write(&target, "{\"tamper\":true}\n").expect("unsuppressed write");
        rx.recv_timeout(Duration::from_secs(2)).expect("unsuppressed write must trigger");

        guard.shutdown(true).expect("shutdown");
    }

    #[test]
    fn enforce_immutable_sets_schg_and_respects_preserve_immutable_on_shutdown() {
        let dir = TempDir::new().expect("tempdir");
        let file_a = dir.path().join("a.plist");
        let file_b = dir.path().join("b.plist");
        fs::write(&file_a, "a").expect("write a");
        fs::write(&file_b, "b").expect("write b");

        let runner = MockFlagsRunner::default();
        let guard = MacosTamperGuard::start_with_runner(runner.clone(), None, Duration::from_secs(60)).expect("start");

        guard.update_targets(&[file_a.clone(), file_b.clone()], true).expect("enforce");
        assert_eq!(guard.status().immutable_paths, 2);

        // Removing file_b clears its schg flag.
        guard.update_targets(std::slice::from_ref(&file_a), true).expect("drop b");
        assert_eq!(guard.status().immutable_paths, 1);

        // Shutting down with preserve_immutable = true leaves file_a protected.
        guard.shutdown(true).expect("shutdown preserving immutable");
        {
            let calls = runner.calls.lock().expect("lock");
            assert_eq!(
                calls.as_slice(),
                &[(file_a.clone(), true), (file_b.clone(), true), (file_b, false), (file_a.clone(), true)]
            );
        }

        // Start a second guard and shut down with preserve_immutable = false -> clears schg.
        let runner2 = MockFlagsRunner::default();
        let guard2 =
            MacosTamperGuard::start_with_runner(runner2.clone(), None, Duration::from_secs(60)).expect("start2");
        guard2.update_targets(std::slice::from_ref(&file_a), true).expect("enforce2");
        guard2.shutdown(false).expect("shutdown clearing immutable");
        assert_eq!(runner2.calls.lock().expect("lock").as_slice(), &[(file_a.clone(), true), (file_a, false)]);
    }

    #[test]
    fn clear_immutable_best_effort_handles_missing_and_existing_files() {
        let dir = TempDir::new().expect("tempdir");
        let missing = dir.path().join("missing-hosts");
        clear_immutable_best_effort(&missing);
        assert!(!missing.exists());

        let existing = dir.path().join("hosts");
        fs::write(&existing, "127.0.0.1 localhost\n").expect("seed");
        clear_immutable_best_effort(&existing);
        assert_eq!(fs::read_to_string(&existing).expect("read"), "127.0.0.1 localhost\n");
    }
}
