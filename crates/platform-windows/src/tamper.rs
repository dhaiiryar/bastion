//! Windows file tamper guard using periodic SHA-256 verification and `attrib`/`icacls` protection.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bastion_platform::{PlatformError, TamperGuard, TamperGuardStatus};
use bastion_platform_common::sha256::hash_file_sha256;
use tracing::{debug, warn};

use crate::cmd_util::run_command_stdout;

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Callback invoked when a watched file changes or is deleted while unsuppressed.
pub type TamperCallback = Arc<dyn Fn() + Send + Sync>;

/// Abstraction over Windows file attribute / ACL immutability commands (`attrib` / `icacls`).
pub trait WindowsAclRunner: Send + Sync + fmt::Debug {
    /// Applies (`protected = true`) or removes (`protected = false`) read-only/system protection on `path`.
    fn set_protected(&self, path: &Path, protected: bool) -> Result<(), PlatformError>;
}

/// Default [`WindowsAclRunner`] invoking `attrib +R +S` / `attrib -R -S` on Windows.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemWindowsAclRunner;

impl WindowsAclRunner for SystemWindowsAclRunner {
    fn set_protected(&self, path: &Path, protected: bool) -> Result<(), PlatformError> {
        if !protected {
            // Clear the standard read-only attribute first so subsequent file operations succeed
            // even if `attrib` is unavailable or fails.
            let _ = set_file_readonly(path, false);
        }

        if let Some(path_str) = path.to_str() {
            let args = if protected { ["+R", "+S", path_str] } else { ["-R", "-S", path_str] };
            match run_command_stdout("attrib", &args) {
                Ok(_) => return Ok(()),
                Err(PlatformError::Unavailable(_)) => {}
                Err(err) => {
                    if set_file_readonly(path, protected).is_ok() {
                        return Ok(());
                    }
                    return Err(err);
                }
            }
        }

        set_file_readonly(path, protected).map_err(PlatformError::Io)
    }
}

fn set_file_readonly(path: &Path, readonly: bool) -> std::io::Result<()> {
    let mut perms = std::fs::metadata(path)?.permissions();
    if perms.readonly() != readonly {
        perms.set_readonly(readonly);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

/// Clears read-only (and Windows `+R`/`+S` via `attrib -R -S`) attributes on `path` best-effort.
///
/// Ignores missing files and errors so daemon-driven updates and removals do not fail
/// when tamper protection attributes are active.
pub fn clear_readonly_best_effort(path: &Path) {
    #[cfg(windows)]
    if path.symlink_metadata().is_ok()
        && let Some(path_str) = path.to_str()
    {
        let _ = run_command_stdout("attrib", &["-R", "-S", path_str]);
    }

    if let Err(err) = set_file_readonly(path, false)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        debug!(path = %path.display(), %err, "failed to clear read-only permission");
    }
}

#[derive(Debug, Default)]
struct GuardState {
    targets: HashMap<PathBuf, Option<String>>,
    protected_paths: Vec<PathBuf>,
    shut_down: bool,
}

#[derive(Debug)]
struct SharedState {
    state: Mutex<GuardState>,
    cvar: Condvar,
}

/// Windows [`TamperGuard`] monitoring managed files via SHA-256 polling and optional `attrib` protection.
pub struct WindowsTamperGuard<R: WindowsAclRunner = SystemWindowsAclRunner> {
    runner: R,
    shared: Arc<SharedState>,
    op_lock: Mutex<()>,
    worker: Mutex<Option<JoinHandle<()>>>,
    suppressed: Arc<AtomicBool>,
    shut_down: Arc<AtomicBool>,
    watched_paths: AtomicUsize,
    immutable_paths: AtomicUsize,
    repair_count: AtomicU64,
}

impl<R: WindowsAclRunner> fmt::Debug for WindowsTamperGuard<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsTamperGuard")
            .field("active", &!self.shut_down.load(Ordering::Acquire))
            .field("watched_paths", &self.watched_paths.load(Ordering::Relaxed))
            .field("immutable_paths", &self.immutable_paths.load(Ordering::Relaxed))
            .field("repair_count", &self.repair_count.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl WindowsTamperGuard<SystemWindowsAclRunner> {
    /// Starts the Windows tamper guard with [`SystemWindowsAclRunner`] and default polling interval.
    pub fn start(on_tamper: Option<TamperCallback>) -> Result<Self, PlatformError> {
        Self::start_with_runner(SystemWindowsAclRunner, DEFAULT_POLL_INTERVAL, on_tamper)
    }
}

impl<R: WindowsAclRunner> WindowsTamperGuard<R> {
    /// Starts the Windows tamper guard using a custom [`WindowsAclRunner`] and poll interval.
    pub fn start_with_runner(
        runner: R,
        poll_interval: Duration,
        on_tamper: Option<TamperCallback>,
    ) -> Result<Self, PlatformError> {
        let shared = Arc::new(SharedState { state: Mutex::new(GuardState::default()), cvar: Condvar::new() });
        let suppressed = Arc::new(AtomicBool::new(false));
        let shut_down = Arc::new(AtomicBool::new(false));

        let thread_shared = Arc::clone(&shared);
        let thread_suppressed = Arc::clone(&suppressed);
        let thread_shutdown = Arc::clone(&shut_down);

        let handle = thread::Builder::new()
            .name("bastion-win-tamper-guard".to_owned())
            .spawn(move || {
                run_tamper_loop(
                    &thread_shared,
                    &thread_suppressed,
                    &thread_shutdown,
                    poll_interval,
                    on_tamper.as_ref(),
                );
            })
            .map_err(PlatformError::Io)?;

        Ok(Self {
            runner,
            shared,
            op_lock: Mutex::new(()),
            worker: Mutex::new(Some(handle)),
            suppressed,
            shut_down,
            watched_paths: AtomicUsize::new(0),
            immutable_paths: AtomicUsize::new(0),
            repair_count: AtomicU64::new(0),
        })
    }

    fn set_protected_best_effort(&self, path: &Path, protected: bool) -> bool {
        match self.runner.set_protected(path, protected) {
            Ok(()) => true,
            Err(err) => {
                debug!(path = %path.display(), protected, %err, "best-effort Windows file protection call failed");
                false
            }
        }
    }

    fn shutdown_inner(&self, preserve_immutable: bool) {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.shut_down.store(true, Ordering::Release);
        {
            let mut state = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.shut_down = true;
            self.shared.cvar.notify_all();
        }

        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }

        let to_unprotect = {
            let mut state = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.targets.clear();
            self.watched_paths.store(0, Ordering::Release);

            if preserve_immutable {
                Vec::new()
            } else {
                self.immutable_paths.store(0, Ordering::Release);
                std::mem::take(&mut state.protected_paths)
            }
        };

        for path in to_unprotect {
            let _ = self.set_protected_best_effort(&path, false);
        }
    }
}

impl<R: WindowsAclRunner> TamperGuard for WindowsTamperGuard<R> {
    fn update_targets(&self, paths: &[PathBuf], enforce_immutable: bool) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.shut_down.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable("Windows tamper guard is shut down".to_owned()));
        }

        let mut unique_paths = Vec::new();
        let mut seen = HashSet::new();
        for path in paths {
            if seen.insert(path.clone()) {
                unique_paths.push(path.clone());
            }
        }

        let prev_protected = {
            let mut state = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut state.protected_paths)
        };
        for old_path in prev_protected {
            if !enforce_immutable || !seen.contains(&old_path) {
                let _ = self.set_protected_best_effort(&old_path, false);
            }
        }

        let mut next_protected = Vec::new();
        if enforce_immutable {
            for path in &unique_paths {
                if path.exists() && self.set_protected_best_effort(path, true) {
                    next_protected.push(path.clone());
                }
            }
        }

        let mut next_targets = HashMap::with_capacity(unique_paths.len());
        for path in &unique_paths {
            next_targets.insert(path.clone(), hash_file_sha256(path));
        }

        let watched_count = next_targets.len();
        let protected_count = next_protected.len();

        {
            let mut state = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.targets = next_targets;
            state.protected_paths = next_protected;
            self.shared.cvar.notify_all();
        }

        self.watched_paths.store(watched_count, Ordering::Release);
        self.immutable_paths.store(protected_count, Ordering::Release);
        Ok(())
    }

    fn set_suppressed(&self, suppressed: bool) {
        if suppressed {
            self.suppressed.store(true, Ordering::Release);
            return;
        }

        // Refresh baseline hashes before re-arming tamper detection so daemon-driven
        // writes performed while suppressed do not trigger a false positive.
        let mut state = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
        for (path, digest) in &mut state.targets {
            *digest = hash_file_sha256(path);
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
            detail: Some("SHA-256 polling + attrib/ACL protection".to_owned()),
        }
    }
}

impl<R: WindowsAclRunner> Drop for WindowsTamperGuard<R> {
    fn drop(&mut self) {
        self.shutdown_inner(true);
    }
}

fn run_tamper_loop(
    shared: &SharedState,
    suppressed: &AtomicBool,
    shut_down: &AtomicBool,
    poll_interval: Duration,
    on_tamper: Option<&TamperCallback>,
) {
    let mut guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
    while !guard.shut_down && !shut_down.load(Ordering::Acquire) {
        if guard.targets.is_empty() {
            guard = shared.cvar.wait(guard).unwrap_or_else(PoisonError::into_inner);
            continue;
        }

        let (next_guard, wait_res) =
            shared.cvar.wait_timeout(guard, poll_interval).unwrap_or_else(PoisonError::into_inner);
        guard = next_guard;
        if guard.shut_down || shut_down.load(Ordering::Acquire) {
            break;
        }
        if !wait_res.timed_out() {
            continue;
        }

        let is_suppressed = suppressed.load(Ordering::Acquire);
        let mut tampered = false;
        for (path, baseline) in &mut guard.targets {
            let current = hash_file_sha256(path);
            if current != *baseline {
                *baseline = current;
                if !is_suppressed {
                    tampered = true;
                }
            }
        }

        drop(guard);

        if tampered && let Some(cb) = on_tamper {
            warn!("tamper detected on Windows managed file");
            cb();
        }

        guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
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

    #[derive(Debug, Default, Clone)]
    struct MockAclRunner {
        calls: Arc<Mutex<Vec<(PathBuf, bool)>>>,
        fail: bool,
    }

    impl WindowsAclRunner for MockAclRunner {
        fn set_protected(&self, path: &Path, protected: bool) -> Result<(), PlatformError> {
            if self.fail {
                return Err(PlatformError::Unavailable("mock attrib unavailable".to_owned()));
            }
            self.calls.lock().expect("mock lock").push((path.to_path_buf(), protected));
            Ok(())
        }
    }

    #[test]
    fn edit_replace_and_deletion_trigger_callback_and_acl_respects_preserve_flag() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("hosts");
        fs::write(&target, "initial\n").expect("seed target");

        let acl = MockAclRunner::default();
        let (tx, rx) = mpsc::channel();
        let cb: TamperCallback = Arc::new(move || {
            let _ = tx.send(());
        });

        let guard =
            WindowsTamperGuard::start_with_runner(acl.clone(), Duration::from_millis(15), Some(cb)).expect("start");
        guard.update_targets(&[target.clone(), dir.path().join("missing.json")], true).expect("update targets");

        let status = guard.status();
        assert!(status.active);
        assert_eq!(status.watched_paths, 2);
        assert_eq!(status.immutable_paths, 1);
        assert_eq!(*acl.calls.lock().expect("lock"), vec![(target.clone(), true)]);

        // 1. Direct edit.
        fs::write(&target, "modified\n").expect("edit");
        rx.recv_timeout(Duration::from_secs(2)).expect("edit triggers tamper");
        while rx.try_recv().is_ok() {}

        // 2. Atomic replace.
        let mut temp = NamedTempFile::new_in(dir.path()).expect("temp");
        temp.write_all(b"replaced\n").expect("write temp");
        temp.persist(&target).expect("persist");
        rx.recv_timeout(Duration::from_secs(2)).expect("atomic replace triggers tamper");
        while rx.try_recv().is_ok() {}

        // 3. Deletion.
        fs::remove_file(&target).expect("delete");
        rx.recv_timeout(Duration::from_secs(2)).expect("delete triggers tamper");

        guard.record_repair();
        assert_eq!(guard.status().repair_count, 1);

        // Shutdown with preserve_immutable = false clears protection.
        let started = Instant::now();
        guard.shutdown(false).expect("shutdown");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(!guard.status().active);
        assert_eq!(guard.status().immutable_paths, 0);
        assert_eq!(*acl.calls.lock().expect("lock"), vec![(target.clone(), true), (target, false)]);
    }

    #[test]
    fn suppressed_writes_are_ignored_and_preserve_immutable_skips_unprotect() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("policy.json");
        fs::write(&target, "{}\n").expect("seed");

        let acl = MockAclRunner::default();
        let (tx, rx) = mpsc::channel();
        let cb: TamperCallback = Arc::new(move || {
            let _ = tx.send(());
        });

        let guard =
            WindowsTamperGuard::start_with_runner(acl.clone(), Duration::from_millis(15), Some(cb)).expect("start");
        guard.update_targets(std::slice::from_ref(&target), true).expect("update");

        guard.set_suppressed(true);
        fs::write(&target, "{\"self\":true}\n").expect("suppressed write");
        assert!(rx.recv_timeout(Duration::from_millis(80)).is_err(), "suppressed write must not fire");

        guard.set_suppressed(false);
        assert!(rx.recv_timeout(Duration::from_millis(60)).is_err(), "unsuppressing must not fire for prior write");

        fs::write(&target, "{\"tamper\":true}\n").expect("tamper write");
        rx.recv_timeout(Duration::from_secs(2)).expect("unsuppressed write must fire");

        guard.shutdown(true).expect("shutdown preserving immutable");
        assert_eq!(*acl.calls.lock().expect("lock"), vec![(target, true)]);
    }

    #[test]
    fn clear_readonly_best_effort_clears_readonly_so_overwrite_and_rename_succeed() {
        let dir = TempDir::new().expect("tempdir");
        let missing = dir.path().join("missing-hosts");
        clear_readonly_best_effort(&missing);
        assert!(!missing.exists());

        let target = dir.path().join("hosts");
        fs::write(&target, "initial\n").expect("seed");

        let mut perms = fs::metadata(&target).expect("metadata").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&target, perms).expect("set readonly");
        assert!(fs::metadata(&target).expect("metadata").permissions().readonly());

        clear_readonly_best_effort(&target);
        assert!(!fs::metadata(&target).expect("metadata").permissions().readonly());

        // Direct overwrite succeeds after clearing read-only.
        fs::write(&target, "overwritten\n").expect("overwrite after clear");
        assert_eq!(fs::read_to_string(&target).expect("read"), "overwritten\n");

        // Atomic rename succeeds after clearing read-only again.
        SystemWindowsAclRunner.set_protected(&target, true).expect("set_protected true");
        assert!(fs::metadata(&target).expect("metadata").permissions().readonly());
        clear_readonly_best_effort(&target);

        let mut temp = NamedTempFile::new_in(dir.path()).expect("temp");
        temp.write_all(b"renamed\n").expect("write temp");
        temp.persist(&target).expect("persist after clear");
        assert_eq!(fs::read_to_string(&target).expect("read renamed"), "renamed\n");
    }
}
