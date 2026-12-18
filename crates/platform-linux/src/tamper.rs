//! Linux `inotify`-based file tamper guard with optional `FS_IMMUTABLE_FL` enforcement.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fmt;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use bastion_platform::{PlatformError, TamperGuard, TamperGuardStatus};
use tracing::{debug, warn};

use crate::{immutable, sys_poll};

const INOTIFY_READ_BUF_SIZE: usize = 8192;
const WATCH_MASK: u32 = libc::IN_CLOSE_WRITE
    | libc::IN_MOVED_TO
    | libc::IN_MOVED_FROM
    | libc::IN_DELETE
    | libc::IN_ATTRIB
    | libc::IN_CREATE;

/// Callback invoked when a watched file experiences an unsuppressed modification/delete/rename event.
pub type TamperCallback = Arc<dyn Fn() + Send + Sync>;

#[derive(Debug)]
struct DirWatch {
    wd: libc::c_int,
    filenames: HashSet<OsString>,
}

#[derive(Debug, Default)]
struct WatchedTargets {
    dirs: HashMap<PathBuf, DirWatch>,
    wd_to_dir: HashMap<libc::c_int, PathBuf>,
    immutable_paths: Vec<PathBuf>,
}

impl WatchedTargets {
    fn matches(&self, wd: libc::c_int, filename: Option<&OsStr>) -> bool {
        let Some(name) = filename else {
            return false;
        };
        let Some(dir) = self.wd_to_dir.get(&wd) else {
            return false;
        };
        self.dirs.get(dir).is_some_and(|entry| entry.filenames.contains(name))
    }

    fn watched_file_count(&self) -> usize {
        self.dirs.values().map(|entry| entry.filenames.len()).sum()
    }
}

/// Linux [`TamperGuard`] monitoring parent directories via `inotify` and optionally locking files with `+i`.
pub struct LinuxTamperGuard {
    inotify_fd: Arc<OwnedFd>,
    wakeup_write: OwnedFd,
    targets: Arc<Mutex<WatchedTargets>>,
    op_lock: Mutex<()>,
    worker: Mutex<Option<JoinHandle<()>>>,
    suppressed: Arc<AtomicBool>,
    shut_down: Arc<AtomicBool>,
    watched_paths: AtomicUsize,
    immutable_paths: AtomicUsize,
    repair_count: AtomicU64,
}

impl fmt::Debug for LinuxTamperGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxTamperGuard")
            .field("active", &!self.shut_down.load(Ordering::Acquire))
            .field("watched_paths", &self.watched_paths.load(Ordering::Relaxed))
            .field("immutable_paths", &self.immutable_paths.load(Ordering::Relaxed))
            .field("repair_count", &self.repair_count.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl LinuxTamperGuard {
    /// Initializes `inotify` and spawns the background `"bastion-tamper-guard"` watch loop.
    pub fn start(on_tamper: Option<TamperCallback>) -> Result<Self, PlatformError> {
        let inotify_fd = Arc::new(sys::inotify_init().map_err(map_inotify_err)?);
        let (wakeup_read, wakeup_write) = sys_poll::create_wakeup_pipe()?;

        let targets = Arc::new(Mutex::new(WatchedTargets::default()));
        let suppressed = Arc::new(AtomicBool::new(false));
        let shut_down = Arc::new(AtomicBool::new(false));

        let thread_inotify = Arc::clone(&inotify_fd);
        let thread_targets = Arc::clone(&targets);
        let thread_suppressed = Arc::clone(&suppressed);
        let thread_shutdown = Arc::clone(&shut_down);

        let handle = thread::Builder::new()
            .name("bastion-tamper-guard".to_owned())
            .spawn(move || {
                run_tamper_loop(
                    &thread_inotify,
                    wakeup_read.as_fd(),
                    &thread_targets,
                    &thread_suppressed,
                    &thread_shutdown,
                    on_tamper.as_ref(),
                );
            })
            .map_err(PlatformError::Io)?;

        Ok(Self {
            inotify_fd,
            wakeup_write,
            targets,
            op_lock: Mutex::new(()),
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
        sys_poll::write_wakeup(self.wakeup_write.as_fd());

        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }

        let to_unprotect = {
            let mut targets = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
            for entry in targets.dirs.values() {
                if let Err(err) = sys::inotify_rm_watch(self.inotify_fd.as_fd(), entry.wd) {
                    debug!(wd = entry.wd, %err, "ignoring inotify_rm_watch error during shutdown");
                }
            }
            targets.dirs.clear();
            targets.wd_to_dir.clear();
            self.watched_paths.store(0, Ordering::Release);

            if preserve_immutable {
                Vec::new()
            } else {
                self.immutable_paths.store(0, Ordering::Release);
                std::mem::take(&mut targets.immutable_paths)
            }
        };

        for path in to_unprotect {
            let _ = immutable::set_immutable_best_effort(&path, false);
        }
    }
}

impl TamperGuard for LinuxTamperGuard {
    fn update_targets(&self, paths: &[PathBuf], enforce_immutable: bool) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.shut_down.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable("tamper guard is shut down".to_owned()));
        }

        let mut desired: HashMap<PathBuf, HashSet<OsString>> = HashMap::new();
        let mut unique_paths: Vec<PathBuf> = Vec::new();
        let mut seen_paths: HashSet<PathBuf> = HashSet::new();

        for path in paths {
            let Some(name) = path.file_name() else {
                continue;
            };
            let Some(parent) = parent_dir(path) else {
                continue;
            };
            if seen_paths.insert(path.clone()) {
                unique_paths.push(path.clone());
            }
            desired.entry(parent).or_default().insert(name.to_os_string());
        }

        // Reconcile immutable attributes first so removed/disabled targets are unlocked promptly.
        let prev_immutable = {
            let mut targets = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut targets.immutable_paths)
        };
        for old_path in prev_immutable {
            if !enforce_immutable || !seen_paths.contains(&old_path) {
                let _ = immutable::set_immutable_best_effort(&old_path, false);
            }
        }

        let mut next_immutable = Vec::new();
        if enforce_immutable {
            for path in &unique_paths {
                if path.exists() && immutable::set_immutable_best_effort(path, true) {
                    next_immutable.push(path.clone());
                }
            }
        }

        // Reconcile inotify parent directory watches.
        let mut targets = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
        targets.immutable_paths = next_immutable;
        let immutable_count = targets.immutable_paths.len();

        let obsolete_dirs: Vec<PathBuf> =
            targets.dirs.keys().filter(|dir| !desired.contains_key(*dir)).cloned().collect();
        for dir in obsolete_dirs {
            if let Some(removed) = targets.dirs.remove(&dir) {
                targets.wd_to_dir.remove(&removed.wd);
                if let Err(err) = sys::inotify_rm_watch(self.inotify_fd.as_fd(), removed.wd) {
                    debug!(path = %dir.display(), wd = removed.wd, %err, "failed to remove obsolete inotify watch");
                }
            }
        }

        for (dir, filenames) in desired {
            let Ok(c_dir) = CString::new(dir.as_os_str().as_bytes()) else {
                continue;
            };
            match sys::inotify_add_watch(self.inotify_fd.as_fd(), &c_dir, WATCH_MASK) {
                Ok(wd) => {
                    let old_wd = if let Some(existing) = targets.dirs.get_mut(&dir) {
                        let prev = existing.wd;
                        existing.wd = wd;
                        existing.filenames = filenames;
                        (prev != wd).then_some(prev)
                    } else {
                        targets.dirs.insert(dir.clone(), DirWatch { wd, filenames });
                        None
                    };
                    if let Some(prev) = old_wd {
                        targets.wd_to_dir.remove(&prev);
                    }
                    targets.wd_to_dir.insert(wd, dir);
                }
                Err(err) if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
                    debug!(path = %dir.display(), %err, "skipping inotify watch for missing parent directory");
                    if let Some(removed) = targets.dirs.remove(&dir) {
                        targets.wd_to_dir.remove(&removed.wd);
                    }
                }
                Err(err) => {
                    self.watched_paths.store(targets.watched_file_count(), Ordering::Release);
                    self.immutable_paths.store(immutable_count, Ordering::Release);
                    return Err(PlatformError::Io(err));
                }
            }
        }

        self.watched_paths.store(targets.watched_file_count(), Ordering::Release);
        self.immutable_paths.store(immutable_count, Ordering::Release);
        Ok(())
    }

    fn set_suppressed(&self, suppressed: bool) {
        self.suppressed.store(suppressed, Ordering::Release);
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
            detail: Some("inotify + FS_IMMUTABLE_FL".to_owned()),
        }
    }
}

impl Drop for LinuxTamperGuard {
    fn drop(&mut self) {
        self.shutdown_inner(true);
    }
}

fn parent_dir(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    if parent.as_os_str().is_empty() { Some(PathBuf::from(".")) } else { Some(parent.to_path_buf()) }
}

fn map_inotify_err(err: io::Error) -> PlatformError {
    if matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES | libc::ENOSYS | libc::EOPNOTSUPP)) {
        PlatformError::Unavailable(format!("inotify unavailable: {err}"))
    } else {
        PlatformError::Io(err)
    }
}

fn run_tamper_loop(
    inotify_fd: &OwnedFd,
    wakeup_read: BorrowedFd<'_>,
    targets: &Mutex<WatchedTargets>,
    suppressed: &AtomicBool,
    shut_down: &AtomicBool,
    on_tamper: Option<&TamperCallback>,
) {
    let mut buf = [0u8; INOTIFY_READ_BUF_SIZE];

    while !shut_down.load(Ordering::Acquire) {
        let (inotify_ready, wake_ready) = match sys_poll::poll_two(inotify_fd.as_fd(), wakeup_read) {
            Ok(flags) => flags,
            Err(err) => {
                warn!(%err, "tamper guard poll failed");
                break;
            }
        };

        if wake_ready {
            sys_poll::drain_pipe(wakeup_read);
        }
        if shut_down.load(Ordering::Acquire) {
            break;
        }
        if !inotify_ready {
            continue;
        }

        loop {
            match sys::read_fd(inotify_fd.as_fd(), &mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    process_inotify_buffer(&buf[..n], targets, suppressed, on_tamper);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => {
                    warn!(%err, "tamper guard inotify read failed");
                    return;
                }
            }
        }
    }
}

fn process_inotify_buffer(
    buf: &[u8],
    targets: &Mutex<WatchedTargets>,
    suppressed: &AtomicBool,
    on_tamper: Option<&TamperCallback>,
) {
    const HDR_SIZE: usize = std::mem::size_of::<libc::inotify_event>();
    let mut offset = 0usize;

    while offset + HDR_SIZE <= buf.len() {
        #[expect(unsafe_code, reason = "Read unaligned inotify_event header from kernel buffer")]
        // SAFETY: `offset + HDR_SIZE <= buf.len()` ensures `HDR_SIZE` readable bytes at `buf.as_ptr().add(offset)`.
        let event = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<libc::inotify_event>()) };

        let name_len = usize::try_from(event.len).unwrap_or(0);
        let Some(record_end) = offset.checked_add(HDR_SIZE).and_then(|v| v.checked_add(name_len)) else {
            break;
        };
        if record_end > buf.len() {
            break;
        }

        let filename = if name_len > 0 {
            let name_bytes = &buf[offset + HDR_SIZE..record_end];
            CStr::from_bytes_until_nul(name_bytes).ok().map(|c| OsStr::from_bytes(c.to_bytes()))
        } else {
            None
        };

        offset = record_end;

        if suppressed.load(Ordering::Acquire) {
            continue;
        }

        let matched = {
            let guard = targets.lock().unwrap_or_else(PoisonError::into_inner);
            guard.matches(event.wd, filename)
        };
        if matched && let Some(cb) = on_tamper {
            cb();
        }
    }
}

mod sys {
    use super::{AsRawFd, BorrowedFd, CStr, FromRawFd, OwnedFd, io};

    pub(super) fn inotify_init() -> io::Result<OwnedFd> {
        #[expect(unsafe_code, reason = "Initialize non-blocking close-on-exec inotify instance")]
        // SAFETY: `inotify_init1` accepts integer flags and returns a new fd or -1 on error.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        #[expect(unsafe_code, reason = "Take ownership of freshly created inotify fd")]
        // SAFETY: `fd` is a valid open descriptor returned by `inotify_init1`.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub(super) fn inotify_add_watch(inotify_fd: BorrowedFd<'_>, path: &CStr, mask: u32) -> io::Result<libc::c_int> {
        #[expect(unsafe_code, reason = "Register parent directory watch on inotify instance")]
        // SAFETY: `inotify_fd` is valid and `path` is a NUL-terminated C string.
        let wd = unsafe { libc::inotify_add_watch(inotify_fd.as_raw_fd(), path.as_ptr(), mask) };
        if wd < 0 { Err(io::Error::last_os_error()) } else { Ok(wd) }
    }

    pub(super) fn inotify_rm_watch(inotify_fd: BorrowedFd<'_>, wd: libc::c_int) -> io::Result<()> {
        #[expect(unsafe_code, reason = "Remove watch descriptor from inotify instance")]
        // SAFETY: `inotify_fd` is a valid open inotify descriptor.
        let rc = unsafe { libc::inotify_rm_watch(inotify_fd.as_raw_fd(), wd) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub(super) fn read_fd(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
        #[expect(unsafe_code, reason = "Read inotify event records into byte buffer")]
        // SAFETY: `fd` is valid and `buf` provides `buf.len()` writable bytes.
        let rc = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(rc.cast_unsigned()) }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write as _;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use tempfile::{NamedTempFile, TempDir};

    use super::*;

    #[test]
    fn direct_edit_atomic_replace_and_deletion_trigger_tamper_callback() {
        let dir = TempDir::new().expect("create temp dir");
        let target = dir.path().join("hosts");
        fs::write(&target, "initial\n").expect("seed target");

        let (tx, rx) = mpsc::channel();
        let cb: TamperCallback = Arc::new(move || {
            let _ = tx.send(());
        });

        let guard = LinuxTamperGuard::start(Some(cb)).expect("start tamper guard");
        guard
            .update_targets(&[target.clone(), dir.path().join("nonexistent-dir/file")], false)
            .expect("update targets");
        let status = guard.status();
        assert!(status.active);
        assert_eq!(status.watched_paths, 1);
        assert_eq!(status.immutable_paths, 0);

        // 1. Direct file edit.
        fs::write(&target, "edited\n").expect("direct edit");
        rx.recv_timeout(Duration::from_secs(2)).expect("direct edit must trigger tamper");
        while rx.try_recv().is_ok() {}

        // 2. Atomic replace via NamedTempFile::persist.
        let mut temp = NamedTempFile::new_in(dir.path()).expect("temp file");
        temp.write_all(b"replaced\n").expect("write temp");
        temp.persist(&target).expect("persist replacement");
        rx.recv_timeout(Duration::from_secs(2)).expect("atomic replace must trigger tamper");
        while rx.try_recv().is_ok() {}

        // 3. File deletion.
        fs::remove_file(&target).expect("delete target");
        rx.recv_timeout(Duration::from_secs(2)).expect("deletion must trigger tamper");

        guard.record_repair();
        assert_eq!(guard.status().repair_count, 1);

        let start = Instant::now();
        guard.shutdown(false).expect("shutdown");
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(!guard.status().active);
    }

    #[test]
    fn suppressed_mode_ignores_self_writes_until_unsuppressed() {
        let dir = TempDir::new().expect("create temp dir");
        let target = dir.path().join("policy.json");
        fs::write(&target, "{}\n").expect("seed target");

        let (tx, rx) = mpsc::channel();
        let cb: TamperCallback = Arc::new(move || {
            let _ = tx.send(());
        });

        let guard = LinuxTamperGuard::start(Some(cb)).expect("start tamper guard");
        guard.update_targets(std::slice::from_ref(&target), false).expect("update targets");

        guard.set_suppressed(true);
        fs::write(&target, "{\"self\":true}\n").expect("suppressed write");
        assert!(
            rx.recv_timeout(Duration::from_millis(120)).is_err(),
            "suppressed write must not trigger tamper callback"
        );

        guard.set_suppressed(false);
        fs::write(&target, "{\"tamper\":true}\n").expect("unsuppressed write");
        rx.recv_timeout(Duration::from_secs(2)).expect("unsuppressed write must trigger tamper");

        guard.shutdown(true).expect("shutdown");
    }
}
