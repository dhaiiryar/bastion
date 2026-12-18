//! Linux `fanotify` (`FAN_OPEN_EXEC_PERM`) synchronous application blocker.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::io::ErrorKind;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::{self, JoinHandle};

use bastion_core::PolicySnapshot;
use bastion_platform::{AppBlocker, AppEnforcerKind, AppEnforcerStatus, PlatformError};
use tracing::{debug, warn};

use crate::app_identity::{
    Sha256Cache, SignalProcessKiller, inspect_process_in, strip_deleted_suffix_str, sweep_blocked_processes_in,
};
use crate::app_policy::CompiledAppPolicy;
use crate::desktop::DesktopResolver;
use crate::sys_poll;

const FANOTIFY_READ_BUF_SIZE: usize = 8192;

const VIRTUAL_PSEUDOFS: &[&str] = &[
    "proc",
    "sysfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "tracefs",
    "securityfs",
    "debugfs",
    "efivarfs",
    "pstore",
    "bpf",
    "autofs",
    "mqueue",
    "hugetlbfs",
    "configfs",
    "rpc_pipefs",
    "devtmpfs",
    "nsfs",
    "fusectl",
    "ramfs",
];

/// Decoded subset of Linux `struct fanotify_event_metadata`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FanotifyEventMeta {
    pub mask: u64,
    pub fd: i32,
    pub pid: i32,
}

const _: () = assert!(std::mem::size_of::<libc::fanotify_event_metadata>() == 24);

/// Parses `/proc/self/mountinfo` into deduplicated mount points backed by non-virtual filesystems.
pub fn parse_executable_mount_points(mountinfo: &str) -> Vec<PathBuf> {
    let mut mounts = Vec::new();
    let mut seen = HashSet::new();

    for line in mountinfo.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((left, right)) = trimmed.split_once(" - ") else {
            continue;
        };
        let mut left_fields = left.split(' ');
        // Field 5 (0-based index 4) is the mount point in `/proc/self/mountinfo`.
        let Some(raw_mount_point) = left_fields.nth(4) else {
            continue;
        };
        let Some(fstype) = right.split(' ').next() else {
            continue;
        };
        if raw_mount_point.is_empty() || fstype.is_empty() || VIRTUAL_PSEUDOFS.contains(&fstype) {
            continue;
        }

        let mount_path = PathBuf::from(unescape_mountinfo_path(raw_mount_point));
        if seen.insert(mount_path.clone()) {
            mounts.push(mount_path);
        }
    }

    mounts
}

fn unescape_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && let (Some(a), Some(b), Some(c)) =
                (octal_digit(bytes[i + 1]), octal_digit(bytes[i + 2]), octal_digit(bytes[i + 3]))
        {
            out.push((a << 6) | (b << 3) | c);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

const fn octal_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'7' => Some(b - b'0'),
        _ => None,
    }
}

/// Safely decodes one `fanotify_event_metadata` record from the front of `buf`.
///
/// Returns the parsed metadata and the `event_len` byte offset to advance to the next record.
pub fn parse_event_metadata(buf: &[u8]) -> Option<(FanotifyEventMeta, usize)> {
    const META_SIZE: usize = std::mem::size_of::<libc::fanotify_event_metadata>();
    if buf.len() < META_SIZE {
        return None;
    }

    let event_len = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
    let vers = buf[4];
    let metadata_len = u16::from_ne_bytes(buf[6..8].try_into().ok()?) as usize;
    let mask = u64::from_ne_bytes(buf[8..16].try_into().ok()?);
    let fd = i32::from_ne_bytes(buf[16..20].try_into().ok()?);
    let pid = i32::from_ne_bytes(buf[20..24].try_into().ok()?);

    if vers != libc::FANOTIFY_METADATA_VERSION
        || metadata_len < META_SIZE
        || event_len < metadata_len
        || event_len > buf.len()
    {
        return None;
    }

    Some((FanotifyEventMeta { mask, fd, pid }, event_len))
}

/// Linux [`AppBlocker`] enforcing blocks synchronously via `fanotify` `FAN_OPEN_EXEC_PERM`.
#[derive(Debug)]
pub struct FanotifyAppBlocker {
    fan_fd: Arc<OwnedFd>,
    wakeup_write: OwnedFd,
    policy: Arc<RwLock<Arc<CompiledAppPolicy>>>,
    resolver: DesktopResolver,
    hash_cache: Arc<Mutex<Sha256Cache>>,
    op_lock: Mutex<()>,
    marked_mounts: Mutex<HashSet<PathBuf>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    active: AtomicBool,
    shut_down: Arc<AtomicBool>,
    blocked_exec_count: Arc<AtomicU64>,
}

impl FanotifyAppBlocker {
    /// Initializes `fanotify`, verifies `/proc/self/mountinfo` is readable, and spawns the event thread.
    pub fn start() -> Result<Self, PlatformError> {
        let _mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
        let fan_fd = Arc::new(sys::fanotify_init().map_err(map_unavailable_or_io)?);
        let (wakeup_read, wakeup_write) = sys_poll::create_wakeup_pipe()?;

        let policy = Arc::new(RwLock::new(Arc::new(CompiledAppPolicy::default())));
        let hash_cache = Arc::new(Mutex::new(Sha256Cache::new()));
        let shut_down = Arc::new(AtomicBool::new(false));
        let blocked_exec_count = Arc::new(AtomicU64::new(0));

        let thread_fan = Arc::clone(&fan_fd);
        let thread_policy = Arc::clone(&policy);
        let thread_cache = Arc::clone(&hash_cache);
        let thread_shutdown = Arc::clone(&shut_down);
        let thread_count = Arc::clone(&blocked_exec_count);

        let handle = thread::Builder::new()
            .name("bastion-fanotify".to_owned())
            .spawn(move || {
                run_event_loop(
                    &thread_fan,
                    wakeup_read.as_fd(),
                    &thread_policy,
                    &thread_cache,
                    &thread_shutdown,
                    &thread_count,
                );
            })
            .map_err(PlatformError::Io)?;

        Ok(Self {
            fan_fd,
            wakeup_write,
            policy,
            resolver: DesktopResolver::new(),
            hash_cache,
            op_lock: Mutex::new(()),
            marked_mounts: Mutex::new(HashSet::new()),
            worker: Mutex::new(Some(handle)),
            active: AtomicBool::new(false),
            shut_down,
            blocked_exec_count,
        })
    }

    fn mark_current_mounts(&self) -> Result<(), PlatformError> {
        let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
        let mounts = parse_executable_mount_points(&mountinfo);
        if mounts.is_empty() {
            return Err(PlatformError::Unavailable(
                "no executable mount points found in /proc/self/mountinfo".to_owned(),
            ));
        }

        let mut marked = self.marked_mounts.lock().unwrap_or_else(PoisonError::into_inner);
        let mut succeeded = 0usize;
        let mut last_err: Option<std::io::Error> = None;

        for mount in mounts {
            if marked.contains(&mount) {
                succeeded += 1;
                continue;
            }
            let Ok(c_path) = CString::new(mount.as_os_str().as_bytes()) else {
                continue;
            };
            match sys::fanotify_mark_add(self.fan_fd.as_fd(), &c_path) {
                Ok(()) => {
                    marked.insert(mount);
                    succeeded += 1;
                }
                Err(err) => {
                    debug!(path = %mount.display(), %err, "skipping fanotify mark on mount");
                    last_err = Some(err);
                }
            }
        }

        if succeeded == 0
            && let Some(err) = last_err
        {
            return Err(map_unavailable_or_io(err));
        }

        Ok(())
    }
}

impl AppBlocker for FanotifyAppBlocker {
    fn apply(&self, policy: &PolicySnapshot) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().expect("fanotify op lock poisoned");
        if self.shut_down.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable("fanotify app blocker is shut down".to_owned()));
        }

        let compiled = Arc::new(CompiledAppPolicy::compile(policy.clone(), &self.resolver));
        let is_active = compiled.is_active();
        *self.policy.write().unwrap_or_else(PoisonError::into_inner) = Arc::clone(&compiled);

        if is_active {
            self.mark_current_mounts()?;
            self.active.store(true, Ordering::Release);
            let _killed = sweep_blocked_processes_in(
                Path::new("/proc"),
                &compiled,
                std::process::id(),
                &self.hash_cache,
                &SignalProcessKiller,
            );
        } else {
            sys::fanotify_mark_flush(self.fan_fd.as_fd()).map_err(PlatformError::Io)?;
            self.marked_mounts.lock().unwrap_or_else(PoisonError::into_inner).clear();
            self.active.store(false, Ordering::Release);
        }

        Ok(())
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().expect("fanotify op lock poisoned");
        self.shut_down.store(true, Ordering::Release);
        self.active.store(false, Ordering::Release);

        sys_poll::write_wakeup(self.wakeup_write.as_fd());
        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }

        let flush_res = sys::fanotify_mark_flush(self.fan_fd.as_fd());
        self.marked_mounts.lock().unwrap_or_else(PoisonError::into_inner).clear();
        flush_res.map_err(PlatformError::Io)
    }

    fn status(&self) -> AppEnforcerStatus {
        let active = self.active.load(Ordering::Acquire);
        let detail = if self.shut_down.load(Ordering::Acquire) {
            Some("fanotify shut down".to_owned())
        } else {
            Some("fanotify FAN_OPEN_EXEC_PERM".to_owned())
        };

        AppEnforcerStatus {
            kind: AppEnforcerKind::Fanotify,
            active,
            blocked_exec_count: self.blocked_exec_count.load(Ordering::Relaxed),
            detail,
        }
    }
}

impl Drop for FanotifyAppBlocker {
    fn drop(&mut self) {
        self.shut_down.store(true, Ordering::Release);
        sys_poll::write_wakeup(self.wakeup_write.as_fd());
        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }
    }
}

fn map_unavailable_or_io(err: std::io::Error) -> PlatformError {
    if matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES | libc::ENOSYS | libc::EOPNOTSUPP)) {
        PlatformError::Unavailable(format!("fanotify unavailable: {err}"))
    } else {
        PlatformError::Io(err)
    }
}

fn run_event_loop(
    fan_fd: &OwnedFd,
    wakeup_read: BorrowedFd<'_>,
    policy: &RwLock<Arc<CompiledAppPolicy>>,
    hash_cache: &Mutex<Sha256Cache>,
    shut_down: &AtomicBool,
    blocked_exec_count: &AtomicU64,
) {
    let self_pid = std::process::id();
    let mut buf = [0u8; FANOTIFY_READ_BUF_SIZE];

    while !shut_down.load(Ordering::Acquire) {
        let (fan_ready, wake_ready) = match sys_poll::poll_two(fan_fd.as_fd(), wakeup_read) {
            Ok(flags) => flags,
            Err(err) => {
                warn!(%err, "fanotify poll error");
                break;
            }
        };

        if wake_ready {
            sys_poll::drain_pipe(wakeup_read);
            if shut_down.load(Ordering::Acquire) {
                break;
            }
        }

        if !fan_ready {
            continue;
        }

        loop {
            match sys::read_fd(fan_fd.as_fd(), &mut buf) {
                Ok(0) => return,
                Ok(n) => {
                    process_event_buffer(fan_fd.as_fd(), &buf[..n], self_pid, policy, hash_cache, blocked_exec_count);
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => {
                    warn!(%err, "fanotify read error");
                    return;
                }
            }
        }
    }
}

fn process_event_buffer(
    fan_fd: BorrowedFd<'_>,
    buf: &[u8],
    self_pid: u32,
    policy: &RwLock<Arc<CompiledAppPolicy>>,
    hash_cache: &Mutex<Sha256Cache>,
    blocked_exec_count: &AtomicU64,
) {
    let mut offset = 0;
    while offset < buf.len() {
        let Some((meta, consumed)) = parse_event_metadata(&buf[offset..]) else {
            break;
        };
        offset += consumed;

        let owned_event_fd = sys::wrap_event_fd(meta.fd);
        if (meta.mask & libc::FAN_OPEN_EXEC_PERM) == 0 || owned_event_fd.is_none() {
            continue;
        }

        let allow = evaluate_exec_event(meta.pid, meta.fd, self_pid, policy, hash_cache);
        if let Err(err) = sys::write_response(fan_fd, meta.fd, allow) {
            warn!(pid = meta.pid, %err, "failed to write fanotify response");
        } else if !allow {
            blocked_exec_count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn evaluate_exec_event(
    raw_pid: i32,
    raw_fd: i32,
    self_pid: u32,
    policy_lock: &RwLock<Arc<CompiledAppPolicy>>,
    hash_cache: &Mutex<Sha256Cache>,
) -> bool {
    let Ok(pid) = u32::try_from(raw_pid) else {
        return true;
    };
    if pid <= 1 || pid == self_pid {
        return true;
    }

    let policy = Arc::clone(&*policy_lock.read().unwrap_or_else(PoisonError::into_inner));
    if !policy.is_active() {
        return true;
    }

    let fd_proc_path = PathBuf::from(format!("/proc/self/fd/{raw_fd}"));
    let exe_override =
        fs::read_link(&fd_proc_path).ok().map(|path| PathBuf::from(strip_deleted_suffix_str(&path.to_string_lossy())));

    let cache = if policy.needs_sha256() { Some(hash_cache) } else { None };
    let Some(identity) = inspect_process_in(Path::new("/proc"), pid, exe_override, Some(&fd_proc_path), cache) else {
        return true;
    };

    !policy.is_blocked(&identity.as_identity())
}

mod sys {
    use std::ffi::CStr;
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

    pub(super) fn fanotify_init() -> io::Result<OwnedFd> {
        let flags = libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
        let event_flags = (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC).cast_unsigned();
        #[expect(unsafe_code, reason = "Linux fanotify_init syscall wrapper")]
        // SAFETY: `fanotify_init` takes integer flags and returns a new file descriptor or -1 on error.
        let fd = unsafe { libc::fanotify_init(flags, event_flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        #[expect(unsafe_code, reason = "Take ownership of freshly created fanotify fd")]
        // SAFETY: `fd` is a valid, newly allocated file descriptor returned by `fanotify_init`.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub(super) fn fanotify_mark_add(fan_fd: BorrowedFd<'_>, path: &CStr) -> io::Result<()> {
        let rc = call_fanotify_mark(
            fan_fd,
            libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
            libc::FAN_OPEN_EXEC_PERM,
            Some(path),
        );
        match rc {
            Ok(()) => Ok(()),
            Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENODEV | libc::EOPNOTSUPP)) => {
                call_fanotify_mark(
                    fan_fd,
                    libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
                    libc::FAN_OPEN_EXEC_PERM,
                    Some(path),
                )
            }
            Err(err) => Err(err),
        }
    }

    pub(super) fn fanotify_mark_flush(fan_fd: BorrowedFd<'_>) -> io::Result<()> {
        let fs_res = call_fanotify_mark(fan_fd, libc::FAN_MARK_FLUSH | libc::FAN_MARK_FILESYSTEM, 0, None);
        let mount_res = call_fanotify_mark(fan_fd, libc::FAN_MARK_FLUSH | libc::FAN_MARK_MOUNT, 0, None);

        for res in [fs_res, mount_res] {
            if let Err(err) = res
                && !matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENODEV | libc::EOPNOTSUPP))
            {
                return Err(err);
            }
        }
        Ok(())
    }

    fn call_fanotify_mark(
        fan_fd: BorrowedFd<'_>,
        flags: libc::c_uint,
        mask: u64,
        path: Option<&CStr>,
    ) -> io::Result<()> {
        let path_ptr = path.map_or(std::ptr::null(), CStr::as_ptr);
        #[expect(unsafe_code, reason = "Linux fanotify_mark syscall wrapper")]
        // SAFETY: `fan_fd` is a valid borrowed fd and `path_ptr` is either null or a valid NUL-terminated string.
        let rc = unsafe { libc::fanotify_mark(fan_fd.as_raw_fd(), flags, mask, libc::AT_FDCWD, path_ptr) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub(super) fn write_response(fan_fd: BorrowedFd<'_>, event_fd: i32, allow: bool) -> io::Result<()> {
        let resp =
            libc::fanotify_response { fd: event_fd, response: if allow { libc::FAN_ALLOW } else { libc::FAN_DENY } };
        let ptr = (&raw const resp).cast::<libc::c_void>();
        let len = std::mem::size_of::<libc::fanotify_response>();

        loop {
            #[expect(unsafe_code, reason = "Write fanotify_response decision struct to fanotify fd")]
            // SAFETY: `fan_fd` is valid and `ptr` points to an initialized `fanotify_response` of `len` bytes.
            let written = unsafe { libc::write(fan_fd.as_raw_fd(), ptr, len) };
            if written < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(());
        }
    }

    pub(super) fn read_fd(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
        #[expect(unsafe_code, reason = "Read raw event bytes from fanotify fd")]
        // SAFETY: `fd` is valid and `buf` provides `buf.len()` writable bytes.
        let rc = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(rc.cast_unsigned()) }
    }

    pub(super) fn wrap_event_fd(raw_fd: i32) -> Option<OwnedFd> {
        if raw_fd < 0 {
            return None;
        }
        #[expect(unsafe_code, reason = "Take ownership of event fd received from fanotify read")]
        // SAFETY: `raw_fd >= 0` is a newly opened event descriptor delivered by the kernel for this event.
        Some(unsafe { OwnedFd::from_raw_fd(raw_fd) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_event(event_len: u32, vers: u8, metadata_len: u16, mask: u64, fd: i32, pid: i32) -> Vec<u8> {
        let mut buf = Vec::with_capacity(event_len as usize);
        buf.extend_from_slice(&event_len.to_ne_bytes());
        buf.push(vers);
        buf.push(0);
        buf.extend_from_slice(&metadata_len.to_ne_bytes());
        buf.extend_from_slice(&mask.to_ne_bytes());
        buf.extend_from_slice(&fd.to_ne_bytes());
        buf.extend_from_slice(&pid.to_ne_bytes());
        if buf.len() < event_len as usize {
            buf.resize(event_len as usize, 0);
        }
        buf
    }

    #[test]
    fn parse_executable_mount_points_filters_pseudofs_unescapes_and_dedups() {
        let mountinfo = "\
22 28 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw
23 28 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:6 - sysfs sysfs rw
28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
35 28 259:3 / /home rw,relatime shared:12 - btrfs /dev/nvme0n1p3 rw,subvol=/@home
36 35 259:3 / /home rw,relatime shared:12 - btrfs /dev/nvme0n1p3 rw,subvol=/@home
40 28 0:38 / /mnt/My\\040Drive rw,relatime shared:15 - ext4 /dev/sdb1 rw
41 28 0:39 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw
42 28 0:40 / /run/user/1000/gvfs rw,nosuid,nodev - fuse.gvfsd-fuse gvfsd-fuse rw
";

        let mounts = parse_executable_mount_points(mountinfo);
        assert_eq!(
            mounts,
            vec![
                PathBuf::from("/"),
                PathBuf::from("/home"),
                PathBuf::from("/mnt/My Drive"),
                PathBuf::from("/run/user/1000/gvfs"),
            ]
        );
    }

    #[test]
    fn parse_event_metadata_handles_valid_multi_truncated_bad_version_and_nofd() {
        let ev1 = encode_event(24, libc::FANOTIFY_METADATA_VERSION, 24, libc::FAN_OPEN_EXEC_PERM, 7, 1234);
        let ev2 = encode_event(32, libc::FANOTIFY_METADATA_VERSION, 24, libc::FAN_OPEN_EXEC_PERM, libc::FAN_NOFD, 5678);

        let mut combined = Vec::new();
        combined.extend_from_slice(&ev1);
        combined.extend_from_slice(&ev2);

        let (m1, adv1) = parse_event_metadata(&combined).expect("parse ev1");
        assert_eq!(adv1, 24);
        assert_eq!(m1, FanotifyEventMeta { mask: libc::FAN_OPEN_EXEC_PERM, fd: 7, pid: 1234 });

        let (m2, adv2) = parse_event_metadata(&combined[adv1..]).expect("parse ev2");
        assert_eq!(adv2, 32);
        assert_eq!(m2, FanotifyEventMeta { mask: libc::FAN_OPEN_EXEC_PERM, fd: libc::FAN_NOFD, pid: 5678 });

        // Truncated buffer.
        assert!(parse_event_metadata(&ev1[..23]).is_none());
        // event_len exceeding buffer length.
        let oversized = encode_event(40, libc::FANOTIFY_METADATA_VERSION, 24, libc::FAN_OPEN_EXEC_PERM, 7, 1);
        assert!(parse_event_metadata(&oversized[..24]).is_none());
        // Bad metadata version.
        let bad_ver = encode_event(24, libc::FANOTIFY_METADATA_VERSION + 1, 24, libc::FAN_OPEN_EXEC_PERM, 7, 1);
        assert!(parse_event_metadata(&bad_ver).is_none());
    }
}
