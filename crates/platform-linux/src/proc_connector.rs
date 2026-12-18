//! Linux netlink process connector (`cn_proc`) fallback application blocker.

use std::io::ErrorKind;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::{self, JoinHandle};

use bastion_core::PolicySnapshot;
use bastion_platform::{AppBlocker, AppEnforcerKind, AppEnforcerStatus, PlatformError};
use tracing::warn;

use crate::app_identity::{
    ProcessKiller, Sha256Cache, SignalProcessKiller, inspect_process_in, sweep_blocked_processes_in,
};
use crate::app_policy::CompiledAppPolicy;
use crate::desktop::DesktopResolver;
use crate::sys_poll;

const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const PROC_CN_MCAST_IGNORE: u32 = 2;
const PROC_EVENT_EXEC: u32 = 0x0000_0002;

const NLMSG_HDRLEN: usize = 16;
const CN_MSG_HDRLEN: usize = 20;
const PROC_EVENT_EXEC_MIN_LEN: usize = 24;
const RECV_BUF_SIZE: usize = 16 * 1024;

/// Builds a netlink connector control packet subscribing (`listen = true`) or unsubscribing
/// (`listen = false`) from kernel process events.
pub fn build_mcast_op_packet(pid: u32, listen: bool) -> Vec<u8> {
    let total_len: u32 = 40; // 16 (nlmsghdr) + 20 (cn_msg) + 4 (proc_cn_mcast_op)
    let nlmsg_type = u16::try_from(libc::NLMSG_DONE).unwrap_or(3);
    let op = if listen { PROC_CN_MCAST_LISTEN } else { PROC_CN_MCAST_IGNORE };

    let mut pkt = Vec::with_capacity(total_len as usize);
    // struct nlmsghdr (16 bytes)
    pkt.extend_from_slice(&total_len.to_ne_bytes());
    pkt.extend_from_slice(&nlmsg_type.to_ne_bytes());
    pkt.extend_from_slice(&0u16.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    pkt.extend_from_slice(&pid.to_ne_bytes());
    // struct cn_msg (20 bytes)
    pkt.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
    pkt.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    pkt.extend_from_slice(&4u16.to_ne_bytes());
    pkt.extend_from_slice(&0u16.to_ne_bytes());
    // enum proc_cn_mcast_op (4 bytes)
    pkt.extend_from_slice(&op.to_ne_bytes());
    pkt
}

/// Parses `PROC_EVENT_EXEC` thread-group IDs (or PIDs) from a netlink connector recv buffer.
pub fn parse_proc_exec_pids(buf: &[u8]) -> Vec<u32> {
    let mut pids = Vec::new();
    let mut offset = 0usize;

    while offset + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes([buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]]) as usize;
        let nlmsg_type = i32::from(u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]));

        if nlmsg_len < NLMSG_HDRLEN {
            break;
        }
        let Some(msg_end) = offset.checked_add(nlmsg_len) else {
            break;
        };
        if msg_end > buf.len() {
            break;
        }

        let aligned = nlmsg_len.checked_add(3).map_or(buf.len(), |n| n & !3);
        let next_offset = offset.saturating_add(aligned);

        if nlmsg_type != libc::NLMSG_NOOP && nlmsg_type != libc::NLMSG_ERROR {
            let payload = &buf[offset + NLMSG_HDRLEN..msg_end];
            if let Some(pid) = parse_cn_exec_payload(payload) {
                pids.push(pid);
            }
        }

        offset = next_offset;
    }

    pids
}

fn parse_cn_exec_payload(payload: &[u8]) -> Option<u32> {
    if payload.len() < CN_MSG_HDRLEN {
        return None;
    }

    let idx = u32::from_ne_bytes(payload[0..4].try_into().ok()?);
    let val = u32::from_ne_bytes(payload[4..8].try_into().ok()?);
    let cn_len = usize::from(u16::from_ne_bytes(payload[16..18].try_into().ok()?));

    if idx != CN_IDX_PROC || val != CN_VAL_PROC || cn_len < PROC_EVENT_EXEC_MIN_LEN {
        return None;
    }
    let ev_end = CN_MSG_HDRLEN.checked_add(cn_len)?;
    if ev_end > payload.len() {
        return None;
    }

    let ev = &payload[CN_MSG_HDRLEN..ev_end];
    let what = u32::from_ne_bytes(ev[0..4].try_into().ok()?);
    if what != PROC_EVENT_EXEC {
        return None;
    }

    let process_pid = i32::from_ne_bytes(ev[16..20].try_into().ok()?);
    let process_tgid = i32::from_ne_bytes(ev[20..24].try_into().ok()?);
    if process_tgid > 0 {
        u32::try_from(process_tgid).ok()
    } else if process_pid > 0 {
        u32::try_from(process_pid).ok()
    } else {
        None
    }
}

/// Linux [`AppBlocker`] enforcing blocks asynchronously via netlink `cn_proc` exec events.
#[derive(Debug)]
pub struct ProcConnectorAppBlocker {
    sock_fd: Arc<OwnedFd>,
    wakeup_write: OwnedFd,
    self_pid: u32,
    policy: Arc<RwLock<Arc<CompiledAppPolicy>>>,
    resolver: DesktopResolver,
    hash_cache: Arc<Mutex<Sha256Cache>>,
    op_lock: Mutex<()>,
    worker: Mutex<Option<JoinHandle<()>>>,
    active: AtomicBool,
    shut_down: Arc<AtomicBool>,
    blocked_exec_count: Arc<AtomicU64>,
}

impl ProcConnectorAppBlocker {
    /// Opens a `NETLINK_CONNECTOR` socket, subscribes to `PROC_EVENT_EXEC`, and spawns the worker thread.
    pub fn start() -> Result<Self, PlatformError> {
        let self_pid = std::process::id();
        let sock_fd = Arc::new(sys::open_proc_connector_socket(self_pid).map_err(map_unavailable_or_io)?);
        let subscribe = build_mcast_op_packet(self_pid, true);
        sys::send_packet(sock_fd.as_fd(), &subscribe).map_err(map_unavailable_or_io)?;

        let (wakeup_read, wakeup_write) = sys_poll::create_wakeup_pipe()?;
        let policy = Arc::new(RwLock::new(Arc::new(CompiledAppPolicy::default())));
        let hash_cache = Arc::new(Mutex::new(Sha256Cache::new()));
        let shut_down = Arc::new(AtomicBool::new(false));
        let blocked_exec_count = Arc::new(AtomicU64::new(0));

        let thread_sock = Arc::clone(&sock_fd);
        let thread_policy = Arc::clone(&policy);
        let thread_cache = Arc::clone(&hash_cache);
        let thread_shutdown = Arc::clone(&shut_down);
        let thread_count = Arc::clone(&blocked_exec_count);

        let handle = thread::Builder::new()
            .name("bastion-proccn".to_owned())
            .spawn(move || {
                run_event_loop(
                    thread_sock.as_fd(),
                    wakeup_read.as_fd(),
                    self_pid,
                    &thread_policy,
                    &thread_cache,
                    &thread_shutdown,
                    &thread_count,
                );
            })
            .map_err(PlatformError::Io)?;

        Ok(Self {
            sock_fd,
            wakeup_write,
            self_pid,
            policy,
            resolver: DesktopResolver::new(),
            hash_cache,
            op_lock: Mutex::new(()),
            worker: Mutex::new(Some(handle)),
            active: AtomicBool::new(false),
            shut_down,
            blocked_exec_count,
        })
    }
}

impl AppBlocker for ProcConnectorAppBlocker {
    fn apply(&self, policy: &PolicySnapshot) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().expect("proc connector op lock poisoned");
        if self.shut_down.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable("proc connector app blocker is shut down".to_owned()));
        }

        let compiled = Arc::new(CompiledAppPolicy::compile(policy.clone(), &self.resolver));
        let is_active = compiled.is_active();
        *self.policy.write().unwrap_or_else(PoisonError::into_inner) = Arc::clone(&compiled);
        self.active.store(is_active, Ordering::Release);

        if is_active {
            let _killed = sweep_blocked_processes_in(
                Path::new("/proc"),
                &compiled,
                self.self_pid,
                &self.hash_cache,
                &SignalProcessKiller,
            );
        }

        Ok(())
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().expect("proc connector op lock poisoned");
        self.shut_down.store(true, Ordering::Release);
        self.active.store(false, Ordering::Release);

        sys_poll::write_wakeup(self.wakeup_write.as_fd());
        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }

        let unsubscribe = build_mcast_op_packet(self.self_pid, false);
        let _ = sys::send_packet(self.sock_fd.as_fd(), &unsubscribe);
        Ok(())
    }

    fn status(&self) -> AppEnforcerStatus {
        let active = self.active.load(Ordering::Acquire);
        let detail = if self.shut_down.load(Ordering::Acquire) {
            Some("proc connector shut down".to_owned())
        } else {
            Some("netlink cn_proc PROC_EVENT_EXEC".to_owned())
        };

        AppEnforcerStatus {
            kind: AppEnforcerKind::ProcConnector,
            active,
            blocked_exec_count: self.blocked_exec_count.load(Ordering::Relaxed),
            detail,
        }
    }
}

impl Drop for ProcConnectorAppBlocker {
    fn drop(&mut self) {
        self.shut_down.store(true, Ordering::Release);
        sys_poll::write_wakeup(self.wakeup_write.as_fd());
        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }
    }
}

fn map_unavailable_or_io(err: std::io::Error) -> PlatformError {
    if matches!(
        err.raw_os_error(),
        Some(
            libc::EPERM | libc::EACCES | libc::EPROTONOSUPPORT | libc::EAFNOSUPPORT | libc::ECONNREFUSED | libc::ENOENT
        )
    ) {
        PlatformError::Unavailable(format!("proc connector unavailable: {err}"))
    } else {
        PlatformError::Io(err)
    }
}

fn run_event_loop(
    sock_fd: BorrowedFd<'_>,
    wakeup_read: BorrowedFd<'_>,
    self_pid: u32,
    policy_lock: &RwLock<Arc<CompiledAppPolicy>>,
    hash_cache: &Mutex<Sha256Cache>,
    shut_down: &AtomicBool,
    blocked_exec_count: &AtomicU64,
) {
    let mut buf = vec![0u8; RECV_BUF_SIZE];

    while !shut_down.load(Ordering::Acquire) {
        let (sock_ready, wake_ready) = match sys_poll::poll_two(sock_fd, wakeup_read) {
            Ok(flags) => flags,
            Err(err) => {
                warn!(%err, "proc connector poll error");
                break;
            }
        };

        if wake_ready {
            sys_poll::drain_pipe(wakeup_read);
            if shut_down.load(Ordering::Acquire) {
                break;
            }
        }

        if !sock_ready {
            continue;
        }

        loop {
            match sys::recv_packet(sock_fd, &mut buf) {
                Ok(0) => return,
                Ok(n) => {
                    for pid in parse_proc_exec_pids(&buf[..n]) {
                        handle_exec_pid(pid, self_pid, policy_lock, hash_cache, blocked_exec_count);
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) if err.raw_os_error() == Some(libc::ENOBUFS) => {
                    // Kernel socket buffer overflowed; sweep running processes to catch any missed execs.
                    let policy = Arc::clone(&*policy_lock.read().unwrap_or_else(PoisonError::into_inner));
                    let killed = sweep_blocked_processes_in(
                        Path::new("/proc"),
                        &policy,
                        self_pid,
                        hash_cache,
                        &SignalProcessKiller,
                    );
                    if !killed.is_empty() {
                        blocked_exec_count.fetch_add(killed.len() as u64, Ordering::Relaxed);
                    }
                }
                Err(err) => {
                    warn!(%err, "proc connector recv error");
                    return;
                }
            }
        }
    }
}

fn handle_exec_pid(
    pid: u32,
    self_pid: u32,
    policy_lock: &RwLock<Arc<CompiledAppPolicy>>,
    hash_cache: &Mutex<Sha256Cache>,
    blocked_exec_count: &AtomicU64,
) {
    if pid <= 1 || pid == self_pid {
        return;
    }

    let policy = Arc::clone(&*policy_lock.read().unwrap_or_else(PoisonError::into_inner));
    if !policy.is_active() {
        return;
    }

    let cache = if policy.needs_sha256() { Some(hash_cache) } else { None };
    let Some(identity) = inspect_process_in(Path::new("/proc"), pid, None, None, cache) else {
        return;
    };

    if policy.is_blocked(&identity.as_identity()) {
        match SignalProcessKiller.kill_process(pid, true) {
            Ok(()) => {
                blocked_exec_count.fetch_add(1, Ordering::Relaxed);
            }
            Err(err) => {
                warn!(pid, %err, "failed to kill blocked exec process via proc connector");
            }
        }
    }
}

mod sys {
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

    use super::CN_IDX_PROC;

    pub(super) fn open_proc_connector_socket(pid: u32) -> io::Result<OwnedFd> {
        #[expect(unsafe_code, reason = "Open AF_NETLINK NETLINK_CONNECTOR datagram socket")]
        // SAFETY: `socket` takes valid domain/type/protocol integers and returns a new fd or -1.
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_CONNECTOR,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        #[expect(unsafe_code, reason = "Take ownership of freshly opened netlink socket fd")]
        // SAFETY: `raw_fd` is a valid newly created socket descriptor.
        let sock = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        #[expect(unsafe_code, reason = "Zero-initialize sockaddr_nl including private padding")]
        // SAFETY: `sockaddr_nl` is a C POD struct where all-zero bytes are valid.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = u16::try_from(libc::AF_NETLINK).unwrap_or(16);
        addr.nl_pid = pid;
        addr.nl_groups = CN_IDX_PROC;

        let addr_len = u32::try_from(std::mem::size_of::<libc::sockaddr_nl>()).unwrap_or(12);
        #[expect(unsafe_code, reason = "Bind netlink connector socket to CN_IDX_PROC group")]
        // SAFETY: `sock` is valid and `addr` points to an initialized `sockaddr_nl` of `addr_len` bytes.
        let rc = unsafe { libc::bind(sock.as_raw_fd(), (&raw const addr).cast::<libc::sockaddr>(), addr_len) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(sock)
    }

    pub(super) fn send_packet(fd: BorrowedFd<'_>, pkt: &[u8]) -> io::Result<()> {
        loop {
            #[expect(unsafe_code, reason = "Send netlink connector control packet")]
            // SAFETY: `fd` is a valid socket and `pkt` provides `pkt.len()` readable bytes.
            let rc = unsafe { libc::send(fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len(), 0) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(());
        }
    }

    pub(super) fn recv_packet(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
        #[expect(unsafe_code, reason = "Receive netlink connector message bytes")]
        // SAFETY: `fd` is a valid socket and `buf` provides `buf.len()` writable bytes.
        let rc = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(rc.cast_unsigned()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_exec_netlink_msg(nlmsg_type: i32, idx: u32, val: u32, what: u32, pid: i32, tgid: i32) -> Vec<u8> {
        let total_len: u32 = 16 + 20 + 24;
        let mut msg = Vec::with_capacity(total_len as usize);
        // nlmsghdr
        msg.extend_from_slice(&total_len.to_ne_bytes());
        msg.extend_from_slice(&(u16::try_from(nlmsg_type).expect("nlmsg_type")).to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        // cn_msg
        msg.extend_from_slice(&idx.to_ne_bytes());
        msg.extend_from_slice(&val.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&24u16.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        // proc_event (exec)
        msg.extend_from_slice(&what.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes()); // cpu
        msg.extend_from_slice(&0u64.to_ne_bytes()); // timestamp_ns
        msg.extend_from_slice(&pid.to_ne_bytes());
        msg.extend_from_slice(&tgid.to_ne_bytes());
        msg
    }

    #[test]
    fn build_mcast_op_packet_encodes_expected_40_byte_netlink_connector_frame() {
        let listen = build_mcast_op_packet(4242, true);
        assert_eq!(listen.len(), 40);
        assert_eq!(u32::from_ne_bytes(listen[0..4].try_into().unwrap()), 40);
        assert_eq!(i32::from(u16::from_ne_bytes(listen[4..6].try_into().unwrap())), libc::NLMSG_DONE);
        assert_eq!(u32::from_ne_bytes(listen[12..16].try_into().unwrap()), 4242);
        assert_eq!(u32::from_ne_bytes(listen[16..20].try_into().unwrap()), CN_IDX_PROC);
        assert_eq!(u32::from_ne_bytes(listen[20..24].try_into().unwrap()), CN_VAL_PROC);
        assert_eq!(u16::from_ne_bytes(listen[32..34].try_into().unwrap()), 4);
        assert_eq!(u32::from_ne_bytes(listen[36..40].try_into().unwrap()), PROC_CN_MCAST_LISTEN);

        let ignore = build_mcast_op_packet(4242, false);
        assert_eq!(u32::from_ne_bytes(ignore[36..40].try_into().unwrap()), PROC_CN_MCAST_IGNORE);
    }

    #[test]
    fn parse_proc_exec_pids_handles_multi_messages_filters_and_truncation() {
        let mut buf = Vec::new();
        // Valid exec with tgid 1234.
        buf.extend_from_slice(&build_exec_netlink_msg(
            libc::NLMSG_DONE,
            CN_IDX_PROC,
            CN_VAL_PROC,
            PROC_EVENT_EXEC,
            1235,
            1234,
        ));
        // Valid exec with tgid 0, fallback to pid 2222.
        buf.extend_from_slice(&build_exec_netlink_msg(
            libc::NLMSG_DONE,
            CN_IDX_PROC,
            CN_VAL_PROC,
            PROC_EVENT_EXEC,
            2222,
            0,
        ));
        // Non-exec event (fork = 1) should be ignored.
        buf.extend_from_slice(&build_exec_netlink_msg(libc::NLMSG_DONE, CN_IDX_PROC, CN_VAL_PROC, 1, 3333, 3333));
        // NLMSG_NOOP should be ignored.
        buf.extend_from_slice(&build_exec_netlink_msg(
            libc::NLMSG_NOOP,
            CN_IDX_PROC,
            CN_VAL_PROC,
            PROC_EVENT_EXEC,
            4444,
            4444,
        ));
        // Wrong connector id should be ignored.
        buf.extend_from_slice(&build_exec_netlink_msg(libc::NLMSG_DONE, 99, CN_VAL_PROC, PROC_EVENT_EXEC, 5555, 5555));
        // Invalid pid <= 0 should be ignored.
        buf.extend_from_slice(&build_exec_netlink_msg(
            libc::NLMSG_DONE,
            CN_IDX_PROC,
            CN_VAL_PROC,
            PROC_EVENT_EXEC,
            0,
            -1,
        ));
        // Valid trailing exec.
        buf.extend_from_slice(&build_exec_netlink_msg(
            libc::NLMSG_DONE,
            CN_IDX_PROC,
            CN_VAL_PROC,
            PROC_EVENT_EXEC,
            6666,
            6666,
        ));

        assert_eq!(parse_proc_exec_pids(&buf), vec![1234, 2222, 6666]);

        // Truncated buffer stops cleanly.
        assert_eq!(parse_proc_exec_pids(&buf[..buf.len() - 5]), vec![1234, 2222]);
        assert_eq!(parse_proc_exec_pids(&[0u8; 8]), Vec::<u32>::new());
    }
}
