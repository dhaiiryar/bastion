//! Linux `systemd-logind` session locker and unlock monitor for Frozen Turkey modes.

use std::fmt;
use std::io::{ErrorKind, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bastion_core::{FrozenMode, FrozenSession};
use bastion_platform::{PlatformError, SessionLocker, SessionLockerKind, SessionLockerStatus};
use tracing::{debug, warn};

use crate::sys_poll;

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
const UNLOCK_SIGNAL_MATCH: &str = "type='signal',interface='org.freedesktop.login1.Session',member='Unlock'";

/// Metadata describing a `systemd-logind` session returned by `loginctl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogindSession {
    pub id: String,
    pub uid: u32,
    pub user: String,
    pub class: String,
    pub session_type: String,
    pub state: String,
    pub locked_hint: bool,
}

/// Abstraction over `systemd-logind` commands so session locking logic can be unit-tested without `logind`.
pub trait LogindRunner: Send + Sync + fmt::Debug {
    /// Verifies that `loginctl` and `systemd-logind` are available on the host.
    fn check_available(&self) -> Result<(), PlatformError>;

    /// Lists current `logind` sessions with their properties.
    fn list_sessions(&self) -> Result<Vec<LogindSession>, PlatformError>;

    /// Locks all lockable sessions via `loginctl lock-sessions`.
    fn lock_sessions(&self) -> Result<(), PlatformError>;

    /// Locks a single session by ID via `loginctl lock-session <id>`.
    fn lock_session(&self, session_id: &str) -> Result<(), PlatformError>;

    /// Terminates a single session by ID via `loginctl terminate-session <id>`.
    fn terminate_session(&self, session_id: &str) -> Result<(), PlatformError>;

    /// Optionally spawns a D-Bus monitor watching `org.freedesktop.login1.Session.Unlock`.
    fn spawn_unlock_monitor(&self) -> Result<Option<Child>, PlatformError> {
        Ok(None)
    }
}

/// Parses session IDs from `loginctl list-sessions --no-legend --no-pager` stdout.
pub fn parse_list_sessions_output(output: &str) -> Vec<String> {
    output.lines().filter_map(|line| line.split_whitespace().next().map(ToOwned::to_owned)).collect()
}

/// Parses `loginctl show-session <id> -p User -p Name -p Class -p Type -p State -p LockedHint` stdout.
pub fn parse_show_session_output(session_id: &str, output: &str) -> Result<LogindSession, PlatformError> {
    let mut uid: Option<u32> = None;
    let mut user = String::new();
    let mut class = String::new();
    let mut session_type = String::new();
    let mut state = String::new();
    let mut locked_hint = false;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "User" => {
                uid = Some(value.parse::<u32>().map_err(|err| PlatformError::CommandFailed {
                    command: format!("loginctl show-session {session_id}"),
                    stderr: format!("invalid User uid `{value}`: {err}"),
                })?);
            }
            "Name" => value.clone_into(&mut user),
            "Class" => value.clone_into(&mut class),
            "Type" => value.clone_into(&mut session_type),
            "State" => value.clone_into(&mut state),
            "LockedHint" => {
                locked_hint = matches!(value.to_ascii_lowercase().as_str(), "yes" | "true" | "1");
            }
            _ => {}
        }
    }

    let uid = uid.ok_or_else(|| PlatformError::CommandFailed {
        command: format!("loginctl show-session {session_id}"),
        stderr: "missing `User=` property in loginctl output".to_owned(),
    })?;

    Ok(LogindSession { id: session_id.to_owned(), uid, user, class, session_type, state, locked_hint })
}

/// Default [`LogindRunner`] invoking the system `loginctl`, `busctl`, and `dbus-monitor` binaries.
#[derive(Debug, Default)]
pub struct SystemLogindRunner;

impl SystemLogindRunner {
    fn run_loginctl(args: &[&str], command_label: &str) -> Result<String, PlatformError> {
        let output = match Command::new("loginctl").args(args).output() {
            Ok(output) => output,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(PlatformError::Unavailable("`loginctl` binary not found".to_owned()));
            }
            Err(err) => return Err(PlatformError::Io(err)),
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(PlatformError::CommandFailed { command: command_label.to_owned(), stderr });
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl LogindRunner for SystemLogindRunner {
    fn check_available(&self) -> Result<(), PlatformError> {
        Self::run_loginctl(&["--version"], "loginctl --version")?;
        Self::run_loginctl(&["list-sessions", "--no-legend", "--no-pager"], "loginctl list-sessions")?;
        Ok(())
    }

    fn list_sessions(&self) -> Result<Vec<LogindSession>, PlatformError> {
        let list_out = Self::run_loginctl(&["list-sessions", "--no-legend", "--no-pager"], "loginctl list-sessions")?;
        let ids = parse_list_sessions_output(&list_out);
        let mut sessions = Vec::with_capacity(ids.len());

        for id in ids {
            let args = [
                "show-session",
                id.as_str(),
                "-p",
                "User",
                "-p",
                "Name",
                "-p",
                "Class",
                "-p",
                "Type",
                "-p",
                "State",
                "-p",
                "LockedHint",
            ];
            let label = format!("loginctl show-session {id}");
            match Self::run_loginctl(&args, &label) {
                Ok(show_out) => sessions.push(parse_show_session_output(&id, &show_out)?),
                Err(PlatformError::CommandFailed { stderr, .. }) if is_missing_session_stderr(&stderr) => {
                    debug!(session_id = %id, %stderr, "ignoring session that vanished during enumeration");
                }
                Err(err) => return Err(err),
            }
        }

        Ok(sessions)
    }

    fn lock_sessions(&self) -> Result<(), PlatformError> {
        Self::run_loginctl(&["lock-sessions"], "loginctl lock-sessions").map(|_| ())
    }

    fn lock_session(&self, session_id: &str) -> Result<(), PlatformError> {
        Self::run_loginctl(&["lock-session", session_id], &format!("loginctl lock-session {session_id}")).map(|_| ())
    }

    fn terminate_session(&self, session_id: &str) -> Result<(), PlatformError> {
        Self::run_loginctl(&["terminate-session", session_id], &format!("loginctl terminate-session {session_id}"))
            .map(|_| ())
    }

    fn spawn_unlock_monitor(&self) -> Result<Option<Child>, PlatformError> {
        match Command::new("busctl")
            .args(["--system", "monitor", "--match", UNLOCK_SIGNAL_MATCH])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => return Ok(Some(child)),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(PlatformError::Io(err)),
        }

        match Command::new("dbus-monitor")
            .args(["--system", UNLOCK_SIGNAL_MATCH])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => Ok(Some(child)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(PlatformError::Io(err)),
        }
    }
}

fn is_missing_session_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no session") || lower.contains("unknown object") || lower.contains("does not exist")
}

#[derive(Debug, Default)]
struct WorkerState {
    mode: Option<FrozenMode>,
    shut_down: bool,
    generation: u64,
}

#[derive(Debug)]
struct SharedState {
    state: Mutex<WorkerState>,
    cvar: Condvar,
}

#[derive(Debug)]
struct MonitorHandle {
    stop: Arc<AtomicBool>,
    wakeup_write: Option<OwnedFd>,
    child: Child,
    reader: Option<JoinHandle<()>>,
}

impl MonitorHandle {
    fn stop_and_reap(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(wakeup) = self.wakeup_write.as_ref() {
            sys_poll::write_wakeup(wakeup.as_fd());
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

/// Linux [`SessionLocker`] backed by `systemd-logind` (`loginctl` and D-Bus `Unlock` monitoring).
#[derive(Debug)]
pub struct LogindSessionLocker<R: LogindRunner = SystemLogindRunner> {
    runner: Arc<R>,
    shared: Arc<SharedState>,
    op_lock: Mutex<()>,
    monitor: Mutex<Option<MonitorHandle>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    relock_count: Arc<AtomicU64>,
    terminated_session_count: Arc<AtomicU64>,
}

impl LogindSessionLocker<SystemLogindRunner> {
    /// Verifies `loginctl` availability and starts the session locker using [`SystemLogindRunner`].
    pub fn start() -> Result<Self, PlatformError> {
        Self::start_with_runner(SystemLogindRunner, DEFAULT_POLL_INTERVAL)
    }
}

impl<R: LogindRunner + 'static> LogindSessionLocker<R> {
    /// Verifies `logind` availability via `runner` and spawns the background enforcement worker.
    pub fn start_with_runner(runner: R, poll_interval: Duration) -> Result<Self, PlatformError> {
        runner.check_available()?;

        let runner = Arc::new(runner);
        let shared = Arc::new(SharedState { state: Mutex::new(WorkerState::default()), cvar: Condvar::new() });
        let relock_count = Arc::new(AtomicU64::new(0));
        let terminated_session_count = Arc::new(AtomicU64::new(0));

        let thread_runner = Arc::clone(&runner);
        let thread_shared = Arc::clone(&shared);
        let thread_relock = Arc::clone(&relock_count);
        let thread_terminated = Arc::clone(&terminated_session_count);

        let handle = thread::Builder::new()
            .name("bastion-session-locker".to_owned())
            .spawn(move || {
                run_worker_loop(&*thread_runner, &thread_shared, poll_interval, &thread_relock, &thread_terminated);
            })
            .map_err(PlatformError::Io)?;

        Ok(Self {
            runner,
            shared,
            op_lock: Mutex::new(()),
            monitor: Mutex::new(None),
            worker: Mutex::new(Some(handle)),
            relock_count,
            terminated_session_count,
        })
    }

    fn stop_monitor(&self) {
        if let Some(handle) = self.monitor.lock().unwrap_or_else(PoisonError::into_inner).take() {
            handle.stop_and_reap();
        }
    }

    fn ensure_unlock_monitor(&self) {
        let mut monitor_guard = self.monitor.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = monitor_guard.as_mut() {
            match existing.child.try_wait() {
                Ok(None) => return,
                Ok(Some(_)) | Err(_) => {
                    if let Some(old) = monitor_guard.take() {
                        old.stop_and_reap();
                    }
                }
            }
        }

        let mut child = match self.runner.spawn_unlock_monitor() {
            Ok(Some(child)) => child,
            Ok(None) => return,
            Err(err) => {
                warn!(%err, "failed to spawn logind unlock monitor; relying on periodic polling");
                return;
            }
        };

        let stop = Arc::new(AtomicBool::new(false));
        let (wakeup_write, reader) = if let Some(stdout) = child.stdout.take()
            && let Ok((wakeup_read, wakeup_write)) = sys_poll::create_wakeup_pipe()
        {
            let thread_stop = Arc::clone(&stop);
            let thread_runner = Arc::clone(&self.runner);
            let thread_shared = Arc::clone(&self.shared);
            let thread_relock = Arc::clone(&self.relock_count);
            let reader = thread::Builder::new()
                .name("bastion-logind-monitor".to_owned())
                .spawn(move || {
                    run_monitor_reader(
                        stdout,
                        wakeup_read.as_fd(),
                        &thread_stop,
                        &*thread_runner,
                        &thread_shared,
                        &thread_relock,
                    );
                })
                .ok();
            (Some(wakeup_write), reader)
        } else {
            (None, None)
        };

        *monitor_guard = Some(MonitorHandle { stop, wakeup_write, child, reader });
    }

    fn set_mode(&self, next_mode: Option<FrozenMode>) {
        let mut guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.mode = next_mode;
        guard.generation = guard.generation.wrapping_add(1);
        self.shared.cvar.notify_all();
    }
}

impl<R: LogindRunner + 'static> SessionLocker for LogindSessionLocker<R> {
    fn apply(&self, frozen: Option<&FrozenSession>) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.shared.state.lock().unwrap_or_else(PoisonError::into_inner).shut_down {
            return Err(PlatformError::Unavailable("logind session locker is shut down".to_owned()));
        }

        match frozen.map(|s| s.mode) {
            Some(FrozenMode::Lock) => {
                self.runner.lock_sessions()?;
                self.set_mode(Some(FrozenMode::Lock));
                self.ensure_unlock_monitor();
            }
            Some(FrozenMode::Logout) => {
                self.stop_monitor();
                let sessions = self.runner.list_sessions()?;
                for session in sessions {
                    if should_terminate_session(&session) {
                        match self.runner.terminate_session(&session.id) {
                            Ok(()) => {
                                self.terminated_session_count.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(err) => {
                                warn!(session_id = %session.id, uid = session.uid, %err, "failed to terminate user session");
                            }
                        }
                    }
                }
                self.set_mode(Some(FrozenMode::Logout));
            }
            Some(FrozenMode::Allowlist) => {
                self.stop_monitor();
                self.set_mode(Some(FrozenMode::Allowlist));
            }
            None => {
                self.stop_monitor();
                self.set_mode(None);
            }
        }

        Ok(())
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.stop_monitor();
        {
            let mut guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.shut_down = true;
            guard.mode = None;
            guard.generation = guard.generation.wrapping_add(1);
            self.shared.cvar.notify_all();
        }
        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }
        Ok(())
    }

    fn status(&self) -> SessionLockerStatus {
        let (active, mode, detail) = {
            let guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.shut_down {
                (false, None, Some("logind session locker shut down".to_owned()))
            } else if let Some(mode) = guard.mode {
                (true, Some(mode), Some(format!("systemd-logind ({mode})")))
            } else {
                (false, None, Some("systemd-logind idle".to_owned()))
            }
        };

        SessionLockerStatus {
            kind: SessionLockerKind::Logind,
            active,
            mode,
            relock_count: self.relock_count.load(Ordering::Relaxed),
            terminated_session_count: self.terminated_session_count.load(Ordering::Relaxed),
            detail,
        }
    }

    fn is_session_locked(&self) -> Result<bool, PlatformError> {
        let sessions = self.runner.list_sessions()?;
        let graphical: Vec<&LogindSession> = sessions.iter().filter(|s| is_graphical_user_session(s)).collect();
        if graphical.is_empty() {
            return Ok(false);
        }
        Ok(graphical.iter().all(|s| s.locked_hint))
    }
}

impl<R: LogindRunner> Drop for LogindSessionLocker<R> {
    fn drop(&mut self) {
        if let Some(handle) = self.monitor.lock().unwrap_or_else(PoisonError::into_inner).take() {
            handle.stop_and_reap();
        }
        {
            let mut guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.shut_down = true;
            guard.mode = None;
            guard.generation = guard.generation.wrapping_add(1);
            self.shared.cvar.notify_all();
        }
        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }
    }
}

fn is_graphical_user_session(session: &LogindSession) -> bool {
    session.uid != 0
        && session.class == "user"
        && matches!(session.session_type.as_str(), "wayland" | "x11" | "mir")
        && matches!(session.state.as_str(), "active" | "online")
}

fn should_relock_session(session: &LogindSession) -> bool {
    session.uid != 0
        && session.class == "user"
        && matches!(session.state.as_str(), "active" | "online")
        && !session.locked_hint
}

fn should_terminate_session(session: &LogindSession) -> bool {
    session.uid != 0 && session.class == "user"
}

fn is_unlock_signal_line(line: &str) -> bool {
    line.contains("Member=Unlock") || line.contains("member=Unlock")
}

fn run_monitor_reader<R: LogindRunner>(
    mut stdout: std::process::ChildStdout,
    wakeup_read: BorrowedFd<'_>,
    stop: &AtomicBool,
    runner: &R,
    shared: &SharedState,
    relock_count: &AtomicU64,
) {
    let mut pending = Vec::new();
    let mut chunk = [0u8; 1024];

    while !stop.load(Ordering::Acquire) {
        let (out_ready, wake_ready) = match sys_poll::poll_two(stdout.as_fd(), wakeup_read) {
            Ok(flags) => flags,
            Err(err) => {
                warn!(%err, "logind unlock monitor poll error");
                break;
            }
        };

        if wake_ready {
            sys_poll::drain_pipe(wakeup_read);
            if stop.load(Ordering::Acquire) {
                break;
            }
        }

        if !out_ready {
            continue;
        }

        match stdout.read(&mut chunk) {
            Ok(0) => {
                if !pending.is_empty() {
                    let line = String::from_utf8_lossy(&pending);
                    handle_monitor_line(&line, runner, shared, relock_count);
                }
                break;
            }
            Ok(n) => {
                pending.extend_from_slice(&chunk[..n]);
                while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
                    let line_bytes: Vec<u8> = pending.drain(..=pos).collect();
                    let line = String::from_utf8_lossy(&line_bytes);
                    handle_monitor_line(&line, runner, shared, relock_count);
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

fn handle_monitor_line<R: LogindRunner>(line: &str, runner: &R, shared: &SharedState, relock_count: &AtomicU64) {
    if !is_unlock_signal_line(line) {
        return;
    }
    let lock_active = {
        let guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
        !guard.shut_down && guard.mode == Some(FrozenMode::Lock)
    };
    if !lock_active {
        return;
    }
    match runner.lock_sessions() {
        Ok(()) => {
            relock_count.fetch_add(1, Ordering::Relaxed);
        }
        Err(err) => {
            warn!(%err, "failed to re-lock sessions after logind Unlock signal");
        }
    }
}

fn run_worker_loop<R: LogindRunner>(
    runner: &R,
    shared: &SharedState,
    poll_interval: Duration,
    relock_count: &AtomicU64,
    terminated_session_count: &AtomicU64,
) {
    let mut guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
    while !guard.shut_down {
        let current_mode = guard.mode;
        let current_gen = guard.generation;
        match current_mode {
            Some(mode @ (FrozenMode::Lock | FrozenMode::Logout)) => {
                let (next_guard, wait_res) =
                    shared.cvar.wait_timeout(guard, poll_interval).unwrap_or_else(PoisonError::into_inner);
                guard = next_guard;
                if guard.shut_down {
                    break;
                }
                if guard.generation != current_gen || !wait_res.timed_out() {
                    continue;
                }
                drop(guard);
                poll_once(runner, shared, mode, current_gen, relock_count, terminated_session_count);
                guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            }
            Some(FrozenMode::Allowlist) | None => {
                guard = shared.cvar.wait(guard).unwrap_or_else(PoisonError::into_inner);
            }
        }
    }
}

fn poll_once<R: LogindRunner>(
    runner: &R,
    shared: &SharedState,
    expected_mode: FrozenMode,
    expected_gen: u64,
    relock_count: &AtomicU64,
    terminated_session_count: &AtomicU64,
) {
    let sessions = match runner.list_sessions() {
        Ok(sessions) => sessions,
        Err(err) => {
            warn!(%err, "failed to list logind sessions during frozen poll");
            return;
        }
    };

    for session in sessions {
        let still_current = {
            let guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            !guard.shut_down && guard.mode == Some(expected_mode) && guard.generation == expected_gen
        };
        if !still_current {
            return;
        }

        match expected_mode {
            FrozenMode::Lock if should_relock_session(&session) => match runner.lock_session(&session.id) {
                Ok(()) => {
                    relock_count.fetch_add(1, Ordering::Relaxed);
                }
                Err(err) => {
                    warn!(session_id = %session.id, uid = session.uid, %err, "failed to re-lock unlocked session");
                }
            },
            FrozenMode::Logout if should_terminate_session(&session) => match runner.terminate_session(&session.id) {
                Ok(()) => {
                    terminated_session_count.fetch_add(1, Ordering::Relaxed);
                }
                Err(err) => {
                    warn!(session_id = %session.id, uid = session.uid, %err, "failed to terminate user session");
                }
            },
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use jiff::Timestamp;

    use super::*;

    #[derive(Debug, Default)]
    struct MockLogindState {
        fail_available: bool,
        sessions: Vec<LogindSession>,
        lock_sessions_calls: usize,
        locked_session_ids: Vec<String>,
        terminated_session_ids: Vec<String>,
        spawn_unlock_command: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, Default)]
    struct MockLogindRunner {
        state: Arc<Mutex<MockLogindState>>,
        spawn_count: Arc<AtomicUsize>,
    }

    impl MockLogindRunner {
        fn with_sessions(sessions: Vec<LogindSession>) -> Self {
            Self {
                state: Arc::new(Mutex::new(MockLogindState { sessions, ..MockLogindState::default() })),
                spawn_count: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl LogindRunner for MockLogindRunner {
        fn check_available(&self) -> Result<(), PlatformError> {
            if self.state.lock().expect("mock lock").fail_available {
                Err(PlatformError::Unavailable("loginctl unavailable".to_owned()))
            } else {
                Ok(())
            }
        }

        fn list_sessions(&self) -> Result<Vec<LogindSession>, PlatformError> {
            Ok(self.state.lock().expect("mock lock").sessions.clone())
        }

        fn lock_sessions(&self) -> Result<(), PlatformError> {
            self.state.lock().expect("mock lock").lock_sessions_calls += 1;
            Ok(())
        }

        fn lock_session(&self, session_id: &str) -> Result<(), PlatformError> {
            let mut guard = self.state.lock().expect("mock lock");
            guard.locked_session_ids.push(session_id.to_owned());
            if let Some(session) = guard.sessions.iter_mut().find(|s| s.id == session_id) {
                session.locked_hint = true;
            }
            Ok(())
        }

        fn terminate_session(&self, session_id: &str) -> Result<(), PlatformError> {
            let mut guard = self.state.lock().expect("mock lock");
            guard.terminated_session_ids.push(session_id.to_owned());
            guard.sessions.retain(|s| s.id != session_id);
            Ok(())
        }

        fn spawn_unlock_monitor(&self) -> Result<Option<Child>, PlatformError> {
            self.spawn_count.fetch_add(1, Ordering::Relaxed);
            let cmd = self.state.lock().expect("mock lock").spawn_unlock_command.clone();
            let Some(args) = cmd else {
                return Ok(None);
            };
            let child = Command::new(&args[0])
                .args(&args[1..])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(PlatformError::Io)?;
            Ok(Some(child))
        }
    }

    fn session_obj(id: &str, uid: u32, user: &str, class: &str, state: &str, locked_hint: bool) -> LogindSession {
        LogindSession {
            id: id.to_owned(),
            uid,
            user: user.to_owned(),
            class: class.to_owned(),
            session_type: "wayland".to_owned(),
            state: state.to_owned(),
            locked_hint,
        }
    }

    fn frozen(mode: FrozenMode) -> FrozenSession {
        FrozenSession {
            mode,
            started_at: Timestamp::from_second(100).expect("ts"),
            end: Timestamp::from_second(1000).expect("ts"),
            allowed_apps: Vec::new(),
        }
    }

    fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if pred() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(pred(), "condition not satisfied within {timeout:?}");
    }

    #[test]
    fn parse_list_sessions_extracts_ids_ignoring_blank_lines() {
        let output = "\
     2 1000 alice seat0 tty2
    c1  120 gdm   seat0 tty1

    15    0 root  -     pts/0
";
        assert_eq!(parse_list_sessions_output(output), vec!["2", "c1", "15"]);
        assert_eq!(parse_list_sessions_output(""), Vec::<String>::new());
    }

    #[test]
    fn parse_show_session_parses_properties_and_rejects_missing_uid() {
        let output = "\
User=1000
Name=alice
Class=user
Type=wayland
State=active
LockedHint=no
";
        let parsed = parse_show_session_output("2", output).expect("parse show-session");
        assert_eq!(
            parsed,
            LogindSession {
                id: "2".to_owned(),
                uid: 1000,
                user: "alice".to_owned(),
                class: "user".to_owned(),
                session_type: "wayland".to_owned(),
                state: "active".to_owned(),
                locked_hint: false,
            }
        );

        let locked_output = "User=1001\nName=bob\nClass=user\nType=x11\nState=online\nLockedHint=yes\n";
        let locked = parse_show_session_output("7", locked_output).expect("parse locked");
        assert!(locked.locked_hint);
        assert_eq!(locked.uid, 1001);

        assert!(parse_show_session_output("bad", "Name=alice\nState=active\n").is_err());
        assert!(parse_show_session_output("bad", "User=notanumber\n").is_err());
    }

    #[test]
    fn start_fails_when_runner_unavailable() {
        let runner = MockLogindRunner {
            state: Arc::new(Mutex::new(MockLogindState { fail_available: true, ..MockLogindState::default() })),
            spawn_count: Arc::default(),
        };
        let err = LogindSessionLocker::start_with_runner(runner, Duration::from_millis(20))
            .expect_err("unavailable logind must fail");
        assert!(matches!(err, PlatformError::Unavailable(_)));
    }

    #[test]
    fn lock_mode_locks_immediately_and_relocks_unlocked_non_root_user_sessions() {
        let runner = MockLogindRunner::with_sessions(vec![
            session_obj("1", 0, "root", "user", "active", false),
            session_obj("c1", 120, "gdm", "greeter", "active", false),
            session_obj("2", 1000, "alice", "user", "active", false),
            session_obj("3", 1001, "bob", "user", "online", true),
        ]);

        let locker =
            LogindSessionLocker::start_with_runner(runner.clone(), Duration::from_millis(20)).expect("start locker");
        assert_eq!(
            locker.status(),
            SessionLockerStatus {
                kind: SessionLockerKind::Logind,
                active: false,
                mode: None,
                relock_count: 0,
                terminated_session_count: 0,
                detail: Some("systemd-logind idle".to_owned()),
            }
        );

        locker.apply(Some(&frozen(FrozenMode::Lock))).expect("apply lock");
        assert_eq!(runner.state.lock().expect("lock").lock_sessions_calls, 1);
        assert_eq!(locker.status().mode, Some(FrozenMode::Lock));
        assert!(locker.status().active);

        // Poll should lock session "2" (non-root user, active, unlocked) but ignore root ("1"), greeter ("c1"), and already-locked ("3").
        wait_until(Duration::from_secs(2), || locker.status().relock_count >= 1);
        {
            let guard = runner.state.lock().expect("lock");
            assert_eq!(guard.locked_session_ids, vec!["2"]);
        }

        // Clearing mode stops active enforcement.
        locker.apply(None).expect("clear");
        assert!(!locker.status().active);
        assert_eq!(locker.status().mode, None);

        locker.shutdown().expect("shutdown");
        assert!(matches!(locker.apply(Some(&frozen(FrozenMode::Lock))), Err(PlatformError::Unavailable(_))));
    }

    #[test]
    fn lock_mode_unlock_monitor_triggers_relock_and_cleans_up_child() {
        let runner = MockLogindRunner {
            state: Arc::new(Mutex::new(MockLogindState {
                spawn_unlock_command: Some(vec![
                    "/bin/sh".to_owned(),
                    "-c".to_owned(),
                    "echo 'Interface=org.freedesktop.login1.Session  Member=Unlock'; exec sleep 30".to_owned(),
                ]),
                ..MockLogindState::default()
            })),
            spawn_count: Arc::default(),
        };

        let locker =
            LogindSessionLocker::start_with_runner(runner.clone(), Duration::from_secs(60)).expect("start locker");

        locker.apply(Some(&frozen(FrozenMode::Lock))).expect("apply lock");
        assert_eq!(runner.spawn_count.load(Ordering::Relaxed), 1);

        // Monitor thread should observe the Unlock line and call lock_sessions() + increment relock_count.
        wait_until(Duration::from_secs(2), || locker.status().relock_count >= 1);
        assert!(runner.state.lock().expect("lock").lock_sessions_calls >= 2);

        // Transitioning to Allowlist or None kills & reaps the monitor child cleanly without blocking for 30s.
        let started = std::time::Instant::now();
        locker.apply(Some(&frozen(FrozenMode::Allowlist))).expect("switch to allowlist");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(locker.status().mode, Some(FrozenMode::Allowlist));
        assert!(locker.status().active);

        locker.shutdown().expect("shutdown");
    }

    #[test]
    fn logout_mode_terminates_only_non_root_user_sessions_and_polls_new_logins() {
        let runner = MockLogindRunner::with_sessions(vec![
            session_obj("1", 0, "root", "user", "active", false),
            session_obj("c1", 120, "gdm", "greeter", "active", false),
            session_obj("2", 1000, "alice", "user", "active", false),
            session_obj("3", 1001, "bob", "user", "online", true),
        ]);

        let locker =
            LogindSessionLocker::start_with_runner(runner.clone(), Duration::from_millis(20)).expect("start locker");

        locker.apply(Some(&frozen(FrozenMode::Logout))).expect("apply logout");
        {
            let guard = runner.state.lock().expect("lock");
            assert_eq!(guard.terminated_session_ids, vec!["2", "3"]);
            assert_eq!(guard.sessions.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), vec!["1", "c1"]);
        }
        assert_eq!(locker.status().terminated_session_count, 2);
        assert_eq!(locker.status().mode, Some(FrozenMode::Logout));
        assert!(locker.status().active);

        // Simulate a newly appearing non-root user session while Logout mode is active.
        runner.state.lock().expect("lock").sessions.push(session_obj("4", 1000, "alice", "user", "active", false));

        wait_until(Duration::from_secs(2), || locker.status().terminated_session_count >= 3);
        {
            let guard = runner.state.lock().expect("lock");
            assert_eq!(guard.terminated_session_ids, vec!["2", "3", "4"]);
        }

        locker.shutdown().expect("shutdown");
        assert!(!locker.status().active);
        assert_eq!(locker.status().mode, None);
    }

    #[test]
    fn is_session_locked_handles_graphical_and_non_graphical_sessions() {
        let make_locker = |sessions: Vec<LogindSession>| {
            let runner = MockLogindRunner::with_sessions(sessions);
            LogindSessionLocker::start_with_runner(runner, Duration::from_secs(60)).expect("start locker")
        };

        // Single unlocked Wayland session -> Ok(false)
        let locker = make_locker(vec![session_obj("2", 1000, "alice", "user", "active", false)]);
        assert!(!locker.is_session_locked().expect("query"));
        locker.shutdown().expect("shutdown");

        // Single locked Wayland session -> Ok(true)
        let locker = make_locker(vec![session_obj("2", 1000, "alice", "user", "active", true)]);
        assert!(locker.is_session_locked().expect("query"));
        locker.shutdown().expect("shutdown");

        // Locked Wayland session + unlocked SSH (tty) session -> Ok(true)
        let mut ssh_session = session_obj("5", 1000, "alice", "user", "active", false);
        ssh_session.session_type = "tty".to_owned();
        let locker = make_locker(vec![session_obj("2", 1000, "alice", "user", "active", true), ssh_session]);
        assert!(locker.is_session_locked().expect("query"));
        locker.shutdown().expect("shutdown");

        // One locked + one unlocked graphical session -> Ok(false)
        let mut x11_session = session_obj("3", 1001, "bob", "user", "online", false);
        x11_session.session_type = "x11".to_owned();
        let locker = make_locker(vec![session_obj("2", 1000, "alice", "user", "active", true), x11_session]);
        assert!(!locker.is_session_locked().expect("query"));
        locker.shutdown().expect("shutdown");

        // No graphical sessions (empty / greeter / root) -> Ok(false)
        let locker = make_locker(vec![]);
        assert!(!locker.is_session_locked().expect("query"));
        locker.shutdown().expect("shutdown");

        let locker = make_locker(vec![
            session_obj("1", 0, "root", "user", "active", true),
            session_obj("c1", 120, "gdm", "greeter", "active", true),
        ]);
        assert!(!locker.is_session_locked().expect("query"));
        locker.shutdown().expect("shutdown");
    }
}
