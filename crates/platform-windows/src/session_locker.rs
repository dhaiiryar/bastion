//! Windows session locking and logoff enforcement for Frozen Turkey modes.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bastion_core::{FrozenMode, FrozenSession};
use bastion_platform::{PlatformError, SessionLocker, SessionLockerKind, SessionLockerStatus};
use tracing::warn;

use crate::cmd_util::{run_command_stdout, run_powershell};

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Metadata describing a Windows Terminal Services / desktop session parsed from `query session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSession {
    pub id: u32,
    pub session_name: String,
    pub username: String,
    pub state: String,
}

/// Abstraction over Windows session commands for cross-platform unit testing.
pub trait WindowsSessionRunner: Send + Sync + fmt::Debug {
    /// Verifies that Windows session control commands are accessible.
    fn check_available(&self) -> Result<(), PlatformError>;

    /// Enumerates active/disconnected Windows user and service sessions.
    fn list_sessions(&self) -> Result<Vec<WindowsSession>, PlatformError>;

    /// Returns whether the interactive Windows workstation is currently locked (`LogonUI.exe` active).
    fn is_workstation_locked(&self) -> Result<bool, PlatformError>;

    /// Locks the active interactive workstation (`rundll32.exe user32.dll,LockWorkStation`).
    fn lock_workstation(&self) -> Result<(), PlatformError>;

    /// Logs off the specified session ID (`logoff <id>`).
    fn logoff_session(&self, session_id: u32) -> Result<(), PlatformError>;
}

/// Default [`WindowsSessionRunner`] backed by `rundll32.exe`, `query session`, PowerShell, and `logoff`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemWindowsSessionRunner;

impl WindowsSessionRunner for SystemWindowsSessionRunner {
    fn check_available(&self) -> Result<(), PlatformError> {
        run_command_stdout("query", &["session"]).map(|_| ())
    }

    fn list_sessions(&self) -> Result<Vec<WindowsSession>, PlatformError> {
        let out = run_command_stdout("query", &["session"])?;
        Ok(parse_query_session_output(&out))
    }

    fn is_workstation_locked(&self) -> Result<bool, PlatformError> {
        let out = run_powershell(
            "if (Get-Process -Name LogonUI -ErrorAction SilentlyContinue) { 'locked' } else { 'unlocked' }",
        )?;
        Ok(out.trim().eq_ignore_ascii_case("locked"))
    }

    fn lock_workstation(&self) -> Result<(), PlatformError> {
        run_command_stdout("rundll32.exe", &["user32.dll,LockWorkStation"]).map(|_| ())
    }

    fn logoff_session(&self, session_id: u32) -> Result<(), PlatformError> {
        let id_str = session_id.to_string();
        run_command_stdout("logoff", &[&id_str]).map(|_| ())
    }
}

/// Parses `query session` stdout into [`WindowsSession`] records.
pub fn parse_query_session_output(output: &str) -> Vec<WindowsSession> {
    let mut sessions = Vec::new();
    let mut username_col: Option<usize> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        let upper = line.to_ascii_uppercase();
        if upper.contains("SESSIONNAME") && upper.contains("ID") && upper.contains("STATE") {
            username_col = upper.find("USERNAME");
            continue;
        }

        let tokens: Vec<(usize, &str)> = token_positions(line);
        if tokens.len() < 3 {
            continue;
        }

        let Some(id_pos) = tokens.iter().position(|(idx, tok)| {
            tok.parse::<u32>().is_ok()
                && tokens.iter().find(|(j, _)| j > idx).is_some_and(|(_, st)| is_session_state(st))
        }) else {
            continue;
        };

        let Ok(id) = tokens[id_pos].1.parse::<u32>() else {
            continue;
        };
        let state = tokens[id_pos + 1].1.to_owned();

        let (session_name, username) = match id_pos {
            0 => (String::new(), String::new()),
            1 => {
                let (col, tok) = tokens[0];
                let clean_tok = tok.strip_prefix('>').unwrap_or(tok);
                let is_user_by_col = username_col.is_some_and(|ucol| col + 2 >= ucol);
                let is_system_session = matches!(clean_tok.to_ascii_lowercase().as_str(), "services" | "console")
                    || clean_tok.to_ascii_lowercase().starts_with("rdp-tcp");
                if is_user_by_col && !is_system_session {
                    (String::new(), clean_tok.to_owned())
                } else {
                    (clean_tok.to_owned(), String::new())
                }
            }
            _ => {
                let sname = tokens[0].1.strip_prefix('>').unwrap_or(tokens[0].1).to_owned();
                let uname = tokens[1].1.to_owned();
                (sname, uname)
            }
        };

        sessions.push(WindowsSession { id, session_name, username, state });
    }

    sessions
}

fn token_positions(line: &str) -> Vec<(usize, &str)> {
    let mut result = Vec::new();
    let mut in_word = false;
    let mut start = 0usize;

    for (idx, ch) in line.char_indices() {
        if ch.is_whitespace() {
            if in_word {
                result.push((start, &line[start..idx]));
                in_word = false;
            }
        } else if !in_word {
            start = idx;
            in_word = true;
        }
    }
    if in_word {
        result.push((start, &line[start..]));
    }
    result
}

fn is_session_state(token: &str) -> bool {
    matches!(
        token.to_ascii_lowercase().as_str(),
        "active" | "disc" | "listen" | "conn" | "connq" | "shadow" | "idle" | "down" | "init"
    )
}

fn should_logoff_session(session: &WindowsSession) -> bool {
    session.id != 0
        && session.id != 65_536
        && !session.username.trim().is_empty()
        && !session.state.eq_ignore_ascii_case("listen")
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

/// Windows [`SessionLocker`] supporting workstation lock, session logoff, and allowlist Frozen modes.
#[derive(Debug)]
pub struct WindowsSessionLocker<R: WindowsSessionRunner = SystemWindowsSessionRunner> {
    runner: Arc<R>,
    shared: Arc<SharedState>,
    op_lock: Mutex<()>,
    worker: Mutex<Option<JoinHandle<()>>>,
    relock_count: Arc<AtomicU64>,
    terminated_session_count: Arc<AtomicU64>,
}

impl WindowsSessionLocker<SystemWindowsSessionRunner> {
    /// Verifies session tooling availability and starts the locker with [`SystemWindowsSessionRunner`].
    pub fn start() -> Result<Self, PlatformError> {
        Self::start_with_runner(SystemWindowsSessionRunner, DEFAULT_POLL_INTERVAL)
    }
}

impl<R: WindowsSessionRunner> WindowsSessionLocker<R> {
    fn set_mode(&self, next_mode: Option<FrozenMode>) {
        let mut guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.mode = next_mode;
        guard.generation = guard.generation.wrapping_add(1);
        self.shared.cvar.notify_all();
    }

    fn shutdown_inner(&self) {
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

impl<R: WindowsSessionRunner + 'static> WindowsSessionLocker<R> {
    /// Verifies session tooling availability via `runner` and spawns the enforcement worker thread.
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
            .name("bastion-win-session-locker".to_owned())
            .spawn(move || {
                run_worker_loop(&*thread_runner, &thread_shared, poll_interval, &thread_relock, &thread_terminated);
            })
            .map_err(PlatformError::Io)?;

        Ok(Self {
            runner,
            shared,
            op_lock: Mutex::new(()),
            worker: Mutex::new(Some(handle)),
            relock_count,
            terminated_session_count,
        })
    }
}

impl<R: WindowsSessionRunner + 'static> SessionLocker for WindowsSessionLocker<R> {
    fn apply(&self, frozen: Option<&FrozenSession>) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.shared.state.lock().unwrap_or_else(PoisonError::into_inner).shut_down {
            return Err(PlatformError::Unavailable("Windows session locker is shut down".to_owned()));
        }

        match frozen.map(|s| s.mode) {
            Some(FrozenMode::Lock) => {
                self.runner.lock_workstation()?;
                self.set_mode(Some(FrozenMode::Lock));
            }
            Some(FrozenMode::Logout) => {
                let sessions = self.runner.list_sessions()?;
                for session in sessions {
                    if should_logoff_session(&session) {
                        match self.runner.logoff_session(session.id) {
                            Ok(()) => {
                                self.terminated_session_count.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(err) => {
                                warn!(session_id = session.id, username = %session.username, %err, "failed to log off Windows user session");
                            }
                        }
                    }
                }
                self.set_mode(Some(FrozenMode::Logout));
            }
            Some(FrozenMode::Allowlist) => {
                self.set_mode(Some(FrozenMode::Allowlist));
            }
            None => {
                self.set_mode(None);
            }
        }

        Ok(())
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.shutdown_inner();
        Ok(())
    }

    fn status(&self) -> SessionLockerStatus {
        let (active, mode, detail) = {
            let guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.shut_down {
                (false, None, Some("Windows session locker shut down".to_owned()))
            } else if let Some(mode) = guard.mode {
                (true, Some(mode), Some(format!("Windows session ({mode})")))
            } else {
                (false, None, Some("Windows session idle".to_owned()))
            }
        };

        SessionLockerStatus {
            kind: SessionLockerKind::WindowsSession,
            active,
            mode,
            relock_count: self.relock_count.load(Ordering::Relaxed),
            terminated_session_count: self.terminated_session_count.load(Ordering::Relaxed),
            detail,
        }
    }
}

impl<R: WindowsSessionRunner> Drop for WindowsSessionLocker<R> {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn run_worker_loop<R: WindowsSessionRunner>(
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

fn poll_once<R: WindowsSessionRunner>(
    runner: &R,
    shared: &SharedState,
    expected_mode: FrozenMode,
    expected_gen: u64,
    relock_count: &AtomicU64,
    terminated_session_count: &AtomicU64,
) {
    match expected_mode {
        FrozenMode::Lock => match runner.is_workstation_locked() {
            Ok(true) => {}
            Ok(false) => {
                let still_current = {
                    let guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
                    !guard.shut_down && guard.mode == Some(FrozenMode::Lock) && guard.generation == expected_gen
                };
                if still_current {
                    match runner.lock_workstation() {
                        Ok(()) => {
                            relock_count.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(err) => {
                            warn!(%err, "failed to re-lock unlocked Windows workstation");
                        }
                    }
                }
            }
            Err(err) => {
                warn!(%err, "failed to query Windows workstation lock state");
            }
        },
        FrozenMode::Logout => {
            let sessions = match runner.list_sessions() {
                Ok(sessions) => sessions,
                Err(err) => {
                    warn!(%err, "failed to list Windows sessions during logout poll");
                    return;
                }
            };
            for session in sessions {
                let still_current = {
                    let guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
                    !guard.shut_down && guard.mode == Some(FrozenMode::Logout) && guard.generation == expected_gen
                };
                if !still_current {
                    return;
                }
                if should_logoff_session(&session) {
                    match runner.logoff_session(session.id) {
                        Ok(()) => {
                            terminated_session_count.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(err) => {
                            warn!(session_id = session.id, username = %session.username, %err, "failed to log off Windows user session");
                        }
                    }
                }
            }
        }
        FrozenMode::Allowlist => {}
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use jiff::Timestamp;

    use super::*;

    #[derive(Debug, Default)]
    struct MockSessionState {
        fail_available: bool,
        locked: bool,
        lock_calls: usize,
        sessions: Vec<WindowsSession>,
        logged_off_ids: Vec<u32>,
    }

    #[derive(Debug, Clone, Default)]
    struct MockWindowsSessionRunner {
        state: Arc<Mutex<MockSessionState>>,
    }

    impl WindowsSessionRunner for MockWindowsSessionRunner {
        fn check_available(&self) -> Result<(), PlatformError> {
            if self.state.lock().expect("lock").fail_available {
                Err(PlatformError::Unavailable("mock query session unavailable".to_owned()))
            } else {
                Ok(())
            }
        }

        fn list_sessions(&self) -> Result<Vec<WindowsSession>, PlatformError> {
            Ok(self.state.lock().expect("lock").sessions.clone())
        }

        fn is_workstation_locked(&self) -> Result<bool, PlatformError> {
            Ok(self.state.lock().expect("lock").locked)
        }

        fn lock_workstation(&self) -> Result<(), PlatformError> {
            let mut guard = self.state.lock().expect("lock");
            guard.lock_calls += 1;
            guard.locked = true;
            Ok(())
        }

        fn logoff_session(&self, session_id: u32) -> Result<(), PlatformError> {
            let mut guard = self.state.lock().expect("lock");
            guard.logged_off_ids.push(session_id);
            guard.sessions.retain(|s| s.id != session_id);
            Ok(())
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
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(pred(), "condition not satisfied within {timeout:?}");
    }

    #[test]
    fn parse_query_session_output_handles_console_rdp_disconnected_and_services() {
        let sample = "\
 SESSIONNAME       USERNAME                 ID  STATE   TYPE        DEVICE
 services                                    0  Disc
>console           alice                     1  Active
 rdp-tcp#0         bob                       2  Active
                   charlie                   3  Disc
 rdp-tcp                                 65536  Listen
";
        assert_eq!(
            parse_query_session_output(sample),
            vec![
                WindowsSession {
                    id: 0,
                    session_name: "services".to_owned(),
                    username: String::new(),
                    state: "Disc".to_owned()
                },
                WindowsSession {
                    id: 1,
                    session_name: "console".to_owned(),
                    username: "alice".to_owned(),
                    state: "Active".to_owned()
                },
                WindowsSession {
                    id: 2,
                    session_name: "rdp-tcp#0".to_owned(),
                    username: "bob".to_owned(),
                    state: "Active".to_owned()
                },
                WindowsSession {
                    id: 3,
                    session_name: String::new(),
                    username: "charlie".to_owned(),
                    state: "Disc".to_owned()
                },
                WindowsSession {
                    id: 65536,
                    session_name: "rdp-tcp".to_owned(),
                    username: String::new(),
                    state: "Listen".to_owned()
                },
            ]
        );
    }

    #[test]
    fn lock_mode_locks_and_relocks_when_unlocked() {
        let runner = MockWindowsSessionRunner::default();
        let locker = WindowsSessionLocker::start_with_runner(runner.clone(), Duration::from_millis(15)).expect("start");

        assert_eq!(locker.status().kind, SessionLockerKind::WindowsSession);
        assert!(!locker.status().active);

        locker.apply(Some(&frozen(FrozenMode::Lock))).expect("apply lock");
        assert!(locker.status().active);
        assert_eq!(locker.status().mode, Some(FrozenMode::Lock));
        assert_eq!(runner.state.lock().expect("lock").lock_calls, 1);

        // Simulate user unlocking workstation -> background poll re-locks it.
        runner.state.lock().expect("lock").locked = false;
        wait_until(Duration::from_secs(2), || locker.status().relock_count >= 1);
        assert!(runner.state.lock().expect("lock").locked);

        // Allowlist mode marks active without locking.
        locker.apply(Some(&frozen(FrozenMode::Allowlist))).expect("apply allowlist");
        assert_eq!(locker.status().mode, Some(FrozenMode::Allowlist));
        assert!(locker.status().active);

        // Clear stops active mode.
        locker.apply(None).expect("clear");
        assert!(!locker.status().active);
        assert_eq!(locker.status().mode, None);

        locker.shutdown().expect("shutdown");
        assert!(matches!(locker.apply(Some(&frozen(FrozenMode::Lock))), Err(PlatformError::Unavailable(_))));
    }

    #[test]
    fn logout_mode_terminates_non_system_user_sessions_and_polls_new_logins() {
        let runner = MockWindowsSessionRunner {
            state: Arc::new(Mutex::new(MockSessionState {
                sessions: vec![
                    WindowsSession {
                        id: 0,
                        session_name: "services".to_owned(),
                        username: String::new(),
                        state: "Disc".to_owned(),
                    },
                    WindowsSession {
                        id: 1,
                        session_name: "console".to_owned(),
                        username: "alice".to_owned(),
                        state: "Active".to_owned(),
                    },
                    WindowsSession {
                        id: 2,
                        session_name: String::new(),
                        username: "bob".to_owned(),
                        state: "Disc".to_owned(),
                    },
                    WindowsSession {
                        id: 65536,
                        session_name: "rdp-tcp".to_owned(),
                        username: String::new(),
                        state: "Listen".to_owned(),
                    },
                ],
                ..MockSessionState::default()
            })),
        };

        let locker = WindowsSessionLocker::start_with_runner(runner.clone(), Duration::from_millis(15)).expect("start");
        locker.apply(Some(&frozen(FrozenMode::Logout))).expect("apply logout");

        assert_eq!(runner.state.lock().expect("lock").logged_off_ids, vec![1, 2]);
        assert_eq!(locker.status().terminated_session_count, 2);

        // New user logs in while logout mode is active.
        runner.state.lock().expect("lock").sessions.push(WindowsSession {
            id: 4,
            session_name: "rdp-tcp#1".to_owned(),
            username: "charlie".to_owned(),
            state: "Active".to_owned(),
        });
        wait_until(Duration::from_secs(2), || locker.status().terminated_session_count >= 3);
        assert_eq!(runner.state.lock().expect("lock").logged_off_ids, vec![1, 2, 4]);

        locker.shutdown().expect("shutdown");
        assert!(!locker.status().active);
    }
}
