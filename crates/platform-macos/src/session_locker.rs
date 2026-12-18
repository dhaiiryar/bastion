//! macOS session locker (`CGSession`/`pmset`, `ioreg`, `launchctl bootout`) for Frozen Turkey modes.

use std::collections::HashSet;
use std::fmt;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bastion_core::{FrozenMode, FrozenSession};
use bastion_platform::{PlatformError, SessionLocker, SessionLockerKind, SessionLockerStatus};
use tracing::warn;

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
const CGSESSION_PATH: &str = "/System/Library/CoreServices/Menu Extras/User.menu/Contents/Resources/CGSession";

/// Metadata describing an active macOS GUI user session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosGuiSession {
    pub uid: u32,
    pub user: String,
    pub locked: bool,
}

/// Abstraction over macOS screen-lock, lock-state query, and GUI session logout commands.
pub trait MacosSessionRunner: Send + Sync + fmt::Debug {
    /// Verifies that macOS session control tools are available on the host.
    fn check_available(&self) -> Result<(), PlatformError>;

    /// Returns `true` if the console GUI session screen is currently locked.
    fn is_screen_locked(&self) -> Result<bool, PlatformError>;

    /// Locks the active console GUI session (`CGSession -suspend` / `pmset displaysleepnow`).
    fn lock_screen(&self) -> Result<(), PlatformError>;

    /// Lists active non-root GUI user sessions.
    fn list_gui_sessions(&self) -> Result<Vec<MacosGuiSession>, PlatformError>;

    /// Logs out / tears down the GUI session for `uid` via `launchctl bootout gui/<uid>`.
    fn logout_session(&self, uid: u32) -> Result<(), PlatformError>;
}

/// Parses `ioreg -n Root -d1 -a` (XML plist) or `ioreg -n Root -d1` (text) output for `CGSSessionScreenIsLocked`.
pub fn parse_ioreg_screen_locked(output: &str) -> bool {
    let mut expect_plist_bool = false;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if expect_plist_bool {
            if line.is_empty() {
                continue;
            }
            if line.eq_ignore_ascii_case("<true/>") {
                return true;
            }
            if line.eq_ignore_ascii_case("<false/>") {
                return false;
            }
            expect_plist_bool = false;
        }

        if line.contains("<key>CGSSessionScreenIsLocked</key>") {
            expect_plist_bool = true;
            continue;
        }

        if line.contains("CGSSessionScreenIsLocked")
            && let Some((_, rhs)) = line.split_once('=')
        {
            let val = rhs.trim().trim_matches('"').to_ascii_lowercase();
            return matches!(val.as_str(), "yes" | "true" | "1");
        }
    }

    false
}

/// Parses `ps -axo uid=,user=,comm=` output to discover active non-root GUI user sessions.
pub fn parse_gui_sessions_ps(output: &str, screen_locked: bool) -> Vec<MacosGuiSession> {
    let mut sessions = Vec::new();
    let mut seen_uids = HashSet::new();

    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let Some((uid_str, after_uid)) = split_first_token(trimmed) else {
            continue;
        };
        let Ok(uid) = uid_str.parse::<u32>() else {
            continue;
        };
        if uid == 0 {
            continue;
        }

        let Some((user, comm)) = split_first_token(after_uid) else {
            continue;
        };
        if user.is_empty() || user.starts_with('_') {
            continue;
        }

        let basename = Path::new(comm.trim()).file_name().and_then(|s| s.to_str()).unwrap_or(comm.trim());
        if !matches!(basename, "loginwindow" | "Dock" | "Finder") {
            continue;
        }

        if seen_uids.insert(uid) {
            sessions.push(MacosGuiSession { uid, user: user.to_owned(), locked: screen_locked });
        }
    }

    sessions
}

fn split_first_token(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim_start();
    let idx = trimmed.find(char::is_whitespace)?;
    let (token, rest) = trimmed.split_at(idx);
    Some((token, rest.trim_start()))
}

/// Default [`MacosSessionRunner`] invoking `CGSession`, `pmset`, `ioreg`, `ps`, and `launchctl`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemMacosSessionRunner;

impl SystemMacosSessionRunner {
    fn run_command(program: &str, args: &[&str], label: &str) -> Result<String, PlatformError> {
        let output = match Command::new(program).args(args).output() {
            Ok(output) => output,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(PlatformError::Unavailable(format!("`{program}` binary not found")));
            }
            Err(err) => return Err(PlatformError::Io(err)),
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(PlatformError::CommandFailed { command: label.to_owned(), stderr });
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl MacosSessionRunner for SystemMacosSessionRunner {
    fn check_available(&self) -> Result<(), PlatformError> {
        if Path::new(CGSESSION_PATH).exists() {
            return Ok(());
        }
        Self::run_command("pmset", &["-g"], "pmset -g").map(|_| ())
    }

    fn is_screen_locked(&self) -> Result<bool, PlatformError> {
        let out = Self::run_command("ioreg", &["-n", "Root", "-d1", "-a"], "ioreg -n Root -d1 -a")?;
        Ok(parse_ioreg_screen_locked(&out))
    }

    fn lock_screen(&self) -> Result<(), PlatformError> {
        match Self::run_command(CGSESSION_PATH, &["-suspend"], "CGSession -suspend") {
            Ok(_) => Ok(()),
            Err(cgsession_err) => match Self::run_command("pmset", &["displaysleepnow"], "pmset displaysleepnow") {
                Ok(_) => Ok(()),
                Err(PlatformError::Unavailable(_)) => Err(cgsession_err),
                Err(pmset_err) => Err(pmset_err),
            },
        }
    }

    fn list_gui_sessions(&self) -> Result<Vec<MacosGuiSession>, PlatformError> {
        let locked = self.is_screen_locked().unwrap_or(false);
        let ps_out = Self::run_command("ps", &["-axo", "uid=,user=,comm="], "ps -axo uid=,user=,comm=")?;
        Ok(parse_gui_sessions_ps(&ps_out, locked))
    }

    fn logout_session(&self, uid: u32) -> Result<(), PlatformError> {
        let target = format!("gui/{uid}");
        match Self::run_command("launchctl", &["bootout", &target], &format!("launchctl bootout {target}")) {
            Ok(_) => Ok(()),
            Err(PlatformError::CommandFailed { ref stderr, .. }) if is_missing_gui_session(stderr) => Ok(()),
            Err(err) => Err(err),
        }
    }
}

fn is_missing_gui_session(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no such process")
        || lower.contains("could not find service")
        || lower.contains("input/output error")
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

/// macOS [`SessionLocker`] enforcing Frozen Turkey `lock`, `logout`, and `allowlist` modes.
#[derive(Debug)]
pub struct MacosSessionLocker<R: MacosSessionRunner = SystemMacosSessionRunner> {
    runner: Arc<R>,
    shared: Arc<SharedState>,
    op_lock: Mutex<()>,
    worker: Mutex<Option<JoinHandle<()>>>,
    relock_count: Arc<AtomicU64>,
    terminated_session_count: Arc<AtomicU64>,
}

impl MacosSessionLocker<SystemMacosSessionRunner> {
    /// Verifies macOS session tooling availability and starts the session locker using [`SystemMacosSessionRunner`].
    pub fn start() -> Result<Self, PlatformError> {
        Self::start_with_runner(SystemMacosSessionRunner, DEFAULT_POLL_INTERVAL)
    }
}

impl<R: MacosSessionRunner + 'static> MacosSessionLocker<R> {
    /// Verifies session tooling availability via `runner` and spawns the background enforcement worker.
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
            .name("bastion-macos-session-locker".to_owned())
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

    fn set_mode(&self, next_mode: Option<FrozenMode>) {
        let mut guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.mode = next_mode;
        guard.generation = guard.generation.wrapping_add(1);
        self.shared.cvar.notify_all();
    }
}

impl<R: MacosSessionRunner + 'static> SessionLocker for MacosSessionLocker<R> {
    fn apply(&self, frozen: Option<&FrozenSession>) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.shared.state.lock().unwrap_or_else(PoisonError::into_inner).shut_down {
            return Err(PlatformError::Unavailable("macOS session locker is shut down".to_owned()));
        }

        match frozen.map(|s| s.mode) {
            Some(FrozenMode::Lock) => {
                self.runner.lock_screen()?;
                self.set_mode(Some(FrozenMode::Lock));
            }
            Some(FrozenMode::Logout) => {
                let sessions = self.runner.list_gui_sessions()?;
                for session in sessions {
                    if session.uid != 0 {
                        match self.runner.logout_session(session.uid) {
                            Ok(()) => {
                                self.terminated_session_count.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(err) => {
                                warn!(uid = session.uid, user = %session.user, %err, "failed to bootout macOS GUI session");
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
                (false, None, Some("macOS session locker shut down".to_owned()))
            } else if let Some(mode) = guard.mode {
                (true, Some(mode), Some(format!("macOS session locker ({mode})")))
            } else {
                (false, None, Some("macOS session locker idle".to_owned()))
            }
        };

        SessionLockerStatus {
            kind: SessionLockerKind::MacosSession,
            active,
            mode,
            relock_count: self.relock_count.load(Ordering::Relaxed),
            terminated_session_count: self.terminated_session_count.load(Ordering::Relaxed),
            detail,
        }
    }
}

impl<R: MacosSessionRunner> Drop for MacosSessionLocker<R> {
    fn drop(&mut self) {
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

fn run_worker_loop<R: MacosSessionRunner>(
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

fn poll_once<R: MacosSessionRunner>(
    runner: &R,
    shared: &SharedState,
    expected_mode: FrozenMode,
    expected_gen: u64,
    relock_count: &AtomicU64,
    terminated_session_count: &AtomicU64,
) {
    let still_current = || {
        let guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
        !guard.shut_down && guard.mode == Some(expected_mode) && guard.generation == expected_gen
    };

    match expected_mode {
        FrozenMode::Lock => match runner.is_screen_locked() {
            Ok(true) => {}
            Ok(false) => {
                if !still_current() {
                    return;
                }
                match runner.lock_screen() {
                    Ok(()) => {
                        relock_count.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(err) => {
                        warn!(%err, "failed to re-lock macOS screen");
                    }
                }
            }
            Err(err) => {
                warn!(%err, "failed to query macOS screen lock state");
            }
        },
        FrozenMode::Logout => {
            let sessions = match runner.list_gui_sessions() {
                Ok(sessions) => sessions,
                Err(err) => {
                    warn!(%err, "failed to list macOS GUI sessions during frozen poll");
                    return;
                }
            };
            for session in sessions {
                if !still_current() {
                    return;
                }
                if session.uid != 0 {
                    match runner.logout_session(session.uid) {
                        Ok(()) => {
                            terminated_session_count.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(err) => {
                            warn!(uid = session.uid, user = %session.user, %err, "failed to bootout macOS GUI session");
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
    use jiff::Timestamp;

    use super::*;

    #[derive(Debug, Default)]
    struct MockSessionState {
        fail_available: bool,
        screen_locked: bool,
        lock_calls: usize,
        sessions: Vec<MacosGuiSession>,
        logged_out_uids: Vec<u32>,
    }

    #[derive(Debug, Clone, Default)]
    struct MockSessionRunner {
        state: Arc<Mutex<MockSessionState>>,
    }

    impl MacosSessionRunner for MockSessionRunner {
        fn check_available(&self) -> Result<(), PlatformError> {
            if self.state.lock().expect("lock").fail_available {
                Err(PlatformError::Unavailable("mock unavailable".to_owned()))
            } else {
                Ok(())
            }
        }

        fn is_screen_locked(&self) -> Result<bool, PlatformError> {
            Ok(self.state.lock().expect("lock").screen_locked)
        }

        fn lock_screen(&self) -> Result<(), PlatformError> {
            let mut guard = self.state.lock().expect("lock");
            guard.lock_calls += 1;
            guard.screen_locked = true;
            Ok(())
        }

        fn list_gui_sessions(&self) -> Result<Vec<MacosGuiSession>, PlatformError> {
            Ok(self.state.lock().expect("lock").sessions.clone())
        }

        fn logout_session(&self, uid: u32) -> Result<(), PlatformError> {
            let mut guard = self.state.lock().expect("lock");
            guard.logged_out_uids.push(uid);
            guard.sessions.retain(|s| s.uid != uid);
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
    fn parse_ioreg_screen_locked_handles_plist_and_text_formats() {
        let plist_locked = "\
<plist version=\"1.0\">
<dict>
  <key>CGSSessionScreenIsLocked</key>
  <true/>
</dict>
</plist>
";
        let plist_unlocked = "\
<dict>
  <key>CGSSessionScreenIsLocked</key>
  <false/>
</dict>
";
        assert!(parse_ioreg_screen_locked(plist_locked));
        assert!(!parse_ioreg_screen_locked(plist_unlocked));
        assert!(parse_ioreg_screen_locked("  \"CGSSessionScreenIsLocked\" = Yes\n"));
        assert!(!parse_ioreg_screen_locked("  \"CGSSessionScreenIsLocked\" = No\n"));
        assert!(!parse_ioreg_screen_locked(""));
    }

    #[test]
    fn parse_gui_sessions_ps_filters_root_and_system_users_and_deduplicates_uid() {
        let ps = "\
    0 root             /sbin/launchd
   88 _windowserver    /System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer
  501 alice            /System/Library/CoreServices/Dock.app/Contents/MacOS/Dock
  501 alice            /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
  502 bob              /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow
  503 charlie          /usr/bin/zsh
";
        let parsed = parse_gui_sessions_ps(ps, true);
        assert_eq!(
            parsed,
            vec![
                MacosGuiSession { uid: 501, user: "alice".to_owned(), locked: true },
                MacosGuiSession { uid: 502, user: "bob".to_owned(), locked: true },
            ]
        );
    }

    #[test]
    fn start_fails_when_runner_unavailable() {
        let runner = MockSessionRunner::default();
        runner.state.lock().expect("lock").fail_available = true;
        assert!(matches!(
            MacosSessionLocker::start_with_runner(runner, Duration::from_millis(20)),
            Err(PlatformError::Unavailable(_))
        ));
    }

    #[test]
    fn lock_mode_locks_and_relocks_when_unlocked() {
        let runner = MockSessionRunner::default();
        let locker = MacosSessionLocker::start_with_runner(runner.clone(), Duration::from_millis(20)).expect("start");

        assert_eq!(locker.status().kind, SessionLockerKind::MacosSession);
        assert!(!locker.status().active);

        locker.apply(Some(&frozen(FrozenMode::Lock))).expect("apply lock");
        let status = locker.status();
        assert!(status.active);
        assert_eq!(status.mode, Some(FrozenMode::Lock));
        assert_eq!(runner.state.lock().expect("lock").lock_calls, 1);

        // Simulate user unlocking screen -> worker re-locks and increments relock_count.
        runner.state.lock().expect("lock").screen_locked = false;
        wait_until(Duration::from_secs(2), || locker.status().relock_count >= 1);
        assert!(runner.state.lock().expect("lock").screen_locked);

        locker.apply(None).expect("clear lock");
        assert!(!locker.status().active);

        locker.shutdown().expect("shutdown");
        assert!(matches!(locker.apply(Some(&frozen(FrozenMode::Lock))), Err(PlatformError::Unavailable(_))));
    }

    #[test]
    fn logout_and_allowlist_modes_behave_as_expected() {
        let runner = MockSessionRunner::default();
        runner.state.lock().expect("lock").sessions = vec![
            MacosGuiSession { uid: 0, user: "root".to_owned(), locked: false },
            MacosGuiSession { uid: 501, user: "alice".to_owned(), locked: false },
        ];

        let locker = MacosSessionLocker::start_with_runner(runner.clone(), Duration::from_millis(20)).expect("start");
        locker.apply(Some(&frozen(FrozenMode::Logout))).expect("apply logout");

        let status = locker.status();
        assert!(status.active);
        assert_eq!(status.mode, Some(FrozenMode::Logout));
        assert_eq!(status.terminated_session_count, 1);
        assert_eq!(runner.state.lock().expect("lock").logged_out_uids, vec![501]);

        // New login while in Logout mode is terminated by background worker.
        runner.state.lock().expect("lock").sessions.push(MacosGuiSession {
            uid: 502,
            user: "bob".to_owned(),
            locked: false,
        });
        wait_until(Duration::from_secs(2), || locker.status().terminated_session_count >= 2);
        assert_eq!(runner.state.lock().expect("lock").logged_out_uids, vec![501, 502]);

        // Allowlist mode reports active and delegates app restriction to AppBlocker.
        locker.apply(Some(&frozen(FrozenMode::Allowlist))).expect("apply allowlist");
        let allow_status = locker.status();
        assert!(allow_status.active);
        assert_eq!(allow_status.mode, Some(FrozenMode::Allowlist));

        locker.shutdown().expect("shutdown");
    }
}
