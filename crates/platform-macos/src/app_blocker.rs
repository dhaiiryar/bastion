//! macOS polling application blocker (`ps` + `kill`) with `.app` bundle and SHA-256 support.

use std::fmt;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bastion_core::{AppIdentity, AppRule, PolicySnapshot};
use bastion_platform::{AppBlocker, AppEnforcerKind, AppEnforcerStatus, PlatformError};
use bastion_platform_common::sha256::Sha256Cache;
use tracing::warn;

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(500);

const ESSENTIAL_PATH_PREFIXES: &[&str] = &["/System/Library/", "/usr/libexec/", "/sbin/", "/usr/sbin/"];

const ESSENTIAL_BINARY_NAMES: &[&str] = &[
    "launchd",
    "WindowServer",
    "loginwindow",
    "SecurityAgent",
    "authorizationhost",
    "coreauthd",
    "UserEventAgent",
    "cfprefsd",
    "distnoted",
    "notifyd",
    "syslogd",
    "logd",
    "opendirectoryd",
    "mds",
    "configd",
    "mDNSResponder",
    "trustd",
    "syspolicyd",
    "pfctl",
    "chflags",
    "scutil",
    "pmset",
    "ioreg",
    "launchctl",
    "osascript",
    "ps",
    "kill",
    "CGSession",
    "Finder",
    "Dock",
    "SystemUIServer",
    "ControlCenter",
    "NotificationCenter",
    "Spotlight",
    "sh",
    "zsh",
    "bash",
];

/// Snapshot of a running process parsed from `ps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosProcess {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub exe: Option<PathBuf>,
}

/// Abstraction over listing and terminating processes on macOS.
pub trait MacosProcessRunner: Send + Sync + fmt::Debug {
    /// Lists currently running processes on the host.
    fn list_processes(&self) -> Result<Vec<MacosProcess>, PlatformError>;

    /// Terminates process `pid` (sending `SIGKILL` when `force` is `true`, otherwise `SIGTERM`).
    fn kill_process(&self, pid: u32, force: bool) -> Result<(), PlatformError>;
}

/// Default [`MacosProcessRunner`] invoking `/bin/ps` and `/bin/kill`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemMacosProcessRunner;

impl MacosProcessRunner for SystemMacosProcessRunner {
    fn list_processes(&self) -> Result<Vec<MacosProcess>, PlatformError> {
        let output = match Command::new("ps").args(["-axo", "pid=,uid=,comm="]).output() {
            Ok(output) => output,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(PlatformError::Unavailable("`ps` binary not found".to_owned()));
            }
            Err(err) => return Err(PlatformError::Io(err)),
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(PlatformError::CommandFailed { command: "ps -axo pid=,uid=,comm=".to_owned(), stderr });
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(parse_ps_output(&stdout))
    }

    fn kill_process(&self, pid: u32, force: bool) -> Result<(), PlatformError> {
        let raw_pid = i32::try_from(pid).map_err(|_| {
            PlatformError::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!("process id {pid} exceeds i32::MAX"),
            ))
        })?;
        if raw_pid <= 0 {
            return Err(PlatformError::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!("invalid process id {pid}"),
            )));
        }

        let sig = if force { "-KILL" } else { "-TERM" };
        let pid_str = raw_pid.to_string();
        let output = match Command::new("kill").args([sig, &pid_str]).output() {
            Ok(output) => output,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(PlatformError::Unavailable("`kill` binary not found".to_owned()));
            }
            Err(err) => return Err(PlatformError::Io(err)),
        };

        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if stderr.to_ascii_lowercase().contains("no such process") {
            return Ok(());
        }

        Err(PlatformError::CommandFailed { command: format!("kill {sig} {pid_str}"), stderr })
    }
}

/// Parses `ps -axo pid=,uid=,comm=` stdout into [`MacosProcess`] records.
///
/// Preserves spaces in macOS `.app` executable paths such as
/// `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome`.
pub fn parse_ps_output(output: &str) -> Vec<MacosProcess> {
    let mut processes = Vec::new();

    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let Some((pid_str, after_pid)) = split_first_token(trimmed) else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        let Some((uid_str, command_part)) = split_first_token(after_pid) else {
            continue;
        };
        let Ok(uid) = uid_str.parse::<u32>() else {
            continue;
        };

        let command = command_part.trim();
        if command.is_empty() {
            continue;
        }

        let (exe, comm) = if command.contains('/') {
            let path = PathBuf::from(command);
            let comm = path.file_name().and_then(|s| s.to_str()).unwrap_or(command).to_owned();
            (Some(path), comm)
        } else {
            (None, command.to_owned())
        };

        processes.push(MacosProcess { pid, uid, comm, exe });
    }

    processes
}

fn split_first_token(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim_start();
    let idx = trimmed.find(char::is_whitespace)?;
    let (token, rest) = trimmed.split_at(idx);
    Some((token, rest.trim_start()))
}

/// Extracts the outermost `.app` bundle name (without the `.app` suffix) from `path`.
///
/// For example, `/Applications/Slack.app/Contents/MacOS/Slack` returns `Some("Slack")`.
pub fn extract_app_bundle_name(path: &Path) -> Option<&str> {
    for component in path.components() {
        if let Component::Normal(segment) = component
            && let Some(name) = segment.to_str()
            && let Some(stem) = strip_app_bundle_suffix(name)
            && !stem.is_empty()
        {
            return Some(stem);
        }
    }
    None
}

fn strip_app_bundle_suffix(name: &str) -> Option<&str> {
    const SUFFIX: &str = ".app";
    let prefix_len = name.len().checked_sub(SUFFIX.len())?;
    if name.is_char_boundary(prefix_len) && name[prefix_len..].eq_ignore_ascii_case(SUFFIX) {
        Some(&name[..prefix_len])
    } else {
        None
    }
}

/// Returns `true` when `identity` matches an essential macOS daemon, GUI shell component,
/// or `bastion*` binary that must remain exempt in frozen allowlist mode.
pub fn is_essential_macos_binary(identity: &AppIdentity<'_>) -> bool {
    if let Some(exe) = identity.exe {
        if ESSENTIAL_PATH_PREFIXES.iter().any(|prefix| exe.starts_with(prefix)) {
            return true;
        }
        if let Some(file_name) = exe.file_name().and_then(|s| s.to_str())
            && is_essential_binary_name(file_name)
        {
            return true;
        }
    }

    !identity.comm.is_empty() && is_essential_binary_name(identity.comm)
}

fn is_essential_binary_name(name: &str) -> bool {
    name.starts_with("bastion") || ESSENTIAL_BINARY_NAMES.contains(&name)
}

fn matches_macos_rule(rule: &AppRule, identity: &AppIdentity<'_>) -> bool {
    if rule.matches_identity(identity) {
        return true;
    }

    if let AppRule::ProcessName(target) = rule {
        let target_stem = strip_app_bundle_suffix(target).unwrap_or(target);
        if let Some(exe) = identity.exe {
            for component in exe.components() {
                if let Component::Normal(segment) = component
                    && let Some(name) = segment.to_str()
                    && let Some(bundle_stem) = strip_app_bundle_suffix(name)
                    && bundle_stem.eq_ignore_ascii_case(target_stem)
                {
                    return true;
                }
            }
        }
        if target_stem != target && identity.comm.eq_ignore_ascii_case(target_stem) {
            return true;
        }
    }

    false
}

fn is_macos_process_blocked(policy: &PolicySnapshot, process: &MacosProcess, hash_cache: &Mutex<Sha256Cache>) -> bool {
    if !policy.has_active_app_blocks() {
        return false;
    }

    let sha256 = if policy.has_sha256_app_rules()
        && let Some(exe) = process.exe.as_deref()
    {
        hash_cache.lock().unwrap_or_else(PoisonError::into_inner).get_or_hash(exe)
    } else {
        None
    };

    let identity = AppIdentity {
        exe: process.exe.as_deref(),
        comm: &process.comm,
        sha256: sha256.as_deref(),
        ..AppIdentity::default()
    };

    let explicitly_blocked = policy
        .active_blocks()
        .iter()
        .any(|block| block.settings.app_rules.iter().any(|rule| matches_macos_rule(rule, &identity)));
    if explicitly_blocked {
        return true;
    }

    if let Some(allowed) = policy.frozen_allowlist() {
        if is_essential_macos_binary(&identity) || allowed.iter().any(|rule| matches_macos_rule(rule, &identity)) {
            return false;
        }
        return true;
    }

    false
}

#[derive(Debug, Default)]
struct WorkerState {
    policy: PolicySnapshot,
    active: bool,
    shut_down: bool,
    generation: u64,
}

#[derive(Debug)]
struct SharedState {
    state: Mutex<WorkerState>,
    cvar: Condvar,
}

/// macOS [`AppBlocker`] polling running processes and terminating blocked applications.
#[derive(Debug)]
pub struct MacosAppBlocker<R: MacosProcessRunner = SystemMacosProcessRunner> {
    runner: Arc<R>,
    self_pid: u32,
    shared: Arc<SharedState>,
    hash_cache: Arc<Mutex<Sha256Cache>>,
    op_lock: Mutex<()>,
    worker: Mutex<Option<JoinHandle<()>>>,
    blocked_exec_count: Arc<AtomicU64>,
}

impl MacosAppBlocker<SystemMacosProcessRunner> {
    /// Starts the macOS application blocker using [`SystemMacosProcessRunner`].
    pub fn start() -> Result<Self, PlatformError> {
        Self::start_with_runner(SystemMacosProcessRunner, DEFAULT_POLL_INTERVAL)
    }
}

impl<R: MacosProcessRunner + 'static> MacosAppBlocker<R> {
    /// Starts the macOS application blocker using a custom `runner` and `poll_interval`.
    pub fn start_with_runner(runner: R, poll_interval: Duration) -> Result<Self, PlatformError> {
        Self::start_with_runner_and_self_pid(runner, poll_interval, std::process::id())
    }

    fn start_with_runner_and_self_pid(
        runner: R,
        poll_interval: Duration,
        self_pid: u32,
    ) -> Result<Self, PlatformError> {
        let runner = Arc::new(runner);
        let shared = Arc::new(SharedState { state: Mutex::new(WorkerState::default()), cvar: Condvar::new() });
        let hash_cache = Arc::new(Mutex::new(Sha256Cache::new()));
        let blocked_exec_count = Arc::new(AtomicU64::new(0));

        let thread_runner = Arc::clone(&runner);
        let thread_shared = Arc::clone(&shared);
        let thread_cache = Arc::clone(&hash_cache);
        let thread_count = Arc::clone(&blocked_exec_count);

        let handle = thread::Builder::new()
            .name("bastion-macos-app-blocker".to_owned())
            .spawn(move || {
                run_poll_loop(&*thread_runner, self_pid, &thread_shared, &thread_cache, &thread_count, poll_interval);
            })
            .map_err(PlatformError::Io)?;

        Ok(Self {
            runner,
            self_pid,
            shared,
            hash_cache,
            op_lock: Mutex::new(()),
            worker: Mutex::new(Some(handle)),
            blocked_exec_count,
        })
    }

    fn shutdown_inner(&self) {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        {
            let mut guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.shut_down = true;
            guard.active = false;
            guard.policy = PolicySnapshot::default();
            guard.generation = guard.generation.wrapping_add(1);
            self.shared.cvar.notify_all();
        }
        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }
    }
}

impl<R: MacosProcessRunner + 'static> AppBlocker for MacosAppBlocker<R> {
    fn apply(&self, policy: &PolicySnapshot) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let active = policy.has_active_app_blocks();

        {
            let mut guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.shut_down {
                return Err(PlatformError::Unavailable("macOS app blocker is shut down".to_owned()));
            }
            guard.policy = policy.clone();
            guard.active = active;
            guard.generation = guard.generation.wrapping_add(1);
            self.shared.cvar.notify_all();
        }

        if active {
            sweep_once(&*self.runner, self.self_pid, policy, &self.hash_cache, &self.blocked_exec_count)?;
        }

        Ok(())
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        self.shutdown_inner();
        Ok(())
    }

    fn status(&self) -> AppEnforcerStatus {
        let (active, shut_down) = {
            let guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            (guard.active, guard.shut_down)
        };
        let detail = if shut_down {
            Some("macOS process monitor shut down".to_owned())
        } else {
            Some("macOS ps/kill polling monitor".to_owned())
        };

        AppEnforcerStatus {
            kind: AppEnforcerKind::MacosProcessMonitor,
            active,
            blocked_exec_count: self.blocked_exec_count.load(Ordering::Relaxed),
            detail,
        }
    }
}

impl<R: MacosProcessRunner> Drop for MacosAppBlocker<R> {
    fn drop(&mut self) {
        {
            let mut guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.shut_down = true;
            guard.active = false;
            guard.generation = guard.generation.wrapping_add(1);
            self.shared.cvar.notify_all();
        }
        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }
    }
}

fn sweep_once<R: MacosProcessRunner>(
    runner: &R,
    self_pid: u32,
    policy: &PolicySnapshot,
    hash_cache: &Mutex<Sha256Cache>,
    blocked_exec_count: &AtomicU64,
) -> Result<Vec<u32>, PlatformError> {
    if !policy.has_active_app_blocks() {
        return Ok(Vec::new());
    }

    let processes = runner.list_processes()?;
    let mut killed = Vec::new();
    for proc in processes {
        if proc.pid <= 1 || proc.pid == self_pid {
            continue;
        }
        if is_macos_process_blocked(policy, &proc, hash_cache) {
            match runner.kill_process(proc.pid, true) {
                Ok(()) => {
                    blocked_exec_count.fetch_add(1, Ordering::Relaxed);
                    killed.push(proc.pid);
                }
                Err(err) => {
                    warn!(pid = proc.pid, comm = %proc.comm, %err, "failed to terminate blocked macOS process");
                }
            }
        }
    }

    Ok(killed)
}

fn run_poll_loop<R: MacosProcessRunner>(
    runner: &R,
    self_pid: u32,
    shared: &SharedState,
    hash_cache: &Mutex<Sha256Cache>,
    blocked_exec_count: &AtomicU64,
    poll_interval: Duration,
) {
    let mut guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
    while !guard.shut_down {
        if !guard.active {
            guard = shared.cvar.wait(guard).unwrap_or_else(PoisonError::into_inner);
            continue;
        }

        let current_gen = guard.generation;
        let (next_guard, wait_res) =
            shared.cvar.wait_timeout(guard, poll_interval).unwrap_or_else(PoisonError::into_inner);
        guard = next_guard;

        if guard.shut_down {
            break;
        }
        if guard.generation != current_gen || !wait_res.timed_out() || !guard.active {
            continue;
        }

        let policy = guard.policy.clone();
        drop(guard);

        if let Err(err) = sweep_once(runner, self_pid, &policy, hash_cache, blocked_exec_count) {
            warn!(%err, "macOS app blocker process poll failed");
        }

        guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Instant;

    use bastion_core::{Block, BlockSettings, FrozenMode, FrozenSession, Mode};
    use jiff::Timestamp;
    use jiff::civil::date;
    use tempfile::TempDir;
    use uuid::Uuid;

    use super::*;

    #[derive(Debug, Default)]
    struct MockProcessState {
        processes: Vec<MacosProcess>,
        killed: Vec<(u32, bool)>,
    }

    #[derive(Debug, Clone, Default)]
    struct MockProcessRunner {
        state: Arc<Mutex<MockProcessState>>,
    }

    impl MockProcessRunner {
        fn with_processes(processes: Vec<MacosProcess>) -> Self {
            Self { state: Arc::new(Mutex::new(MockProcessState { processes, killed: Vec::new() })) }
        }
    }

    impl MacosProcessRunner for MockProcessRunner {
        fn list_processes(&self) -> Result<Vec<MacosProcess>, PlatformError> {
            Ok(self.state.lock().expect("mock lock").processes.clone())
        }

        fn kill_process(&self, pid: u32, force: bool) -> Result<(), PlatformError> {
            let mut guard = self.state.lock().expect("mock lock");
            guard.killed.push((pid, force));
            guard.processes.retain(|p| p.pid != pid);
            Ok(())
        }
    }

    fn snapshot(rules: &[&str]) -> PolicySnapshot {
        let mut settings = BlockSettings::new("apps");
        settings.mode = Mode::Blocklist;
        settings.app_rules = rules.iter().map(|r| r.parse().expect("valid rule")).collect();
        let block = Block::new(Uuid::from_u128(1), settings);
        PolicySnapshot::from_blocks(&[block], date(2026, 12, 18).at(12, 0, 0, 0))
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
    fn parse_ps_output_handles_spaces_in_app_bundles_and_plain_comms() {
        let raw = "\
    1     0 /sbin/launchd
  245   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome
  310   501 /Applications/Slack.app/Contents/MacOS/Slack
  412   501 zsh

  bad line
";
        let parsed = parse_ps_output(raw);
        assert_eq!(
            parsed,
            vec![
                MacosProcess { pid: 1, uid: 0, comm: "launchd".to_owned(), exe: Some(PathBuf::from("/sbin/launchd")) },
                MacosProcess {
                    pid: 245,
                    uid: 501,
                    comm: "Google Chrome".to_owned(),
                    exe: Some(PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")),
                },
                MacosProcess {
                    pid: 310,
                    uid: 501,
                    comm: "Slack".to_owned(),
                    exe: Some(PathBuf::from("/Applications/Slack.app/Contents/MacOS/Slack")),
                },
                MacosProcess { pid: 412, uid: 501, comm: "zsh".to_owned(), exe: None },
            ]
        );
    }

    #[test]
    fn extract_app_bundle_name_extracts_outer_bundle_and_ignores_non_bundles() {
        assert_eq!(extract_app_bundle_name(Path::new("/Applications/Slack.app/Contents/MacOS/Slack")), Some("Slack"));
        assert_eq!(
            extract_app_bundle_name(Path::new(
                "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
            )),
            Some("Google Chrome")
        );
        assert_eq!(extract_app_bundle_name(Path::new("/usr/bin/curl")), None);
        assert_eq!(extract_app_bundle_name(Path::new("/.app/Contents/MacOS/bin")), None);
    }

    #[test]
    fn essential_macos_binaries_exempt_system_and_bastion_but_not_user_apps() {
        assert!(is_essential_macos_binary(&AppIdentity {
            exe: Some(Path::new("/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder")),
            comm: "Finder",
            ..Default::default()
        }));
        assert!(is_essential_macos_binary(&AppIdentity {
            exe: Some(Path::new("/usr/local/bin/bastiond")),
            comm: "bastiond",
            ..Default::default()
        }));
        assert!(is_essential_macos_binary(&AppIdentity { comm: "bastion-helper", ..Default::default() }));
        assert!(is_essential_macos_binary(&AppIdentity { comm: "WindowServer", ..Default::default() }));

        assert!(!is_essential_macos_binary(&AppIdentity {
            exe: Some(Path::new("/Applications/Slack.app/Contents/MacOS/Slack")),
            comm: "Slack",
            ..Default::default()
        }));
        assert!(!is_essential_macos_binary(&AppIdentity {
            exe: Some(Path::new("/Applications/Firefox.app/Contents/MacOS/firefox")),
            comm: "firefox",
            ..Default::default()
        }));
    }

    #[test]
    fn apply_sweeps_exe_name_bundle_and_sha256_and_background_poll_kills_new_spawns() {
        let dir = TempDir::new().expect("tempdir");
        let bin = dir.path().join("custom-game");
        fs::write(&bin, b"binary-payload").expect("write bin");
        let digest = bastion_platform_common::sha256::hash_file_sha256(&bin).expect("hash");

        let runner = MockProcessRunner::with_processes(vec![
            MacosProcess { pid: 1, uid: 0, comm: "launchd".to_owned(), exe: Some(PathBuf::from("/sbin/launchd")) },
            MacosProcess {
                pid: 50,
                uid: 0,
                comm: "Slack".to_owned(),
                exe: Some(PathBuf::from("/Applications/Slack.app/Contents/MacOS/Slack")),
            },
            MacosProcess {
                pid: 100,
                uid: 501,
                comm: "Electron".to_owned(),
                exe: Some(PathBuf::from("/Applications/Discord.app/Contents/MacOS/Electron")),
            },
            MacosProcess { pid: 101, uid: 501, comm: "custom-game".to_owned(), exe: Some(bin) },
            MacosProcess {
                pid: 102,
                uid: 501,
                comm: "steam".to_owned(),
                exe: Some(PathBuf::from("/Applications/Steam.app/Contents/MacOS/steam")),
            },
            MacosProcess {
                pid: 103,
                uid: 501,
                comm: "Notes".to_owned(),
                exe: Some(PathBuf::from("/System/Applications/Notes.app/Contents/MacOS/Notes")),
            },
        ]);

        let blocker = MacosAppBlocker::start_with_runner_and_self_pid(runner.clone(), Duration::from_millis(20), 50)
            .expect("start app blocker");
        assert_eq!(blocker.status().kind, AppEnforcerKind::MacosProcessMonitor);
        assert!(!blocker.status().active);

        let policy =
            snapshot(&["Discord.app", &format!("sha256:{digest}"), "/Applications/Steam.app/Contents/MacOS/steam"]);
        blocker.apply(&policy).expect("apply policy");

        assert!(blocker.status().active);
        assert_eq!(blocker.status().blocked_exec_count, 3);
        assert_eq!(runner.state.lock().expect("lock").killed, vec![(100, true), (101, true), (102, true)]);

        // Spawn another blocked process while monitor loop is active.
        runner.state.lock().expect("lock").processes.push(MacosProcess {
            pid: 200,
            uid: 501,
            comm: "Discord Helper".to_owned(),
            exe: Some(PathBuf::from(
                "/Applications/Discord.app/Contents/Frameworks/Discord Helper.app/Contents/MacOS/Discord Helper",
            )),
        });

        wait_until(Duration::from_secs(2), || blocker.status().blocked_exec_count >= 4);
        assert_eq!(runner.state.lock().expect("lock").killed.last().copied(), Some((200, true)));

        blocker.shutdown().expect("shutdown");
        assert!(!blocker.status().active);
        assert!(matches!(blocker.apply(&policy), Err(PlatformError::Unavailable(_))));
    }

    #[test]
    fn frozen_allowlist_exempts_essentials_bastion_and_allowed_bundles() {
        let runner = MockProcessRunner::with_processes(vec![
            MacosProcess {
                pid: 10,
                uid: 0,
                comm: "WindowServer".to_owned(),
                exe: Some(PathBuf::from("/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer")),
            },
            MacosProcess {
                pid: 11,
                uid: 0,
                comm: "bastiond".to_owned(),
                exe: Some(PathBuf::from("/usr/local/bin/bastiond")),
            },
            MacosProcess {
                pid: 12,
                uid: 501,
                comm: "Terminal".to_owned(),
                exe: Some(PathBuf::from("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")),
            },
            MacosProcess {
                pid: 13,
                uid: 501,
                comm: "Slack".to_owned(),
                exe: Some(PathBuf::from("/Applications/Slack.app/Contents/MacOS/Slack")),
            },
        ]);

        let frozen = FrozenSession {
            mode: FrozenMode::Allowlist,
            started_at: Timestamp::from_second(100).expect("ts"),
            end: Timestamp::from_second(1000).expect("ts"),
            allowed_apps: vec!["Terminal".parse().expect("rule")],
        };
        let policy = PolicySnapshot::from_blocks_and_frozen(
            &[],
            date(2026, 12, 18).at(12, 0, 0, 0),
            Some(&frozen),
            Timestamp::from_second(500).expect("now"),
        );

        let blocker = MacosAppBlocker::start_with_runner_and_self_pid(runner.clone(), Duration::from_secs(60), 999)
            .expect("start");
        blocker.apply(&policy).expect("apply allowlist");

        assert_eq!(runner.state.lock().expect("lock").killed, vec![(13, true)]);
        assert_eq!(blocker.status().blocked_exec_count, 1);

        blocker.shutdown().expect("shutdown");
    }

    #[test]
    fn kill_process_rejects_invalid_pids() {
        let runner = SystemMacosProcessRunner;
        assert!(matches!(
            runner.kill_process(0, false),
            Err(PlatformError::Io(ref err)) if err.kind() == ErrorKind::InvalidInput
        ));
        assert!(matches!(
            runner.kill_process(u32::MAX, true),
            Err(PlatformError::Io(ref err)) if err.kind() == ErrorKind::InvalidInput
        ));
    }
}
