//! Windows process monitoring and application blocking enforcer.

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bastion_core::{AppIdentity, AppRule, PolicySnapshot};
use bastion_platform::{AppBlocker, AppEnforcerKind, AppEnforcerStatus, PlatformError};
use bastion_platform_common::Sha256Cache;
use tracing::warn;

use crate::cmd_util::{normalize_windows_exe_name, run_command_output, run_command_stdout, run_powershell};

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(500);

const ESSENTIAL_WINDOWS_PATH_PREFIXES: &[&str] =
    &[r"c:\windows\system32\", r"c:\windows\syswow64\", r"c:\windows\winsxs\"];

const ESSENTIAL_WINDOWS_EXACT_PATHS: &[&str] = &[r"c:\windows\explorer.exe"];

const ESSENTIAL_WINDOWS_BINARIES: &[&str] = &[
    "system",
    "system idle process",
    "registry",
    "idle",
    "smss",
    "csrss",
    "wininit",
    "services",
    "lsass",
    "lsm",
    "winlogon",
    "explorer",
    "dwm",
    "svchost",
    "taskhostw",
    "taskhost",
    "conhost",
    "sihost",
    "ctfmon",
    "fontdrvhost",
    "runtimebroker",
    "dllhost",
    "spoolsv",
    "audiodg",
    "searchindexer",
    "wudfhost",
    "dashost",
    "wlanext",
    "logonui",
    "powershell",
    "pwsh",
    "cmd",
    "netsh",
    "reg",
    "tasklist",
    "taskkill",
    "icacls",
    "attrib",
    "rundll32",
    "ipconfig",
    "bastiond",
    "bastionctl",
    "bastion-gui",
    "bastion-nmh",
];

/// Metadata for a running Windows process returned by [`WindowsProcessRunner::list_processes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsProcess {
    pub pid: u32,
    pub name: String,
    pub exe: Option<PathBuf>,
}

/// Abstraction over Windows process enumeration and termination for cross-platform unit testing.
pub trait WindowsProcessRunner: Send + Sync + fmt::Debug {
    /// Verifies that Windows process tooling (`tasklist` / PowerShell) is accessible.
    fn check_available(&self) -> Result<(), PlatformError>;

    /// Lists currently running Windows processes with PID, image name, and optional executable path.
    fn list_processes(&self) -> Result<Vec<WindowsProcess>, PlatformError>;

    /// Terminates process `pid` (using forced termination `/F` when `force` is true).
    fn kill_process(&self, pid: u32, force: bool) -> Result<(), PlatformError>;
}

/// Default [`WindowsProcessRunner`] backed by PowerShell `Win32_Process`, `tasklist`, and `taskkill`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemWindowsProcessRunner;

impl WindowsProcessRunner for SystemWindowsProcessRunner {
    fn check_available(&self) -> Result<(), PlatformError> {
        run_command_stdout("tasklist", &["/?"]).map(|_| ())
    }

    fn list_processes(&self) -> Result<Vec<WindowsProcess>, PlatformError> {
        let ps_script = "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath | ConvertTo-Csv -NoTypeInformation";
        match run_powershell(ps_script) {
            Ok(csv) => Ok(parse_process_csv(&csv)),
            Err(PlatformError::Unavailable(_) | PlatformError::CommandFailed { .. }) => {
                let csv = run_command_stdout("tasklist", &["/FO", "CSV", "/NH"])?;
                Ok(parse_process_csv(&csv))
            }
            Err(err) => Err(err),
        }
    }

    fn kill_process(&self, pid: u32, force: bool) -> Result<(), PlatformError> {
        let pid_str = pid.to_string();
        let args: &[&str] = if force { &["/F", "/PID", &pid_str] } else { &["/PID", &pid_str] };
        let output = run_command_output("taskkill", args)?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let combined = format!("{stdout} {stderr}").to_ascii_lowercase();
        if combined.contains("not found") || combined.contains("no running instance") {
            return Ok(());
        }
        Err(PlatformError::CommandFailed {
            command: format!("taskkill {}", args.join(" ")),
            stderr: stderr.trim().to_owned(),
        })
    }
}

/// Parses CSV process output from PowerShell `ConvertTo-Csv` or `tasklist /FO CSV`.
pub fn parse_process_csv(csv: &str) -> Vec<WindowsProcess> {
    let mut processes = Vec::new();
    let mut header_cols: Option<(Option<usize>, Option<usize>, Option<usize>)> = None;

    for raw_line in csv.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let fields = parse_csv_record(line);
        if fields.is_empty() {
            continue;
        }

        // Skip / inspect header lines.
        if header_cols.is_none() && is_process_csv_header(&fields) {
            let pid_idx = fields.iter().position(|f| matches!(f.to_ascii_lowercase().as_str(), "processid" | "pid"));
            let name_idx = fields.iter().position(|f| matches!(f.to_ascii_lowercase().as_str(), "name" | "image name"));
            let exe_idx =
                fields.iter().position(|f| matches!(f.to_ascii_lowercase().as_str(), "executablepath" | "path"));
            header_cols = Some((pid_idx, name_idx, exe_idx));
            continue;
        }

        let parsed = if let Some((pid_idx, name_idx, exe_idx)) = header_cols {
            let pid = pid_idx.and_then(|i| fields.get(i)).and_then(|s| s.trim().parse::<u32>().ok());
            let name = name_idx.and_then(|i| fields.get(i)).map(|s| s.trim().to_owned());
            let exe =
                exe_idx.and_then(|i| fields.get(i)).map(|s| s.trim()).filter(|s| !s.is_empty()).map(PathBuf::from);
            match (pid, name) {
                (Some(pid), Some(name)) if !name.is_empty() => Some(WindowsProcess { pid, name, exe }),
                _ => None,
            }
        } else {
            parse_headerless_process_fields(&fields)
        };

        if let Some(proc) = parsed {
            processes.push(proc);
        }
    }

    processes
}

fn is_process_csv_header(fields: &[String]) -> bool {
    fields.iter().any(|f| {
        let lower = f.trim().to_ascii_lowercase();
        matches!(lower.as_str(), "processid" | "image name" | "executablepath")
    })
}

fn parse_headerless_process_fields(fields: &[String]) -> Option<WindowsProcess> {
    if fields.len() >= 2
        && let Ok(pid) = fields[0].trim().parse::<u32>()
    {
        let name = fields[1].trim().to_owned();
        if name.is_empty() {
            return None;
        }
        let exe = fields.get(2).map(|s| s.trim()).filter(|s| !s.is_empty()).map(PathBuf::from);
        return Some(WindowsProcess { pid, name, exe });
    }

    if fields.len() >= 2
        && let Ok(pid) = fields[1].trim().parse::<u32>()
    {
        let name = fields[0].trim().to_owned();
        if name.is_empty() {
            return None;
        }
        return Some(WindowsProcess { pid, name, exe: None });
    }

    None
}

fn parse_csv_record(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes => {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            }
            '"' if current.is_empty() && !in_quotes => {
                in_quotes = true;
            }
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut current));
            }
            other => current.push(other),
        }
    }
    fields.push(current);
    fields
}

/// Returns `true` when `identity` matches an essential Windows system binary, Bastion
/// executable (`bastion*`), or `C:\Windows\System32\...` path exempted in allowlist mode.
pub fn is_essential_windows_binary(identity: &AppIdentity<'_>) -> bool {
    if let Some(exe) = identity.exe
        && let Some(raw) = exe.to_str()
    {
        let normalized = raw.trim().replace('/', "\\").to_ascii_lowercase();
        if ESSENTIAL_WINDOWS_PATH_PREFIXES.iter().any(|prefix| normalized.starts_with(prefix))
            || ESSENTIAL_WINDOWS_EXACT_PATHS.contains(&normalized.as_str())
        {
            return true;
        }
        let base_norm = normalize_windows_exe_name(raw);
        if is_essential_normalized_name(&base_norm) {
            return true;
        }
    }

    if !identity.comm.trim().is_empty() {
        let comm_norm = normalize_windows_exe_name(identity.comm);
        if is_essential_normalized_name(&comm_norm) {
            return true;
        }
    }

    false
}

fn is_essential_normalized_name(normalized_name: &str) -> bool {
    !normalized_name.is_empty()
        && (normalized_name.starts_with("bastion") || ESSENTIAL_WINDOWS_BINARIES.contains(&normalized_name))
}

fn matches_windows_app_rule(rule: &AppRule, identity: &AppIdentity<'_>) -> bool {
    match rule {
        AppRule::ProcessName(rule_name) => {
            let target = normalize_windows_exe_name(rule_name);
            if target.is_empty() {
                return false;
            }
            if !identity.comm.trim().is_empty() && normalize_windows_exe_name(identity.comm) == target {
                return true;
            }
            identity.exe.and_then(|p| p.to_str()).is_some_and(|raw| normalize_windows_exe_name(raw) == target)
        }
        _ => rule.matches_identity(identity),
    }
}

fn is_process_blocked(policy: &PolicySnapshot, identity: &AppIdentity<'_>) -> bool {
    if !policy.has_active_app_blocks() {
        return false;
    }

    if policy
        .active_blocks()
        .iter()
        .any(|block| block.settings.app_rules.iter().any(|rule| matches_windows_app_rule(rule, identity)))
    {
        return true;
    }

    if let Some(allowed) = policy.frozen_allowlist() {
        if is_essential_windows_binary(identity) || allowed.iter().any(|rule| matches_windows_app_rule(rule, identity))
        {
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
}

#[derive(Debug)]
struct SharedState {
    state: Mutex<WorkerState>,
    cvar: Condvar,
}

/// Windows [`AppBlocker`] enforcing application rules via process sweeps and background polling.
#[derive(Debug)]
pub struct WindowsAppBlocker<R: WindowsProcessRunner = SystemWindowsProcessRunner> {
    runner: Arc<R>,
    self_pid: u32,
    shared: Arc<SharedState>,
    hash_cache: Arc<Mutex<Sha256Cache>>,
    op_lock: Mutex<()>,
    worker: Mutex<Option<JoinHandle<()>>>,
    blocked_exec_count: Arc<AtomicU64>,
}

impl WindowsAppBlocker<SystemWindowsProcessRunner> {
    /// Verifies process tooling availability and starts the blocker with [`SystemWindowsProcessRunner`].
    pub fn start() -> Result<Self, PlatformError> {
        Self::start_with_runner(SystemWindowsProcessRunner, DEFAULT_POLL_INTERVAL)
    }
}

impl<R: WindowsProcessRunner> WindowsAppBlocker<R> {
    fn shutdown_inner(&self) {
        {
            let mut guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.shut_down = true;
            guard.active = false;
            guard.policy = PolicySnapshot::default();
            self.shared.cvar.notify_all();
        }
        if let Some(handle) = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = handle.join();
        }
    }
}

impl<R: WindowsProcessRunner + 'static> WindowsAppBlocker<R> {
    /// Verifies process tooling availability via `runner` and spawns the polling monitor thread.
    pub fn start_with_runner(runner: R, poll_interval: Duration) -> Result<Self, PlatformError> {
        runner.check_available()?;

        let runner = Arc::new(runner);
        let self_pid = std::process::id();
        let shared = Arc::new(SharedState { state: Mutex::new(WorkerState::default()), cvar: Condvar::new() });
        let hash_cache = Arc::new(Mutex::new(Sha256Cache::new()));
        let blocked_exec_count = Arc::new(AtomicU64::new(0));

        let thread_runner = Arc::clone(&runner);
        let thread_shared = Arc::clone(&shared);
        let thread_cache = Arc::clone(&hash_cache);
        let thread_count = Arc::clone(&blocked_exec_count);

        let handle = thread::Builder::new()
            .name("bastion-win-app-blocker".to_owned())
            .spawn(move || {
                run_poll_loop(&*thread_runner, self_pid, &thread_shared, &thread_cache, poll_interval, &thread_count);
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
}

impl<R: WindowsProcessRunner + 'static> AppBlocker for WindowsAppBlocker<R> {
    fn apply(&self, policy: &PolicySnapshot) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let active = policy.has_active_app_blocks();

        {
            let mut guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.shut_down {
                return Err(PlatformError::Unavailable("Windows app blocker is shut down".to_owned()));
            }
            guard.policy = policy.clone();
            guard.active = active;
            self.shared.cvar.notify_all();
        }

        if active {
            let killed = sweep_processes(&*self.runner, policy, self.self_pid, &self.hash_cache)?;
            if killed > 0 {
                self.blocked_exec_count.fetch_add(killed, Ordering::Relaxed);
            }
        }

        Ok(())
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.shutdown_inner();
        Ok(())
    }

    fn status(&self) -> AppEnforcerStatus {
        let (active, shut_down) = {
            let guard = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            (guard.active, guard.shut_down)
        };
        let detail = if shut_down {
            Some("Windows process monitor shut down".to_owned())
        } else {
            Some("Win32 process monitor".to_owned())
        };

        AppEnforcerStatus {
            kind: AppEnforcerKind::WindowsProcessMonitor,
            active,
            blocked_exec_count: self.blocked_exec_count.load(Ordering::Relaxed),
            detail,
        }
    }
}

impl<R: WindowsProcessRunner> Drop for WindowsAppBlocker<R> {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn sweep_processes<R: WindowsProcessRunner>(
    runner: &R,
    policy: &PolicySnapshot,
    self_pid: u32,
    hash_cache: &Mutex<Sha256Cache>,
) -> Result<u64, PlatformError> {
    if !policy.has_active_app_blocks() {
        return Ok(0);
    }

    let processes = runner.list_processes()?;
    let needs_sha256 = policy.has_sha256_app_rules();
    let mut killed = 0u64;

    for proc in processes {
        // Skip System Idle Process (0), System (4), and our own daemon PID.
        if proc.pid == 0 || proc.pid == 4 || proc.pid == self_pid {
            continue;
        }

        let sha256 = if needs_sha256 && let Some(exe_path) = proc.exe.as_deref() {
            hash_cache.lock().unwrap_or_else(PoisonError::into_inner).get_or_hash(exe_path)
        } else {
            None
        };

        let identity = AppIdentity {
            exe: proc.exe.as_deref(),
            comm: &proc.name,
            sha256: sha256.as_deref(),
            ..AppIdentity::default()
        };

        if is_process_blocked(policy, &identity) {
            match runner.kill_process(proc.pid, true) {
                Ok(()) => killed += 1,
                Err(err) => {
                    warn!(pid = proc.pid, name = %proc.name, %err, "failed to terminate blocked Windows process");
                }
            }
        }
    }

    Ok(killed)
}

fn run_poll_loop<R: WindowsProcessRunner>(
    runner: &R,
    self_pid: u32,
    shared: &SharedState,
    hash_cache: &Mutex<Sha256Cache>,
    poll_interval: Duration,
    blocked_exec_count: &AtomicU64,
) {
    let mut guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
    while !guard.shut_down {
        if !guard.active {
            guard = shared.cvar.wait(guard).unwrap_or_else(PoisonError::into_inner);
            continue;
        }

        let (next_guard, wait_res) =
            shared.cvar.wait_timeout(guard, poll_interval).unwrap_or_else(PoisonError::into_inner);
        guard = next_guard;
        if guard.shut_down || !guard.active {
            continue;
        }
        if !wait_res.timed_out() {
            continue;
        }

        let policy_snapshot = guard.policy.clone();
        drop(guard);

        match sweep_processes(runner, &policy_snapshot, self_pid, hash_cache) {
            Ok(killed) if killed > 0 => {
                blocked_exec_count.fetch_add(killed, Ordering::Relaxed);
            }
            Ok(_) => {}
            Err(err) => {
                warn!(%err, "Windows app blocker process poll failed");
            }
        }

        guard = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::time::Instant;

    use bastion_core::{Block, BlockSettings, FrozenMode, FrozenSession, Mode};
    use jiff::Timestamp;
    use jiff::civil::date;
    use tempfile::TempDir;
    use uuid::Uuid;

    use super::*;

    #[derive(Debug, Default)]
    struct MockProcessState {
        fail_available: bool,
        processes: Vec<WindowsProcess>,
        killed_pids: Vec<(u32, bool)>,
    }

    #[derive(Debug, Clone, Default)]
    struct MockWindowsProcessRunner {
        state: Arc<Mutex<MockProcessState>>,
    }

    impl MockWindowsProcessRunner {
        fn with_processes(processes: Vec<WindowsProcess>) -> Self {
            Self { state: Arc::new(Mutex::new(MockProcessState { processes, ..MockProcessState::default() })) }
        }
    }

    impl WindowsProcessRunner for MockWindowsProcessRunner {
        fn check_available(&self) -> Result<(), PlatformError> {
            if self.state.lock().expect("mock lock").fail_available {
                Err(PlatformError::Unavailable("mock process runner unavailable".to_owned()))
            } else {
                Ok(())
            }
        }

        fn list_processes(&self) -> Result<Vec<WindowsProcess>, PlatformError> {
            Ok(self.state.lock().expect("mock lock").processes.clone())
        }

        fn kill_process(&self, pid: u32, force: bool) -> Result<(), PlatformError> {
            let mut guard = self.state.lock().expect("mock lock");
            guard.killed_pids.push((pid, force));
            guard.processes.retain(|p| p.pid != pid);
            Ok(())
        }
    }

    fn snapshot_with_rules(rules: &[&str]) -> PolicySnapshot {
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
        assert!(pred(), "condition not met within {timeout:?}");
    }

    #[test]
    fn parse_process_csv_handles_powershell_and_tasklist_formats() {
        let ps_csv = "\
\"ProcessId\",\"Name\",\"ExecutablePath\"
\"4\",\"System\",\"\"
\"1234\",\"chrome.exe\",\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\"
\"5678\",\"notepad.exe\",\"C:\\Windows\\System32\\notepad.exe\"
";
        assert_eq!(
            parse_process_csv(ps_csv),
            vec![
                WindowsProcess { pid: 4, name: "System".to_owned(), exe: None },
                WindowsProcess {
                    pid: 1234,
                    name: "chrome.exe".to_owned(),
                    exe: Some(PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe")),
                },
                WindowsProcess {
                    pid: 5678,
                    name: "notepad.exe".to_owned(),
                    exe: Some(PathBuf::from(r"C:\Windows\System32\notepad.exe")),
                },
            ]
        );

        let tasklist_csv = "\
\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"
\"discord.exe\",\"9001\",\"Console\",\"1\",\"120,000 K\"
";
        assert_eq!(
            parse_process_csv(tasklist_csv),
            vec![
                WindowsProcess { pid: 0, name: "System Idle Process".to_owned(), exe: None },
                WindowsProcess { pid: 9001, name: "discord.exe".to_owned(), exe: None },
            ]
        );

        assert_eq!(parse_process_csv(""), Vec::<WindowsProcess>::new());
    }

    #[test]
    fn essential_windows_binaries_exempt_system_and_bastion_executables() {
        for (comm, exe, expected) in [
            ("System", None, true),
            ("svchost.exe", Some(r"C:\Windows\System32\svchost.exe"), true),
            ("LSASS.EXE", None, true),
            ("custom.exe", Some(r"C:\Windows\System32\custom.exe"), true),
            ("explorer.exe", Some(r"C:\Windows\explorer.exe"), true),
            ("bastiond.exe", Some(r"C:\Program Files\Bastion\bastiond.exe"), true),
            ("bastion-gui.exe", None, true),
            ("bastion-nmh.exe", None, true),
            ("bastionctl.exe", None, true),
            ("chrome.exe", Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"), false),
            ("steam.exe", Some(r"D:\Games\Steam\steam.exe"), false),
        ] {
            let id = AppIdentity { exe: exe.map(Path::new), comm, ..AppIdentity::default() };
            assert_eq!(is_essential_windows_binary(&id), expected, "comm={comm} exe={exe:?}");
        }
    }

    #[test]
    fn blocker_sweeps_case_insensitively_with_exe_normalization_and_sha256() {
        let dir = TempDir::new().expect("tempdir");
        let custom_bin = dir.path().join("RenamedGame.exe");
        fs::write(&custom_bin, b"blocked game binary").expect("write bin");
        let digest = bastion_platform_common::sha256::hash_file_sha256(&custom_bin).expect("hash");

        let runner = MockWindowsProcessRunner::with_processes(vec![
            WindowsProcess { pid: 4, name: "System".to_owned(), exe: None },
            WindowsProcess {
                pid: 100,
                name: "CHROME.EXE".to_owned(),
                exe: Some(PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe")),
            },
            WindowsProcess {
                pid: 200,
                name: "discord.exe".to_owned(),
                exe: Some(PathBuf::from(r"C:\Users\alice\AppData\Local\Discord\app-1.0\Discord.exe")),
            },
            WindowsProcess { pid: 300, name: "RenamedGame.exe".to_owned(), exe: Some(custom_bin) },
            WindowsProcess {
                pid: 400,
                name: "notepad.exe".to_owned(),
                exe: Some(PathBuf::from(r"C:\Windows\System32\notepad.exe")),
            },
        ]);

        let blocker =
            WindowsAppBlocker::start_with_runner(runner.clone(), Duration::from_secs(60)).expect("start blocker");
        assert_eq!(blocker.status().kind, AppEnforcerKind::WindowsProcessMonitor);
        assert!(!blocker.status().active);

        let snap = snapshot_with_rules(&[
            "chrome",
            r"C:\Users\alice\AppData\Local\Discord\app-1.0\discord.exe",
            &format!("sha256:{digest}"),
        ]);
        blocker.apply(&snap).expect("apply");

        let status = blocker.status();
        assert!(status.active);
        assert_eq!(status.blocked_exec_count, 3);
        assert_eq!(runner.state.lock().expect("lock").killed_pids, vec![(100, true), (200, true), (300, true)]);
        assert_eq!(
            runner.state.lock().expect("lock").processes.iter().map(|p| p.pid).collect::<Vec<_>>(),
            vec![4, 400]
        );

        blocker.shutdown().expect("shutdown");
        assert!(!blocker.status().active);
        assert!(matches!(blocker.apply(&snap), Err(PlatformError::Unavailable(_))));
    }

    #[test]
    fn blocker_polls_in_background_and_enforces_frozen_allowlist() {
        let runner = MockWindowsProcessRunner::with_processes(vec![
            WindowsProcess {
                pid: 10,
                name: "svchost.exe".to_owned(),
                exe: Some(PathBuf::from(r"C:\Windows\System32\svchost.exe")),
            },
            WindowsProcess {
                pid: 11,
                name: "bastiond.exe".to_owned(),
                exe: Some(PathBuf::from(r"C:\Program Files\Bastion\bastiond.exe")),
            },
            WindowsProcess {
                pid: 12,
                name: "WindowsTerminal.exe".to_owned(),
                exe: Some(PathBuf::from(r"C:\Program Files\WindowsApps\wt\WindowsTerminal.exe")),
            },
            WindowsProcess {
                pid: 13,
                name: "steam.exe".to_owned(),
                exe: Some(PathBuf::from(r"C:\Program Files (x86)\Steam\steam.exe")),
            },
        ]);

        let blocker =
            WindowsAppBlocker::start_with_runner(runner.clone(), Duration::from_millis(20)).expect("start blocker");

        let frozen = FrozenSession {
            mode: FrozenMode::Allowlist,
            started_at: Timestamp::from_second(100).expect("ts"),
            end: Timestamp::from_second(1000).expect("ts"),
            allowed_apps: vec!["windowsterminal".parse().expect("rule")],
        };
        let snap = PolicySnapshot::from_blocks_and_frozen(
            &[],
            date(2026, 12, 18).at(12, 0, 0, 0),
            Some(&frozen),
            Timestamp::from_second(500).expect("now"),
        );

        blocker.apply(&snap).expect("apply frozen allowlist");
        assert_eq!(blocker.status().blocked_exec_count, 1);
        assert_eq!(runner.state.lock().expect("lock").killed_pids, vec![(13, true)]);

        // Spawn a disallowed app while polling is active and verify background poll kills it.
        runner.state.lock().expect("lock").processes.push(WindowsProcess {
            pid: 99,
            name: "firefox.exe".to_owned(),
            exe: Some(PathBuf::from(r"C:\Program Files\Mozilla Firefox\firefox.exe")),
        });
        wait_until(Duration::from_secs(2), || blocker.status().blocked_exec_count >= 2);
        assert_eq!(runner.state.lock().expect("lock").killed_pids, vec![(13, true), (99, true)]);

        let start = Instant::now();
        blocker.shutdown().expect("shutdown");
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn start_fails_when_runner_is_unavailable() {
        let runner = MockWindowsProcessRunner {
            state: Arc::new(Mutex::new(MockProcessState { fail_available: true, ..MockProcessState::default() })),
        };
        let err = WindowsAppBlocker::start_with_runner(runner, Duration::from_millis(50))
            .expect_err("unavailable runner must fail");
        assert!(matches!(err, PlatformError::Unavailable(_)));
    }
}
