//! Linux `/proc`-based browser process discovery, lineage detection, and termination.

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use bastion_platform::{BrowserKind, BrowserProcessController, PlatformError, RunningBrowser};
use rustix::process::{Pid, Signal, kill_process};

const DEFAULT_PROC_ROOT: &str = "/proc";
const MAX_PARENT_WALK_DEPTH: usize = 64;

/// Classifies a process binary path or command name into a supported [`BrowserKind`].
pub fn classify_browser_name(name: &str) -> Option<BrowserKind> {
    let trimmed = name.trim();
    let basename = Path::new(trimmed).file_name().and_then(|s| s.to_str()).unwrap_or(trimmed);
    match basename.to_ascii_lowercase().as_str() {
        "chrome" | "google-chrome" | "google-chrome-stable" | "google-chrome-beta" | "google-chrome-unstable" => {
            Some(BrowserKind::Chrome)
        }
        "chromium" | "chromium-browser" => Some(BrowserKind::Chromium),
        "brave" | "brave-browser" | "brave-browser-stable" => Some(BrowserKind::Brave),
        "msedge" | "microsoft-edge" | "microsoft-edge-stable" => Some(BrowserKind::Edge),
        "vivaldi-bin" | "vivaldi" | "vivaldi-stable" => Some(BrowserKind::Vivaldi),
        "firefox" | "firefox-bin" | "firefox-esr" | "firefox-developer-edition" | "firefox-nightly" => {
            Some(BrowserKind::Firefox)
        }
        _ => None,
    }
}

/// Walks the `/proc/<pid>/status` parent chain from `pid` to identify an ancestor browser process.
pub fn detect_parent_browser(pid: u32) -> Option<BrowserKind> {
    detect_parent_browser_in(Path::new(DEFAULT_PROC_ROOT), pid)
}

/// Walks the `<proc_root>/<pid>/status` parent chain from `pid` to identify an ancestor browser.
pub fn detect_parent_browser_in(proc_root: &Path, pid: u32) -> Option<BrowserKind> {
    let mut current = pid;
    let mut visited = HashSet::new();

    for _ in 0..MAX_PARENT_WALK_DEPTH {
        if current == 0 || !visited.insert(current) {
            break;
        }

        let proc_dir = proc_root.join(current.to_string());
        if let Some((kind, _)) = classify_proc_dir(&proc_dir) {
            return Some(kind);
        }

        let status = read_proc_status(&proc_dir).ok()??;
        let next = status.ppid?;
        if next <= 1 {
            break;
        }
        current = next;
    }

    None
}

/// Linux [`BrowserProcessController`] backed by `/proc` inspection and `rustix` signals.
#[derive(Debug, Clone)]
pub struct ProcfsBrowserController {
    proc_root: PathBuf,
}

impl Default for ProcfsBrowserController {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcfsBrowserController {
    /// Creates a [`ProcfsBrowserController`] inspecting `/proc`.
    pub fn new() -> Self {
        Self { proc_root: PathBuf::from(DEFAULT_PROC_ROOT) }
    }

    /// Creates a [`ProcfsBrowserController`] inspecting a custom procfs root (useful for tests).
    pub fn with_proc_root(proc_root: impl Into<PathBuf>) -> Self {
        Self { proc_root: proc_root.into() }
    }
}

impl BrowserProcessController for ProcfsBrowserController {
    fn list_running_browsers(&self) -> Result<Vec<RunningBrowser>, PlatformError> {
        let entries = fs::read_dir(&self.proc_root)?;
        let mut browsers = Vec::new();

        for entry in entries {
            let Ok(entry) = entry else {
                continue;
            };
            let file_name = entry.file_name();
            let Some(pid_str) = file_name.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            if pid == 0 {
                continue;
            }

            let proc_dir = entry.path();
            let Some((browser, comm)) = classify_proc_dir(&proc_dir) else {
                continue;
            };

            let status = match read_proc_status(&proc_dir) {
                Ok(Some(status)) => status,
                Ok(None) => continue,
                Err(err) => return Err(err),
            };
            let Some(uid) = status.uid else {
                continue;
            };

            browsers.push(RunningBrowser { pid, uid, browser, comm });
        }

        browsers.sort_by_key(|b| b.pid);
        Ok(browsers)
    }

    fn terminate_process(&self, pid: u32, force: bool) -> Result<(), PlatformError> {
        let raw_pid = i32::try_from(pid).map_err(|_| {
            PlatformError::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!("process id {pid} exceeds i32::MAX"),
            ))
        })?;
        let target_pid = Pid::from_raw(raw_pid).ok_or_else(|| {
            PlatformError::Io(std::io::Error::new(ErrorKind::InvalidInput, format!("invalid process id {pid}")))
        })?;

        let signal = if force { Signal::KILL } else { Signal::TERM };
        match kill_process(target_pid, signal) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(err) => Err(PlatformError::Io(err.into())),
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ProcStatus {
    uid: Option<u32>,
    ppid: Option<u32>,
}

fn parse_proc_status(contents: &str) -> ProcStatus {
    let mut status = ProcStatus::default();
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            status.uid = rest.split_whitespace().next().and_then(|v| v.parse::<u32>().ok());
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            status.ppid = rest.trim().parse::<u32>().ok();
        }
        if status.uid.is_some() && status.ppid.is_some() {
            break;
        }
    }
    status
}

fn read_proc_status(proc_dir: &Path) -> Result<Option<ProcStatus>, PlatformError> {
    match fs::read_to_string(proc_dir.join("status")) {
        Ok(contents) => Ok(Some(parse_proc_status(&contents))),
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::PermissionDenied) => Ok(None),
        Err(err) => Err(PlatformError::Io(err)),
    }
}

fn read_exe_basename(proc_dir: &Path) -> Option<String> {
    let target = fs::read_link(proc_dir.join("exe")).ok()?;
    let raw = target.to_string_lossy();
    let cleaned = raw.strip_suffix(" (deleted)").unwrap_or(&raw);
    Path::new(cleaned).file_name().and_then(|s| s.to_str()).map(ToOwned::to_owned)
}

fn read_comm(proc_dir: &Path) -> Option<String> {
    let contents = fs::read_to_string(proc_dir.join("comm")).ok()?;
    let trimmed = contents.trim();
    if trimmed.is_empty() { None } else { Some(trimmed.to_owned()) }
}

fn classify_proc_dir(proc_dir: &Path) -> Option<(BrowserKind, String)> {
    let exe_base = read_exe_basename(proc_dir);
    let comm = read_comm(proc_dir);

    if let Some(ref exe_name) = exe_base
        && let Some(kind) = classify_browser_name(exe_name)
    {
        return Some((kind, comm.unwrap_or_else(|| exe_name.clone())));
    }

    if let Some(comm_name) = comm
        && let Some(kind) = classify_browser_name(&comm_name)
    {
        return Some((kind, comm_name));
    }

    None
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn classify_browser_name_handles_variants_paths_and_case() {
        let cases = [
            ("chrome", Some(BrowserKind::Chrome)),
            ("/opt/google/chrome/google-chrome-stable", Some(BrowserKind::Chrome)),
            ("Google-Chrome-Beta", Some(BrowserKind::Chrome)),
            ("google-chrome-unstable", Some(BrowserKind::Chrome)),
            ("chromium", Some(BrowserKind::Chromium)),
            ("/usr/lib/chromium/chromium-browser", Some(BrowserKind::Chromium)),
            ("brave", Some(BrowserKind::Brave)),
            ("brave-browser", Some(BrowserKind::Brave)),
            ("BRAVE-BROWSER-STABLE", Some(BrowserKind::Brave)),
            ("msedge", Some(BrowserKind::Edge)),
            ("microsoft-edge", Some(BrowserKind::Edge)),
            ("microsoft-edge-stable", Some(BrowserKind::Edge)),
            ("vivaldi-bin", Some(BrowserKind::Vivaldi)),
            ("vivaldi", Some(BrowserKind::Vivaldi)),
            ("vivaldi-stable", Some(BrowserKind::Vivaldi)),
            ("firefox", Some(BrowserKind::Firefox)),
            ("firefox-bin", Some(BrowserKind::Firefox)),
            ("/usr/lib/firefox-esr/firefox-esr", Some(BrowserKind::Firefox)),
            ("firefox-developer-edition", Some(BrowserKind::Firefox)),
            ("/opt/firefox/firefox-nightly", Some(BrowserKind::Firefox)),
            ("bash", None),
            ("", None),
        ];

        for (input, expected) in cases {
            assert_eq!(classify_browser_name(input), expected, "input={input}");
        }
    }

    #[test]
    fn parse_proc_status_extracts_real_uid_and_ppid() {
        let sample = "\
Name:\tfirefox
Umask:\t0022
State:\tS (sleeping)
Tgid:\t4321
Pid:\t4321
PPid:\t1200
TracerPid:\t0
Uid:\t1000\t1000\t1000\t1000
Gid:\t1000\t1000\t1000\t1000
";
        assert_eq!(parse_proc_status(sample), ProcStatus { uid: Some(1000), ppid: Some(1200) });

        let partial = "PPid:\t1\n";
        assert_eq!(parse_proc_status(partial), ProcStatus { uid: None, ppid: Some(1) });
    }

    #[test]
    fn detect_parent_browser_in_walks_ppid_chain_and_stops_on_loops() {
        let dir = TempDir::new().expect("create temp procfs");
        let root = dir.path();

        // 100 (bastion-nmh) -> 50 (sh wrapper) -> 25 (firefox-esr) -> 1 (init)
        let p100 = root.join("100");
        let p50 = root.join("50");
        let p25 = root.join("25");
        fs::create_dir_all(&p100).expect("mkdir 100");
        fs::create_dir_all(&p50).expect("mkdir 50");
        fs::create_dir_all(&p25).expect("mkdir 25");

        fs::write(p100.join("comm"), "bastion-nmh\n").expect("comm 100");
        fs::write(p100.join("status"), "PPid:\t50\nUid:\t1000\t1000\t1000\t1000\n").expect("status 100");

        fs::write(p50.join("comm"), "sh\n").expect("comm 50");
        fs::write(p50.join("status"), "PPid:\t25\nUid:\t1000\t1000\t1000\t1000\n").expect("status 50");

        fs::write(p25.join("comm"), "MainThread\n").expect("comm 25");
        symlink("/usr/lib/firefox-esr/firefox-esr", p25.join("exe")).expect("exe 25");
        fs::write(p25.join("status"), "PPid:\t1\nUid:\t1000\t1000\t1000\t1000\n").expect("status 25");

        assert_eq!(detect_parent_browser_in(root, 100), Some(BrowserKind::Firefox));

        // Loop guard: 200 -> 201 -> 200
        let p200 = root.join("200");
        let p201 = root.join("201");
        fs::create_dir_all(&p200).expect("mkdir 200");
        fs::create_dir_all(&p201).expect("mkdir 201");
        fs::write(p200.join("comm"), "worker\n").expect("comm 200");
        fs::write(p200.join("status"), "PPid:\t201\n").expect("status 200");
        fs::write(p201.join("comm"), "helper\n").expect("comm 201");
        fs::write(p201.join("status"), "PPid:\t200\n").expect("status 201");

        assert_eq!(detect_parent_browser_in(root, 200), None);
        assert_eq!(detect_parent_browser_in(root, 0), None);
    }

    #[test]
    fn list_running_browsers_scans_synthetic_procfs_and_prefers_exe() {
        let dir = TempDir::new().expect("create temp procfs");
        let root = dir.path();

        // Non-PID directory should be ignored.
        fs::create_dir_all(root.join("sys")).expect("mkdir sys");

        // PID 100: non-browser process.
        let p100 = root.join("100");
        fs::create_dir_all(&p100).expect("mkdir 100");
        fs::write(p100.join("comm"), "sshd\n").expect("comm 100");
        fs::write(p100.join("status"), "Uid:\t0\t0\t0\t0\n").expect("status 100");

        // PID 200: Brave via exe symlink even though comm is Chrome_IOThread; deleted suffix handled.
        let p200 = root.join("200");
        fs::create_dir_all(&p200).expect("mkdir 200");
        symlink("/opt/brave.com/brave/brave-browser (deleted)", p200.join("exe")).expect("exe 200");
        fs::write(p200.join("comm"), "Chrome_IOThread\n").expect("comm 200");
        fs::write(p200.join("status"), "PPid:\t1\nUid:\t1000\t1000\t1000\t1000\n").expect("status 200");

        // PID 300: Firefox classified via comm when exe is absent.
        let p300 = root.join("300");
        fs::create_dir_all(&p300).expect("mkdir 300");
        fs::write(p300.join("comm"), "firefox\n").expect("comm 300");
        fs::write(p300.join("status"), "PPid:\t1\nUid:\t1001\t1001\t1001\t1001\n").expect("status 300");

        // PID 400: missing status (simulates exited process race) should be skipped.
        let p400 = root.join("400");
        fs::create_dir_all(&p400).expect("mkdir 400");
        fs::write(p400.join("comm"), "chrome\n").expect("comm 400");

        let controller = ProcfsBrowserController::with_proc_root(root);
        let running = controller.list_running_browsers().expect("list browsers");

        assert_eq!(
            running,
            vec![
                RunningBrowser { pid: 200, uid: 1000, browser: BrowserKind::Brave, comm: "Chrome_IOThread".to_owned() },
                RunningBrowser { pid: 300, uid: 1001, browser: BrowserKind::Firefox, comm: "firefox".to_owned() },
            ]
        );
    }

    #[test]
    fn terminate_process_rejects_invalid_pids() {
        let controller = ProcfsBrowserController::new();
        assert!(matches!(
            controller.terminate_process(0, false),
            Err(PlatformError::Io(ref err)) if err.kind() == ErrorKind::InvalidInput
        ));
        assert!(matches!(
            controller.terminate_process(u32::MAX, true),
            Err(PlatformError::Io(ref err)) if err.kind() == ErrorKind::InvalidInput
        ));
    }
}
