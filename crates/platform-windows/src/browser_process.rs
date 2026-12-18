//! Windows browser process classification, parent-lineage detection, and termination.

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::sync::Arc;

use bastion_platform::{BrowserKind, BrowserProcessController, PlatformError, RunningBrowser};

use crate::app_blocker::{SystemWindowsProcessRunner, WindowsProcessRunner};
use crate::cmd_util::normalize_windows_exe_name;

const MAX_PARENT_WALK_DEPTH: usize = 64;

/// Process node used for parent-browser lineage traversal on Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
}

/// Classifies a Windows process name or path into a supported [`BrowserKind`].
///
/// Matches `chrome.exe`, `chromium.exe`, `brave.exe`, `msedge.exe`, `vivaldi.exe`, and
/// `firefox.exe` case-insensitively with or without the `.exe` suffix.
pub fn classify_windows_browser(name: &str) -> Option<BrowserKind> {
    match normalize_windows_exe_name(name).as_str() {
        "chrome" => Some(BrowserKind::Chrome),
        "chromium" => Some(BrowserKind::Chromium),
        "brave" => Some(BrowserKind::Brave),
        "msedge" => Some(BrowserKind::Edge),
        "vivaldi" => Some(BrowserKind::Vivaldi),
        "firefox" => Some(BrowserKind::Firefox),
        _ => None,
    }
}

/// Walks a list of process parent relationships from `pid` to identify an ancestor browser.
pub fn detect_parent_browser_in(entries: &[ParentProcessEntry], pid: u32) -> Option<BrowserKind> {
    let by_pid: HashMap<u32, &ParentProcessEntry> = entries.iter().map(|entry| (entry.pid, entry)).collect();
    let mut current = pid;
    let mut visited = HashSet::new();

    for _ in 0..MAX_PARENT_WALK_DEPTH {
        if current == 0 || !visited.insert(current) {
            break;
        }
        let entry = by_pid.get(&current)?;
        if let Some(kind) = classify_windows_browser(&entry.name) {
            return Some(kind);
        }
        if entry.parent_pid == 0 || entry.parent_pid == current {
            break;
        }
        current = entry.parent_pid;
    }

    None
}

/// Best-effort lookup of the ancestor [`BrowserKind`] owning Windows process `pid`.
///
/// Queries `Win32_Process` on Windows and returns `None` on non-Windows targets.
#[cfg(windows)]
pub fn detect_parent_browser(pid: u32) -> Option<BrowserKind> {
    let ps_script = "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name | ConvertTo-Csv -NoTypeInformation";
    let csv = crate::cmd_util::run_powershell(ps_script).ok()?;
    let entries = parse_parent_process_csv(&csv);
    detect_parent_browser_in(&entries, pid)
}

/// Best-effort lookup of the ancestor [`BrowserKind`] owning Windows process `pid`.
///
/// Returns `None` on non-Windows hosts.
#[cfg(not(windows))]
pub fn detect_parent_browser(_pid: u32) -> Option<BrowserKind> {
    None
}

#[cfg(any(windows, test))]
fn parse_parent_process_csv(csv: &str) -> Vec<ParentProcessEntry> {
    let mut entries = Vec::new();
    for raw_line in csv.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(',').map(|part| part.trim().trim_matches('"')).collect();
        if parts.len() < 3 {
            continue;
        }
        let Ok(pid) = parts[0].parse::<u32>() else {
            continue;
        };
        let Ok(parent_pid) = parts[1].parse::<u32>() else {
            continue;
        };
        let name = parts[2].to_owned();
        if !name.is_empty() {
            entries.push(ParentProcessEntry { pid, parent_pid, name });
        }
    }
    entries
}

/// Windows [`BrowserProcessController`] backed by a [`WindowsProcessRunner`].
#[derive(Debug, Clone)]
pub struct WindowsBrowserController<R: WindowsProcessRunner = SystemWindowsProcessRunner> {
    runner: Arc<R>,
}

impl WindowsBrowserController<SystemWindowsProcessRunner> {
    /// Creates a [`WindowsBrowserController`] backed by [`SystemWindowsProcessRunner`].
    pub fn new() -> Self {
        Self::with_runner(SystemWindowsProcessRunner)
    }
}

impl Default for WindowsBrowserController<SystemWindowsProcessRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: WindowsProcessRunner> WindowsBrowserController<R> {
    /// Creates a [`WindowsBrowserController`] backed by a custom [`WindowsProcessRunner`].
    pub fn with_runner(runner: R) -> Self {
        Self { runner: Arc::new(runner) }
    }
}

impl<R: WindowsProcessRunner> BrowserProcessController for WindowsBrowserController<R> {
    fn list_running_browsers(&self) -> Result<Vec<RunningBrowser>, PlatformError> {
        let processes = self.runner.list_processes()?;
        let mut browsers = Vec::new();

        for proc in processes {
            if proc.pid == 0 {
                continue;
            }
            let browser = proc
                .exe
                .as_deref()
                .and_then(|p| p.to_str())
                .and_then(classify_windows_browser)
                .or_else(|| classify_windows_browser(&proc.name));

            if let Some(browser) = browser {
                browsers.push(RunningBrowser { pid: proc.pid, uid: 0, browser, comm: proc.name });
            }
        }

        browsers.sort_by_key(|b| b.pid);
        Ok(browsers)
    }

    fn terminate_process(&self, pid: u32, force: bool) -> Result<(), PlatformError> {
        if pid == 0 {
            return Err(PlatformError::Io(std::io::Error::new(ErrorKind::InvalidInput, "process id 0 is invalid")));
        }
        self.runner.kill_process(pid, force)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;

    use crate::app_blocker::WindowsProcess;

    use super::*;

    #[derive(Debug, Default)]
    struct MockProcRunner {
        processes: Vec<WindowsProcess>,
        killed: Mutex<Vec<(u32, bool)>>,
    }

    impl WindowsProcessRunner for MockProcRunner {
        fn check_available(&self) -> Result<(), PlatformError> {
            Ok(())
        }

        fn list_processes(&self) -> Result<Vec<WindowsProcess>, PlatformError> {
            Ok(self.processes.clone())
        }

        fn kill_process(&self, pid: u32, force: bool) -> Result<(), PlatformError> {
            self.killed.lock().expect("lock").push((pid, force));
            Ok(())
        }
    }

    #[test]
    fn classify_windows_browser_handles_case_paths_and_exe_suffix() {
        let cases = [
            ("chrome.exe", Some(BrowserKind::Chrome)),
            ("CHROME", Some(BrowserKind::Chrome)),
            (r"C:\Program Files\Google\Chrome\Application\chrome.exe", Some(BrowserKind::Chrome)),
            ("chromium.exe", Some(BrowserKind::Chromium)),
            ("chromium", Some(BrowserKind::Chromium)),
            ("brave.exe", Some(BrowserKind::Brave)),
            ("BRAVE", Some(BrowserKind::Brave)),
            ("msedge.exe", Some(BrowserKind::Edge)),
            (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", Some(BrowserKind::Edge)),
            ("vivaldi.exe", Some(BrowserKind::Vivaldi)),
            ("firefox.exe", Some(BrowserKind::Firefox)),
            ("Firefox", Some(BrowserKind::Firefox)),
            ("explorer.exe", None),
            ("", None),
        ];

        for (input, expected) in cases {
            assert_eq!(classify_windows_browser(input), expected, "input={input}");
        }
    }

    #[test]
    fn detect_parent_browser_in_walks_parents_and_handles_cycles() {
        let csv = "\
\"ProcessId\",\"ParentProcessId\",\"Name\"
\"100\",\"50\",\"bastion-nmh.exe\"
\"50\",\"25\",\"cmd.exe\"
\"25\",\"1\",\"msedge.exe\"
\"200\",\"201\",\"worker.exe\"
\"201\",\"200\",\"helper.exe\"
";
        let entries = parse_parent_process_csv(csv);
        assert_eq!(detect_parent_browser_in(&entries, 100), Some(BrowserKind::Edge));
        assert_eq!(detect_parent_browser_in(&entries, 200), None);
        assert_eq!(detect_parent_browser_in(&entries, 999), None);
        assert_eq!(detect_parent_browser_in(&entries, 0), None);
    }

    #[test]
    fn controller_lists_running_browsers_and_terminates_processes() {
        let runner = MockProcRunner {
            processes: vec![
                WindowsProcess { pid: 4, name: "System".to_owned(), exe: None },
                WindowsProcess {
                    pid: 300,
                    name: "firefox.exe".to_owned(),
                    exe: Some(PathBuf::from(r"C:\Program Files\Mozilla Firefox\firefox.exe")),
                },
                WindowsProcess {
                    pid: 150,
                    name: "helper.exe".to_owned(),
                    exe: Some(PathBuf::from(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe")),
                },
            ],
            killed: Mutex::default(),
        };

        let controller = WindowsBrowserController::with_runner(runner);
        let running = controller.list_running_browsers().expect("list browsers");
        assert_eq!(
            running,
            vec![
                RunningBrowser { pid: 150, uid: 0, browser: BrowserKind::Brave, comm: "helper.exe".to_owned() },
                RunningBrowser { pid: 300, uid: 0, browser: BrowserKind::Firefox, comm: "firefox.exe".to_owned() },
            ]
        );

        assert!(matches!(
            controller.terminate_process(0, false),
            Err(PlatformError::Io(ref err)) if err.kind() == ErrorKind::InvalidInput
        ));
        controller.terminate_process(300, true).expect("terminate 300");
        assert_eq!(*controller.runner.killed.lock().expect("lock"), vec![(300, true)]);
    }
}
