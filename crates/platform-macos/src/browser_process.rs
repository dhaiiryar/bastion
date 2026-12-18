//! macOS browser process classification, parent-lineage lookup, and termination.

use std::collections::HashSet;
use std::path::Path;

use bastion_platform::{BrowserKind, BrowserProcessController, PlatformError, RunningBrowser};

use crate::app_blocker::{MacosProcessRunner, SystemMacosProcessRunner};

const MAX_PARENT_WALK_DEPTH: usize = 64;

/// Classifies a macOS process name, `.app` bundle name, or executable path into a [`BrowserKind`].
pub fn classify_macos_browser(name: &str) -> Option<BrowserKind> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }

    let basename = Path::new(trimmed).file_name().and_then(|s| s.to_str()).unwrap_or(trimmed);
    let lower = basename.to_ascii_lowercase();
    let stem = lower.strip_suffix(".app").unwrap_or(&lower);

    match stem {
        "google chrome" | "google chrome canary" | "chrome" | "google-chrome" => Some(BrowserKind::Chrome),
        "chromium" | "chromium-browser" => Some(BrowserKind::Chromium),
        "brave browser" | "brave" | "brave-browser" => Some(BrowserKind::Brave),
        "microsoft edge" | "msedge" | "microsoft-edge" => Some(BrowserKind::Edge),
        "vivaldi" | "vivaldi-bin" => Some(BrowserKind::Vivaldi),
        "firefox" | "firefox-bin" | "firefox-esr" | "firefox developer edition" | "firefox nightly" => {
            Some(BrowserKind::Firefox)
        }
        _ => None,
    }
}

/// Walks the macOS process parent chain from `pid` to identify an ancestor browser process.
///
/// Best-effort on macOS via `ps -o ppid=,comm= -p <pid>`; returns `None` on non-macOS hosts or on failure.
pub fn detect_parent_browser(pid: u32) -> Option<BrowserKind> {
    #[cfg(target_os = "macos")]
    {
        detect_parent_browser_with(pid, lookup_macos_parent)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        None
    }
}

#[cfg(target_os = "macos")]
fn lookup_macos_parent(pid: u32) -> Option<(u32, String)> {
    let output = std::process::Command::new("ps").args(["-o", "ppid=,comm=", "-p", &pid.to_string()]).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_ps_ppid_comm(&stdout)
}

/// Parses `ps -o ppid=,comm= -p <pid>` output into `(ppid, comm)`.
pub fn parse_ps_ppid_comm(output: &str) -> Option<(u32, String)> {
    let line = output.lines().find(|l| !l.trim().is_empty())?.trim();
    let idx = line.find(char::is_whitespace)?;
    let (ppid_str, rest) = line.split_at(idx);
    let ppid = ppid_str.trim().parse::<u32>().ok()?;
    let comm = rest.trim();
    if comm.is_empty() { None } else { Some((ppid, comm.to_owned())) }
}

/// Walks up to 64 ancestors from `pid` using `lookup(current_pid) -> Option<(ppid, comm)>`.
pub fn detect_parent_browser_with<F>(pid: u32, mut lookup: F) -> Option<BrowserKind>
where
    F: FnMut(u32) -> Option<(u32, String)>,
{
    let mut current = pid;
    let mut visited = HashSet::new();

    for _ in 0..MAX_PARENT_WALK_DEPTH {
        if current == 0 || !visited.insert(current) {
            break;
        }
        let (parent_pid, comm) = lookup(current)?;
        if let Some(kind) = classify_macos_browser(&comm) {
            return Some(kind);
        }
        if parent_pid <= 1 {
            break;
        }
        current = parent_pid;
    }

    None
}

/// macOS [`BrowserProcessController`] backed by a [`MacosProcessRunner`].
#[derive(Debug, Default)]
pub struct MacosBrowserController<R: MacosProcessRunner = SystemMacosProcessRunner> {
    runner: R,
}

impl MacosBrowserController<SystemMacosProcessRunner> {
    /// Creates a [`MacosBrowserController`] backed by [`SystemMacosProcessRunner`].
    pub fn new() -> Self {
        Self::with_runner(SystemMacosProcessRunner)
    }
}

impl<R: MacosProcessRunner> MacosBrowserController<R> {
    /// Creates a [`MacosBrowserController`] backed by a custom [`MacosProcessRunner`].
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }
}

impl<R: MacosProcessRunner> BrowserProcessController for MacosBrowserController<R> {
    fn list_running_browsers(&self) -> Result<Vec<RunningBrowser>, PlatformError> {
        let processes = self.runner.list_processes()?;
        let mut browsers = Vec::new();

        for proc in processes {
            let classified = proc
                .exe
                .as_deref()
                .and_then(|exe| exe.to_str())
                .and_then(classify_macos_browser)
                .or_else(|| classify_macos_browser(&proc.comm));

            if let Some(browser) = classified {
                browsers.push(RunningBrowser { pid: proc.pid, uid: proc.uid, browser, comm: proc.comm });
            }
        }

        browsers.sort_by_key(|b| b.pid);
        Ok(browsers)
    }

    fn terminate_process(&self, pid: u32, force: bool) -> Result<(), PlatformError> {
        self.runner.kill_process(pid, force)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use crate::app_blocker::MacosProcess;

    use super::*;

    #[derive(Debug, Default)]
    struct MockState {
        processes: Vec<MacosProcess>,
        killed: Vec<(u32, bool)>,
    }

    #[derive(Debug, Clone, Default)]
    struct MockRunner {
        state: Arc<Mutex<MockState>>,
    }

    impl MacosProcessRunner for MockRunner {
        fn list_processes(&self) -> Result<Vec<MacosProcess>, PlatformError> {
            Ok(self.state.lock().expect("lock").processes.clone())
        }

        fn kill_process(&self, pid: u32, force: bool) -> Result<(), PlatformError> {
            self.state.lock().expect("lock").killed.push((pid, force));
            Ok(())
        }
    }

    #[test]
    fn classify_macos_browser_handles_app_bundles_paths_and_case() {
        let cases = [
            ("Google Chrome", Some(BrowserKind::Chrome)),
            ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", Some(BrowserKind::Chrome)),
            ("Google Chrome.app", Some(BrowserKind::Chrome)),
            ("Chromium", Some(BrowserKind::Chromium)),
            ("/Applications/Chromium.app/Contents/MacOS/Chromium", Some(BrowserKind::Chromium)),
            ("Brave Browser", Some(BrowserKind::Brave)),
            ("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser", Some(BrowserKind::Brave)),
            ("Microsoft Edge", Some(BrowserKind::Edge)),
            ("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", Some(BrowserKind::Edge)),
            ("Vivaldi", Some(BrowserKind::Vivaldi)),
            ("/Applications/Vivaldi.app/Contents/MacOS/Vivaldi", Some(BrowserKind::Vivaldi)),
            ("firefox", Some(BrowserKind::Firefox)),
            ("/Applications/Firefox.app/Contents/MacOS/firefox", Some(BrowserKind::Firefox)),
            ("/Applications/Firefox.app/Contents/MacOS/firefox-bin", Some(BrowserKind::Firefox)),
            ("Safari", None),
            ("zsh", None),
            ("", None),
        ];

        for (input, expected) in cases {
            assert_eq!(classify_macos_browser(input), expected, "input={input}");
        }
    }

    #[test]
    fn parse_ps_ppid_comm_and_detect_parent_browser_with_handles_chain_and_cycles() {
        assert_eq!(
            parse_ps_ppid_comm("  42 /Applications/Brave Browser.app/Contents/MacOS/Brave Browser\n"),
            Some((42, "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser".to_owned()))
        );
        assert_eq!(parse_ps_ppid_comm(""), None);

        let tree: HashMap<u32, (u32, String)> = HashMap::from([
            (100, (50, "/usr/local/bin/bastion-nmh".to_owned())),
            (50, (25, "/bin/sh".to_owned())),
            (25, (1, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".to_owned())),
            (200, (201, "worker".to_owned())),
            (201, (200, "helper".to_owned())),
        ]);

        assert_eq!(detect_parent_browser_with(100, |p| tree.get(&p).cloned()), Some(BrowserKind::Chrome));
        assert_eq!(detect_parent_browser_with(200, |p| tree.get(&p).cloned()), None);
        assert_eq!(detect_parent_browser_with(0, |p| tree.get(&p).cloned()), None);
        assert_eq!(detect_parent_browser_with(999, |p| tree.get(&p).cloned()), None);
    }

    #[test]
    fn controller_lists_and_terminates_macos_browsers() {
        let runner = MockRunner::default();
        runner.state.lock().expect("lock").processes = vec![
            MacosProcess {
                pid: 300,
                uid: 501,
                comm: "firefox".to_owned(),
                exe: Some(PathBuf::from("/Applications/Firefox.app/Contents/MacOS/firefox")),
            },
            MacosProcess {
                pid: 150,
                uid: 501,
                comm: "Google Chrome".to_owned(),
                exe: Some(PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")),
            },
            MacosProcess {
                pid: 200,
                uid: 501,
                comm: "Slack".to_owned(),
                exe: Some(PathBuf::from("/Applications/Slack.app/Contents/MacOS/Slack")),
            },
        ];

        let controller = MacosBrowserController::with_runner(runner.clone());
        let running = controller.list_running_browsers().expect("list browsers");
        assert_eq!(
            running,
            vec![
                RunningBrowser { pid: 150, uid: 501, browser: BrowserKind::Chrome, comm: "Google Chrome".to_owned() },
                RunningBrowser { pid: 300, uid: 501, browser: BrowserKind::Firefox, comm: "firefox".to_owned() },
            ]
        );

        controller.terminate_process(150, false).expect("term");
        controller.terminate_process(300, true).expect("kill");
        assert_eq!(runner.state.lock().expect("lock").killed, vec![(150, false), (300, true)]);
    }
}
