//! Windows active foreground window tracker via PowerShell / Win32 APIs.

use std::fmt;
use std::path::PathBuf;

use bastion_platform::{ActiveWindow, ActiveWindowTracker, PlatformError, WindowTrackerKind, WindowTrackerStatus};
use serde_json::Value;

use crate::cmd_util::{run_powershell, windows_basename};

const FOREGROUND_WINDOW_SCRIPT: &str = r#"
Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class BastionWin {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);
}
"@
$hwnd = [BastionWin]::GetForegroundWindow()
if ($hwnd -eq [IntPtr]::Zero) { return }
$pidOut = 0
[void][BastionWin]::GetWindowThreadProcessId($hwnd, [ref]$pidOut)
$sb = New-Object System.Text.StringBuilder 512
[void][BastionWin]::GetWindowText($hwnd, $sb, $sb.Capacity)
$proc = Get-Process -Id $pidOut -ErrorAction SilentlyContinue
$exe = if ($proc -and $proc.Path) { $proc.Path } else { $null }
$pname = if ($proc) { $proc.ProcessName } else { $null }
[PSCustomObject]@{ app_id = $pname; process_name = $pname; exe_path = $exe; title = $sb.ToString() } | ConvertTo-Json -Compress
"#;

/// Abstraction over Windows foreground window queries for cross-platform unit testing.
pub trait WindowsWindowRunner: Send + Sync + fmt::Debug {
    /// Verifies that PowerShell window inspection is available on the host.
    fn check_available(&self) -> Result<(), PlatformError>;

    /// Executes the foreground window query and returns raw stdout.
    fn foreground_window_output(&self) -> Result<String, PlatformError>;
}

/// Default [`WindowsWindowRunner`] invoking PowerShell with Win32 `GetForegroundWindow`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemWindowsWindowRunner;

impl WindowsWindowRunner for SystemWindowsWindowRunner {
    fn check_available(&self) -> Result<(), PlatformError> {
        run_powershell("$PSVersionTable.PSVersion.ToString()").map(|_| ())
    }

    fn foreground_window_output(&self) -> Result<String, PlatformError> {
        run_powershell(FOREGROUND_WINDOW_SCRIPT)
    }
}

/// Parses PowerShell JSON foreground-window output into an [`ActiveWindow`].
pub fn parse_foreground_window(output: &str) -> Option<ActiveWindow> {
    let trimmed = output.trim();
    if trimmed.is_empty() || trimmed == "null" || trimmed == "{}" {
        return None;
    }

    let parsed: Value = serde_json::from_str(trimmed).ok()?;
    let obj = parsed.as_object()?;
    if obj.is_empty() {
        return None;
    }

    let process_name = json_non_empty_str(obj.get("process_name").or_else(|| obj.get("ProcessName")));
    let exe_str = json_non_empty_str(obj.get("exe_path").or_else(|| obj.get("Path")));
    let exe_path = exe_str.as_deref().map(PathBuf::from);
    let title = json_non_empty_str(obj.get("title").or_else(|| obj.get("MainWindowTitle")));

    let app_id = json_non_empty_str(obj.get("app_id"))
        .or_else(|| process_name.clone())
        .or_else(|| exe_str.as_deref().map(|s| windows_basename(s).to_owned()).filter(|s| !s.is_empty()))?;

    Some(ActiveWindow { app_id, process_name, exe_path, title })
}

fn json_non_empty_str(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str).and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() { None } else { Some(trimmed.to_owned()) }
    })
}

/// Windows [`ActiveWindowTracker`] reporting [`WindowTrackerKind::Windows`].
#[derive(Debug)]
pub struct WindowsWindowTracker<R: WindowsWindowRunner = SystemWindowsWindowRunner> {
    runner: R,
}

impl WindowsWindowTracker<SystemWindowsWindowRunner> {
    /// Creates a [`WindowsWindowTracker`] backed by [`SystemWindowsWindowRunner`].
    pub fn new() -> Self {
        Self::with_runner(SystemWindowsWindowRunner)
    }
}

impl Default for WindowsWindowTracker<SystemWindowsWindowRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: WindowsWindowRunner> WindowsWindowTracker<R> {
    /// Creates a [`WindowsWindowTracker`] backed by a custom [`WindowsWindowRunner`].
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }

    /// Checks whether the underlying window runner is available on the host.
    pub fn check_available(&self) -> Result<(), PlatformError> {
        self.runner.check_available()
    }
}

impl<R: WindowsWindowRunner> ActiveWindowTracker for WindowsWindowTracker<R> {
    fn active_window(&self) -> Result<Option<ActiveWindow>, PlatformError> {
        let output = self.runner.foreground_window_output()?;
        Ok(parse_foreground_window(&output))
    }

    fn status(&self) -> WindowTrackerStatus {
        WindowTrackerStatus {
            kind: WindowTrackerKind::Windows,
            active: true,
            detail: Some("Win32 GetForegroundWindow via PowerShell".to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Debug, Default, Clone)]
    struct MockWindowRunner {
        responses: Arc<Mutex<VecDeque<Result<String, PlatformError>>>>,
    }

    impl MockWindowRunner {
        fn with_responses(responses: Vec<Result<String, PlatformError>>) -> Self {
            Self { responses: Arc::new(Mutex::new(responses.into())) }
        }
    }

    impl WindowsWindowRunner for MockWindowRunner {
        fn check_available(&self) -> Result<(), PlatformError> {
            Ok(())
        }

        fn foreground_window_output(&self) -> Result<String, PlatformError> {
            self.responses.lock().expect("lock").pop_front().expect("mock response")
        }
    }

    #[test]
    fn parse_foreground_window_parses_json_fallbacks_and_empty_inputs() {
        assert_eq!(parse_foreground_window(""), None);
        assert_eq!(parse_foreground_window("null"), None);
        assert_eq!(parse_foreground_window("{}"), None);
        assert_eq!(parse_foreground_window("{bad json"), None);

        let full = r#"{"app_id":"chrome","process_name":"chrome","exe_path":"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe","title":"Bastion Docs"}"#;
        assert_eq!(
            parse_foreground_window(full),
            Some(ActiveWindow {
                app_id: "chrome".to_owned(),
                process_name: Some("chrome".to_owned()),
                exe_path: Some(PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe")),
                title: Some("Bastion Docs".to_owned()),
            })
        );

        let fallback = r#"{"ProcessName":"","Path":"C:\\Windows\\System32\\notepad.exe","MainWindowTitle":"Untitled"}"#;
        assert_eq!(
            parse_foreground_window(fallback),
            Some(ActiveWindow {
                app_id: "notepad.exe".to_owned(),
                process_name: None,
                exe_path: Some(PathBuf::from(r"C:\Windows\System32\notepad.exe")),
                title: Some("Untitled".to_owned()),
            })
        );
    }

    #[test]
    fn tracker_queries_runner_and_reports_windows_status() {
        let runner = MockWindowRunner::with_responses(vec![
            Ok(r#"{"app_id":"Code","process_name":"Code","exe_path":"C:\\Users\\alice\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe","title":"lib.rs"}"#.to_owned()),
            Ok(String::new()),
            Err(PlatformError::Unavailable("powershell unavailable".to_owned())),
        ]);
        let tracker = WindowsWindowTracker::with_runner(runner);

        let status = tracker.status();
        assert_eq!(status.kind, WindowTrackerKind::Windows);
        assert!(status.active);

        let first = tracker.active_window().expect("first").expect("window");
        assert_eq!(first.app_id, "Code");
        assert_eq!(first.title.as_deref(), Some("lib.rs"));

        assert_eq!(tracker.active_window().expect("empty"), None);
        assert!(matches!(tracker.active_window(), Err(PlatformError::Unavailable(_))));
    }
}
