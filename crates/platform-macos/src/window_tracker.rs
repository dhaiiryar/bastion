//! macOS frontmost window tracker using `osascript` / System Events.

use std::fmt;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::Command;

use bastion_platform::{ActiveWindow, ActiveWindowTracker, PlatformError, WindowTrackerKind, WindowTrackerStatus};
use serde_json::Value;

const JXA_FRONTMOST_WINDOW_SCRIPT: &str = r#"
const se = Application("System Events");
const procs = se.applicationProcesses.whose({ frontmost: true });
if (procs.length === 0) {
  "";
} else {
  const p = procs[0];
  let name = "";
  try { name = p.name() || ""; } catch (e) {}
  let bundleId = "";
  try { bundleId = p.bundleIdentifier() || ""; } catch (e) {}
  let exePath = "";
  try { exePath = p.applicationFile().posixPath() || ""; } catch (e) {}
  let title = "";
  try { if (p.windows.length > 0) title = p.windows[0].name() || ""; } catch (e) {}
  JSON.stringify({
    app_id: bundleId || name,
    process_name: name || null,
    exe_path: exePath || null,
    title: title || null
  });
}
"#;

/// Abstraction over running `osascript` so macOS window tracking can be unit-tested.
pub trait MacosWindowRunner: Send + Sync + fmt::Debug {
    /// Queries the frontmost window and returns raw stdout from `osascript`.
    fn query_frontmost_window(&self) -> Result<String, PlatformError>;
}

/// Default [`MacosWindowRunner`] invoking `/usr/bin/osascript`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemMacosWindowRunner;

impl MacosWindowRunner for SystemMacosWindowRunner {
    fn query_frontmost_window(&self) -> Result<String, PlatformError> {
        let output =
            match Command::new("osascript").args(["-l", "JavaScript", "-e", JXA_FRONTMOST_WINDOW_SCRIPT]).output() {
                Ok(output) => output,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(PlatformError::Unavailable("`osascript` binary not found".to_owned()));
                }
                Err(err) => return Err(PlatformError::Io(err)),
            };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(PlatformError::CommandFailed { command: "osascript -l JavaScript".to_owned(), stderr });
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// Parses `osascript` output (either JSON or tab-delimited `<bundle_id>\t<process_name>\t<exe_path>\t<title>`)
/// into an [`ActiveWindow`].
pub fn parse_frontmost_window(output: &str) -> Option<ActiveWindow> {
    let trimmed = output.trim();
    if trimmed.is_empty() || trimmed == "null" || trimmed == "{}" {
        return None;
    }

    if trimmed.starts_with('{') {
        return parse_json_window(trimmed);
    }

    let parts: Vec<Option<String>> = trimmed.split('\t').map(normalize_field).collect();
    let bundle_id = parts.first().and_then(Clone::clone);
    let process_name = parts.get(1).and_then(Clone::clone);
    let exe_path = parts.get(2).and_then(Clone::clone).map(PathBuf::from);
    let title = parts.get(3).and_then(Clone::clone);

    let app_id = bundle_id.or_else(|| process_name.clone())?;
    Some(ActiveWindow { app_id, process_name, exe_path, title })
}

fn parse_json_window(trimmed: &str) -> Option<ActiveWindow> {
    let value: Value = serde_json::from_str(trimmed).ok()?;
    let obj = value.as_object()?;

    let process_name = json_non_empty(obj.get("process_name")).or_else(|| json_non_empty(obj.get("name")));
    let app_id = json_non_empty(obj.get("app_id"))
        .or_else(|| json_non_empty(obj.get("bundle_id")))
        .or_else(|| process_name.clone())?;
    let exe_path = json_non_empty(obj.get("exe_path")).or_else(|| json_non_empty(obj.get("path"))).map(PathBuf::from);
    let title = json_non_empty(obj.get("title"));

    Some(ActiveWindow { app_id, process_name, exe_path, title })
}

fn json_non_empty(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str).and_then(normalize_field)
}

fn normalize_field(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("missing value") { None } else { Some(trimmed.to_owned()) }
}

/// macOS [`ActiveWindowTracker`] querying the frontmost application window via `osascript`.
#[derive(Debug, Default)]
pub struct MacosWindowTracker<R: MacosWindowRunner = SystemMacosWindowRunner> {
    runner: R,
}

impl MacosWindowTracker<SystemMacosWindowRunner> {
    /// Creates a [`MacosWindowTracker`] backed by [`SystemMacosWindowRunner`].
    pub fn new() -> Self {
        Self::with_runner(SystemMacosWindowRunner)
    }
}

impl<R: MacosWindowRunner> MacosWindowTracker<R> {
    /// Creates a [`MacosWindowTracker`] backed by a custom [`MacosWindowRunner`].
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }
}

impl<R: MacosWindowRunner> ActiveWindowTracker for MacosWindowTracker<R> {
    fn active_window(&self) -> Result<Option<ActiveWindow>, PlatformError> {
        let output = self.runner.query_frontmost_window()?;
        Ok(parse_frontmost_window(&output))
    }

    fn status(&self) -> WindowTrackerStatus {
        WindowTrackerStatus {
            kind: WindowTrackerKind::Macos,
            active: true,
            detail: Some("macOS System Events (osascript)".to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Debug, Clone, Default)]
    struct MockWindowRunner {
        responses: Arc<Mutex<VecDeque<Result<String, PlatformError>>>>,
    }

    impl MockWindowRunner {
        fn with_responses(responses: Vec<Result<String, PlatformError>>) -> Self {
            Self { responses: Arc::new(Mutex::new(responses.into())) }
        }
    }

    impl MacosWindowRunner for MockWindowRunner {
        fn query_frontmost_window(&self) -> Result<String, PlatformError> {
            self.responses.lock().expect("lock").pop_front().expect("mock response")
        }
    }

    #[test]
    fn parse_frontmost_window_handles_json_tab_delimited_and_empty_outputs() {
        assert_eq!(parse_frontmost_window(""), None);
        assert_eq!(parse_frontmost_window("  \n"), None);
        assert_eq!(parse_frontmost_window("{}"), None);
        assert_eq!(parse_frontmost_window("null"), None);

        let json_out = r#"{"app_id":"com.google.Chrome","process_name":"Google Chrome","exe_path":"/Applications/Google Chrome.app","title":"Docs - Chrome"}"#;
        assert_eq!(
            parse_frontmost_window(json_out),
            Some(ActiveWindow {
                app_id: "com.google.Chrome".to_owned(),
                process_name: Some("Google Chrome".to_owned()),
                exe_path: Some(PathBuf::from("/Applications/Google Chrome.app")),
                title: Some("Docs - Chrome".to_owned()),
            })
        );

        let fallback_json = r#"{"app_id":"","process_name":"alacritty","exe_path":null,"title":""}"#;
        assert_eq!(
            parse_frontmost_window(fallback_json),
            Some(ActiveWindow {
                app_id: "alacritty".to_owned(),
                process_name: Some("alacritty".to_owned()),
                exe_path: None,
                title: None,
            })
        );

        let tab_out = "com.tinyspeck.slackmacgap\tSlack\t/Applications/Slack.app\t#general\n";
        assert_eq!(
            parse_frontmost_window(tab_out),
            Some(ActiveWindow {
                app_id: "com.tinyspeck.slackmacgap".to_owned(),
                process_name: Some("Slack".to_owned()),
                exe_path: Some(PathBuf::from("/Applications/Slack.app")),
                title: Some("#general".to_owned()),
            })
        );

        let missing_bundle = "missing value\tMyTool\t/usr/local/bin/MyTool\tmissing value";
        assert_eq!(
            parse_frontmost_window(missing_bundle),
            Some(ActiveWindow {
                app_id: "MyTool".to_owned(),
                process_name: Some("MyTool".to_owned()),
                exe_path: Some(PathBuf::from("/usr/local/bin/MyTool")),
                title: None,
            })
        );
    }

    #[test]
    fn tracker_queries_runner_and_reports_macos_status() {
        let runner = MockWindowRunner::with_responses(vec![
            Ok(r#"{"app_id":"com.apple.Safari","process_name":"Safari","exe_path":"/Applications/Safari.app","title":"Home"}"#.to_owned()),
            Ok(String::new()),
            Err(PlatformError::Unavailable("osascript missing".to_owned())),
        ]);

        let tracker = MacosWindowTracker::with_runner(runner);
        assert_eq!(
            tracker.status(),
            WindowTrackerStatus {
                kind: WindowTrackerKind::Macos,
                active: true,
                detail: Some("macOS System Events (osascript)".to_owned()),
            }
        );

        assert_eq!(
            tracker.active_window().expect("first window"),
            Some(ActiveWindow {
                app_id: "com.apple.Safari".to_owned(),
                process_name: Some("Safari".to_owned()),
                exe_path: Some(PathBuf::from("/Applications/Safari.app")),
                title: Some("Home".to_owned()),
            })
        );
        assert_eq!(tracker.active_window().expect("empty window"), None);
        assert!(matches!(tracker.active_window(), Err(PlatformError::Unavailable(_))));
    }
}
