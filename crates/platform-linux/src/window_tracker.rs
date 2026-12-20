//! Linux active window tracking across Hyprland, Sway, KDE, GNOME, and X11.

use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use bastion_platform::{ActiveWindow, ActiveWindowTracker, PlatformError, WindowTrackerKind, WindowTrackerStatus};
use serde_json::Value;

use crate::app_identity::{read_exe_link, read_trimmed_file};

const DEFAULT_PROC_ROOT: &str = "/proc";

const GNOME_EVAL_SCRIPT: &str =
    "global.get_window_actors().find(a => a.meta_window.has_focus())?.meta_window.get_wm_class()";

const GNOME_GDBUS_ARGS: &[&str] = &[
    "call",
    "--session",
    "--dest",
    "org.gnome.Shell",
    "--object-path",
    "/org/gnome/Shell",
    "--method",
    "org.gnome.Shell.Eval",
    GNOME_EVAL_SCRIPT,
];

const MUTTER_IDLE_GDBUS_ARGS: &[&str] = &[
    "call",
    "--session",
    "--dest",
    "org.gnome.Mutter.IdleMonitor",
    "--object-path",
    "/org/gnome/Mutter/IdleMonitor/Core",
    "--method",
    "org.gnome.Mutter.IdleMonitor.GetIdletime",
];

const FREEDESKTOP_IDLE_GDBUS_ARGS: &[&str] = &[
    "call",
    "--session",
    "--dest",
    "org.freedesktop.ScreenSaver",
    "--object-path",
    "/org/freedesktop/ScreenSaver",
    "--method",
    "org.freedesktop.ScreenSaver.GetSessionIdleTime",
];

/// Queries the desktop session idle duration using [`SystemWindowCommandRunner`].
///
/// Returns `None` when no supported D-Bus idle interface responds with a parseable value.
pub fn query_desktop_idle_duration() -> Option<Duration> {
    query_desktop_idle_duration_with(&SystemWindowCommandRunner)
}

/// Queries the desktop session idle duration via `runner`, trying GNOME Mutter first and falling
/// back to `org.freedesktop.ScreenSaver`.
pub fn query_desktop_idle_duration_with<R: WindowCommandRunner>(runner: &R) -> Option<Duration> {
    if let Ok(output) = runner.run("gdbus", MUTTER_IDLE_GDBUS_ARGS)
        && let Some(ms) = parse_gdbus_uint_tuple(&output, &["uint64"])
    {
        return Some(Duration::from_millis(ms));
    }

    if let Ok(output) = runner.run("gdbus", FREEDESKTOP_IDLE_GDBUS_ARGS)
        && let Some(secs) = parse_gdbus_uint_tuple(&output, &["uint32", "uint64"])
    {
        return Some(Duration::from_secs(secs));
    }

    None
}

fn parse_gdbus_uint_tuple(output: &str, allowed_types: &[&str]) -> Option<u64> {
    let trimmed = output.trim();
    let inner = trimmed.strip_prefix('(')?.strip_suffix(')')?;
    let single = inner.strip_suffix(',').unwrap_or(inner).trim();
    if single.contains(',') {
        return None;
    }
    let mut parts = single.split_whitespace();
    let ty = parts.next()?;
    let val = parts.next()?;
    if parts.next().is_some() || !allowed_types.contains(&ty) {
        return None;
    }
    val.parse::<u64>().ok()
}

/// Abstraction over external desktop-environment commands so window tracking can be unit-tested.
pub trait WindowCommandRunner: Send + Sync + fmt::Debug {
    /// Executes `program` with `args` and returns stdout on exit status 0.
    fn run(&self, program: &str, args: &[&str]) -> Result<String, PlatformError>;
}

/// Default [`WindowCommandRunner`] invoking system binaries via `std::process::Command`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemWindowCommandRunner;

impl WindowCommandRunner for SystemWindowCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, PlatformError> {
        let output = match Command::new(program).args(args).output() {
            Ok(output) => output,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(PlatformError::Unavailable(format!("`{program}` binary not found")));
            }
            Err(err) => return Err(PlatformError::Io(err)),
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let command = if args.is_empty() { program.to_owned() } else { format!("{program} {}", args.join(" ")) };
            return Err(PlatformError::CommandFailed { command, stderr });
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// Linux [`ActiveWindowTracker`] supporting Hyprland, Sway, KDE, GNOME, and X11.
#[derive(Debug)]
pub struct LinuxWindowTracker<R: WindowCommandRunner = SystemWindowCommandRunner> {
    kind: WindowTrackerKind,
    runner: R,
    has_x11_display: bool,
}

impl LinuxWindowTracker<SystemWindowCommandRunner> {
    /// Detects the active Linux desktop environment and constructs a tracker using [`SystemWindowCommandRunner`].
    pub fn detect() -> Self {
        let hyprland = env_var_non_empty("HYPRLAND_INSTANCE_SIGNATURE");
        let sway = env_var_non_empty("SWAYSOCK");
        let desktop = env_var_non_empty("XDG_CURRENT_DESKTOP");
        let display = env_var_non_empty("DISPLAY");
        let kind = Self::detect_from_env(hyprland.as_deref(), sway.as_deref(), desktop.as_deref(), display.as_deref());
        Self { kind, runner: SystemWindowCommandRunner, has_x11_display: display.is_some() }
    }

    /// Detects the [`WindowTrackerKind`] from explicit environment variable values.
    pub fn detect_from_env(
        hyprland_instance_signature: Option<&str>,
        swaysock: Option<&str>,
        xdg_current_desktop: Option<&str>,
        display: Option<&str>,
    ) -> WindowTrackerKind {
        if is_non_empty(hyprland_instance_signature) {
            return WindowTrackerKind::Hyprland;
        }
        if is_non_empty(swaysock) {
            return WindowTrackerKind::Sway;
        }
        if let Some(desktop) = xdg_current_desktop {
            let upper = desktop.to_ascii_uppercase();
            if upper.contains("KDE") {
                return WindowTrackerKind::Kde;
            }
            if upper.contains("GNOME") {
                return WindowTrackerKind::Gnome;
            }
        }
        if is_non_empty(display) {
            return WindowTrackerKind::X11;
        }
        WindowTrackerKind::None
    }
}

impl<R: WindowCommandRunner> LinuxWindowTracker<R> {
    /// Constructs a tracker for `kind` backed by a custom [`WindowCommandRunner`].
    pub fn with_runner(kind: WindowTrackerKind, runner: R) -> Self {
        let has_x11_display = env_var_non_empty("DISPLAY").is_some();
        Self { kind, runner, has_x11_display }
    }

    /// Overrides whether an X11 `DISPLAY` is considered available for KDE/GNOME fallback.
    #[must_use]
    pub fn with_x11_fallback(mut self, enabled: bool) -> Self {
        self.has_x11_display = enabled;
        self
    }

    /// Returns the detected or configured [`WindowTrackerKind`].
    pub fn kind(&self) -> WindowTrackerKind {
        self.kind
    }

    fn active_window_hyprland(&self) -> Result<Option<ActiveWindow>, PlatformError> {
        let output = self.runner.run("hyprctl", &["activewindow", "-j"])?;
        parse_hyprland_window(&output)
    }

    fn active_window_sway(&self) -> Result<Option<ActiveWindow>, PlatformError> {
        let output = self.runner.run("swaymsg", &["-t", "get_tree"])?;
        parse_sway_tree(&output)
    }

    fn active_window_x11(&self) -> Result<Option<ActiveWindow>, PlatformError> {
        let root_out = self.runner.run("xprop", &["-root", "_NET_ACTIVE_WINDOW"])?;
        let Some(window_id) = parse_xprop_active_window_id(&root_out) else {
            return Ok(None);
        };
        let props_out = match self.runner.run("xprop", &["-id", &window_id, "WM_CLASS", "_NET_WM_PID"]) {
            Ok(out) => out,
            Err(PlatformError::CommandFailed { ref stderr, .. }) if is_bad_window_stderr(stderr) => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        Ok(parse_xprop_window_props(&props_out))
    }

    fn active_window_kde(&self) -> Result<Option<ActiveWindow>, PlatformError> {
        match self.runner.run("kdotool", &["getactivewindow", "getwindowclassname"]) {
            Ok(out) => Ok(parse_classname_output(&out)),
            Err(err) => {
                if self.has_x11_display {
                    self.active_window_x11()
                } else {
                    Err(err)
                }
            }
        }
    }

    fn active_window_gnome(&self) -> Result<Option<ActiveWindow>, PlatformError> {
        let eval_result = self.runner.run("gdbus", GNOME_GDBUS_ARGS).and_then(|out| parse_gnome_eval_output(&out));
        match eval_result {
            Ok(window) => Ok(window),
            Err(err) => {
                if !self.has_x11_display {
                    return Err(err);
                }
                match self.active_window_x11() {
                    Ok(window) => Ok(window),
                    Err(PlatformError::Unavailable(_)) => {
                        let out = self.runner.run("xdotool", &["getactivewindow", "getwindowclassname"])?;
                        Ok(parse_classname_output(&out))
                    }
                    Err(x11_err) => Err(x11_err),
                }
            }
        }
    }
}

impl<R: WindowCommandRunner> ActiveWindowTracker for LinuxWindowTracker<R> {
    fn active_window(&self) -> Result<Option<ActiveWindow>, PlatformError> {
        match self.kind {
            WindowTrackerKind::None | WindowTrackerKind::Macos | WindowTrackerKind::Windows => Ok(None),
            WindowTrackerKind::Hyprland => self.active_window_hyprland(),
            WindowTrackerKind::Sway => self.active_window_sway(),
            WindowTrackerKind::X11 => self.active_window_x11(),
            WindowTrackerKind::Kde => self.active_window_kde(),
            WindowTrackerKind::Gnome => self.active_window_gnome(),
        }
    }

    fn status(&self) -> WindowTrackerStatus {
        let detail = match self.kind {
            WindowTrackerKind::None | WindowTrackerKind::Macos | WindowTrackerKind::Windows => {
                "no supported Linux desktop window tracker detected"
            }
            WindowTrackerKind::Hyprland => "hyprland (hyprctl activewindow)",
            WindowTrackerKind::Sway => "sway (swaymsg get_tree)",
            WindowTrackerKind::X11 => "x11 (xprop)",
            WindowTrackerKind::Kde => {
                if self.has_x11_display {
                    "kde (kdotool with x11 fallback)"
                } else {
                    "kde (kdotool)"
                }
            }
            WindowTrackerKind::Gnome => {
                if self.has_x11_display {
                    "gnome (gdbus with x11 fallback)"
                } else {
                    "gnome (gdbus)"
                }
            }
        };

        WindowTrackerStatus {
            kind: self.kind,
            active: self.kind != WindowTrackerKind::None,
            detail: Some(detail.to_owned()),
        }
    }
}

/// Parses `hyprctl activewindow -j` JSON into an [`ActiveWindow`], enriching `/proc/<pid>` metadata best-effort.
pub fn parse_hyprland_window(output: &str) -> Result<Option<ActiveWindow>, PlatformError> {
    parse_hyprland_window_in(output, Path::new(DEFAULT_PROC_ROOT))
}

fn parse_hyprland_window_in(output: &str, proc_root: &Path) -> Result<Option<ActiveWindow>, PlatformError> {
    let trimmed = output.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return Ok(None);
    }

    let parsed: Value = serde_json::from_str(trimmed).map_err(|err| PlatformError::CommandFailed {
        command: "hyprctl activewindow -j".to_owned(),
        stderr: format!("failed to parse hyprctl JSON: {err}"),
    })?;

    let Some(obj) = parsed.as_object() else {
        return Ok(None);
    };
    if obj.is_empty() {
        return Ok(None);
    }

    let app_id = json_non_empty_str(obj.get("class")).or_else(|| json_non_empty_str(obj.get("initialClass")));
    let Some(app_id) = app_id else {
        return Ok(None);
    };

    let pid = positive_pid(obj.get("pid").and_then(Value::as_i64));
    let (process_name, exe_path) = pid.map_or((None, None), |p| enrich_from_proc_in(proc_root, p));

    Ok(Some(ActiveWindow { app_id, process_name, exe_path, title: json_non_empty_str(obj.get("title")) }))
}

/// Parses `swaymsg -t get_tree` JSON recursively to extract the focused [`ActiveWindow`].
pub fn parse_sway_tree(output: &str) -> Result<Option<ActiveWindow>, PlatformError> {
    parse_sway_tree_in(output, Path::new(DEFAULT_PROC_ROOT))
}

fn parse_sway_tree_in(output: &str, proc_root: &Path) -> Result<Option<ActiveWindow>, PlatformError> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let root: Value = serde_json::from_str(trimmed).map_err(|err| PlatformError::CommandFailed {
        command: "swaymsg -t get_tree".to_owned(),
        stderr: format!("failed to parse sway tree JSON: {err}"),
    })?;

    let Some(node) = find_focused_sway_node(&root) else {
        return Ok(None);
    };

    let app_id = json_non_empty_str(node.get("app_id"))
        .or_else(|| node.get("window_properties").and_then(|props| json_non_empty_str(props.get("class"))))
        .or_else(|| node.get("window_properties").and_then(|props| json_non_empty_str(props.get("instance"))));

    let Some(app_id) = app_id else {
        return Ok(None);
    };

    let pid = positive_pid(node.get("pid").and_then(Value::as_i64));
    let (process_name, exe_path) = pid.map_or((None, None), |p| enrich_from_proc_in(proc_root, p));

    Ok(Some(ActiveWindow { app_id, process_name, exe_path, title: json_non_empty_str(node.get("name")) }))
}

fn find_focused_sway_node(node: &Value) -> Option<&Value> {
    let nodes = node.get("nodes").and_then(Value::as_array);
    let floating = node.get("floating_nodes").and_then(Value::as_array);

    for child in nodes.into_iter().flatten().chain(floating.into_iter().flatten()) {
        if let Some(found) = find_focused_sway_node(child) {
            return Some(found);
        }
    }

    if node.get("focused").and_then(Value::as_bool) == Some(true) { Some(node) } else { None }
}

/// Parses `xprop -root _NET_ACTIVE_WINDOW` stdout and returns the active hex window ID when non-zero.
pub fn parse_xprop_active_window_id(output: &str) -> Option<String> {
    let (_, after_hash) = output.split_once('#')?;
    let token = after_hash.split(|c: char| c.is_whitespace() || c == ',').find(|part| !part.is_empty())?;
    let hex = token.strip_prefix("0x").or_else(|| token.strip_prefix("0X"))?;
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let id_num = u64::from_str_radix(hex, 16).ok()?;
    if id_num == 0 {
        return None;
    }
    Some(format!("0x{hex}"))
}

/// Parses `xprop -id <id> WM_CLASS _NET_WM_PID` stdout into an [`ActiveWindow`].
pub fn parse_xprop_window_props(output: &str) -> Option<ActiveWindow> {
    parse_xprop_window_props_in(output, Path::new(DEFAULT_PROC_ROOT))
}

fn parse_xprop_window_props_in(output: &str, proc_root: &Path) -> Option<ActiveWindow> {
    let mut app_id: Option<String> = None;
    let mut pid: Option<u32> = None;
    let mut title: Option<String> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let prop_name = lhs.split('(').next().unwrap_or(lhs).trim();
        match prop_name {
            "WM_CLASS" => {
                let classes = parse_xprop_quoted_strings(rhs);
                app_id = classes
                    .get(1)
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| classes.first().filter(|s| !s.trim().is_empty()))
                    .map(|s| s.trim().to_owned());
            }
            "_NET_WM_PID" => {
                pid = rhs.trim().parse::<u32>().ok().filter(|&p| p > 0);
            }
            "_NET_WM_NAME" | "WM_NAME" if title.is_none() => {
                title = parse_xprop_quoted_strings(rhs).into_iter().find(|s| !s.trim().is_empty());
            }
            _ => {}
        }
    }

    let app_id = app_id?;
    let (process_name, exe_path) = pid.map_or((None, None), |p| enrich_from_proc_in(proc_root, p));

    Some(ActiveWindow { app_id, process_name, exe_path, title })
}

fn parse_xprop_quoted_strings(rhs: &str) -> Vec<String> {
    let mut strings = Vec::new();
    let mut chars = rhs.chars();

    while let Some(ch) = chars.next() {
        if ch != '"' {
            continue;
        }
        let mut current = String::new();
        let mut escaped = false;
        for inner in chars.by_ref() {
            if escaped {
                current.push(inner);
                escaped = false;
            } else if inner == '\\' {
                escaped = true;
            } else if inner == '"' {
                break;
            } else {
                current.push(inner);
            }
        }
        strings.push(current);
    }

    strings
}

/// Parses plain class-name output (e.g. from `kdotool` or `xdotool`) into an [`ActiveWindow`].
pub fn parse_classname_output(output: &str) -> Option<ActiveWindow> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(ActiveWindow { app_id: trimmed.to_owned(), process_name: None, exe_path: None, title: None })
}

/// Parses `gdbus call ... org.gnome.Shell.Eval` output into an [`ActiveWindow`].
///
/// Returns `Err(PlatformError::Unavailable(_))` when GNOME Shell Eval reports `(false, ...)`.
pub fn parse_gnome_eval_output(output: &str) -> Result<Option<ActiveWindow>, PlatformError> {
    let trimmed = output.trim();
    let inner =
        trimmed.strip_prefix('(').and_then(|s| s.strip_suffix(')')).ok_or_else(|| PlatformError::CommandFailed {
            command: "gdbus org.gnome.Shell.Eval".to_owned(),
            stderr: format!("unexpected gdbus output: {trimmed}"),
        })?;

    let (success_raw, value_raw) = inner.split_once(',').ok_or_else(|| PlatformError::CommandFailed {
        command: "gdbus org.gnome.Shell.Eval".to_owned(),
        stderr: format!("unexpected gdbus tuple: {trimmed}"),
    })?;

    match success_raw.trim() {
        "true" => {}
        "false" => {
            return Err(PlatformError::Unavailable("GNOME Shell Eval is restricted or returned false".to_owned()));
        }
        other => {
            return Err(PlatformError::CommandFailed {
                command: "gdbus org.gnome.Shell.Eval".to_owned(),
                stderr: format!("unexpected gdbus status `{other}`"),
            });
        }
    }

    let unquoted_gvariant = unwrap_gvariant_string(value_raw.trim());
    let decoded = if unquoted_gvariant.starts_with('"') && unquoted_gvariant.ends_with('"') {
        serde_json::from_str::<String>(&unquoted_gvariant).unwrap_or(unquoted_gvariant)
    } else {
        unquoted_gvariant
    };

    let clean = decoded.trim();
    if clean.is_empty() || clean == "undefined" || clean == "null" {
        return Ok(None);
    }

    Ok(Some(ActiveWindow { app_id: clean.to_owned(), process_name: None, exe_path: None, title: None }))
}

fn unwrap_gvariant_string(raw: &str) -> String {
    let inner = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')).unwrap_or(raw);
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(next) = chars.next()
        {
            match next {
                '\'' => out.push('\''),
                '\\' => out.push('\\'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn enrich_from_proc_in(proc_root: &Path, pid: u32) -> (Option<String>, Option<PathBuf>) {
    if pid == 0 {
        return (None, None);
    }
    let proc_dir = proc_root.join(pid.to_string());
    let process_name = read_trimmed_file(&proc_dir.join("comm"));
    let exe_path = read_exe_link(&proc_dir.join("exe"));
    (process_name, exe_path)
}

fn env_var_non_empty(name: &str) -> Option<String> {
    let val = std::env::var(name).ok()?;
    let trimmed = val.trim();
    if trimmed.is_empty() { None } else { Some(val) }
}

fn is_non_empty(val: Option<&str>) -> bool {
    val.is_some_and(|s| !s.trim().is_empty())
}

fn json_non_empty_str(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str).and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() { None } else { Some(trimmed.to_owned()) }
    })
}

fn positive_pid(pid: Option<i64>) -> Option<u32> {
    pid.filter(|&p| p > 0).and_then(|p| u32::try_from(p).ok())
}

fn is_bad_window_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("badwindow") || lower.contains("no such window")
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::{Arc, Mutex};

    use tempfile::TempDir;

    use super::*;

    type RecordedCall = (String, Vec<String>);

    #[derive(Debug, Default)]
    struct MockRunnerState {
        responses: VecDeque<Result<String, PlatformError>>,
        calls: Vec<RecordedCall>,
    }

    #[derive(Debug, Clone, Default)]
    struct MockWindowCommandRunner {
        state: Arc<Mutex<MockRunnerState>>,
    }

    impl MockWindowCommandRunner {
        fn with_responses(responses: Vec<Result<String, PlatformError>>) -> Self {
            Self { state: Arc::new(Mutex::new(MockRunnerState { responses: responses.into(), calls: Vec::new() })) }
        }

        fn calls(&self) -> Vec<RecordedCall> {
            self.state.lock().expect("mock lock").calls.clone()
        }
    }

    impl WindowCommandRunner for MockWindowCommandRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<String, PlatformError> {
            let mut guard = self.state.lock().expect("mock lock");
            guard.calls.push((program.to_owned(), args.iter().map(|s| (*s).to_owned()).collect()));
            guard.responses.pop_front().expect("unexpected command invocation in mock runner")
        }
    }

    #[test]
    fn detect_from_env_follows_compositor_and_desktop_precedence() {
        assert_eq!(
            LinuxWindowTracker::detect_from_env(Some("sig"), Some("/tmp/sway.sock"), Some("KDE"), Some(":0")),
            WindowTrackerKind::Hyprland
        );
        assert_eq!(
            LinuxWindowTracker::detect_from_env(None, Some("/run/user/1000/sway-ipc.sock"), Some("GNOME"), Some(":0")),
            WindowTrackerKind::Sway
        );
        assert_eq!(
            LinuxWindowTracker::detect_from_env(Some(""), Some(""), Some("KDE"), Some(":0")),
            WindowTrackerKind::Kde
        );
        assert_eq!(LinuxWindowTracker::detect_from_env(None, None, Some("plasma:kde"), None), WindowTrackerKind::Kde);
        assert_eq!(
            LinuxWindowTracker::detect_from_env(None, None, Some("ubuntu:GNOME"), Some(":0")),
            WindowTrackerKind::Gnome
        );
        assert_eq!(
            LinuxWindowTracker::detect_from_env(None, None, Some("gnome-classic"), None),
            WindowTrackerKind::Gnome
        );
        assert_eq!(LinuxWindowTracker::detect_from_env(None, None, Some("XFCE"), Some(":1")), WindowTrackerKind::X11);
        assert_eq!(LinuxWindowTracker::detect_from_env(None, None, Some("XFCE"), Some("   ")), WindowTrackerKind::None);
        assert_eq!(LinuxWindowTracker::detect_from_env(None, None, None, None), WindowTrackerKind::None);
    }

    #[test]
    fn status_reports_active_only_when_backend_detected() {
        let none_tracker = LinuxWindowTracker::with_runner(WindowTrackerKind::None, MockWindowCommandRunner::default());
        assert_eq!(
            none_tracker.status(),
            WindowTrackerStatus {
                kind: WindowTrackerKind::None,
                active: false,
                detail: Some("no supported Linux desktop window tracker detected".to_owned()),
            }
        );
        assert_eq!(none_tracker.active_window().expect("none tracker"), None);

        let hypr_tracker =
            LinuxWindowTracker::with_runner(WindowTrackerKind::Hyprland, MockWindowCommandRunner::default());
        let status = hypr_tracker.status();
        assert!(status.active);
        assert_eq!(status.kind, WindowTrackerKind::Hyprland);
        assert!(status.detail.is_some());
    }

    #[test]
    fn parse_hyprland_window_handles_focused_empty_fallback_and_proc_enrichment() {
        assert_eq!(parse_hyprland_window("{}").expect("empty object"), None);
        assert_eq!(parse_hyprland_window("   \n").expect("blank"), None);
        assert_eq!(parse_hyprland_window(r#"{"class":"","initialClass":"","pid":0}"#).expect("empty class"), None);
        assert!(parse_hyprland_window("{not-json").is_err());

        let proc_dir = TempDir::new().expect("temp procfs");
        let p_dir = proc_dir.path().join("4242");
        fs::create_dir_all(&p_dir).expect("mkdir pid");
        fs::write(p_dir.join("comm"), "firefox-bin\n").expect("write comm");
        symlink("/usr/lib/firefox/firefox-bin", p_dir.join("exe")).expect("symlink exe");

        let json = r#"{
            "address": "0x55a1",
            "class": "firefox",
            "initialClass": "Navigator",
            "title": "Docs - Mozilla Firefox",
            "pid": 4242
        }"#;
        let parsed = parse_hyprland_window_in(json, proc_dir.path()).expect("parse hyprland").expect("some window");
        assert_eq!(
            parsed,
            ActiveWindow {
                app_id: "firefox".to_owned(),
                process_name: Some("firefox-bin".to_owned()),
                exe_path: Some(PathBuf::from("/usr/lib/firefox/firefox-bin")),
                title: Some("Docs - Mozilla Firefox".to_owned()),
            }
        );

        let fallback_json = r#"{"class":"","initialClass":"Alacritty","title":"","pid":-1}"#;
        let fallback =
            parse_hyprland_window_in(fallback_json, proc_dir.path()).expect("parse fallback").expect("some window");
        assert_eq!(
            fallback,
            ActiveWindow { app_id: "Alacritty".to_owned(), process_name: None, exe_path: None, title: None }
        );
    }

    #[test]
    fn parse_sway_tree_finds_nested_wayland_or_xwayland_focused_window() {
        assert_eq!(parse_sway_tree("").expect("empty"), None);
        assert!(parse_sway_tree("{bad").is_err());

        let empty_workspace = r#"{
            "type": "root",
            "focused": false,
            "nodes": [
                { "type": "workspace", "focused": true, "app_id": null, "nodes": [], "floating_nodes": [] }
            ]
        }"#;
        assert_eq!(parse_sway_tree(empty_workspace).expect("empty workspace"), None);

        let proc_dir = TempDir::new().expect("temp procfs");
        let p_dir = proc_dir.path().join("7777");
        fs::create_dir_all(&p_dir).expect("mkdir pid");
        fs::write(p_dir.join("comm"), "kitty\n").expect("write comm");
        symlink("/usr/bin/kitty", p_dir.join("exe")).expect("symlink exe");

        let wayland_tree = r#"{
            "type": "root",
            "nodes": [
                {
                    "type": "output",
                    "nodes": [
                        {
                            "type": "workspace",
                            "nodes": [
                                {
                                    "type": "con",
                                    "focused": false,
                                    "app_id": "firefox",
                                    "pid": 100
                                },
                                {
                                    "type": "con",
                                    "focused": true,
                                    "app_id": "kitty",
                                    "name": "~/src",
                                    "pid": 7777
                                }
                            ]
                        }
                    ]
                }
            ]
        }"#;
        let wayland = parse_sway_tree_in(wayland_tree, proc_dir.path()).expect("parse sway").expect("focused");
        assert_eq!(
            wayland,
            ActiveWindow {
                app_id: "kitty".to_owned(),
                process_name: Some("kitty".to_owned()),
                exe_path: Some(PathBuf::from("/usr/bin/kitty")),
                title: Some("~/src".to_owned()),
            }
        );

        let xwayland_floating_tree = r#"{
            "type": "root",
            "nodes": [],
            "floating_nodes": [
                {
                    "type": "floating_con",
                    "focused": true,
                    "app_id": null,
                    "name": "Steam",
                    "pid": 999999,
                    "window_properties": {
                        "class": "steam",
                        "instance": "steamwebhelper"
                    }
                }
            ]
        }"#;
        let xwayland =
            parse_sway_tree_in(xwayland_floating_tree, proc_dir.path()).expect("parse xwayland").expect("focused");
        assert_eq!(
            xwayland,
            ActiveWindow {
                app_id: "steam".to_owned(),
                process_name: None,
                exe_path: None,
                title: Some("Steam".to_owned()),
            }
        );
    }

    #[test]
    fn parse_xprop_active_window_id_and_window_props() {
        assert_eq!(
            parse_xprop_active_window_id("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x4200007\n"),
            Some("0x4200007".to_owned())
        );
        assert_eq!(
            parse_xprop_active_window_id("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x4200007, 0x0\n"),
            Some("0x4200007".to_owned())
        );
        assert_eq!(parse_xprop_active_window_id("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x0\n"), None);
        assert_eq!(parse_xprop_active_window_id("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x00000000\n"), None);
        assert_eq!(parse_xprop_active_window_id("_NET_ACTIVE_WINDOW:  not found.\n"), None);

        let proc_dir = TempDir::new().expect("temp procfs");
        let p_dir = proc_dir.path().join("5150");
        fs::create_dir_all(&p_dir).expect("mkdir pid");
        fs::write(p_dir.join("comm"), "code\n").expect("write comm");
        symlink("/usr/share/code/code (deleted)", p_dir.join("exe")).expect("symlink exe");

        let props = "\
WM_CLASS(STRING) = \"code\", \"Code\"
_NET_WM_PID(CARDINAL) = 5150
";
        let parsed = parse_xprop_window_props_in(props, proc_dir.path()).expect("xprop props");
        assert_eq!(
            parsed,
            ActiveWindow {
                app_id: "Code".to_owned(),
                process_name: Some("code".to_owned()),
                exe_path: Some(PathBuf::from("/usr/share/code/code")),
                title: None,
            }
        );

        let single_class = "WM_CLASS(STRING) = \"Alacritty\"\n_NET_WM_PID:  not found.\n";
        assert_eq!(
            parse_xprop_window_props_in(single_class, proc_dir.path()),
            Some(ActiveWindow { app_id: "Alacritty".to_owned(), process_name: None, exe_path: None, title: None })
        );

        let escaped = "WM_CLASS(STRING) = \"foo\\\"bar\", \"Baz\\\\Qux\"\n";
        assert_eq!(
            parse_xprop_window_props_in(escaped, proc_dir.path()),
            Some(ActiveWindow { app_id: "Baz\\Qux".to_owned(), process_name: None, exe_path: None, title: None })
        );

        assert_eq!(parse_xprop_window_props_in("WM_CLASS:  not found.\n", proc_dir.path()), None);
    }

    #[test]
    fn tracker_runs_hyprland_sway_and_x11_commands_via_runner() {
        let hypr_runner = MockWindowCommandRunner::with_responses(vec![Ok(
            r#"{"class":"discord","title":"Discord","pid":0}"#.to_owned(),
        )]);
        let hypr = LinuxWindowTracker::with_runner(WindowTrackerKind::Hyprland, hypr_runner.clone());
        assert_eq!(
            hypr.active_window().expect("hyprland"),
            Some(ActiveWindow {
                app_id: "discord".to_owned(),
                process_name: None,
                exe_path: None,
                title: Some("Discord".to_owned()),
            })
        );
        assert_eq!(hypr_runner.calls(), vec![("hyprctl".to_owned(), vec!["activewindow".to_owned(), "-j".to_owned()])]);

        let sway_runner = MockWindowCommandRunner::with_responses(vec![Ok(
            r#"{"nodes":[{"focused":true,"app_id":"org.mozilla.firefox","name":"Home","pid":0}]}"#.to_owned(),
        )]);
        let sway = LinuxWindowTracker::with_runner(WindowTrackerKind::Sway, sway_runner.clone());
        assert_eq!(
            sway.active_window().expect("sway"),
            Some(ActiveWindow {
                app_id: "org.mozilla.firefox".to_owned(),
                process_name: None,
                exe_path: None,
                title: Some("Home".to_owned()),
            })
        );
        assert_eq!(sway_runner.calls(), vec![("swaymsg".to_owned(), vec!["-t".to_owned(), "get_tree".to_owned()])]);

        let x11_runner = MockWindowCommandRunner::with_responses(vec![
            Ok("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x1a00003\n".to_owned()),
            Ok("WM_CLASS(STRING) = \"Navigator\", \"firefox\"\n_NET_WM_PID:  not found.\n".to_owned()),
        ]);
        let x11 = LinuxWindowTracker::with_runner(WindowTrackerKind::X11, x11_runner.clone());
        assert_eq!(
            x11.active_window().expect("x11"),
            Some(ActiveWindow { app_id: "firefox".to_owned(), process_name: None, exe_path: None, title: None })
        );
        assert_eq!(
            x11_runner.calls(),
            vec![
                ("xprop".to_owned(), vec!["-root".to_owned(), "_NET_ACTIVE_WINDOW".to_owned()]),
                (
                    "xprop".to_owned(),
                    vec!["-id".to_owned(), "0x1a00003".to_owned(), "WM_CLASS".to_owned(), "_NET_WM_PID".to_owned(),],
                ),
            ]
        );

        let x11_none_runner = MockWindowCommandRunner::with_responses(vec![Ok(
            "_NET_ACTIVE_WINDOW(WINDOW): window id # 0x0\n".to_owned(),
        )]);
        let x11_none = LinuxWindowTracker::with_runner(WindowTrackerKind::X11, x11_none_runner.clone());
        assert_eq!(x11_none.active_window().expect("x11 0x0"), None);
        assert_eq!(x11_none_runner.calls().len(), 1);

        let x11_bad_win_runner = MockWindowCommandRunner::with_responses(vec![
            Ok("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x1a00003\n".to_owned()),
            Err(PlatformError::CommandFailed {
                command: "xprop -id 0x1a00003 WM_CLASS _NET_WM_PID".to_owned(),
                stderr: "X Error of failed request:  BadWindow (invalid Window parameter)".to_owned(),
            }),
        ]);
        let x11_bad_win = LinuxWindowTracker::with_runner(WindowTrackerKind::X11, x11_bad_win_runner);
        assert_eq!(x11_bad_win.active_window().expect("bad window returns Ok(None)"), None);
    }

    #[test]
    fn kde_uses_kdotool_and_falls_back_to_x11_only_when_display_set() {
        let kde_ok_runner = MockWindowCommandRunner::with_responses(vec![Ok("org.kde.konsole\n".to_owned())]);
        let kde_ok =
            LinuxWindowTracker::with_runner(WindowTrackerKind::Kde, kde_ok_runner.clone()).with_x11_fallback(true);
        assert_eq!(
            kde_ok.active_window().expect("kde ok"),
            Some(ActiveWindow {
                app_id: "org.kde.konsole".to_owned(),
                process_name: None,
                exe_path: None,
                title: None
            })
        );
        assert_eq!(
            kde_ok_runner.calls(),
            vec![("kdotool".to_owned(), vec!["getactivewindow".to_owned(), "getwindowclassname".to_owned()],)]
        );

        let kde_empty_runner = MockWindowCommandRunner::with_responses(vec![Ok("   \n".to_owned())]);
        let kde_empty =
            LinuxWindowTracker::with_runner(WindowTrackerKind::Kde, kde_empty_runner).with_x11_fallback(true);
        assert_eq!(kde_empty.active_window().expect("kde empty"), None);

        let kde_fallback_runner = MockWindowCommandRunner::with_responses(vec![
            Err(PlatformError::Unavailable("`kdotool` binary not found".to_owned())),
            Ok("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x2200001\n".to_owned()),
            Ok("WM_CLASS(STRING) = \"dolphin\", \"dolphin\"\n".to_owned()),
        ]);
        let kde_fallback = LinuxWindowTracker::with_runner(WindowTrackerKind::Kde, kde_fallback_runner.clone())
            .with_x11_fallback(true);
        assert_eq!(
            kde_fallback.active_window().expect("kde fallback"),
            Some(ActiveWindow { app_id: "dolphin".to_owned(), process_name: None, exe_path: None, title: None })
        );
        assert_eq!(kde_fallback_runner.calls().len(), 3);

        let kde_no_display_runner = MockWindowCommandRunner::with_responses(vec![Err(PlatformError::Unavailable(
            "`kdotool` binary not found".to_owned(),
        ))]);
        let kde_no_display =
            LinuxWindowTracker::with_runner(WindowTrackerKind::Kde, kde_no_display_runner).with_x11_fallback(false);
        assert!(matches!(kde_no_display.active_window(), Err(PlatformError::Unavailable(_))));
    }

    #[test]
    fn gnome_parses_gdbus_eval_and_falls_back_to_xprop_or_xdotool() {
        assert_eq!(
            parse_gnome_eval_output("(true, '\"firefox\"')\n").expect("gnome firefox"),
            Some(ActiveWindow { app_id: "firefox".to_owned(), process_name: None, exe_path: None, title: None })
        );
        assert_eq!(
            parse_gnome_eval_output("(true, 'org.gnome.Nautilus')\n").expect("gnome nautilus"),
            Some(ActiveWindow {
                app_id: "org.gnome.Nautilus".to_owned(),
                process_name: None,
                exe_path: None,
                title: None,
            })
        );
        assert_eq!(parse_gnome_eval_output("(true, 'undefined')\n").expect("gnome undefined"), None);
        assert_eq!(parse_gnome_eval_output("(true, '')\n").expect("gnome empty"), None);
        assert_eq!(parse_gnome_eval_output("(true, '\"\"')\n").expect("gnome empty json"), None);
        assert!(matches!(parse_gnome_eval_output("(false, '')\n"), Err(PlatformError::Unavailable(_))));
        assert!(parse_gnome_eval_output("not a tuple").is_err());

        // GNOME succeeds directly via gdbus.
        let gnome_ok_runner = MockWindowCommandRunner::with_responses(vec![Ok("(true, '\"Code\"')\n".to_owned())]);
        let gnome_ok =
            LinuxWindowTracker::with_runner(WindowTrackerKind::Gnome, gnome_ok_runner.clone()).with_x11_fallback(true);
        assert_eq!(
            gnome_ok.active_window().expect("gnome ok"),
            Some(ActiveWindow { app_id: "Code".to_owned(), process_name: None, exe_path: None, title: None })
        );
        assert_eq!(gnome_ok_runner.calls()[0].0, "gdbus");
        assert_eq!(gnome_ok_runner.calls()[0].1.last().map(String::as_str), Some(GNOME_EVAL_SCRIPT));

        // GNOME Eval restricted -> falls back to X11 xprop when DISPLAY is set.
        let gnome_xprop_runner = MockWindowCommandRunner::with_responses(vec![
            Ok("(false, '')\n".to_owned()),
            Ok("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x3200004\n".to_owned()),
            Ok("WM_CLASS(STRING) = \"gnome-terminal-server\", \"Gnome-terminal\"\n".to_owned()),
        ]);
        let gnome_xprop = LinuxWindowTracker::with_runner(WindowTrackerKind::Gnome, gnome_xprop_runner.clone())
            .with_x11_fallback(true);
        assert_eq!(
            gnome_xprop.active_window().expect("gnome xprop fallback"),
            Some(ActiveWindow { app_id: "Gnome-terminal".to_owned(), process_name: None, exe_path: None, title: None })
        );
        assert_eq!(gnome_xprop_runner.calls().len(), 3);

        // GNOME Eval fails and xprop unavailable -> falls back to xdotool when DISPLAY is set.
        let gnome_xdotool_runner = MockWindowCommandRunner::with_responses(vec![
            Err(PlatformError::CommandFailed { command: "gdbus".to_owned(), stderr: "AccessDenied".to_owned() }),
            Err(PlatformError::Unavailable("`xprop` binary not found".to_owned())),
            Ok("Slack\n".to_owned()),
        ]);
        let gnome_xdotool = LinuxWindowTracker::with_runner(WindowTrackerKind::Gnome, gnome_xdotool_runner.clone())
            .with_x11_fallback(true);
        assert_eq!(
            gnome_xdotool.active_window().expect("gnome xdotool fallback"),
            Some(ActiveWindow { app_id: "Slack".to_owned(), process_name: None, exe_path: None, title: None })
        );
        assert_eq!(gnome_xdotool_runner.calls()[2].0, "xdotool");

        // GNOME Eval restricted without DISPLAY propagates error.
        let gnome_no_display_runner = MockWindowCommandRunner::with_responses(vec![Ok("(false, '')\n".to_owned())]);
        let gnome_no_display =
            LinuxWindowTracker::with_runner(WindowTrackerKind::Gnome, gnome_no_display_runner).with_x11_fallback(false);
        assert!(matches!(gnome_no_display.active_window(), Err(PlatformError::Unavailable(_))));
    }

    #[test]
    fn system_runner_reports_unavailable_for_missing_binary() {
        let err = SystemWindowCommandRunner
            .run("bastion-nonexistent-window-tracker-binary-xyz", &[])
            .expect_err("missing binary must error");
        assert!(matches!(err, PlatformError::Unavailable(_)));
    }

    #[test]
    fn query_desktop_idle_duration_parses_mutter_and_screensaver_and_handles_failures() {
        // Mutter returns milliseconds as uint64.
        let mutter_runner = MockWindowCommandRunner::with_responses(vec![Ok("(uint64 185000,)\n".to_owned())]);
        assert_eq!(query_desktop_idle_duration_with(&mutter_runner), Some(Duration::from_secs(185)));
        assert_eq!(mutter_runner.calls().len(), 1);
        assert_eq!(mutter_runner.calls()[0].0, "gdbus");
        assert_eq!(mutter_runner.calls()[0].1, MUTTER_IDLE_GDBUS_ARGS);

        // Fallback to ScreenSaver returning uint32 seconds.
        let ss_u32_runner = MockWindowCommandRunner::with_responses(vec![
            Err(PlatformError::CommandFailed { command: "gdbus".to_owned(), stderr: "ServiceUnknown".to_owned() }),
            Ok("(uint32 240,)\n".to_owned()),
        ]);
        assert_eq!(query_desktop_idle_duration_with(&ss_u32_runner), Some(Duration::from_secs(240)));
        assert_eq!(ss_u32_runner.calls().len(), 2);
        assert_eq!(ss_u32_runner.calls()[1].1, FREEDESKTOP_IDLE_GDBUS_ARGS);

        // Fallback to ScreenSaver returning uint64 seconds when Mutter returns unparseable output.
        let ss_u64_runner = MockWindowCommandRunner::with_responses(vec![
            Ok("(int32 123,)\n".to_owned()),
            Ok("(uint64 300,)\n".to_owned()),
        ]);
        assert_eq!(query_desktop_idle_duration_with(&ss_u64_runner), Some(Duration::from_secs(300)));

        // Both fail -> None.
        let fail_runner = MockWindowCommandRunner::with_responses(vec![
            Err(PlatformError::Unavailable("`gdbus` binary not found".to_owned())),
            Err(PlatformError::Unavailable("`gdbus` binary not found".to_owned())),
        ]);
        assert_eq!(query_desktop_idle_duration_with(&fail_runner), None);

        // Both return invalid output -> None.
        let bad_out_runner =
            MockWindowCommandRunner::with_responses(vec![Ok("garbage".to_owned()), Ok("(string 'nope',)".to_owned())]);
        assert_eq!(query_desktop_idle_duration_with(&bad_out_runner), None);

        // Multi-element tuples are rejected.
        let multi_elem_runner = MockWindowCommandRunner::with_responses(vec![
            Ok("(uint64 100, 'extra')".to_owned()),
            Ok("(uint32 200, 'extra')".to_owned()),
        ]);
        assert_eq!(query_desktop_idle_duration_with(&multi_elem_runner), None);
    }
}
