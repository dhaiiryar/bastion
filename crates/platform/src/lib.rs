//! OS-agnostic platform enforcement traits, errors, and status types.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bastion_core::{FrozenMode, FrozenSession, PolicySnapshot};
use serde::{Deserialize, Serialize};

/// Errors returned by platform enforcement backends.
#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("command `{command}` failed: {stderr}")]
    CommandFailed { command: String, stderr: String },
    #[error("DNS enforcer error: {0}")]
    Dns(String),
    #[error("enforcer unavailable: {0}")]
    Unavailable(String),
}

/// Active web-blocking enforcement mechanism reported by a platform backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebEnforcerKind {
    #[default]
    None,
    DnsNftables,
    DnsPf,
    DnsWfp,
    HostsFallback,
}

/// Snapshot of the web enforcer's current runtime state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebEnforcerStatus {
    pub kind: WebEnforcerKind,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_listen_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Platform backend responsible for enforcing website/domain blocks.
pub trait WebBlocker: Send + Sync + std::fmt::Debug {
    /// Applies the given active policy snapshot, replacing any prior enforcement state.
    fn apply(&self, policy: &PolicySnapshot) -> Result<(), PlatformError>;

    /// Tears down all enforcement state created by this backend.
    fn shutdown(&self) -> Result<(), PlatformError>;

    /// Returns the current runtime status of the web enforcer.
    fn status(&self) -> WebEnforcerStatus;

    /// Verifies and repairs enforcement state for the given policy, returning whether a repair was performed.
    fn repair(&self, policy: &PolicySnapshot) -> Result<bool, PlatformError> {
        self.apply(policy)?;
        Ok(false)
    }

    /// Returns filesystem paths managed by this web enforcer.
    fn managed_paths(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    /// Tears down runtime enforcement while preserving persistent files on disk.
    fn shutdown_preserving_files(&self) -> Result<(), PlatformError> {
        self.shutdown()
    }
}

/// No-op [`WebBlocker`] implementation used when enforcement is disabled or unsupported.
#[derive(Debug, Default)]
pub struct NoopWebBlocker {
    detail: Option<String>,
}

impl NoopWebBlocker {
    /// Creates a [`NoopWebBlocker`] with no detail message.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`NoopWebBlocker`] reporting the given detail message in [`WebBlocker::status`].
    pub fn with_detail(detail: impl Into<String>) -> Self {
        Self { detail: Some(detail.into()) }
    }
}

impl WebBlocker for NoopWebBlocker {
    fn apply(&self, _policy: &PolicySnapshot) -> Result<(), PlatformError> {
        Ok(())
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        Ok(())
    }

    fn status(&self) -> WebEnforcerStatus {
        WebEnforcerStatus {
            kind: WebEnforcerKind::None,
            active: false,
            dns_listen_addr: None,
            detail: self.detail.clone(),
        }
    }
}

/// Error returned when parsing a [`BrowserKind`] from a string fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown browser kind `{0}` (expected one of: chrome, chromium, brave, edge, vivaldi, firefox)")]
pub struct ParseBrowserKindError(String);

/// Browser families supported by managed extension policy and process enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserKind {
    Chrome,
    Chromium,
    Brave,
    Edge,
    Vivaldi,
    Firefox,
}

impl BrowserKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Chromium => "chromium",
            Self::Brave => "brave",
            Self::Edge => "edge",
            Self::Vivaldi => "vivaldi",
            Self::Firefox => "firefox",
        }
    }

    /// Capitalized browser family name shown in prompts and status output.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Chrome => "Chrome",
            Self::Chromium => "Chromium",
            Self::Brave => "Brave",
            Self::Edge => "Edge",
            Self::Vivaldi => "Vivaldi",
            Self::Firefox => "Firefox",
        }
    }
}

#[cfg(target_os = "linux")]
const EXTENSION_INSTALL_ROOT: &str = "/usr/share/bastion/extension";
#[cfg(target_os = "macos")]
const EXTENSION_INSTALL_ROOT: &str = "/Library/Application Support/Bastion/extension";
#[cfg(target_os = "windows")]
const EXTENSION_INSTALL_ROOT: &str = r"C:\ProgramData\Bastion\extension";
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
const EXTENSION_INSTALL_ROOT: &str = "/usr/share/bastion/extension";

/// Root directory where installers place the unpacked Chrome and Firefox extensions.
pub fn browser_extension_root() -> PathBuf {
    PathBuf::from(EXTENSION_INSTALL_ROOT)
}

/// Installed directory for `browser`'s unpacked extension assets.
pub fn browser_extension_dir(browser: BrowserKind) -> PathBuf {
    let folder = match browser {
        BrowserKind::Firefox => "firefox",
        BrowserKind::Chrome | BrowserKind::Chromium | BrowserKind::Brave | BrowserKind::Edge | BrowserKind::Vivaldi => {
            "chrome"
        }
    };
    browser_extension_root().join(folder)
}

impl fmt::Display for BrowserKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BrowserKind {
    type Err = ParseBrowserKindError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "chrome" => Ok(Self::Chrome),
            "chromium" => Ok(Self::Chromium),
            "brave" => Ok(Self::Brave),
            "edge" => Ok(Self::Edge),
            "vivaldi" => Ok(Self::Vivaldi),
            "firefox" => Ok(Self::Firefox),
            _ => Err(ParseBrowserKindError(s.to_owned())),
        }
    }
}

/// Snapshot of the latest heartbeat received from a browser extension instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserHeartbeatInfo {
    pub browser: BrowserKind,
    pub extension_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    pub age_secs: u64,
    pub healthy: bool,
}

/// Lifecycle state of a browser extension episode shown to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionPromptState {
    /// The browser has never connected the extension and the install window is running.
    Missing,
    /// A previously connected extension stopped sending heartbeats and the re-enable window is running.
    Disabled,
    /// The window elapsed and the browser is closed until the extension connects.
    Expired,
}

impl fmt::Display for ExtensionPromptState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("missing"),
            Self::Disabled => f.write_str("disabled"),
            Self::Expired => f.write_str("expired"),
        }
    }
}

/// Additive extension prompt reported for one browser family during active website blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserExtensionPrompt {
    pub browser: BrowserKind,
    pub state: ExtensionPromptState,
    pub ever_connected: bool,
    pub grace_total_secs: u64,
    pub grace_remaining_secs: u64,
    /// Wall-clock deadline epoch second for the current episode; stable across polls so clients can
    /// dedupe notifications and dismissals per episode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_at_secs: Option<i64>,
    pub locked_block_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_age_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<String>,
}

/// Runtime status reported by a [`BrowserPolicyEnforcer`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserPolicyStatus {
    pub active: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_browsers: Vec<BrowserKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Combined browser enforcement status reported in daemon status responses.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserEnforcerStatus {
    pub policy_active: bool,
    pub heartbeat_enforcement_active: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_browsers: Vec<BrowserKind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_heartbeats: Vec<BrowserHeartbeatInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extension_prompts: Vec<BrowserExtensionPrompt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Metadata describing a running browser process discovered on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningBrowser {
    pub pid: u32,
    pub uid: u32,
    pub browser: BrowserKind,
    pub comm: String,
}

/// Platform backend responsible for installing and removing browser extension enforcement policies.
pub trait BrowserPolicyEnforcer: Send + Sync + fmt::Debug {
    /// Applies or removes managed browser policies according to `enforce`.
    fn apply(&self, enforce: bool) -> Result<(), PlatformError>;

    /// Tears down all browser policies created by this backend.
    fn shutdown(&self) -> Result<(), PlatformError>;

    /// Returns the current runtime status of the browser policy enforcer.
    fn status(&self) -> BrowserPolicyStatus;

    /// Verifies and repairs managed browser policy state, returning whether a repair was performed.
    fn repair(&self, enforce: bool) -> Result<bool, PlatformError> {
        self.apply(enforce)?;
        Ok(false)
    }

    /// Returns filesystem paths managed by this browser policy enforcer.
    fn managed_paths(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    /// Tears down runtime enforcement while preserving persistent policy files on disk.
    fn shutdown_preserving_files(&self) -> Result<(), PlatformError> {
        self.shutdown()
    }
}

/// No-op [`BrowserPolicyEnforcer`] implementation used when browser policy enforcement is disabled or unsupported.
#[derive(Debug, Default)]
pub struct NoopBrowserPolicyEnforcer {
    detail: Option<String>,
}

impl NoopBrowserPolicyEnforcer {
    /// Creates a [`NoopBrowserPolicyEnforcer`] with no detail message.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`NoopBrowserPolicyEnforcer`] reporting the given detail message in [`BrowserPolicyEnforcer::status`].
    pub fn with_detail(detail: impl Into<String>) -> Self {
        Self { detail: Some(detail.into()) }
    }
}

impl BrowserPolicyEnforcer for NoopBrowserPolicyEnforcer {
    fn apply(&self, _enforce: bool) -> Result<(), PlatformError> {
        Ok(())
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        Ok(())
    }

    fn status(&self) -> BrowserPolicyStatus {
        BrowserPolicyStatus { active: false, managed_browsers: Vec::new(), detail: self.detail.clone() }
    }
}

/// Platform backend responsible for inspecting and terminating running browser processes.
pub trait BrowserProcessController: Send + Sync + fmt::Debug {
    /// Lists currently running browser processes recognized by this backend.
    fn list_running_browsers(&self) -> Result<Vec<RunningBrowser>, PlatformError>;

    /// Terminates the process with `pid` (using a forced kill signal when `force` is true).
    fn terminate_process(&self, pid: u32, force: bool) -> Result<(), PlatformError>;
}

/// No-op [`BrowserProcessController`] implementation used when browser process control is disabled or unsupported.
#[derive(Debug, Default)]
pub struct NoopBrowserProcessController;

impl NoopBrowserProcessController {
    /// Creates a [`NoopBrowserProcessController`].
    pub fn new() -> Self {
        Self
    }
}

impl BrowserProcessController for NoopBrowserProcessController {
    fn list_running_browsers(&self) -> Result<Vec<RunningBrowser>, PlatformError> {
        Ok(Vec::new())
    }

    fn terminate_process(&self, _pid: u32, _force: bool) -> Result<(), PlatformError> {
        Ok(())
    }
}

/// Active application-blocking enforcement mechanism reported by a platform backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppEnforcerKind {
    #[default]
    None,
    Fanotify,
    ProcConnector,
    MacosProcessMonitor,
    WindowsProcessMonitor,
}

/// Snapshot of the application enforcer's current runtime state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppEnforcerStatus {
    pub kind: AppEnforcerKind,
    pub active: bool,
    #[serde(default)]
    pub blocked_exec_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Platform backend responsible for enforcing application/binary blocks.
pub trait AppBlocker: Send + Sync + fmt::Debug {
    /// Applies the given active policy snapshot, replacing any prior enforcement state.
    fn apply(&self, policy: &PolicySnapshot) -> Result<(), PlatformError>;

    /// Tears down all enforcement state created by this backend.
    fn shutdown(&self) -> Result<(), PlatformError>;

    /// Returns the current runtime status of the application enforcer.
    fn status(&self) -> AppEnforcerStatus;
}

/// No-op [`AppBlocker`] implementation used when application enforcement is disabled or unsupported.
#[derive(Debug, Default)]
pub struct NoopAppBlocker {
    detail: Option<String>,
}

impl NoopAppBlocker {
    /// Creates a [`NoopAppBlocker`] with no detail message.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`NoopAppBlocker`] reporting the given detail message in [`AppBlocker::status`].
    pub fn with_detail(detail: impl Into<String>) -> Self {
        Self { detail: Some(detail.into()) }
    }
}

impl AppBlocker for NoopAppBlocker {
    fn apply(&self, _policy: &PolicySnapshot) -> Result<(), PlatformError> {
        Ok(())
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        Ok(())
    }

    fn status(&self) -> AppEnforcerStatus {
        AppEnforcerStatus {
            kind: AppEnforcerKind::None,
            active: false,
            blocked_exec_count: 0,
            detail: self.detail.clone(),
        }
    }
}

/// Snapshot of the clock guard's current runtime state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockGuardStatus {
    pub active: bool,
    #[serde(default)]
    pub clock_jump_count: u64,
    #[serde(default)]
    pub clock_skew_secs: i64,
    #[serde(default)]
    pub tamper_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Platform backend responsible for monotonic boot-time tracking and clock tamper detection.
pub trait ClockGuard: Send + Sync + fmt::Debug {
    /// Returns elapsed monotonic time since boot (or guard start for no-op backends).
    fn boottime(&self) -> Result<Duration, PlatformError>;

    /// Returns the current wall-clock time as seconds since the Unix epoch.
    fn wall_now_secs(&self) -> i64;

    /// Returns the number of detected backward or anomalous wall-clock jumps.
    fn jump_count(&self) -> u64;

    /// Tears down any resources held by the clock guard.
    fn shutdown(&self) -> Result<(), PlatformError>;

    /// Returns the current runtime status of the clock guard.
    fn status(&self) -> ClockGuardStatus;
}

/// No-op [`ClockGuard`] implementation used when clock tamper detection is disabled or unsupported.
#[derive(Debug)]
pub struct NoopClockGuard {
    started_at: Instant,
    detail: Option<String>,
}

impl Default for NoopClockGuard {
    fn default() -> Self {
        Self { started_at: Instant::now(), detail: None }
    }
}

impl NoopClockGuard {
    /// Creates a [`NoopClockGuard`] with no detail message.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`NoopClockGuard`] reporting the given detail message in [`ClockGuard::status`].
    pub fn with_detail(detail: impl Into<String>) -> Self {
        Self { started_at: Instant::now(), detail: Some(detail.into()) }
    }
}

impl ClockGuard for NoopClockGuard {
    fn boottime(&self) -> Result<Duration, PlatformError> {
        Ok(self.started_at.elapsed())
    }

    fn wall_now_secs(&self) -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }

    fn jump_count(&self) -> u64 {
        0
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        Ok(())
    }

    fn status(&self) -> ClockGuardStatus {
        ClockGuardStatus { active: false, detail: self.detail.clone(), ..ClockGuardStatus::default() }
    }
}

/// Snapshot of the file tamper guard's current runtime state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperGuardStatus {
    pub active: bool,
    #[serde(default)]
    pub watched_paths: usize,
    #[serde(default)]
    pub immutable_paths: usize,
    #[serde(default)]
    pub repair_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Platform backend responsible for protecting and monitoring managed enforcement files.
pub trait TamperGuard: Send + Sync + fmt::Debug {
    /// Updates the watched target paths and whether immutability attributes should be enforced.
    fn update_targets(&self, paths: &[PathBuf], enforce_immutable: bool) -> Result<(), PlatformError>;

    /// Temporarily suppresses tamper reactions during intentional daemon-driven rewrites.
    fn set_suppressed(&self, suppressed: bool);

    /// Records that a managed target file was repaired.
    fn record_repair(&self);

    /// Tears down file watches and optionally preserves immutability attributes on disk.
    fn shutdown(&self, preserve_immutable: bool) -> Result<(), PlatformError>;

    /// Returns the current runtime status of the tamper guard.
    fn status(&self) -> TamperGuardStatus;
}

/// No-op [`TamperGuard`] implementation used when file tamper protection is disabled or unsupported.
#[derive(Debug, Default)]
pub struct NoopTamperGuard {
    detail: Option<String>,
}

impl NoopTamperGuard {
    /// Creates a [`NoopTamperGuard`] with no detail message.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`NoopTamperGuard`] reporting the given detail message in [`TamperGuard::status`].
    pub fn with_detail(detail: impl Into<String>) -> Self {
        Self { detail: Some(detail.into()) }
    }
}

impl TamperGuard for NoopTamperGuard {
    fn update_targets(&self, _paths: &[PathBuf], _enforce_immutable: bool) -> Result<(), PlatformError> {
        Ok(())
    }

    fn set_suppressed(&self, _suppressed: bool) {}

    fn record_repair(&self) {}

    fn shutdown(&self, _preserve_immutable: bool) -> Result<(), PlatformError> {
        Ok(())
    }

    fn status(&self) -> TamperGuardStatus {
        TamperGuardStatus { active: false, detail: self.detail.clone(), ..TamperGuardStatus::default() }
    }
}

/// Active session-locking enforcement mechanism reported by a platform backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLockerKind {
    #[default]
    None,
    Logind,
    MacosSession,
    WindowsSession,
}

/// Snapshot of the session locker's current runtime state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLockerStatus {
    pub kind: SessionLockerKind,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<FrozenMode>,
    #[serde(default)]
    pub relock_count: u64,
    #[serde(default)]
    pub terminated_session_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Platform backend responsible for enforcing session lock or logout during frozen sessions.
pub trait SessionLocker: Send + Sync + fmt::Debug {
    /// Applies the given active frozen session, or clears session enforcement when `None`.
    fn apply(&self, frozen: Option<&FrozenSession>) -> Result<(), PlatformError>;

    /// Tears down all session enforcement state created by this backend.
    fn shutdown(&self) -> Result<(), PlatformError>;

    /// Returns the current runtime status of the session locker.
    fn status(&self) -> SessionLockerStatus;

    /// Returns `Ok(true)` when interactive graphical sessions are currently locked,
    /// `Ok(false)` when unlocked or when session lock queries are unsupported, or `Err`
    /// if querying lock state failed.
    fn is_session_locked(&self) -> Result<bool, PlatformError> {
        Ok(false)
    }
}

/// No-op [`SessionLocker`] implementation used when session locking is disabled or unsupported.
#[derive(Debug, Default)]
pub struct NoopSessionLocker {
    detail: Option<String>,
}

impl NoopSessionLocker {
    /// Creates a [`NoopSessionLocker`] with no detail message.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`NoopSessionLocker`] reporting the given detail message in [`SessionLocker::status`].
    pub fn with_detail(detail: impl Into<String>) -> Self {
        Self { detail: Some(detail.into()) }
    }
}

impl SessionLocker for NoopSessionLocker {
    fn apply(&self, _frozen: Option<&FrozenSession>) -> Result<(), PlatformError> {
        Ok(())
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        Ok(())
    }

    fn status(&self) -> SessionLockerStatus {
        SessionLockerStatus { detail: self.detail.clone(), ..SessionLockerStatus::default() }
    }
}

/// Active window tracking backend reported by a platform implementation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowTrackerKind {
    #[default]
    None,
    X11,
    Hyprland,
    Sway,
    Gnome,
    Kde,
    Macos,
    Windows,
}

impl WindowTrackerKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::X11 => "x11",
            Self::Hyprland => "hyprland",
            Self::Sway => "sway",
            Self::Gnome => "gnome",
            Self::Kde => "kde",
            Self::Macos => "macos",
            Self::Windows => "windows",
        }
    }
}

impl fmt::Display for WindowTrackerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata describing the currently focused desktop window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveWindow {
    pub app_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// Snapshot of the active window tracker's current runtime state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowTrackerStatus {
    pub kind: WindowTrackerKind,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Platform backend responsible for polling the currently focused application window.
pub trait ActiveWindowTracker: Send + Sync + fmt::Debug {
    /// Returns the currently focused window, or `None` if no window is focused.
    fn active_window(&self) -> Result<Option<ActiveWindow>, PlatformError>;

    /// Returns the current runtime status of the active window tracker.
    fn status(&self) -> WindowTrackerStatus;

    /// Tears down any resources held by the active window tracker.
    fn shutdown(&self) -> Result<(), PlatformError> {
        Ok(())
    }
}

/// No-op [`ActiveWindowTracker`] implementation used when window tracking is disabled or unsupported.
#[derive(Debug, Default)]
pub struct NoopWindowTracker {
    detail: Option<String>,
}

impl NoopWindowTracker {
    /// Creates a [`NoopWindowTracker`] with no detail message.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`NoopWindowTracker`] reporting the given detail message in [`ActiveWindowTracker::status`].
    pub fn with_detail(detail: impl Into<String>) -> Self {
        Self { detail: Some(detail.into()) }
    }
}

impl ActiveWindowTracker for NoopWindowTracker {
    fn active_window(&self) -> Result<Option<ActiveWindow>, PlatformError> {
        Ok(None)
    }

    fn status(&self) -> WindowTrackerStatus {
        WindowTrackerStatus { kind: WindowTrackerKind::None, active: false, detail: self.detail.clone() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_enforcer_kind_defaults_and_round_trips() {
        assert_eq!(WebEnforcerKind::default(), WebEnforcerKind::None);

        let cases = [
            (WebEnforcerKind::None, "\"none\""),
            (WebEnforcerKind::DnsNftables, "\"dns_nftables\""),
            (WebEnforcerKind::DnsPf, "\"dns_pf\""),
            (WebEnforcerKind::DnsWfp, "\"dns_wfp\""),
            (WebEnforcerKind::HostsFallback, "\"hosts_fallback\""),
        ];

        for (kind, expected_json) in cases {
            let json = serde_json::to_string(&kind).expect("serialize WebEnforcerKind");
            assert_eq!(json, expected_json);
            let decoded: WebEnforcerKind = serde_json::from_str(&json).expect("deserialize WebEnforcerKind");
            assert_eq!(decoded, kind);
        }
    }

    #[test]
    fn web_enforcer_status_defaults_skips_none_and_round_trips() {
        let default_status = WebEnforcerStatus::default();
        assert_eq!(default_status.kind, WebEnforcerKind::None);
        assert!(!default_status.active);
        assert_eq!(default_status.dns_listen_addr, None);
        assert_eq!(default_status.detail, None);

        let json = serde_json::to_value(&default_status).expect("serialize default status");
        assert_eq!(json, serde_json::json!({ "kind": "none", "active": false }));

        let decoded: WebEnforcerStatus = serde_json::from_value(json).expect("deserialize default status");
        assert_eq!(decoded, default_status);

        let full_status = WebEnforcerStatus {
            kind: WebEnforcerKind::DnsNftables,
            active: true,
            dns_listen_addr: Some("127.0.0.1:5353".to_owned()),
            detail: Some("nftables table active".to_owned()),
        };
        let full_json = serde_json::to_string(&full_status).expect("serialize full status");
        let full_decoded: WebEnforcerStatus = serde_json::from_str(&full_json).expect("deserialize full status");
        assert_eq!(full_decoded, full_status);
    }

    #[test]
    fn noop_web_blocker_behavior() {
        let policy = PolicySnapshot::default();

        let blocker = NoopWebBlocker::new();
        assert!(blocker.apply(&policy).is_ok());
        assert!(!blocker.repair(&policy).expect("noop repair"));
        assert_eq!(blocker.managed_paths(), Vec::<PathBuf>::new());
        assert!(blocker.shutdown().is_ok());
        assert!(blocker.shutdown_preserving_files().is_ok());
        assert_eq!(
            blocker.status(),
            WebEnforcerStatus { kind: WebEnforcerKind::None, active: false, dns_listen_addr: None, detail: None }
        );

        let detailed = NoopWebBlocker::with_detail("web blocking disabled in tests");
        assert!(detailed.apply(&policy).is_ok());
        assert!(!detailed.repair(&policy).expect("noop repair"));
        assert_eq!(detailed.managed_paths(), Vec::<PathBuf>::new());
        assert!(detailed.shutdown().is_ok());
        assert!(detailed.shutdown_preserving_files().is_ok());
        assert_eq!(
            detailed.status(),
            WebEnforcerStatus {
                kind: WebEnforcerKind::None,
                active: false,
                dns_listen_addr: None,
                detail: Some("web blocking disabled in tests".to_owned()),
            }
        );
    }

    #[test]
    fn browser_kind_display_from_str_and_serde_round_trip() {
        let cases = [
            (BrowserKind::Chrome, "chrome", "\"chrome\""),
            (BrowserKind::Chromium, "chromium", "\"chromium\""),
            (BrowserKind::Brave, "brave", "\"brave\""),
            (BrowserKind::Edge, "edge", "\"edge\""),
            (BrowserKind::Vivaldi, "vivaldi", "\"vivaldi\""),
            (BrowserKind::Firefox, "firefox", "\"firefox\""),
        ];

        for (kind, name, expected_json) in cases {
            assert_eq!(kind.to_string(), name);
            assert_eq!(name.parse::<BrowserKind>(), Ok(kind));

            let json = serde_json::to_string(&kind).expect("serialize BrowserKind");
            assert_eq!(json, expected_json);
            let decoded: BrowserKind = serde_json::from_str(&json).expect("deserialize BrowserKind");
            assert_eq!(decoded, kind);
        }

        for invalid in ["", "Chrome", "chrome ", "safari", "opera"] {
            let err = invalid.parse::<BrowserKind>().expect_err("invalid BrowserKind must fail");
            let msg = err.to_string();
            assert!(msg.contains(invalid));
            let _: &(dyn std::error::Error + Send + Sync) = &err;
        }
    }

    #[test]
    fn browser_display_names_and_extension_paths_match_platform_layout() {
        for (kind, name) in [
            (BrowserKind::Chrome, "Chrome"),
            (BrowserKind::Chromium, "Chromium"),
            (BrowserKind::Brave, "Brave"),
            (BrowserKind::Edge, "Edge"),
            (BrowserKind::Vivaldi, "Vivaldi"),
            (BrowserKind::Firefox, "Firefox"),
        ] {
            assert_eq!(kind.display_name(), name);
        }

        #[cfg(target_os = "linux")]
        assert_eq!(browser_extension_root(), PathBuf::from("/usr/share/bastion/extension"));
        #[cfg(target_os = "macos")]
        assert_eq!(browser_extension_root(), PathBuf::from("/Library/Application Support/Bastion/extension"));
        #[cfg(target_os = "windows")]
        assert_eq!(browser_extension_root(), PathBuf::from(r"C:\ProgramData\Bastion\extension"));

        for chromium in
            [BrowserKind::Chrome, BrowserKind::Chromium, BrowserKind::Brave, BrowserKind::Edge, BrowserKind::Vivaldi]
        {
            assert_eq!(browser_extension_dir(chromium), browser_extension_root().join("chrome"));
        }
        assert_eq!(browser_extension_dir(BrowserKind::Firefox), browser_extension_root().join("firefox"));
        assert_eq!(
            browser_extension_dir(BrowserKind::Firefox).join("manifest.json"),
            browser_extension_root().join("firefox").join("manifest.json")
        );
    }

    #[test]
    fn browser_status_and_process_types_serde_round_trip() {
        let policy_default = BrowserPolicyStatus::default();
        let policy_default_json = serde_json::to_value(&policy_default).expect("serialize default BrowserPolicyStatus");
        assert_eq!(policy_default_json, serde_json::json!({ "active": false }));
        let policy_default_decoded: BrowserPolicyStatus =
            serde_json::from_value(policy_default_json).expect("deserialize default BrowserPolicyStatus");
        assert_eq!(policy_default_decoded, policy_default);

        let policy_full = BrowserPolicyStatus {
            active: true,
            managed_browsers: vec![BrowserKind::Chrome, BrowserKind::Firefox],
            detail: Some("policies installed".to_owned()),
        };
        let policy_full_json = serde_json::to_string(&policy_full).expect("serialize full BrowserPolicyStatus");
        let policy_full_decoded: BrowserPolicyStatus =
            serde_json::from_str(&policy_full_json).expect("deserialize full BrowserPolicyStatus");
        assert_eq!(policy_full_decoded, policy_full);

        let enforcer_default = BrowserEnforcerStatus::default();
        let enforcer_default_json =
            serde_json::to_value(&enforcer_default).expect("serialize default BrowserEnforcerStatus");
        assert_eq!(
            enforcer_default_json,
            serde_json::json!({
                "policy_active": false,
                "heartbeat_enforcement_active": false
            })
        );
        let enforcer_default_decoded: BrowserEnforcerStatus =
            serde_json::from_value(enforcer_default_json).expect("deserialize default BrowserEnforcerStatus");
        assert_eq!(enforcer_default_decoded, enforcer_default);

        let heartbeat = BrowserHeartbeatInfo {
            browser: BrowserKind::Brave,
            extension_version: "0.1.0".to_owned(),
            profile_id: Some("Default".to_owned()),
            age_secs: 4,
            healthy: true,
        };
        let hb_json = serde_json::to_string(&heartbeat).expect("serialize BrowserHeartbeatInfo");
        let hb_decoded: BrowserHeartbeatInfo =
            serde_json::from_str(&hb_json).expect("deserialize BrowserHeartbeatInfo");
        assert_eq!(hb_decoded, heartbeat);

        let prompt = BrowserExtensionPrompt {
            browser: BrowserKind::Chrome,
            state: ExtensionPromptState::Missing,
            ever_connected: false,
            grace_total_secs: 300,
            grace_remaining_secs: 298,
            deadline_at_secs: Some(1_800_000_000),
            locked_block_active: true,
            heartbeat_age_secs: None,
            profiles: Vec::new(),
        };
        let enforcer_full = BrowserEnforcerStatus {
            policy_active: true,
            heartbeat_enforcement_active: true,
            managed_browsers: vec![BrowserKind::Brave, BrowserKind::Edge],
            active_heartbeats: vec![heartbeat],
            extension_prompts: vec![prompt],
            detail: Some("enforcing browser extensions".to_owned()),
        };
        let enforcer_full_json = serde_json::to_string(&enforcer_full).expect("serialize full BrowserEnforcerStatus");
        let enforcer_full_decoded: BrowserEnforcerStatus =
            serde_json::from_str(&enforcer_full_json).expect("deserialize full BrowserEnforcerStatus");
        assert_eq!(enforcer_full_decoded, enforcer_full);

        let legacy_enforcer: BrowserEnforcerStatus = serde_json::from_value(serde_json::json!({
            "policy_active": true,
            "heartbeat_enforcement_active": true,
            "active_heartbeats": [{
                "browser": "chrome",
                "extension_version": "0.1.0",
                "age_secs": 2,
                "healthy": true
            }]
        }))
        .expect("deserialize legacy BrowserEnforcerStatus");
        assert_eq!(legacy_enforcer.extension_prompts, Vec::new());
        assert_eq!(legacy_enforcer.active_heartbeats[0].profile_id, None);

        let running =
            RunningBrowser { pid: 4242, uid: 1000, browser: BrowserKind::Vivaldi, comm: "vivaldi-bin".to_owned() };
        let running_json = serde_json::to_string(&running).expect("serialize RunningBrowser");
        let running_decoded: RunningBrowser = serde_json::from_str(&running_json).expect("deserialize RunningBrowser");
        assert_eq!(running_decoded, running);
    }

    #[test]
    fn noop_browser_policy_enforcer_and_process_controller_behavior() {
        let enforcer = NoopBrowserPolicyEnforcer::new();
        assert!(enforcer.apply(true).is_ok());
        assert!(enforcer.apply(false).is_ok());
        assert!(!enforcer.repair(true).expect("noop repair"));
        assert_eq!(enforcer.managed_paths(), Vec::<PathBuf>::new());
        assert!(enforcer.shutdown().is_ok());
        assert!(enforcer.shutdown_preserving_files().is_ok());
        assert_eq!(
            enforcer.status(),
            BrowserPolicyStatus { active: false, managed_browsers: Vec::new(), detail: None }
        );

        let detailed = NoopBrowserPolicyEnforcer::with_detail("browser policy disabled");
        assert!(detailed.apply(true).is_ok());
        assert!(!detailed.repair(false).expect("noop repair"));
        assert_eq!(detailed.managed_paths(), Vec::<PathBuf>::new());
        assert!(detailed.shutdown().is_ok());
        assert!(detailed.shutdown_preserving_files().is_ok());
        assert_eq!(
            detailed.status(),
            BrowserPolicyStatus {
                active: false,
                managed_browsers: Vec::new(),
                detail: Some("browser policy disabled".to_owned()),
            }
        );

        let controller = NoopBrowserProcessController::new();
        assert_eq!(controller.list_running_browsers().expect("list noop browsers"), Vec::new());
        assert!(controller.terminate_process(1234, false).is_ok());
        assert!(controller.terminate_process(1234, true).is_ok());
    }

    #[test]
    fn app_enforcer_kind_defaults_and_round_trips() {
        assert_eq!(AppEnforcerKind::default(), AppEnforcerKind::None);

        let cases = [
            (AppEnforcerKind::None, "\"none\""),
            (AppEnforcerKind::Fanotify, "\"fanotify\""),
            (AppEnforcerKind::ProcConnector, "\"proc_connector\""),
            (AppEnforcerKind::MacosProcessMonitor, "\"macos_process_monitor\""),
            (AppEnforcerKind::WindowsProcessMonitor, "\"windows_process_monitor\""),
        ];

        for (kind, expected_json) in cases {
            let json = serde_json::to_string(&kind).expect("serialize AppEnforcerKind");
            assert_eq!(json, expected_json);
            let decoded: AppEnforcerKind = serde_json::from_str(&json).expect("deserialize AppEnforcerKind");
            assert_eq!(decoded, kind);
        }
    }

    #[test]
    fn app_enforcer_status_defaults_skips_none_and_round_trips() {
        let default_status = AppEnforcerStatus::default();
        assert_eq!(default_status.kind, AppEnforcerKind::None);
        assert!(!default_status.active);
        assert_eq!(default_status.blocked_exec_count, 0);
        assert_eq!(default_status.detail, None);

        let json = serde_json::to_value(&default_status).expect("serialize default AppEnforcerStatus");
        assert_eq!(json, serde_json::json!({ "kind": "none", "active": false, "blocked_exec_count": 0 }));
        assert!(json.get("detail").is_none());

        let decoded: AppEnforcerStatus = serde_json::from_value(json).expect("deserialize default AppEnforcerStatus");
        assert_eq!(decoded, default_status);

        // Legacy payload missing `blocked_exec_count` and `detail` deserializes with defaults.
        let legacy_json = serde_json::json!({ "kind": "fanotify", "active": true });
        let legacy_decoded: AppEnforcerStatus =
            serde_json::from_value(legacy_json).expect("deserialize legacy AppEnforcerStatus");
        assert_eq!(
            legacy_decoded,
            AppEnforcerStatus { kind: AppEnforcerKind::Fanotify, active: true, blocked_exec_count: 0, detail: None }
        );

        let full_status = AppEnforcerStatus {
            kind: AppEnforcerKind::ProcConnector,
            active: true,
            blocked_exec_count: 42,
            detail: Some("proc connector active".to_owned()),
        };
        let full_json = serde_json::to_string(&full_status).expect("serialize full AppEnforcerStatus");
        let full_decoded: AppEnforcerStatus =
            serde_json::from_str(&full_json).expect("deserialize full AppEnforcerStatus");
        assert_eq!(full_decoded, full_status);
    }

    #[test]
    fn noop_app_blocker_behavior() {
        let policy = PolicySnapshot::default();

        let blocker = NoopAppBlocker::new();
        assert!(blocker.apply(&policy).is_ok());
        assert!(blocker.shutdown().is_ok());
        assert_eq!(
            blocker.status(),
            AppEnforcerStatus { kind: AppEnforcerKind::None, active: false, blocked_exec_count: 0, detail: None }
        );

        let detailed = NoopAppBlocker::with_detail("app blocking disabled in tests");
        assert!(detailed.apply(&policy).is_ok());
        assert!(detailed.shutdown().is_ok());
        assert_eq!(
            detailed.status(),
            AppEnforcerStatus {
                kind: AppEnforcerKind::None,
                active: false,
                blocked_exec_count: 0,
                detail: Some("app blocking disabled in tests".to_owned()),
            }
        );
    }

    #[test]
    fn clock_guard_status_defaults_skips_none_and_round_trips() {
        let default_status = ClockGuardStatus::default();
        assert!(!default_status.active);
        assert_eq!(default_status.clock_jump_count, 0);
        assert_eq!(default_status.clock_skew_secs, 0);
        assert!(!default_status.tamper_detected);
        assert_eq!(default_status.detail, None);

        let json = serde_json::to_value(&default_status).expect("serialize default ClockGuardStatus");
        assert_eq!(
            json,
            serde_json::json!({
                "active": false,
                "clock_jump_count": 0,
                "clock_skew_secs": 0,
                "tamper_detected": false
            })
        );
        assert!(json.get("detail").is_none());

        let decoded: ClockGuardStatus = serde_json::from_value(json).expect("deserialize default ClockGuardStatus");
        assert_eq!(decoded, default_status);

        // Minimal payload missing defaulted fields deserializes cleanly.
        let minimal_json = serde_json::json!({ "active": true });
        let minimal_decoded: ClockGuardStatus =
            serde_json::from_value(minimal_json).expect("deserialize minimal ClockGuardStatus");
        assert_eq!(
            minimal_decoded,
            ClockGuardStatus {
                active: true,
                clock_jump_count: 0,
                clock_skew_secs: 0,
                tamper_detected: false,
                detail: None,
            }
        );

        let full_status = ClockGuardStatus {
            active: true,
            clock_jump_count: 2,
            clock_skew_secs: -15,
            tamper_detected: true,
            detail: Some("wall clock jumped backward".to_owned()),
        };
        let full_json = serde_json::to_string(&full_status).expect("serialize full ClockGuardStatus");
        let full_decoded: ClockGuardStatus =
            serde_json::from_str(&full_json).expect("deserialize full ClockGuardStatus");
        assert_eq!(full_decoded, full_status);
    }

    #[test]
    fn noop_clock_guard_behavior() {
        let guard = NoopClockGuard::new();
        assert!(guard.boottime().is_ok());
        assert!(guard.wall_now_secs() > 0);
        assert_eq!(guard.jump_count(), 0);
        assert!(guard.shutdown().is_ok());
        assert_eq!(guard.status(), ClockGuardStatus::default());

        let detailed = NoopClockGuard::with_detail("clock guard disabled");
        assert!(detailed.boottime().is_ok());
        assert_eq!(detailed.jump_count(), 0);
        assert!(detailed.shutdown().is_ok());
        assert_eq!(
            detailed.status(),
            ClockGuardStatus { detail: Some("clock guard disabled".to_owned()), ..ClockGuardStatus::default() }
        );
    }

    #[test]
    fn tamper_guard_status_defaults_skips_none_and_round_trips() {
        let default_status = TamperGuardStatus::default();
        assert!(!default_status.active);
        assert_eq!(default_status.watched_paths, 0);
        assert_eq!(default_status.immutable_paths, 0);
        assert_eq!(default_status.repair_count, 0);
        assert_eq!(default_status.detail, None);

        let json = serde_json::to_value(&default_status).expect("serialize default TamperGuardStatus");
        assert_eq!(
            json,
            serde_json::json!({
                "active": false,
                "watched_paths": 0,
                "immutable_paths": 0,
                "repair_count": 0
            })
        );
        assert!(json.get("detail").is_none());

        let decoded: TamperGuardStatus = serde_json::from_value(json).expect("deserialize default TamperGuardStatus");
        assert_eq!(decoded, default_status);

        let minimal_json = serde_json::json!({ "active": true });
        let minimal_decoded: TamperGuardStatus =
            serde_json::from_value(minimal_json).expect("deserialize minimal TamperGuardStatus");
        assert_eq!(
            minimal_decoded,
            TamperGuardStatus { active: true, watched_paths: 0, immutable_paths: 0, repair_count: 0, detail: None }
        );

        let full_status = TamperGuardStatus {
            active: true,
            watched_paths: 4,
            immutable_paths: 3,
            repair_count: 7,
            detail: Some("inotify + immutable active".to_owned()),
        };
        let full_json = serde_json::to_string(&full_status).expect("serialize full TamperGuardStatus");
        let full_decoded: TamperGuardStatus =
            serde_json::from_str(&full_json).expect("deserialize full TamperGuardStatus");
        assert_eq!(full_decoded, full_status);
    }

    #[test]
    fn noop_tamper_guard_behavior() {
        let guard = NoopTamperGuard::new();
        let targets = [PathBuf::from("/etc/hosts")];
        assert!(guard.update_targets(&targets, true).is_ok());
        guard.set_suppressed(true);
        guard.record_repair();
        assert!(guard.shutdown(true).is_ok());
        assert_eq!(guard.status(), TamperGuardStatus::default());

        let detailed = NoopTamperGuard::with_detail("tamper guard disabled");
        assert!(detailed.update_targets(&targets, false).is_ok());
        detailed.set_suppressed(false);
        detailed.record_repair();
        assert!(detailed.shutdown(false).is_ok());
        assert_eq!(
            detailed.status(),
            TamperGuardStatus { detail: Some("tamper guard disabled".to_owned()), ..TamperGuardStatus::default() }
        );
    }

    #[test]
    fn session_locker_kind_defaults_and_round_trips() {
        assert_eq!(SessionLockerKind::default(), SessionLockerKind::None);

        let cases = [
            (SessionLockerKind::None, "\"none\""),
            (SessionLockerKind::Logind, "\"logind\""),
            (SessionLockerKind::MacosSession, "\"macos_session\""),
            (SessionLockerKind::WindowsSession, "\"windows_session\""),
        ];

        for (kind, expected_json) in cases {
            let json = serde_json::to_string(&kind).expect("serialize SessionLockerKind");
            assert_eq!(json, expected_json);
            let decoded: SessionLockerKind = serde_json::from_str(&json).expect("deserialize SessionLockerKind");
            assert_eq!(decoded, kind);
        }
    }

    #[test]
    fn session_locker_status_defaults_skips_none_and_round_trips() {
        let default_status = SessionLockerStatus::default();
        assert_eq!(default_status.kind, SessionLockerKind::None);
        assert!(!default_status.active);
        assert_eq!(default_status.mode, None);
        assert_eq!(default_status.relock_count, 0);
        assert_eq!(default_status.terminated_session_count, 0);
        assert_eq!(default_status.detail, None);

        let json = serde_json::to_value(&default_status).expect("serialize default SessionLockerStatus");
        assert_eq!(
            json,
            serde_json::json!({
                "kind": "none",
                "active": false,
                "relock_count": 0,
                "terminated_session_count": 0
            })
        );
        assert!(json.get("mode").is_none());
        assert!(json.get("detail").is_none());

        let decoded: SessionLockerStatus =
            serde_json::from_value(json).expect("deserialize default SessionLockerStatus");
        assert_eq!(decoded, default_status);

        // Legacy / minimal payload missing defaulted fields deserializes cleanly.
        let legacy_json = serde_json::json!({ "kind": "logind", "active": true });
        let legacy_decoded: SessionLockerStatus =
            serde_json::from_value(legacy_json).expect("deserialize legacy SessionLockerStatus");
        assert_eq!(
            legacy_decoded,
            SessionLockerStatus {
                kind: SessionLockerKind::Logind,
                active: true,
                mode: None,
                relock_count: 0,
                terminated_session_count: 0,
                detail: None,
            }
        );

        let full_status = SessionLockerStatus {
            kind: SessionLockerKind::Logind,
            active: true,
            mode: Some(FrozenMode::Lock),
            relock_count: 3,
            terminated_session_count: 1,
            detail: Some("logind session locker active".to_owned()),
        };
        let full_json = serde_json::to_string(&full_status).expect("serialize full SessionLockerStatus");
        let full_decoded: SessionLockerStatus =
            serde_json::from_str(&full_json).expect("deserialize full SessionLockerStatus");
        assert_eq!(full_decoded, full_status);
    }

    #[test]
    fn noop_session_locker_behavior() {
        let session: FrozenSession = serde_json::from_value(serde_json::json!({
            "mode": "lock",
            "started_at": "1970-01-01T00:01:40Z",
            "end": "1970-01-01T00:03:20Z"
        }))
        .expect("deserialize FrozenSession");

        let locker = NoopSessionLocker::new();
        assert!(locker.apply(Some(&session)).is_ok());
        assert!(locker.apply(None).is_ok());
        assert!(locker.shutdown().is_ok());
        assert_eq!(locker.status(), SessionLockerStatus::default());

        let detailed = NoopSessionLocker::with_detail("session locker disabled");
        assert!(detailed.apply(Some(&session)).is_ok());
        assert!(detailed.shutdown().is_ok());
        assert_eq!(
            detailed.status(),
            SessionLockerStatus {
                detail: Some("session locker disabled".to_owned()),
                ..SessionLockerStatus::default()
            }
        );
    }

    #[test]
    fn window_tracker_types_and_noop_behavior() {
        assert_eq!(WindowTrackerKind::default(), WindowTrackerKind::None);
        let kinds = [
            (WindowTrackerKind::None, "none", "\"none\""),
            (WindowTrackerKind::X11, "x11", "\"x11\""),
            (WindowTrackerKind::Hyprland, "hyprland", "\"hyprland\""),
            (WindowTrackerKind::Sway, "sway", "\"sway\""),
            (WindowTrackerKind::Gnome, "gnome", "\"gnome\""),
            (WindowTrackerKind::Kde, "kde", "\"kde\""),
            (WindowTrackerKind::Macos, "macos", "\"macos\""),
            (WindowTrackerKind::Windows, "windows", "\"windows\""),
        ];
        for (kind, name, expected_json) in kinds {
            assert_eq!(kind.to_string(), name);
            let json = serde_json::to_string(&kind).expect("serialize WindowTrackerKind");
            assert_eq!(json, expected_json);
            let decoded: WindowTrackerKind = serde_json::from_str(&json).expect("deserialize WindowTrackerKind");
            assert_eq!(decoded, kind);
        }

        let default_status = WindowTrackerStatus::default();
        let default_json = serde_json::to_value(&default_status).expect("serialize default WindowTrackerStatus");
        assert_eq!(default_json, serde_json::json!({ "kind": "none", "active": false }));
        let decoded_status: WindowTrackerStatus =
            serde_json::from_value(default_json).expect("deserialize WindowTrackerStatus");
        assert_eq!(decoded_status, default_status);

        let win = ActiveWindow {
            app_id: "org.mozilla.firefox".to_owned(),
            process_name: Some("firefox".to_owned()),
            exe_path: Some(PathBuf::from("/usr/bin/firefox")),
            title: Some("Bastion".to_owned()),
        };
        let win_json = serde_json::to_string(&win).expect("serialize ActiveWindow");
        let win_decoded: ActiveWindow = serde_json::from_str(&win_json).expect("deserialize ActiveWindow");
        assert_eq!(win_decoded, win);

        let minimal_win: ActiveWindow =
            serde_json::from_value(serde_json::json!({ "app_id": "steam" })).expect("deserialize minimal ActiveWindow");
        assert_eq!(
            minimal_win,
            ActiveWindow { app_id: "steam".to_owned(), process_name: None, exe_path: None, title: None }
        );

        let tracker = NoopWindowTracker::new();
        assert_eq!(tracker.active_window().expect("noop active_window"), None);
        assert_eq!(tracker.status(), WindowTrackerStatus::default());
        assert!(tracker.shutdown().is_ok());

        let detailed = NoopWindowTracker::with_detail("window tracking disabled");
        assert_eq!(detailed.active_window().expect("noop active_window"), None);
        assert_eq!(
            detailed.status(),
            WindowTrackerStatus {
                kind: WindowTrackerKind::None,
                active: false,
                detail: Some("window tracking disabled".to_owned()),
            }
        );
        assert!(detailed.shutdown().is_ok());
    }
}
