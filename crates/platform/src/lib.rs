//! OS-agnostic platform enforcement traits, errors, and status types.

use std::fmt;
use std::str::FromStr;

use bastion_core::PolicySnapshot;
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
    pub age_secs: u64,
    pub healthy: bool,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_enforcer_kind_defaults_and_round_trips() {
        assert_eq!(WebEnforcerKind::default(), WebEnforcerKind::None);

        let cases = [
            (WebEnforcerKind::None, "\"none\""),
            (WebEnforcerKind::DnsNftables, "\"dns_nftables\""),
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
        assert!(blocker.shutdown().is_ok());
        assert_eq!(
            blocker.status(),
            WebEnforcerStatus { kind: WebEnforcerKind::None, active: false, dns_listen_addr: None, detail: None }
        );

        let detailed = NoopWebBlocker::with_detail("web blocking disabled in tests");
        assert!(detailed.apply(&policy).is_ok());
        assert!(detailed.shutdown().is_ok());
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
            age_secs: 4,
            healthy: true,
        };
        let hb_json = serde_json::to_string(&heartbeat).expect("serialize BrowserHeartbeatInfo");
        let hb_decoded: BrowserHeartbeatInfo =
            serde_json::from_str(&hb_json).expect("deserialize BrowserHeartbeatInfo");
        assert_eq!(hb_decoded, heartbeat);

        let enforcer_full = BrowserEnforcerStatus {
            policy_active: true,
            heartbeat_enforcement_active: true,
            managed_browsers: vec![BrowserKind::Brave, BrowserKind::Edge],
            active_heartbeats: vec![heartbeat],
            detail: Some("enforcing browser extensions".to_owned()),
        };
        let enforcer_full_json = serde_json::to_string(&enforcer_full).expect("serialize full BrowserEnforcerStatus");
        let enforcer_full_decoded: BrowserEnforcerStatus =
            serde_json::from_str(&enforcer_full_json).expect("deserialize full BrowserEnforcerStatus");
        assert_eq!(enforcer_full_decoded, enforcer_full);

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
        assert!(enforcer.shutdown().is_ok());
        assert_eq!(
            enforcer.status(),
            BrowserPolicyStatus { active: false, managed_browsers: Vec::new(), detail: None }
        );

        let detailed = NoopBrowserPolicyEnforcer::with_detail("browser policy disabled");
        assert!(detailed.apply(true).is_ok());
        assert!(detailed.shutdown().is_ok());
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
}
