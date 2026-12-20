//! `bastion-nmh`: Native Messaging Host bridge between browser extensions and `bastiond`.

mod framing;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use bastion_core::{AllowanceStatus, UsageKind};
use bastion_ipc::{ApiError, Client, IpcError, Request, Response, WebUsageTarget};
use bastion_platform::BrowserKind;
use clap::Parser;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, error};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use crate::framing::{read_native_message, write_native_message};

#[cfg(target_os = "macos")]
const SYSTEM_SOCKET_PATH: &str = "/var/run/bastiond/bastiond.sock";
#[cfg(all(unix, not(target_os = "macos")))]
const SYSTEM_SOCKET_PATH: &str = "/run/bastiond/bastiond.sock";

#[derive(Debug, Parser)]
#[command(name = "bastion-nmh", version, about = "Native Messaging Host bridge for bastiond")]
struct Args {
    /// Path to the bastiond IPC socket.
    #[arg(long, env = "BASTIOND_SOCKET")]
    socket: Option<PathBuf>,

    /// Optional browser override (auto-detected from parent process if omitted).
    #[arg(long)]
    browser: Option<BrowserKind>,

    /// Positional arguments passed by browsers (manifest path or extension origin), ignored.
    #[arg(hide = true)]
    _positional: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum NmhRequest {
    Heartbeat {
        id: u64,
        #[serde(default)]
        browser: Option<BrowserKind>,
        extension_version: String,
        #[serde(default)]
        profile_id: Option<String>,
    },
    CheckUrl {
        id: u64,
        url: String,
    },
    Status {
        id: u64,
    },
    GetAllowances {
        id: u64,
    },
    ReportUsage {
        #[serde(default)]
        id: Option<u64>,
        domain: String,
        #[serde(default)]
        url: Option<String>,
        duration_secs: u32,
        #[serde(default)]
        background: bool,
    },
    ReportBackgroundUsage {
        #[serde(default)]
        id: Option<u64>,
        targets: Vec<WebUsageTarget>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        foreground_target: Option<WebUsageTarget>,
        duration_secs: u32,
    },
}

impl NmhRequest {
    const fn id(&self) -> Option<u64> {
        match self {
            Self::Heartbeat { id, .. }
            | Self::CheckUrl { id, .. }
            | Self::Status { id }
            | Self::GetAllowances { id } => Some(*id),
            Self::ReportUsage { id, .. } | Self::ReportBackgroundUsage { id, .. } => *id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum NmhResponse {
    HeartbeatAck {
        id: u64,
        server_time: String,
        active_web_blocks: bool,
        next_heartbeat_secs: u64,
        #[serde(default)]
        background_allowance_tracking: bool,
    },
    UrlCheck {
        id: u64,
        url: String,
        blocked: bool,
        matched_blocks: Vec<Uuid>,
        matched_block_names: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowance_remaining_secs: Option<u32>,
    },
    Status {
        id: u64,
        daemon_version: String,
        active_block_count: usize,
        locked_block_count: usize,
    },
    UsageAck {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
        recorded_secs: u32,
        triggered_blocks: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowance_remaining_secs: Option<u32>,
    },
    Allowances {
        id: u64,
        allowances: Vec<AllowanceStatus>,
    },
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
        code: String,
        message: String,
    },
}

#[derive(Debug)]
struct DaemonBridge {
    socket_path: PathBuf,
    client: Option<Client>,
    detected_browser: Option<BrowserKind>,
}

impl DaemonBridge {
    fn new(socket_path: PathBuf, detected_browser: Option<BrowserKind>) -> Self {
        Self { socket_path, client: None, detected_browser }
    }

    async fn handle_raw(&mut self, payload: &[u8]) -> NmhResponse {
        let req: NmhRequest = match serde_json::from_slice(payload) {
            Ok(req) => req,
            Err(err) => {
                #[derive(Deserialize)]
                struct MaybeId {
                    id: Option<u64>,
                }
                let id = serde_json::from_slice::<MaybeId>(payload).ok().and_then(|m| m.id);
                return NmhResponse::Error {
                    id,
                    code: "invalid_message".to_owned(),
                    message: format!("invalid NMH JSON request: {err}"),
                };
            }
        };

        self.dispatch(req).await
    }

    async fn dispatch(&mut self, req: NmhRequest) -> NmhResponse {
        let req_id = req.id();
        let ipc_req = match req {
            NmhRequest::Heartbeat { id, browser, extension_version, profile_id } => {
                let Some(resolved_browser) = browser.or(self.detected_browser) else {
                    return NmhResponse::Error {
                        id: Some(id),
                        code: "unknown_browser".to_owned(),
                        message: "unable to determine browser kind; pass --browser or include \"browser\" in heartbeat"
                            .to_owned(),
                    };
                };
                Request::BrowserHeartbeat { browser: resolved_browser, extension_version, profile_id }
            }
            NmhRequest::CheckUrl { url, .. } => Request::CheckUrl { url },
            NmhRequest::Status { .. } => Request::Status,
            NmhRequest::GetAllowances { .. } => Request::GetAllowances,
            NmhRequest::ReportUsage { domain, url, duration_secs, background, .. } => {
                Request::ReportUsage { kind: UsageKind::Site, target: domain, url, duration_secs, background }
            }
            NmhRequest::ReportBackgroundUsage { targets, foreground_target, duration_secs, .. } => {
                Request::ReportBackgroundWebUsage { targets, foreground_target, duration_secs }
            }
        };

        match self.call_daemon(&ipc_req).await {
            Ok(Response::HeartbeatAck {
                server_time,
                active_web_blocks,
                next_heartbeat_secs,
                background_allowance_tracking,
            }) => NmhResponse::HeartbeatAck {
                id: req_id.unwrap_or(0),
                server_time: server_time.to_string(),
                active_web_blocks,
                next_heartbeat_secs,
                background_allowance_tracking,
            },
            Ok(Response::UrlCheck { url, blocked, matched_blocks, matched_block_names, allowance_remaining_secs }) => {
                NmhResponse::UrlCheck {
                    id: req_id.unwrap_or(0),
                    url,
                    blocked,
                    matched_blocks,
                    matched_block_names,
                    allowance_remaining_secs,
                }
            }
            Ok(Response::Status(status)) => NmhResponse::Status {
                id: req_id.unwrap_or(0),
                daemon_version: status.daemon_version,
                active_block_count: status.active_block_count,
                locked_block_count: status.locked_block_count,
            },
            Ok(Response::UsageRecorded { recorded_secs, triggered_blocks, allowance_remaining_secs }) => {
                NmhResponse::UsageAck {
                    id: req_id,
                    recorded_secs,
                    triggered_blocks: triggered_blocks.into_iter().map(|b| b.to_string()).collect(),
                    allowance_remaining_secs,
                }
            }
            Ok(Response::Allowances { allowances }) => NmhResponse::Allowances { id: req_id.unwrap_or(0), allowances },
            Ok(Response::Error { error }) => {
                NmhResponse::Error { id: req_id, code: api_error_code(&error).to_owned(), message: error.to_string() }
            }
            Ok(other) => NmhResponse::Error {
                id: req_id,
                code: "unexpected_response".to_owned(),
                message: format!("unexpected response from bastiond: {other:?}"),
            },
            Err((code, message)) => NmhResponse::Error { id: req_id, code, message },
        }
    }

    async fn call_daemon(&mut self, request: &Request) -> std::result::Result<Response, (String, String)> {
        if self.client.is_none() {
            let client = Client::connect(&self.socket_path)
                .await
                .map_err(|err| ("daemon_unavailable".to_owned(), format!("failed to connect to bastiond: {err}")))?;
            self.client = Some(client);
        }

        let first_err = match self.client.as_mut().expect("client initialized").call(request).await {
            Ok(resp) => return Ok(resp),
            Err(err) => err,
        };

        match first_err {
            IpcError::Io(_) | IpcError::Closed => {
                debug!(error = %first_err, "IPC connection failed; reconnecting once to bastiond");
                self.client = None;
                let mut client = Client::connect(&self.socket_path).await.map_err(|err| {
                    ("daemon_unavailable".to_owned(), format!("failed to reconnect to bastiond: {err}"))
                })?;
                match client.call(request).await {
                    Ok(resp) => {
                        self.client = Some(client);
                        Ok(resp)
                    }
                    Err(err @ (IpcError::Io(_) | IpcError::Closed)) => {
                        Err(("daemon_unavailable".to_owned(), format!("bastiond connection failed after retry: {err}")))
                    }
                    Err(err) => Err(("ipc_error".to_owned(), err.to_string())),
                }
            }
            other => {
                self.client = None;
                Err(("ipc_error".to_owned(), other.to_string()))
            }
        }
    }
}

const fn api_error_code(err: &ApiError) -> &'static str {
    match err {
        ApiError::NotFound { .. } => "not_found",
        ApiError::InvalidInput { .. } => "invalid_input",
        ApiError::Validation { .. } => "validation_error",
        ApiError::Lock { .. } => "lock_error",
        ApiError::Policy { .. } => "policy_error",
        ApiError::ChallengeNotFound => "challenge_not_found",
        ApiError::Frozen { .. } => "frozen_error",
        ApiError::Stats { .. } => "stats_error",
        ApiError::UnsupportedVersion { .. } => "unsupported_version",
        ApiError::Internal { .. } => "internal_error",
    }
}

#[cfg(unix)]
fn default_socket_path() -> PathBuf {
    let system_path = PathBuf::from(SYSTEM_SOCKET_PATH);
    if rustix::process::geteuid().is_root() {
        return system_path;
    }
    let dev_path = match std::env::var("XDG_RUNTIME_DIR") {
        Ok(runtime_dir) if !runtime_dir.is_empty() => PathBuf::from(runtime_dir).join("bastiond.sock"),
        _ => {
            let uid = rustix::process::geteuid().as_raw();
            PathBuf::from(format!("/tmp/bastiond-{uid}.sock"))
        }
    };
    if dev_path.exists() {
        dev_path
    } else if system_path.exists() {
        system_path
    } else {
        dev_path
    }
}

#[cfg(windows)]
fn default_socket_path() -> PathBuf {
    PathBuf::from(r"\\.\pipe\bastiond")
}

fn detect_startup_browser(cli_browser: Option<BrowserKind>) -> Option<BrowserKind> {
    if cli_browser.is_some() {
        return cli_browser;
    }
    #[cfg(target_os = "linux")]
    {
        bastion_platform_linux::detect_parent_browser(std::process::id())
    }
    #[cfg(target_os = "macos")]
    {
        bastion_platform_macos::detect_parent_browser(std::process::id())
    }
    #[cfg(target_os = "windows")]
    {
        bastion_platform_windows::detect_parent_browser(std::process::id())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

async fn run_bridge<R, W>(reader: &mut R, writer: &mut W, bridge: &mut DaemonBridge) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    while let Some(raw) = read_native_message(reader).await? {
        let response = bridge.handle_raw(&raw).await;
        let encoded = serde_json::to_vec(&response)?;
        write_native_message(writer, &encoded).await?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let args = Args::parse();
    let socket = args.socket.unwrap_or_else(default_socket_path);
    let detected_browser = detect_startup_browser(args.browser);
    debug!(socket = %socket.display(), ?detected_browser, "starting bastion-nmh");

    let mut bridge = DaemonBridge::new(socket, detected_browser);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    match run_bridge(&mut stdin, &mut stdout, &mut bridge).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "bastion-nmh failed");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nmh_request_serde_round_trip() {
        let hb_json = serde_json::json!({
            "id": 1,
            "type": "heartbeat",
            "browser": "firefox",
            "extension_version": "0.1.0",
            "profile_id": "default-release"
        });
        let hb: NmhRequest = serde_json::from_value(hb_json).expect("parse heartbeat");
        assert_eq!(
            hb,
            NmhRequest::Heartbeat {
                id: 1,
                browser: Some(BrowserKind::Firefox),
                extension_version: "0.1.0".to_owned(),
                profile_id: Some("default-release".to_owned()),
            }
        );

        let hb_minimal: NmhRequest = serde_json::from_value(serde_json::json!({
            "id": 2,
            "type": "heartbeat",
            "extension_version": "0.1.0"
        }))
        .expect("parse minimal heartbeat");
        assert_eq!(
            hb_minimal,
            NmhRequest::Heartbeat { id: 2, browser: None, extension_version: "0.1.0".to_owned(), profile_id: None }
        );

        let check_url: NmhRequest = serde_json::from_value(serde_json::json!({
            "id": 3,
            "type": "check_url",
            "url": "https://youtube.com/shorts/123"
        }))
        .expect("parse check_url");
        assert_eq!(check_url, NmhRequest::CheckUrl { id: 3, url: "https://youtube.com/shorts/123".to_owned() });

        let status: NmhRequest = serde_json::from_value(serde_json::json!({
            "id": 4,
            "type": "status"
        }))
        .expect("parse status");
        assert_eq!(status, NmhRequest::Status { id: 4 });

        let get_allowances: NmhRequest = serde_json::from_value(serde_json::json!({
            "id": 8,
            "type": "get_allowances"
        }))
        .expect("parse get_allowances");
        assert_eq!(get_allowances.id(), Some(8));
        assert_eq!(get_allowances, NmhRequest::GetAllowances { id: 8 });

        let report_usage: NmhRequest = serde_json::from_value(serde_json::json!({
            "id": 5,
            "type": "report_usage",
            "domain": "youtube.com",
            "duration_secs": 30
        }))
        .expect("parse report_usage");
        assert_eq!(
            report_usage,
            NmhRequest::ReportUsage {
                id: Some(5),
                domain: "youtube.com".to_owned(),
                url: None,
                duration_secs: 30,
                background: false,
            }
        );

        let report_usage_no_id: NmhRequest = serde_json::from_value(serde_json::json!({
            "type": "report_usage",
            "domain": "reddit.com",
            "duration_secs": 15
        }))
        .expect("parse report_usage without id");
        assert_eq!(
            report_usage_no_id,
            NmhRequest::ReportUsage {
                id: None,
                domain: "reddit.com".to_owned(),
                url: None,
                duration_secs: 15,
                background: false,
            }
        );
    }

    #[test]
    fn nmh_response_serde_round_trip() {
        let ack = NmhResponse::HeartbeatAck {
            id: 1,
            server_time: "2026-12-18T00:00:00Z".to_owned(),
            active_web_blocks: true,
            next_heartbeat_secs: 5,
            background_allowance_tracking: true,
        };
        let ack_val = serde_json::to_value(&ack).expect("serialize ack");
        assert_eq!(ack_val["type"], "heartbeat_ack");
        assert_eq!(ack_val["background_allowance_tracking"], true);
        assert_eq!(serde_json::from_value::<NmhResponse>(ack_val).expect("round-trip ack"), ack);

        let legacy_ack: NmhResponse = serde_json::from_value(serde_json::json!({
            "id": 1,
            "type": "heartbeat_ack",
            "server_time": "2026-12-18T00:00:00Z",
            "active_web_blocks": false,
            "next_heartbeat_secs": 5
        }))
        .expect("parse legacy heartbeat_ack");
        assert_eq!(
            legacy_ack,
            NmhResponse::HeartbeatAck {
                id: 1,
                server_time: "2026-12-18T00:00:00Z".to_owned(),
                active_web_blocks: false,
                next_heartbeat_secs: 5,
                background_allowance_tracking: false,
            }
        );

        let usage_ack = NmhResponse::UsageAck {
            id: Some(5),
            recorded_secs: 30,
            triggered_blocks: vec!["00000000-0000-0000-0000-00000000002a".to_owned()],
            allowance_remaining_secs: Some(720),
        };
        let usage_ack_val = serde_json::to_value(&usage_ack).expect("serialize usage_ack");
        assert_eq!(usage_ack_val["type"], "usage_ack");
        assert_eq!(usage_ack_val["allowance_remaining_secs"], 720);
        assert_eq!(serde_json::from_value::<NmhResponse>(usage_ack_val).expect("round-trip usage_ack"), usage_ack);

        let usage_ack_no_id = NmhResponse::UsageAck {
            id: None,
            recorded_secs: 15,
            triggered_blocks: Vec::new(),
            allowance_remaining_secs: None,
        };
        let usage_ack_no_id_val = serde_json::to_value(&usage_ack_no_id).expect("serialize usage_ack without id");
        assert_eq!(
            usage_ack_no_id_val,
            serde_json::json!({ "type": "usage_ack", "recorded_secs": 15, "triggered_blocks": [] })
        );
        assert_eq!(
            serde_json::from_value::<NmhResponse>(usage_ack_no_id_val).expect("round-trip usage_ack without id"),
            usage_ack_no_id
        );

        let legacy_url_check: NmhResponse = serde_json::from_value(serde_json::json!({
            "id": 9,
            "type": "url_check",
            "url": "https://reddit.com/",
            "blocked": false,
            "matched_blocks": [],
            "matched_block_names": []
        }))
        .expect("parse legacy url_check");
        assert_eq!(
            legacy_url_check,
            NmhResponse::UrlCheck {
                id: 9,
                url: "https://reddit.com/".to_owned(),
                blocked: false,
                matched_blocks: vec![],
                matched_block_names: vec![],
                allowance_remaining_secs: None,
            }
        );

        let legacy_usage_ack: NmhResponse = serde_json::from_value(serde_json::json!({
            "id": 10,
            "type": "usage_ack",
            "recorded_secs": 15,
            "triggered_blocks": []
        }))
        .expect("parse legacy usage_ack");
        assert_eq!(
            legacy_usage_ack,
            NmhResponse::UsageAck {
                id: Some(10),
                recorded_secs: 15,
                triggered_blocks: vec![],
                allowance_remaining_secs: None,
            }
        );

        let err_no_id =
            NmhResponse::Error { id: None, code: "invalid_message".to_owned(), message: "bad json".to_owned() };
        let err_val = serde_json::to_value(&err_no_id).expect("serialize err");
        assert_eq!(err_val, serde_json::json!({ "type": "error", "code": "invalid_message", "message": "bad json" }));
        assert_eq!(serde_json::from_value::<NmhResponse>(err_val).expect("round-trip err"), err_no_id);
    }

    #[test]
    fn report_usage_with_url_serde_round_trip() {
        let req: NmhRequest = serde_json::from_value(serde_json::json!({
            "id": 6,
            "type": "report_usage",
            "domain": "youtube.com",
            "url": "https://youtube.com/shorts/abc",
            "duration_secs": 20,
            "background": true
        }))
        .expect("parse report_usage with url");
        assert_eq!(
            req,
            NmhRequest::ReportUsage {
                id: Some(6),
                domain: "youtube.com".to_owned(),
                url: Some("https://youtube.com/shorts/abc".to_owned()),
                duration_secs: 20,
                background: true,
            }
        );
    }

    #[test]
    fn report_background_usage_serde_round_trip() {
        let req: NmhRequest = serde_json::from_value(serde_json::json!({
            "id": 7,
            "type": "report_background_usage",
            "targets": [
                { "domain": "youtube.com", "url": "https://youtube.com/watch?v=1" },
                { "domain": "reddit.com" }
            ],
            "foreground_target": { "domain": "youtube.com", "url": "https://youtube.com/shorts/abc" },
            "duration_secs": 15
        }))
        .expect("parse report_background_usage");
        assert_eq!(req.id(), Some(7));
        assert_eq!(
            req,
            NmhRequest::ReportBackgroundUsage {
                id: Some(7),
                targets: vec![
                    WebUsageTarget {
                        domain: "youtube.com".to_owned(),
                        url: Some("https://youtube.com/watch?v=1".to_owned()),
                    },
                    WebUsageTarget { domain: "reddit.com".to_owned(), url: None },
                ],
                foreground_target: Some(WebUsageTarget {
                    domain: "youtube.com".to_owned(),
                    url: Some("https://youtube.com/shorts/abc".to_owned()),
                }),
                duration_secs: 15,
            }
        );

        let minimal: NmhRequest = serde_json::from_value(serde_json::json!({
            "type": "report_background_usage",
            "targets": [{ "domain": "reddit.com" }],
            "duration_secs": 10
        }))
        .expect("parse minimal report_background_usage");
        assert_eq!(minimal.id(), None);
        assert_eq!(
            minimal,
            NmhRequest::ReportBackgroundUsage {
                id: None,
                targets: vec![WebUsageTarget { domain: "reddit.com".to_owned(), url: None }],
                foreground_target: None,
                duration_secs: 10,
            }
        );
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bastion_core::{RefillPeriod, StatsError};
    use bastion_ipc::{
        AppAllowanceTrackingMode, AppEnforcerStatus, BrowserEnforcerStatus, ClockGuardStatus, DaemonStatus,
        FrozenStatus, PROTOCOL_VERSION, SessionLockerStatus, TamperGuardStatus, WebEnforcerStatus, WindowTrackerStatus,
        read_frame, server_handshake, write_frame,
    };
    use jiff::Timestamp;
    use tempfile::TempDir;
    use tokio::io::BufReader;
    use tokio::net::UnixListener;

    use super::*;

    #[expect(clippy::too_many_lines, reason = "mock daemon handles all NMH-bridged IPC variants in tests")]
    fn spawn_mock_daemon(socket_path: &std::path::Path) -> (Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = UnixListener::bind(socket_path).expect("bind mock daemon");
        let connections = Arc::new(AtomicUsize::new(0));
        let connections_clone = Arc::clone(&connections);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let conn_num = connections_clone.fetch_add(1, Ordering::SeqCst);
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                if server_handshake(&mut reader, &mut write_half, "0.1.0").await.is_err() {
                    continue;
                }
                while let Ok(Some(req)) = read_frame::<_, Request>(&mut reader).await {
                    // Drop the first connection on CheckUrl so DaemonBridge exercises single reconnect-and-retry.
                    if conn_num == 0 && matches!(req, Request::CheckUrl { .. }) {
                        break;
                    }
                    let resp = match req {
                        Request::BrowserHeartbeat { browser, .. } => {
                            assert_eq!(browser, BrowserKind::Chrome);
                            Response::HeartbeatAck {
                                server_time: Timestamp::UNIX_EPOCH,
                                active_web_blocks: true,
                                next_heartbeat_secs: 5,
                                background_allowance_tracking: true,
                            }
                        }
                        Request::CheckUrl { url } if url == "https://reddit.com/" => Response::UrlCheck {
                            url,
                            blocked: false,
                            matched_blocks: Vec::new(),
                            matched_block_names: Vec::new(),
                            allowance_remaining_secs: Some(720),
                        },
                        Request::CheckUrl { url } => Response::UrlCheck {
                            url,
                            blocked: true,
                            matched_blocks: vec![Uuid::from_u128(1)],
                            matched_block_names: vec!["Focus".to_owned()],
                            allowance_remaining_secs: None,
                        },
                        Request::GetAllowances => Response::Allowances {
                            allowances: vec![AllowanceStatus {
                                block_id: Uuid::from_u128(5),
                                block_name: "Social".to_owned(),
                                date: "2026-12-20".to_owned(),
                                daily_limit_secs: 1800,
                                used_secs: 1080,
                                remaining_secs: 720,
                                exhausted: false,
                                count_background: false,
                                refill_period: RefillPeriod::Daily,
                            }],
                        },
                        Request::Status => Response::Status(DaemonStatus {
                            daemon_version: "0.1.0".to_owned(),
                            protocol_version: PROTOCOL_VERSION,
                            boot_id: "boot-test".to_owned(),
                            now: Timestamp::UNIX_EPOCH,
                            block_count: 2,
                            active_block_count: 1,
                            locked_block_count: 1,
                            web_enforcer: WebEnforcerStatus::default(),
                            browser_enforcer: BrowserEnforcerStatus::default(),
                            app_enforcer: AppEnforcerStatus::default(),
                            clock_guard: ClockGuardStatus::default(),
                            tamper_guard: TamperGuardStatus::default(),
                            frozen: FrozenStatus::default(),
                            session_locker: SessionLockerStatus::default(),
                            window_tracker: WindowTrackerStatus::default(),
                            active_allowance_count: 0,
                            active_break_count: 0,
                            app_allowance_tracking_mode: AppAllowanceTrackingMode::ForegroundOnly,
                        }),
                        Request::ReportUsage { kind, target, url, duration_secs, background } => {
                            assert_eq!(kind, UsageKind::Site);
                            if duration_secs == 0 {
                                Response::Error {
                                    error: ApiError::Stats { source: StatsError::InvalidDuration(duration_secs) },
                                }
                            } else if background && target == "music.example" {
                                Response::UsageRecorded {
                                    recorded_secs: duration_secs,
                                    triggered_blocks: vec![Uuid::from_u128(99)],
                                    allowance_remaining_secs: Some(0),
                                }
                            } else if target == "youtube.com"
                                || url.as_deref() == Some("https://youtube.com/shorts/abc")
                            {
                                Response::UsageRecorded {
                                    recorded_secs: duration_secs,
                                    triggered_blocks: vec![Uuid::from_u128(42)],
                                    allowance_remaining_secs: Some(0),
                                }
                            } else {
                                Response::UsageRecorded {
                                    recorded_secs: duration_secs,
                                    triggered_blocks: Vec::new(),
                                    allowance_remaining_secs: (target == "reddit.com").then_some(690),
                                }
                            }
                        }
                        Request::ReportBackgroundWebUsage { targets, foreground_target, duration_secs } => {
                            if duration_secs == 0 {
                                Response::Error {
                                    error: ApiError::Stats { source: StatsError::InvalidDuration(duration_secs) },
                                }
                            } else if !targets.is_empty() && foreground_target.is_none() {
                                Response::UsageRecorded {
                                    recorded_secs: duration_secs,
                                    triggered_blocks: vec![Uuid::from_u128(77)],
                                    allowance_remaining_secs: None,
                                }
                            } else {
                                Response::UsageRecorded {
                                    recorded_secs: duration_secs,
                                    triggered_blocks: Vec::new(),
                                    allowance_remaining_secs: None,
                                }
                            }
                        }
                        other => panic!("unexpected IPC request: {other:?}"),
                    };
                    if write_frame(&mut write_half, &resp).await.is_err() {
                        break;
                    }
                }
            }
        });
        (connections, handle)
    }

    #[tokio::test]
    #[expect(clippy::too_many_lines, reason = "end-to-end NMH bridge dispatch and reconnect test")]
    async fn dispatch_handles_browser_resolution_reconnect_and_errors() {
        let dir = TempDir::new().expect("create temp dir");
        let socket_path = dir.path().join("bastiond.sock");
        let (connections, server_task) = spawn_mock_daemon(&socket_path);

        // 1. Unknown browser when neither request nor bridge provides one.
        let mut no_browser_bridge = DaemonBridge::new(socket_path.clone(), None);
        let resp = no_browser_bridge.handle_raw(br#"{"id":10,"type":"heartbeat","extension_version":"0.1.0"}"#).await;
        assert_eq!(
            resp,
            NmhResponse::Error {
                id: Some(10),
                code: "unknown_browser".to_owned(),
                message: "unable to determine browser kind; pass --browser or include \"browser\" in heartbeat"
                    .to_owned(),
            }
        );

        // 2. Request browser overrides detected browser.
        let mut firefox_bridge = DaemonBridge::new(socket_path.clone(), Some(BrowserKind::Firefox));
        let resp = firefox_bridge
            .handle_raw(br#"{"id":11,"type":"heartbeat","browser":"chrome","extension_version":"0.1.0"}"#)
            .await;
        assert_eq!(
            resp,
            NmhResponse::HeartbeatAck {
                id: 11,
                server_time: "1970-01-01T00:00:00Z".to_owned(),
                active_web_blocks: true,
                next_heartbeat_secs: 5,
                background_allowance_tracking: true,
            }
        );

        // 3. Second request on same bridge drops connection on server side -> bridge reconnects once and succeeds.
        let resp =
            firefox_bridge.handle_raw(br#"{"id":12,"type":"check_url","url":"https://youtube.com/shorts/abc"}"#).await;
        assert_eq!(
            resp,
            NmhResponse::UrlCheck {
                id: 12,
                url: "https://youtube.com/shorts/abc".to_owned(),
                blocked: true,
                matched_blocks: vec![Uuid::from_u128(1)],
                matched_block_names: vec!["Focus".to_owned()],
                allowance_remaining_secs: None,
            }
        );
        assert_eq!(connections.load(Ordering::SeqCst), 2);

        // 4. Status request.
        let resp = firefox_bridge.handle_raw(br#"{"id":13,"type":"status"}"#).await;
        assert_eq!(
            resp,
            NmhResponse::Status {
                id: 13,
                daemon_version: "0.1.0".to_owned(),
                active_block_count: 1,
                locked_block_count: 1,
            }
        );

        // 5. Malformed JSON without id returns error with id: None.
        let resp = firefox_bridge.handle_raw(b"{not json").await;
        assert!(matches!(resp, NmhResponse::Error { id: None, ref code, .. } if code == "invalid_message"));

        // 6. Report usage forwarding (with triggered blocks, without id, and stats error).
        let resp = firefox_bridge
            .handle_raw(br#"{"id":15,"type":"report_usage","domain":"youtube.com","duration_secs":30}"#)
            .await;
        assert_eq!(
            resp,
            NmhResponse::UsageAck {
                id: Some(15),
                recorded_secs: 30,
                triggered_blocks: vec![Uuid::from_u128(42).to_string()],
                allowance_remaining_secs: Some(0),
            }
        );

        let resp = firefox_bridge
            .handle_raw(br#"{"id":17,"type":"report_usage","domain":"example.com","url":"https://youtube.com/shorts/abc","duration_secs":12}"#)
            .await;
        assert_eq!(
            resp,
            NmhResponse::UsageAck {
                id: Some(17),
                recorded_secs: 12,
                triggered_blocks: vec![Uuid::from_u128(42).to_string()],
                allowance_remaining_secs: Some(0),
            }
        );

        let resp = firefox_bridge
            .handle_raw(
                br#"{"id":18,"type":"report_usage","domain":"music.example","duration_secs":10,"background":true}"#,
            )
            .await;
        assert_eq!(
            resp,
            NmhResponse::UsageAck {
                id: Some(18),
                recorded_secs: 10,
                triggered_blocks: vec![Uuid::from_u128(99).to_string()],
                allowance_remaining_secs: Some(0),
            }
        );

        let resp =
            firefox_bridge.handle_raw(br#"{"type":"report_usage","domain":"example.com","duration_secs":10}"#).await;
        assert_eq!(
            resp,
            NmhResponse::UsageAck {
                id: None,
                recorded_secs: 10,
                triggered_blocks: Vec::new(),
                allowance_remaining_secs: None,
            }
        );

        let resp = firefox_bridge
            .handle_raw(br#"{"id":16,"type":"report_usage","domain":"youtube.com","duration_secs":0}"#)
            .await;
        assert!(matches!(resp, NmhResponse::Error { id: Some(16), ref code, .. } if code == "stats_error"));

        // 7. Unavailable daemon returns daemon_unavailable.
        let mut dead_bridge = DaemonBridge::new(dir.path().join("missing.sock"), Some(BrowserKind::Chrome));
        let resp = dead_bridge.handle_raw(br#"{"id":14,"type":"status"}"#).await;
        assert!(matches!(resp, NmhResponse::Error { id: Some(14), ref code, .. } if code == "daemon_unavailable"));

        server_task.abort();
    }

    #[tokio::test]
    async fn dispatch_forwards_allowance_remaining_and_get_allowances() {
        let dir = TempDir::new().expect("create temp dir");
        let socket_path = dir.path().join("bastiond.sock");
        let (_connections, server_task) = spawn_mock_daemon(&socket_path);
        let mut bridge = DaemonBridge::new(socket_path, Some(BrowserKind::Chrome));

        let resp = bridge.handle_raw(br#"{"id":22,"type":"check_url","url":"https://reddit.com/"}"#).await;
        assert_eq!(
            resp,
            NmhResponse::UrlCheck {
                id: 22,
                url: "https://reddit.com/".to_owned(),
                blocked: false,
                matched_blocks: Vec::new(),
                matched_block_names: Vec::new(),
                allowance_remaining_secs: Some(720),
            }
        );

        let resp =
            bridge.handle_raw(br#"{"id":23,"type":"report_usage","domain":"reddit.com","duration_secs":30}"#).await;
        assert_eq!(
            resp,
            NmhResponse::UsageAck {
                id: Some(23),
                recorded_secs: 30,
                triggered_blocks: Vec::new(),
                allowance_remaining_secs: Some(690),
            }
        );

        let resp = bridge.handle_raw(br#"{"id":24,"type":"get_allowances"}"#).await;
        assert_eq!(
            resp,
            NmhResponse::Allowances {
                id: 24,
                allowances: vec![AllowanceStatus {
                    block_id: Uuid::from_u128(5),
                    block_name: "Social".to_owned(),
                    date: "2026-12-20".to_owned(),
                    daily_limit_secs: 1800,
                    used_secs: 1080,
                    remaining_secs: 720,
                    exhausted: false,
                    count_background: false,
                    refill_period: RefillPeriod::Daily,
                }],
            }
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn dispatch_forwards_report_background_usage() {
        let dir = TempDir::new().expect("create temp dir");
        let socket_path = dir.path().join("bastiond.sock");
        let (_connections, server_task) = spawn_mock_daemon(&socket_path);
        let mut bridge = DaemonBridge::new(socket_path, Some(BrowserKind::Chrome));

        let resp = bridge
            .handle_raw(
                br#"{"id":20,"type":"report_background_usage","targets":[{"domain":"youtube.com"},{"domain":"reddit.com"}],"duration_secs":15}"#,
            )
            .await;
        assert_eq!(
            resp,
            NmhResponse::UsageAck {
                id: Some(20),
                recorded_secs: 15,
                triggered_blocks: vec![Uuid::from_u128(77).to_string()],
                allowance_remaining_secs: None,
            }
        );

        let resp = bridge
            .handle_raw(
                br#"{"type":"report_background_usage","targets":[{"domain":"reddit.com"}],"foreground_target":{"domain":"youtube.com"},"duration_secs":10}"#,
            )
            .await;
        assert_eq!(
            resp,
            NmhResponse::UsageAck {
                id: None,
                recorded_secs: 10,
                triggered_blocks: Vec::new(),
                allowance_remaining_secs: None,
            }
        );

        let resp = bridge
            .handle_raw(
                br#"{"id":21,"type":"report_background_usage","targets":[{"domain":"reddit.com"}],"duration_secs":0}"#,
            )
            .await;
        assert!(matches!(resp, NmhResponse::Error { id: Some(21), ref code, .. } if code == "stats_error"));

        server_task.abort();
    }
}
