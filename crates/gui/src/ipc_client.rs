//! Async IPC client helpers, socket discovery, and duration parsing for `bastion-gui`.

use std::fmt;
use std::path::{Path, PathBuf};

use bastion_core::{
    AllowanceStatus, AppRule, BlockId, BlockSettings, BreakStatus, DailyReport, DuplicateStrategy, ExportEnvelope,
    ExportSource, FrozenMode, ImportMode, ImportPreview, PolicyError, Protection, UsageKind,
};
use bastion_ipc::{
    ActiveWindow, ApiError, BlockInfo, Client, ClientProof, DaemonStatus, FrozenStatus, LockSpec, Request, Response,
    SyncRunResult, SyncStatus,
};
use uuid::Uuid;

#[cfg(target_os = "macos")]
const SYSTEM_SOCKET_PATH: &str = "/var/run/bastiond/bastiond.sock";
#[cfg(all(unix, not(target_os = "macos")))]
const SYSTEM_SOCKET_PATH: &str = "/run/bastiond/bastiond.sock";

/// Error returned by [`update_block`], distinguishing interactive lock rejections from other failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateBlockError {
    /// The daemon rejected the update because an interactive lock proof (`Password` or `RandomText`) is required or invalid.
    ProofRequired(String),
    /// Any other failure (connection error, `NotFound`, validation error, `ScheduleLock`, `Until`/`Restart` lock, internal error).
    Other(String),
}

impl fmt::Display for UpdateBlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProofRequired(msg) | Self::Other(msg) => f.write_str(msg),
        }
    }
}

/// Combined daemon status and block list fetched in one IPC session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonSnapshot {
    pub status: DaemonStatus,
    pub blocks: Vec<BlockInfo>,
}

/// Combined daily usage report, active allowances, and break cycles fetched in one IPC session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub report: DailyReport,
    pub allowances: Vec<AllowanceStatus>,
    pub breaks: Vec<BreakStatus>,
}

/// Discovers the `bastiond` IPC socket path using the same order as `bastionctl`.
#[cfg(unix)]
pub fn default_socket_path() -> PathBuf {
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

/// Returns the default `bastiond` named pipe path on Windows.
#[cfg(windows)]
pub fn default_socket_path() -> PathBuf {
    PathBuf::from(r"\\.\pipe\bastiond")
}

/// Parses a human duration string (e.g. `30s`, `15m`, `2h`, `1h30m`, `1d2h5s`, or plain seconds).
pub fn parse_duration_secs(input: &str) -> Result<i64, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("duration must not be empty".to_owned());
    }
    if let Ok(secs) = s.parse::<i64>() {
        return Ok(secs);
    }

    let mut total: i64 = 0;
    let mut num = String::new();
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            num.push(ch);
            continue;
        }
        let value: i64 = num.parse().map_err(|_| format!("invalid duration `{input}`"))?;
        num.clear();
        let mult: i64 = match ch {
            's' | 'S' => 1,
            'm' | 'M' => 60,
            'h' | 'H' => 3600,
            'd' | 'D' => 86_400,
            _ => return Err(format!("unknown duration unit `{ch}` in `{input}` (use s, m, h, d)")),
        };
        let scaled = value.checked_mul(mult).ok_or_else(|| "duration overflow".to_owned())?;
        total = total.checked_add(scaled).ok_or_else(|| "duration overflow".to_owned())?;
    }
    if !num.is_empty() {
        return Err(format!("trailing number without unit in duration `{input}`"));
    }
    Ok(total)
}

async fn connect(socket: &Path) -> Result<Client, String> {
    Client::connect(socket)
        .await
        .map_err(|err| format!("failed to connect to bastiond at `{}`: {err}", socket.display()))
}

enum IpcCallError {
    Transport(String),
    Api(ApiError),
}

impl IpcCallError {
    fn into_message(self) -> String {
        match self {
            Self::Transport(msg) => msg,
            Self::Api(err) => err.to_string(),
        }
    }
}

async fn call_raw(client: &mut Client, request: &Request) -> Result<Response, IpcCallError> {
    let response =
        client.call(request).await.map_err(|err| IpcCallError::Transport(format!("IPC request failed: {err}")))?;
    if let Response::Error { error } = response {
        return Err(IpcCallError::Api(error));
    }
    Ok(response)
}

async fn call(client: &mut Client, request: &Request) -> Result<Response, String> {
    call_raw(client, request).await.map_err(IpcCallError::into_message)
}

fn unexpected_response(response: &Response) -> String {
    format!("unexpected daemon response: {response:?}")
}

async fn call_once<T>(
    socket: &Path,
    request: &Request,
    extract: impl FnOnce(Response) -> Result<T, Box<Response>>,
) -> Result<T, String> {
    let mut client = connect(socket).await?;
    let response = call(&mut client, request).await?;
    extract(response).map_err(|other| unexpected_response(&other))
}

fn unexpected<T>(resp: Response) -> Result<T, Box<Response>> {
    Err(Box::new(resp))
}

async fn call_block(socket: &Path, request: &Request) -> Result<BlockInfo, String> {
    call_once(socket, request, |resp| match resp {
        Response::Block(info) => Ok(info),
        other => unexpected(other),
    })
    .await
}

/// Fetches daemon status and all blocks over a single IPC connection.
pub async fn fetch_snapshot(socket: &Path) -> Result<DaemonSnapshot, String> {
    let mut client = connect(socket).await?;
    let status = match call(&mut client, &Request::Status).await? {
        Response::Status(status) => status,
        other => return Err(unexpected_response(&other)),
    };
    let blocks = match call(&mut client, &Request::ListBlocks).await? {
        Response::Blocks { blocks } => blocks,
        other => return Err(unexpected_response(&other)),
    };
    Ok(DaemonSnapshot { status, blocks })
}

/// Fetches daily usage report, allowance statuses, and break statuses over a single IPC connection.
pub async fn fetch_stats(socket: &Path, date: Option<String>) -> Result<StatsSnapshot, String> {
    let mut client = connect(socket).await?;
    let report = match call(&mut client, &Request::GetDailyReport { date }).await? {
        Response::DailyReport(report) => report,
        other => return Err(unexpected_response(&other)),
    };
    let allowances = match call(&mut client, &Request::GetAllowances).await? {
        Response::Allowances { allowances } => allowances,
        other => return Err(unexpected_response(&other)),
    };
    let breaks = match call(&mut client, &Request::GetBreaks).await? {
        Response::Breaks { breaks } => breaks,
        other => return Err(unexpected_response(&other)),
    };
    Ok(StatsSnapshot { report, allowances, breaks })
}

/// Creates a new block with no initial lock.
pub async fn create_block(socket: &Path, settings: BlockSettings) -> Result<BlockInfo, String> {
    call_block(socket, &Request::CreateBlock { settings, lock: None }).await
}

/// Updates an existing block's settings, supplying an optional unlock proof.
pub async fn update_block(
    socket: &Path,
    id: BlockId,
    settings: BlockSettings,
    proof: ClientProof,
) -> Result<BlockInfo, UpdateBlockError> {
    let mut client = connect(socket).await.map_err(UpdateBlockError::Other)?;
    let response = call_raw(&mut client, &Request::UpdateBlock { id, settings, lock: None, proof })
        .await
        .map_err(classify_update_error)?;
    match response {
        Response::Block(info) => Ok(info),
        other => Err(UpdateBlockError::Other(unexpected_response(&other))),
    }
}

fn classify_update_error(err: IpcCallError) -> UpdateBlockError {
    match err {
        IpcCallError::Api(
            ref api_err @ ApiError::Policy {
                source:
                    PolicyError::Rejected { protection: Protection::Password | Protection::RandomText { .. }, .. }
                    | PolicyError::InvalidProof { protection: Protection::Password | Protection::RandomText { .. }, .. },
            },
        ) => UpdateBlockError::ProofRequired(api_err.to_string()),
        other => UpdateBlockError::Other(other.into_message()),
    }
}

/// Deletes a block, supplying proof if it is currently locked.
pub async fn delete_block(socket: &Path, id: BlockId, proof: ClientProof) -> Result<BlockId, String> {
    call_once(socket, &Request::DeleteBlock { id, proof }, |resp| match resp {
        Response::Deleted { id } => Ok(id),
        other => unexpected(other),
    })
    .await
}

/// Sets or strengthens a block's lock.
pub async fn set_lock(socket: &Path, id: BlockId, lock: LockSpec, proof: ClientProof) -> Result<BlockInfo, String> {
    call_block(socket, &Request::SetLock { id, lock, proof }).await
}

/// Requests a random-text unlock challenge for a block, returning `(challenge_id, text)`.
pub async fn request_random_text_challenge(socket: &Path, id: BlockId) -> Result<(Uuid, String), String> {
    call_once(socket, &Request::RequestRandomTextChallenge { id }, |resp| match resp {
        Response::RandomTextChallenge { challenge_id, text, .. } => Ok((challenge_id, text)),
        other => unexpected(other),
    })
    .await
}

/// Unlocks a block using the supplied proof.
pub async fn unlock_block(socket: &Path, id: BlockId, proof: ClientProof) -> Result<BlockInfo, String> {
    call_block(socket, &Request::Unlock { id, proof }).await
}

/// Checks whether a domain is currently blocked.
pub async fn check_domain(socket: &Path, host: String) -> Result<Response, String> {
    call_once(socket, &Request::CheckDomain { host }, |resp| match resp {
        resp @ Response::DomainCheck { .. } => Ok(resp),
        other => unexpected(other),
    })
    .await
}

/// Checks whether a URL is currently blocked.
pub async fn check_url(socket: &Path, url: String) -> Result<Response, String> {
    call_once(socket, &Request::CheckUrl { url }, |resp| match resp {
        resp @ Response::UrlCheck { .. } => Ok(resp),
        other => unexpected(other),
    })
    .await
}

/// Checks whether an application is currently blocked.
pub async fn check_app(socket: &Path, req: Request) -> Result<Response, String> {
    if !matches!(req, Request::CheckApp { .. }) {
        return Err("expected CheckApp request".to_owned());
    }
    call_once(socket, &req, |resp| match resp {
        resp @ Response::AppCheck { .. } => Ok(resp),
        other => unexpected(other),
    })
    .await
}

/// Starts or extends a Lockdown session on `bastiond`.
pub async fn start_frozen(
    socket: impl AsRef<Path>,
    mode: FrozenMode,
    duration_secs: i64,
    allowed_apps: Vec<AppRule>,
) -> Result<FrozenStatus, String> {
    let req = Request::StartFrozen { mode, duration_secs: Some(duration_secs), until: None, allowed_apps };
    call_once(socket.as_ref(), &req, |resp| match resp {
        Response::Frozen(status) => Ok(status),
        other => unexpected(other),
    })
    .await
}

/// Clears an expired Lockdown session record on `bastiond`.
pub async fn cancel_frozen(socket: impl AsRef<Path>) -> Result<FrozenStatus, String> {
    call_once(socket.as_ref(), &Request::CancelFrozen, |resp| match resp {
        Response::Frozen(status) => Ok(status),
        other => unexpected(other),
    })
    .await
}

/// Fetches a daily usage report for `date` (`YYYY-MM-DD`), or today when `None`.
pub async fn get_daily_report(socket_path: &Path, date: Option<String>) -> Result<DailyReport, String> {
    call_once(socket_path, &Request::GetDailyReport { date }, |resp| match resp {
        Response::DailyReport(report) => Ok(report),
        other => unexpected(other),
    })
    .await
}

/// Fetches daily usage reports across an inclusive `YYYY-MM-DD` date range.
pub async fn get_usage_range(
    socket_path: &Path,
    start_date: String,
    end_date: String,
) -> Result<Vec<DailyReport>, String> {
    call_once(socket_path, &Request::GetUsageRange { start_date, end_date }, |resp| match resp {
        Response::UsageRange { reports } => Ok(reports),
        other => unexpected(other),
    })
    .await
}

/// Fetches current daily allowance statuses across all blocks with allowances configured.
pub async fn get_allowances(socket_path: &Path) -> Result<Vec<AllowanceStatus>, String> {
    call_once(socket_path, &Request::GetAllowances, |resp| match resp {
        Response::Allowances { allowances } => Ok(allowances),
        other => unexpected(other),
    })
    .await
}

/// Fetches current Pomodoro work/break statuses across all blocks with breaks configured.
pub async fn get_breaks(socket_path: &Path) -> Result<Vec<BreakStatus>, String> {
    call_once(socket_path, &Request::GetBreaks, |resp| match resp {
        Response::Breaks { breaks } => Ok(breaks),
        other => unexpected(other),
    })
    .await
}

/// Resets a block's break cycle anchor to now, ending any active break immediately.
pub async fn skip_break(socket_path: &Path, id: BlockId) -> Result<BreakStatus, String> {
    call_once(socket_path, &Request::SkipBreak { id }, |resp| match resp {
        Response::BreakStatus(status) => Ok(status),
        other => unexpected(other),
    })
    .await
}

/// Reports a foreground site or application usage slice to `bastiond`.
pub async fn report_usage(
    socket_path: &Path,
    kind: UsageKind,
    target: String,
    duration_secs: u32,
) -> Result<(u32, Vec<BlockId>), String> {
    call_once(
        socket_path,
        &Request::ReportUsage { kind, target, url: None, duration_secs, background: false },
        |resp| match resp {
            Response::UsageRecorded { recorded_secs, triggered_blocks, .. } => Ok((recorded_secs, triggered_blocks)),
            other => unexpected(other),
        },
    )
    .await
}

/// Reports an active desktop window usage slice with full window metadata to `bastiond`.
pub async fn report_window_usage(
    socket_path: &Path,
    window: ActiveWindow,
    duration_secs: u32,
) -> Result<(u32, Vec<BlockId>), String> {
    call_once(socket_path, &Request::ReportWindowUsage { window, duration_secs }, |resp| match resp {
        Response::UsageRecorded { recorded_secs, triggered_blocks, .. } => Ok((recorded_secs, triggered_blocks)),
        other => unexpected(other),
    })
    .await
}

/// Fetches the portable, secret-stripped JSON export envelope from `bastiond`.
pub async fn export_blocks(socket_path: &Path) -> Result<ExportEnvelope, String> {
    call_once(socket_path, &Request::ExportBlocks { source: Some(ExportSource::Desktop) }, |resp| match resp {
        Response::ExportedBlocks { envelope } => Ok(envelope),
        other => unexpected(other),
    })
    .await
}

/// Asks `bastiond` to validate and preview importing `json` without mutating any blocks.
pub async fn preview_import_blocks(
    socket_path: &Path,
    json: String,
    mode: ImportMode,
    duplicate_strategy: DuplicateStrategy,
) -> Result<ImportPreview, String> {
    call_once(socket_path, &Request::PreviewImportBlocks { json, mode, duplicate_strategy }, |resp| match resp {
        Response::ImportPreview(preview) => Ok(preview),
        other => unexpected(other),
    })
    .await
}

/// Applies an import atomically on `bastiond` after policy checks.
pub async fn import_blocks(
    socket_path: &Path,
    json: String,
    mode: ImportMode,
    duplicate_strategy: DuplicateStrategy,
) -> Result<ImportPreview, String> {
    call_once(socket_path, &Request::ImportBlocks { json, mode, duplicate_strategy }, |resp| match resp {
        Response::ImportApplied { preview } => Ok(preview),
        other => unexpected(other),
    })
    .await
}

/// Fetches the current opt-in LAN sync status and paired peer summaries from `bastiond`.
pub async fn get_sync_status(socket_path: &Path) -> Result<SyncStatus, String> {
    call_once(socket_path, &Request::GetSyncStatus, |resp| match resp {
        Response::SyncStatus(status) => Ok(status),
        other => unexpected(other),
    })
    .await
}

/// Updates opt-in LAN sync configuration on `bastiond`.
pub async fn configure_sync(
    socket_path: &Path,
    enabled: bool,
    listen_addr: Option<String>,
    device_name: Option<String>,
) -> Result<SyncStatus, String> {
    call_once(socket_path, &Request::ConfigureSync { enabled, listen_addr, device_name }, |resp| match resp {
        Response::SyncStatus(status) => Ok(status),
        other => unexpected(other),
    })
    .await
}

/// Generates a short-lived pairing URI (for QR code or manual copy-paste).
pub async fn create_sync_pairing(
    socket_path: &Path,
    endpoint: Option<String>,
    ttl_secs: Option<i64>,
) -> Result<String, String> {
    call_once(socket_path, &Request::CreateSyncPairing { endpoint, ttl_secs }, |resp| match resp {
        Response::SyncPairing { offer_uri, .. } => Ok(offer_uri),
        other => unexpected(other),
    })
    .await
}

/// Pairs with a remote peer using a pairing URI/JSON and optional manual `host:port` override.
pub async fn pair_sync_peer(
    socket_path: &Path,
    pairing_uri: String,
    endpoint_override: Option<String>,
) -> Result<SyncRunResult, String> {
    call_once(socket_path, &Request::PairSyncPeer { pairing_uri, endpoint_override }, |resp| match resp {
        Response::SyncCompleted(result) => Ok(result),
        other => unexpected(other),
    })
    .await
}

/// Runs an encrypted LAN sync exchange with an existing paired peer.
pub async fn sync_with_peer(
    socket_path: &Path,
    peer_id: Option<Uuid>,
    endpoint: Option<String>,
) -> Result<SyncRunResult, String> {
    call_once(socket_path, &Request::SyncWithPeer { peer_id, endpoint }, |resp| match resp {
        Response::SyncCompleted(result) => Ok(result),
        other => unexpected(other),
    })
    .await
}

/// Removes a paired peer and revokes its pairing key.
pub async fn remove_sync_peer(socket_path: &Path, peer_id: Uuid) -> Result<SyncStatus, String> {
    call_once(socket_path, &Request::RemoveSyncPeer { peer_id }, |resp| match resp {
        Response::SyncStatus(status) => Ok(status),
        other => unexpected(other),
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::parse_duration_secs;

    #[test]
    fn parses_durations_matching_bastionctl() {
        assert_eq!(parse_duration_secs("45").unwrap(), 45);
        assert_eq!(parse_duration_secs(" 30s ").unwrap(), 30);
        assert_eq!(parse_duration_secs("15m").unwrap(), 900);
        assert_eq!(parse_duration_secs("2H").unwrap(), 7200);
        assert_eq!(parse_duration_secs("1h30m").unwrap(), 5400);
        assert_eq!(parse_duration_secs("1d2h5s").unwrap(), 86_400 + 7200 + 5);

        assert!(parse_duration_secs("").is_err());
        assert!(parse_duration_secs("   ").is_err());
        assert!(parse_duration_secs("10x").is_err());
        assert!(parse_duration_secs("1h30").is_err());
        assert!(parse_duration_secs("m").is_err());
        assert!(parse_duration_secs("999999999999999999d").is_err());
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use bastion_core::{BreakPhase, Mode, UsageEntry};
    use bastion_ipc::{
        ApiError, AppEnforcerStatus, BrowserEnforcerStatus, ClockGuardStatus, LockInfo, PROTOCOL_VERSION,
        SessionLockerStatus, TamperGuardStatus, WebEnforcerStatus, WindowTrackerStatus, read_frame, server_handshake,
        write_frame,
    };
    use jiff::Timestamp;
    use tokio::io::BufReader;
    use tokio::net::UnixListener;

    use super::*;

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            daemon_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "boot-test".to_owned(),
            now: Timestamp::UNIX_EPOCH,
            block_count: 1,
            active_block_count: 1,
            locked_block_count: 0,
            web_enforcer: WebEnforcerStatus::default(),
            browser_enforcer: BrowserEnforcerStatus::default(),
            app_enforcer: AppEnforcerStatus::default(),
            clock_guard: ClockGuardStatus::default(),
            tamper_guard: TamperGuardStatus::default(),
            frozen: FrozenStatus::default(),
            session_locker: SessionLockerStatus::default(),
            window_tracker: WindowTrackerStatus::default(),
            app_allowance_tracking_mode: bastion_ipc::AppAllowanceTrackingMode::ForegroundOnly,
            active_allowance_count: 0,
            active_break_count: 0,
        }
    }

    fn sample_block(id: BlockId, name: &str) -> BlockInfo {
        BlockInfo {
            id,
            settings: BlockSettings { mode: Mode::Blocklist, ..BlockSettings::new(name) },
            lock: LockInfo::None,
            active: true,
            locked: false,
            allowance_status: None,
            break_status: None,
        }
    }

    fn spawn_mock_server<F, Fut>(socket_path: &Path, handler: F) -> tokio::task::JoinHandle<()>
    where
        F: FnOnce(Request) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Vec<Response>> + Send,
    {
        let listener = UnixListener::bind(socket_path).expect("bind mock unix socket");
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept client");
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            server_handshake(&mut reader, &mut write_half, "0.1.0").await.expect("server handshake");
            let first_req: Request = read_frame(&mut reader).await.expect("read first req").expect("req frame");
            let responses = handler(first_req).await;
            for (idx, resp) in responses.into_iter().enumerate() {
                if idx > 0 {
                    let _: Request = read_frame(&mut reader).await.expect("read next req").expect("next req frame");
                }
                write_frame(&mut write_half, &resp).await.expect("write response");
            }
        })
    }

    #[tokio::test]
    async fn fetch_snapshot_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("bastiond.sock");
        let id = Uuid::from_u128(1);
        let status = sample_status();
        let block = sample_block(id, "Focus");

        let listener = UnixListener::bind(&socket).unwrap();
        let expected_status = status.clone();
        let expected_block = block.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            server_handshake(&mut reader, &mut write_half, "0.1.0").await.unwrap();

            let req1: Request = read_frame(&mut reader).await.unwrap().unwrap();
            assert_eq!(req1, Request::Status);
            write_frame(&mut write_half, &Response::Status(expected_status)).await.unwrap();

            let req2: Request = read_frame(&mut reader).await.unwrap().unwrap();
            assert_eq!(req2, Request::ListBlocks);
            write_frame(&mut write_half, &Response::Blocks { blocks: vec![expected_block] }).await.unwrap();
        });

        let snapshot = fetch_snapshot(&socket).await.unwrap();
        assert_eq!(snapshot, DaemonSnapshot { status, blocks: vec![block] });
        server.await.unwrap();
    }

    #[tokio::test]
    async fn block_and_lock_operations_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let id = Uuid::from_u128(42);
        let settings = BlockSettings::new("Social");
        let info = sample_block(id, "Social");

        // create_block
        let sock = dir.path().join("create.sock");
        let expected = info.clone();
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(req, Request::CreateBlock { settings: BlockSettings::new("Social"), lock: None });
            vec![Response::Block(expected)]
        });
        assert_eq!(create_block(&sock, settings.clone()).await.unwrap(), info);
        srv.await.unwrap();

        // update_block
        let sock = dir.path().join("update.sock");
        let expected = info.clone();
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(
                req,
                Request::UpdateBlock {
                    id,
                    settings: BlockSettings::new("Social"),
                    lock: None,
                    proof: ClientProof::Password { password: "pw".to_owned() },
                }
            );
            vec![Response::Block(expected)]
        });
        assert_eq!(
            update_block(&sock, id, settings, ClientProof::Password { password: "pw".to_owned() }).await.unwrap(),
            info
        );
        srv.await.unwrap();

        // delete_block
        let sock = dir.path().join("delete.sock");
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(req, Request::DeleteBlock { id, proof: ClientProof::None });
            vec![Response::Deleted { id }]
        });
        assert_eq!(delete_block(&sock, id, ClientProof::None).await.unwrap(), id);
        srv.await.unwrap();

        // set_lock
        let sock = dir.path().join("lock.sock");
        let expected = info.clone();
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(
                req,
                Request::SetLock { id, lock: LockSpec::Timer { duration_secs: 600 }, proof: ClientProof::None }
            );
            vec![Response::Block(expected)]
        });
        assert_eq!(set_lock(&sock, id, LockSpec::Timer { duration_secs: 600 }, ClientProof::None).await.unwrap(), info);
        srv.await.unwrap();

        // request_random_text_challenge
        let sock = dir.path().join("challenge.sock");
        let cid = Uuid::from_u128(99);
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(req, Request::RequestRandomTextChallenge { id });
            vec![Response::RandomTextChallenge { challenge_id: cid, block_id: id, text: "abc12345".to_owned() }]
        });
        assert_eq!(request_random_text_challenge(&sock, id).await.unwrap(), (cid, "abc12345".to_owned()));
        srv.await.unwrap();

        // unlock_block
        let sock = dir.path().join("unlock.sock");
        let expected = info.clone();
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(
                req,
                Request::Unlock {
                    id,
                    proof: ClientProof::RandomText { challenge_id: cid, typed: "abc12345".to_owned() },
                }
            );
            vec![Response::Block(expected)]
        });
        assert_eq!(
            unlock_block(&sock, id, ClientProof::RandomText { challenge_id: cid, typed: "abc12345".to_owned() })
                .await
                .unwrap(),
            info
        );
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn diagnostic_checks_and_error_handling() {
        let dir = tempfile::tempdir().unwrap();
        let id = Uuid::from_u128(7);

        // check_domain
        let sock = dir.path().join("domain.sock");
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(req, Request::CheckDomain { host: "reddit.com".to_owned() });
            vec![Response::DomainCheck { host: "reddit.com".to_owned(), blocked: true, matched_blocks: vec![id] }]
        });
        assert_eq!(
            check_domain(&sock, "reddit.com".to_owned()).await.unwrap(),
            Response::DomainCheck { host: "reddit.com".to_owned(), blocked: true, matched_blocks: vec![id] }
        );
        srv.await.unwrap();

        // check_url
        let sock = dir.path().join("url.sock");
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(req, Request::CheckUrl { url: "https://youtube.com/shorts/1".to_owned() });
            vec![Response::UrlCheck {
                url: "https://youtube.com/shorts/1".to_owned(),
                blocked: true,
                matched_blocks: vec![id],
                matched_block_names: vec!["Focus".to_owned()],
                allowance_remaining_secs: None,
            }]
        });
        assert!(matches!(
            check_url(&sock, "https://youtube.com/shorts/1".to_owned()).await.unwrap(),
            Response::UrlCheck { blocked: true, .. }
        ));
        srv.await.unwrap();

        // check_app
        let sock = dir.path().join("app.sock");
        let app_req = Request::CheckApp {
            exe: Some("/usr/bin/steam".to_owned()),
            name: None,
            sha256: None,
            flatpak_id: None,
            snap_name: None,
            appimage: None,
            desktop_id: None,
        };
        let expected_req = app_req.clone();
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(req, expected_req);
            vec![Response::AppCheck { blocked: false, matched_blocks: vec![], matched_block_names: vec![] }]
        });
        assert!(matches!(check_app(&sock, app_req).await.unwrap(), Response::AppCheck { blocked: false, .. }));
        srv.await.unwrap();

        // Response::Error extraction
        let sock = dir.path().join("err.sock");
        let srv =
            spawn_mock_server(
                &sock,
                move |_| async move { vec![Response::Error { error: ApiError::NotFound { id } }] },
            );
        let err = delete_block(&sock, id, ClientProof::None).await.unwrap_err();
        assert_eq!(err, format!("block `{id}` not found"));
        srv.await.unwrap();

        // Missing socket connection error
        let missing = dir.path().join("does-not-exist.sock");
        let conn_err = fetch_snapshot(&missing).await.unwrap_err();
        assert!(conn_err.contains("failed to connect to bastiond at"));
    }

    #[tokio::test]
    async fn update_block_distinguishes_proof_required_from_other_errors() {
        use bastion_core::{ValidationError, Weakening};

        let dir = tempfile::tempdir().unwrap();
        let id = Uuid::from_u128(77);
        let settings = BlockSettings::new("Focus");

        // Interactive locks (Password, RandomText) map to UpdateBlockError::ProofRequired.
        let sock = dir.path().join("pw-rejected.sock");
        let srv = spawn_mock_server(&sock, move |_| async move {
            vec![Response::Error {
                error: ApiError::Policy {
                    source: PolicyError::Rejected { weakening: Weakening::Disable, protection: Protection::Password },
                },
            }]
        });
        let err = update_block(&sock, id, settings.clone(), ClientProof::None).await.unwrap_err();
        assert!(matches!(err, UpdateBlockError::ProofRequired(msg) if msg.contains("password-locked")));
        srv.await.unwrap();

        let sock = dir.path().join("rt-invalid-proof.sock");
        let srv = spawn_mock_server(&sock, move |_| async move {
            vec![Response::Error {
                error: ApiError::Policy {
                    source: PolicyError::InvalidProof {
                        weakening: Weakening::ScheduleReduced,
                        protection: Protection::RandomText { length: 16 },
                    },
                },
            }]
        });
        let err = update_block(&sock, id, settings.clone(), ClientProof::None).await.unwrap_err();
        assert!(matches!(err, UpdateBlockError::ProofRequired(msg) if msg.contains("16-character random text")));
        srv.await.unwrap();

        // ScheduleLock, Until, NotFound, Validation, and missing socket map to UpdateBlockError::Other.
        let other_errors = [
            (
                "sched.sock",
                ApiError::Policy {
                    source: PolicyError::Rejected {
                        weakening: Weakening::Disable,
                        protection: Protection::ScheduleLock,
                    },
                },
            ),
            (
                "until.sock",
                ApiError::Policy {
                    source: PolicyError::Rejected {
                        weakening: Weakening::Disable,
                        protection: Protection::Until { end: Timestamp::UNIX_EPOCH },
                    },
                },
            ),
            ("notfound.sock", ApiError::NotFound { id }),
            ("validation.sock", ApiError::Validation { source: ValidationError::EmptyName }),
        ];

        for (sock_name, api_error) in other_errors {
            let sock = dir.path().join(sock_name);
            let expected_msg = api_error.to_string();
            let srv = spawn_mock_server(&sock, move |_| async move { vec![Response::Error { error: api_error }] });
            let err = update_block(&sock, id, settings.clone(), ClientProof::None).await.unwrap_err();
            assert_eq!(err, UpdateBlockError::Other(expected_msg));
            srv.await.unwrap();
        }

        let missing = dir.path().join("missing-update.sock");
        let conn_err = update_block(&missing, id, settings, ClientProof::None).await.unwrap_err();
        assert!(matches!(conn_err, UpdateBlockError::Other(msg) if msg.contains("failed to connect to bastiond at")));
    }

    #[tokio::test]
    async fn frozen_operations_round_trip_and_handle_errors() {
        use bastion_core::FrozenError;

        let dir = tempfile::tempdir().unwrap();

        // start_frozen round-trip
        let sock = dir.path().join("start-frozen.sock");
        let allowed = vec!["firefox".parse().unwrap()];
        let expected_status = FrozenStatus {
            active: true,
            mode: Some(FrozenMode::Allowlist),
            started_at: Some(Timestamp::from_second(100).unwrap()),
            end: Some(Timestamp::from_second(1900).unwrap()),
            remaining_secs: 1800,
            allowed_apps: allowed.clone(),
        };
        let resp_status = expected_status.clone();
        let expected_allowed = allowed.clone();
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(
                req,
                Request::StartFrozen {
                    mode: FrozenMode::Allowlist,
                    duration_secs: Some(1800),
                    until: None,
                    allowed_apps: expected_allowed,
                }
            );
            vec![Response::Frozen(resp_status)]
        });
        assert_eq!(start_frozen(&sock, FrozenMode::Allowlist, 1800, allowed).await.unwrap(), expected_status);
        srv.await.unwrap();

        // cancel_frozen round-trip (success when expired/inactive)
        let sock = dir.path().join("cancel-frozen.sock");
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(req, Request::CancelFrozen);
            vec![Response::Frozen(FrozenStatus::default())]
        });
        assert_eq!(cancel_frozen(&sock).await.unwrap(), FrozenStatus::default());
        srv.await.unwrap();

        // cancel_frozen error propagation when still active
        let sock = dir.path().join("cancel-frozen-err.sock");
        let srv = spawn_mock_server(&sock, move |_| async move {
            vec![Response::Error {
                error: ApiError::Frozen { source: FrozenError::ActiveUntil { end: Timestamp::UNIX_EPOCH } },
            }]
        });
        let err = cancel_frozen(&sock).await.unwrap_err();
        assert!(err.contains("frozen session is active until"));
        srv.await.unwrap();
    }

    #[tokio::test]
    #[expect(clippy::too_many_lines, reason = "comprehensive IPC round-trip test for stats and usage reporting")]
    async fn stats_allowances_breaks_and_usage_reporting_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let block_id = Uuid::from_u128(55);

        let report = DailyReport {
            date: "2026-12-18".to_owned(),
            total_site_secs: 120,
            total_app_secs: 300,
            sites: vec![UsageEntry { kind: UsageKind::Site, target: "reddit.com".to_owned(), total_secs: 120 }],
            apps: vec![UsageEntry { kind: UsageKind::App, target: "steam".to_owned(), total_secs: 300 }],
        };
        let allowance = AllowanceStatus {
            block_id,
            block_name: "Social".to_owned(),
            date: "2026-12-18".to_owned(),
            daily_limit_secs: 1800,
            used_secs: 600,
            remaining_secs: 1200,
            exhausted: false,
            count_background: false,
            refill_period: bastion_core::RefillPeriod::Daily,
        };
        let brk = BreakStatus {
            block_id,
            block_name: "Pomodoro".to_owned(),
            work_secs: 1500,
            break_secs: 300,
            phase: BreakPhase::Break,
            remaining_secs: 180,
            anchor: Timestamp::UNIX_EPOCH,
        };

        // get_daily_report
        let sock = dir.path().join("daily-report.sock");
        let expected_report = report.clone();
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(req, Request::GetDailyReport { date: Some("2026-12-18".to_owned()) });
            vec![Response::DailyReport(expected_report)]
        });
        assert_eq!(get_daily_report(&sock, Some("2026-12-18".to_owned())).await.unwrap(), report);
        srv.await.unwrap();

        // get_usage_range
        let sock = dir.path().join("usage-range.sock");
        let expected_reports = vec![report.clone()];
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(
                req,
                Request::GetUsageRange { start_date: "2026-12-17".to_owned(), end_date: "2026-12-18".to_owned() }
            );
            vec![Response::UsageRange { reports: expected_reports }]
        });
        assert_eq!(
            get_usage_range(&sock, "2026-12-17".to_owned(), "2026-12-18".to_owned()).await.unwrap(),
            vec![report.clone()]
        );
        srv.await.unwrap();

        // get_allowances
        let sock = dir.path().join("allowances.sock");
        let expected_allowances = vec![allowance.clone()];
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(req, Request::GetAllowances);
            vec![Response::Allowances { allowances: expected_allowances }]
        });
        assert_eq!(get_allowances(&sock).await.unwrap(), vec![allowance.clone()]);
        srv.await.unwrap();

        // get_breaks
        let sock = dir.path().join("breaks.sock");
        let expected_breaks = vec![brk.clone()];
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(req, Request::GetBreaks);
            vec![Response::Breaks { breaks: expected_breaks }]
        });
        assert_eq!(get_breaks(&sock).await.unwrap(), vec![brk.clone()]);
        srv.await.unwrap();

        // skip_break
        let sock = dir.path().join("skip-break.sock");
        let skipped = BreakStatus { phase: BreakPhase::Work, remaining_secs: 1500, ..brk.clone() };
        let expected_skipped = skipped.clone();
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(req, Request::SkipBreak { id: block_id });
            vec![Response::BreakStatus(expected_skipped)]
        });
        assert_eq!(skip_break(&sock, block_id).await.unwrap(), skipped);
        srv.await.unwrap();

        // report_usage
        let sock = dir.path().join("report-usage.sock");
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(
                req,
                Request::ReportUsage {
                    kind: UsageKind::App,
                    target: "firefox".to_owned(),
                    url: None,
                    duration_secs: 5,
                    background: false,
                }
            );
            vec![Response::UsageRecorded {
                recorded_secs: 5,
                triggered_blocks: vec![block_id],
                allowance_remaining_secs: None,
            }]
        });
        assert_eq!(report_usage(&sock, UsageKind::App, "firefox".to_owned(), 5).await.unwrap(), (5, vec![block_id]));
        srv.await.unwrap();

        // fetch_stats
        let sock = dir.path().join("fetch-stats.sock");
        let expected_r = report.clone();
        let expected_a = vec![allowance.clone()];
        let expected_b = vec![brk.clone()];
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(req, Request::GetDailyReport { date: None });
            vec![
                Response::DailyReport(expected_r),
                Response::Allowances { allowances: expected_a },
                Response::Breaks { breaks: expected_b },
            ]
        });
        let stats = fetch_stats(&sock, None).await.unwrap();
        assert_eq!(stats, StatsSnapshot { report, allowances: vec![allowance], breaks: vec![brk] });
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn report_window_usage_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let block_id = Uuid::from_u128(55);
        let sock = dir.path().join("report-window-usage.sock");
        let sample_win = ActiveWindow {
            app_id: "com.valvesoftware.Steam".to_owned(),
            process_name: Some("steamwebhelper".to_owned()),
            exe_path: Some("/app/bin/steam".into()),
            title: Some("Steam".to_owned()),
        };
        let expected_win = sample_win.clone();
        let srv = spawn_mock_server(&sock, move |req| async move {
            assert_eq!(req, Request::ReportWindowUsage { window: expected_win, duration_secs: 5 });
            vec![Response::UsageRecorded {
                recorded_secs: 5,
                triggered_blocks: vec![block_id],
                allowance_remaining_secs: None,
            }]
        });
        assert_eq!(report_window_usage(&sock, sample_win, 5).await.unwrap(), (5, vec![block_id]));
        srv.await.unwrap();
    }
}
