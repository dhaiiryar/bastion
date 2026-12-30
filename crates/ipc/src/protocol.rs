//! Versioned IPC protocol types shared between `bastiond` and its clients.

use bastion_core::{
    AllowanceStatus, AppRule, Block, BlockId, BlockSettings, BreakStatus, DailyReport, DuplicateStrategy,
    ExportEnvelope, ExportSource, FrozenError, FrozenMode, ImportMode, ImportPreview, Lock, LockError, PolicyError,
    StatsError, UsageKind, ValidationError,
};
use bastion_platform::{
    ActiveWindow, AppEnforcerStatus, BrowserEnforcerStatus, BrowserKind, ClockGuardStatus, SessionLockerStatus,
    TamperGuardStatus, WebEnforcerStatus, WindowTrackerStatus,
};
use bastion_sync::PairedPeerSummary;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Wire protocol version. Bumped on breaking changes to framing or message schemas.
pub const PROTOCOL_VERSION: u32 = 1;

/// First message sent by a client after connecting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    pub version: u32,
}

/// Server's response to [`ClientHello`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHello {
    pub version: u32,
    pub daemon_version: String,
    pub compatible: bool,
}

/// Lock specification sent by a client.
///
/// Clients never supply raw password hashes or boot ids; the daemon derives those itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LockSpec {
    None,
    /// Lock for a positive number of seconds from the daemon's current clock.
    Timer {
        duration_secs: i64,
    },
    /// Lock until an explicit UTC timestamp.
    Until {
        end: Timestamp,
    },
    /// Lock requiring the user to type back a daemon-generated random text.
    RandomText {
        length: u16,
    },
    /// Lock until the machine boots again (daemon captures current boot id).
    Restart,
    /// Lock with a password (daemon hashes it with Argon2id and a fresh CSPRNG salt).
    Password {
        password: String,
    },
}

/// Redacted view of a block's lock, safe to expose to any local client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LockInfo {
    None,
    Until { end: Timestamp },
    RandomText { length: u16 },
    Restart { boot_id: String },
    Password,
}

impl From<&Lock> for LockInfo {
    fn from(lock: &Lock) -> Self {
        match lock {
            Lock::None => Self::None,
            Lock::Until { end } => Self::Until { end: *end },
            Lock::RandomText { length } => Self::RandomText { length: *length },
            Lock::Restart { boot_id } => Self::Restart { boot_id: boot_id.clone() },
            Lock::Password { .. } => Self::Password,
        }
    }
}

/// Snapshot of a block as returned by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockInfo {
    pub id: BlockId,
    pub settings: BlockSettings,
    pub lock: LockInfo,
    /// Whether the block is enabled and its schedule is active right now.
    pub active: bool,
    /// Whether weakening changes are currently protected by a lock or schedule-lock.
    pub locked: bool,
    #[serde(default)]
    pub allowance_status: Option<AllowanceStatus>,
    #[serde(default)]
    pub break_status: Option<BreakStatus>,
}

impl BlockInfo {
    pub fn from_block(block: &Block, ctx: &bastion_core::Context<'_>) -> Self {
        let active = block.is_active(ctx.local);
        let locked = block.lock.is_engaged(ctx) || (block.settings.schedule_lock && active);
        Self {
            id: block.id,
            settings: block.settings.clone(),
            lock: LockInfo::from(&block.lock),
            active,
            locked,
            allowance_status: None,
            break_status: None,
        }
    }

    /// Attaches runtime allowance and break statuses to this block snapshot.
    #[must_use]
    pub fn with_runtime_status(
        mut self,
        allowance_status: Option<AllowanceStatus>,
        break_status: Option<BreakStatus>,
    ) -> Self {
        self.allowance_status = allowance_status;
        self.break_status = break_status;
        self
    }
}

/// Proof supplied by a client when attempting a weakening change or unlock.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClientProof {
    #[default]
    None,
    RandomText {
        challenge_id: Uuid,
        typed: String,
    },
    Password {
        password: String,
    },
}

/// Runtime status of the daemon's Lockdown session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenStatus {
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<FrozenMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<Timestamp>,
    #[serde(default)]
    pub remaining_secs: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_apps: Vec<AppRule>,
}

/// Tracking mode currently used for desktop application allowances.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppAllowanceTrackingMode {
    #[default]
    ForegroundOnly,
    ProcFallback,
}

/// Summary returned by [`Request::Status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub daemon_version: String,
    pub protocol_version: u32,
    pub boot_id: String,
    pub now: Timestamp,
    pub block_count: usize,
    pub active_block_count: usize,
    pub locked_block_count: usize,
    #[serde(default)]
    pub web_enforcer: WebEnforcerStatus,
    #[serde(default)]
    pub browser_enforcer: BrowserEnforcerStatus,
    #[serde(default)]
    pub app_enforcer: AppEnforcerStatus,
    #[serde(default)]
    pub clock_guard: ClockGuardStatus,
    #[serde(default)]
    pub tamper_guard: TamperGuardStatus,
    #[serde(default)]
    pub frozen: FrozenStatus,
    #[serde(default)]
    pub session_locker: SessionLockerStatus,
    #[serde(default)]
    pub window_tracker: WindowTrackerStatus,
    #[serde(default)]
    pub active_allowance_count: usize,
    #[serde(default)]
    pub active_break_count: usize,
    #[serde(default)]
    pub app_allowance_tracking_mode: AppAllowanceTrackingMode,
}

/// Target website tab reported for background allowance usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebUsageTarget {
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Redacted LAN sync status returned by [`Request::GetSyncStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStatus {
    pub enabled: bool,
    pub listening: bool,
    pub listen_addr: String,
    pub device_id: Uuid,
    pub device_name: String,
    pub local_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_pairing_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_pairing_expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_error: Option<String>,
    #[serde(default)]
    pub peers: Vec<PairedPeerSummary>,
}

/// Summary returned after an encrypted LAN sync exchange completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRunResult {
    pub peer_id: Uuid,
    pub peer_name: String,
    pub endpoint: String,
    pub sas: String,
    pub remote_revision: u64,
    pub local_revision: u64,
    pub created_count: usize,
    pub updated_count: usize,
    pub unchanged_count: usize,
    pub preserved_lock_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Request sent from a client to `bastiond`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Status,
    ListBlocks,
    GetBlock {
        id: BlockId,
    },
    CreateBlock {
        settings: BlockSettings,
        #[serde(default)]
        lock: Option<LockSpec>,
    },
    UpdateBlock {
        id: BlockId,
        settings: BlockSettings,
        #[serde(default)]
        lock: Option<LockSpec>,
        #[serde(default)]
        proof: ClientProof,
    },
    SetLock {
        id: BlockId,
        lock: LockSpec,
        #[serde(default)]
        proof: ClientProof,
    },
    DeleteBlock {
        id: BlockId,
        #[serde(default)]
        proof: ClientProof,
    },
    Unlock {
        id: BlockId,
        #[serde(default)]
        proof: ClientProof,
    },
    RequestRandomTextChallenge {
        id: BlockId,
    },
    CheckDomain {
        host: String,
    },
    CheckUrl {
        url: String,
    },
    BrowserHeartbeat {
        browser: BrowserKind,
        extension_version: String,
        #[serde(default)]
        profile_id: Option<String>,
    },
    CheckApp {
        #[serde(default)]
        exe: Option<String>,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        sha256: Option<String>,
        #[serde(default)]
        flatpak_id: Option<String>,
        #[serde(default)]
        snap_name: Option<String>,
        #[serde(default)]
        appimage: Option<String>,
        #[serde(default)]
        desktop_id: Option<String>,
    },
    StartFrozen {
        mode: FrozenMode,
        #[serde(default)]
        duration_secs: Option<i64>,
        #[serde(default)]
        until: Option<Timestamp>,
        #[serde(default)]
        allowed_apps: Vec<AppRule>,
    },
    GetFrozen,
    CancelFrozen,
    CheckLogin {
        username: String,
        #[serde(default)]
        uid: Option<u32>,
        #[serde(default)]
        service: Option<String>,
    },
    ReportUsage {
        kind: UsageKind,
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        duration_secs: u32,
        #[serde(default)]
        background: bool,
    },
    ReportBackgroundWebUsage {
        targets: Vec<WebUsageTarget>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        foreground_target: Option<WebUsageTarget>,
        duration_secs: u32,
    },
    ReportWindowUsage {
        window: ActiveWindow,
        duration_secs: u32,
    },
    GetDailyReport {
        #[serde(default)]
        date: Option<String>,
    },
    GetUsageRange {
        start_date: String,
        end_date: String,
    },
    GetAllowances,
    GetBreaks,
    SkipBreak {
        id: BlockId,
    },
    ExportBlocks {
        #[serde(default)]
        source: Option<ExportSource>,
    },
    PreviewImportBlocks {
        json: String,
        #[serde(default)]
        mode: ImportMode,
        #[serde(default)]
        duplicate_strategy: DuplicateStrategy,
    },
    ImportBlocks {
        json: String,
        #[serde(default)]
        mode: ImportMode,
        #[serde(default)]
        duplicate_strategy: DuplicateStrategy,
    },
    GetSyncStatus,
    ConfigureSync {
        enabled: bool,
        #[serde(default)]
        listen_addr: Option<String>,
        #[serde(default)]
        device_name: Option<String>,
    },
    CreateSyncPairing {
        #[serde(default)]
        endpoint: Option<String>,
        #[serde(default)]
        ttl_secs: Option<i64>,
    },
    PairSyncPeer {
        pairing_uri: String,
        #[serde(default)]
        endpoint_override: Option<String>,
    },
    SyncWithPeer {
        #[serde(default)]
        peer_id: Option<Uuid>,
        #[serde(default)]
        endpoint: Option<String>,
    },
    RemoveSyncPeer {
        peer_id: Uuid,
    },
}

/// Response sent from `bastiond` to a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[expect(clippy::large_enum_variant, reason = "keep Status(DaemonStatus) unboxed for ergonomics and IPC API stability")]
pub enum Response {
    Status(DaemonStatus),
    Blocks {
        blocks: Vec<BlockInfo>,
    },
    Block(BlockInfo),
    Deleted {
        id: BlockId,
    },
    RandomTextChallenge {
        challenge_id: Uuid,
        block_id: BlockId,
        text: String,
    },
    DomainCheck {
        host: String,
        blocked: bool,
        matched_blocks: Vec<BlockId>,
    },
    UrlCheck {
        url: String,
        blocked: bool,
        matched_blocks: Vec<BlockId>,
        matched_block_names: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowance_remaining_secs: Option<u32>,
    },
    HeartbeatAck {
        server_time: Timestamp,
        active_web_blocks: bool,
        next_heartbeat_secs: u64,
        #[serde(default)]
        background_allowance_tracking: bool,
    },
    AppCheck {
        blocked: bool,
        matched_blocks: Vec<BlockId>,
        matched_block_names: Vec<String>,
    },
    Frozen(FrozenStatus),
    LoginCheck {
        allowed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frozen_until: Option<Timestamp>,
    },
    UsageRecorded {
        recorded_secs: u32,
        triggered_blocks: Vec<BlockId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowance_remaining_secs: Option<u32>,
    },
    DailyReport(DailyReport),
    UsageRange {
        reports: Vec<DailyReport>,
    },
    Allowances {
        allowances: Vec<AllowanceStatus>,
    },
    Breaks {
        breaks: Vec<BreakStatus>,
    },
    BreakStatus(BreakStatus),
    ExportedBlocks {
        envelope: ExportEnvelope,
    },
    ImportPreview(ImportPreview),
    ImportApplied {
        preview: ImportPreview,
    },
    SyncStatus(SyncStatus),
    SyncPairing {
        offer_uri: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<i64>,
        device_name: String,
        endpoints: Vec<String>,
    },
    SyncCompleted(SyncRunResult),
    Error {
        error: ApiError,
    },
}

/// Structured error returned by the daemon over IPC.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApiError {
    #[error("block `{id}` not found")]
    NotFound { id: BlockId },
    #[error("invalid request: {message}")]
    InvalidInput { message: String },
    #[error("validation error: {source}")]
    Validation {
        #[from]
        source: ValidationError,
    },
    #[error("lock error: {source}")]
    Lock {
        #[from]
        source: LockError,
    },
    #[error("{source}")]
    Policy {
        #[from]
        source: PolicyError,
    },
    #[error("frozen error: {source}")]
    Frozen {
        #[from]
        source: FrozenError,
    },
    #[error("stats error: {source}")]
    Stats {
        #[from]
        source: StatsError,
    },
    #[error("random-text challenge not found or already used")]
    ChallengeNotFound,
    #[error("unsupported protocol version {client} (daemon supports {server})")]
    UnsupportedVersion { client: u32, server: u32 },
    #[error("internal daemon error: {message}")]
    Internal { message: String },
}
