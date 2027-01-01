//! `bastionctl`: command-line client for `bastiond`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr as _;

use anyhow::{Context as _, Result, bail};
use bastion_core::schedule::parse_slots;
use bastion_core::{
    AllowanceStatus, AppRule, BlockSettings, BreakConfig, BreakStatus, DailyAllowance, DailyReport, DuplicateStrategy,
    ExportSource, FrozenMode, ImportActionKind, ImportMode, ImportPreview, Mode, RefillPeriod, Schedule, UsageKind,
    WebRule,
};
use bastion_ipc::{
    AppAllowanceTrackingMode, AppEnforcerKind, AppEnforcerStatus, BlockInfo, BrowserEnforcerStatus,
    BrowserExtensionPrompt, BrowserHeartbeatInfo, Client, ClientProof, ClockGuardStatus, DaemonStatus, FrozenStatus,
    LockInfo, LockSpec, Request, Response, SessionLockerKind, SessionLockerStatus, TamperGuardStatus, WebEnforcerKind,
    WebEnforcerStatus, WindowTrackerStatus,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use jiff::Timestamp;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(name = "bastionctl", version, about = "Command-line client for bastiond")]
struct Cli {
    /// Path to the bastiond IPC socket.
    #[arg(long, env = "BASTIOND_SOCKET", global = true)]
    socket: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show daemon status and summary counts.
    Status,
    /// Manage blocks.
    Block {
        #[command(subcommand)]
        action: BlockAction,
    },
    /// Lock or unlock a block.
    Lock {
        #[command(subcommand)]
        action: LockAction,
    },
    /// Check whether a domain is currently blocked.
    Check { domain: String },
    /// Check whether a URL is currently blocked.
    CheckUrl { url: String },
    /// Check whether an application is currently blocked.
    CheckApp {
        /// Optional process name or executable path (starting with `/`).
        target: Option<String>,
        /// Executable path to match against path, name, and `AppImage` rules.
        #[arg(long)]
        exe: Option<String>,
        /// Process name (`comm`) to match against process-name rules.
        #[arg(long)]
        name: Option<String>,
        /// Executable SHA-256 hex digest.
        #[arg(long)]
        sha256: Option<String>,
        /// Flatpak application ID (e.g. com.valvesoftware.Steam).
        #[arg(long)]
        flatpak: Option<String>,
        /// Snap package name.
        #[arg(long)]
        snap: Option<String>,
        /// `AppImage` path or filename.
        #[arg(long)]
        appimage: Option<String>,
        /// Freedesktop `.desktop` ID (e.g. steam.desktop).
        #[arg(long)]
        desktop: Option<String>,
    },
    /// Manage Lockdown mode (temporary lockdown, logout, or app allowlist).
    Freeze {
        #[command(subcommand)]
        action: FreezeAction,
    },
    /// Query usage statistics or record usage.
    Stats(StatsArgs),
    /// Inspect daily time allowances.
    Allowance(AllowanceArgs),
    /// Inspect and control periodic work/break cycles.
    Breaks(BreaksArgs),
    /// Export blocks as a portable, versioned JSON file (strips password hashes and boot IDs).
    Export {
        /// Destination file path (omit or pass `-` to write to stdout).
        #[arg(value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Import blocks from a versioned JSON export file with lock-protection checks.
    Import {
        /// Source JSON file path (or `-` to read from stdin).
        #[arg(value_name = "FILE")]
        input: PathBuf,
        /// How to combine imported blocks with existing blocks.
        #[arg(long, value_enum, default_value_t = ImportModeArg::Merge)]
        mode: ImportModeArg,
        /// How to handle imported blocks matching an existing block by ID or unique name.
        #[arg(long, value_enum, default_value_t = DuplicateStrategyArg::Skip)]
        on_duplicate: DuplicateStrategyArg,
        /// Preview planned changes and lock checks without modifying any blocks.
        #[arg(long)]
        dry_run: bool,
    },
    /// Manage opt-in encrypted local-network (LAN) sync with Bastion Android or another desktop.
    Sync {
        #[command(subcommand)]
        action: SyncAction,
    },
}

#[derive(Debug, Subcommand)]
enum SyncAction {
    /// Show LAN sync status, device info, and paired peers.
    Status,
    /// Enable the opt-in encrypted LAN sync listener.
    Enable {
        /// Local bind address (host:port), for example `127.0.0.1:45821` or `0.0.0.0:45821`.
        #[arg(long)]
        listen: Option<String>,
        /// Human-readable device name shown during pairing.
        #[arg(long)]
        name: Option<String>,
    },
    /// Disable the opt-in LAN sync listener.
    Disable,
    /// Generate a short-lived pairing URI (for QR code or manual copy-paste).
    PairCode {
        /// LAN host:port advertised inside the pairing URI.
        #[arg(long)]
        endpoint: Option<String>,
        /// Offer lifetime in seconds (30..=3600).
        #[arg(long)]
        ttl_secs: Option<i64>,
    },
    /// Pair with a peer using a pairing URI/JSON and run an initial encrypted sync.
    Pair {
        /// Pairing URI (`bastion-sync://v1?...`) or pairing JSON from the peer.
        uri: String,
        /// Manual `host:port` override if the advertised address is unreachable.
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Run an encrypted LAN sync with a paired peer.
    Now {
        /// Peer device UUID (defaults to the first paired peer).
        #[arg(long)]
        peer: Option<Uuid>,
        /// Manual `host:port` fallback endpoint.
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Remove a paired peer and revoke its shared pairing key.
    Remove {
        /// Peer device UUID to revoke.
        peer_id: Uuid,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ImportModeArg {
    Merge,
    Replace,
}

impl From<ImportModeArg> for ImportMode {
    fn from(arg: ImportModeArg) -> Self {
        match arg {
            ImportModeArg::Merge => Self::Merge,
            ImportModeArg::Replace => Self::Replace,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DuplicateStrategyArg {
    Skip,
    Update,
    Rename,
}

impl From<DuplicateStrategyArg> for DuplicateStrategy {
    fn from(arg: DuplicateStrategyArg) -> Self {
        match arg {
            DuplicateStrategyArg::Skip => Self::Skip,
            DuplicateStrategyArg::Update => Self::Update,
            DuplicateStrategyArg::Rename => Self::Rename,
        }
    }
}

#[derive(Debug, Args)]
struct StatsArgs {
    #[command(subcommand)]
    action: StatsAction,
}

#[derive(Debug, Subcommand)]
enum StatsAction {
    /// Show usage report for today or a specific date.
    Today {
        /// Local date in YYYY-MM-DD format (defaults to today).
        #[arg(long, value_name = "YYYY-MM-DD")]
        date: Option<String>,
    },
    /// Show daily usage summaries over an inclusive date range.
    Range {
        /// Start date in YYYY-MM-DD format.
        #[arg(long, value_name = "YYYY-MM-DD")]
        from: String,
        /// End date in YYYY-MM-DD format.
        #[arg(long, value_name = "YYYY-MM-DD")]
        to: String,
    },
    /// Record a foreground usage sample manually.
    Record {
        /// Usage category (`site` or `app`).
        #[arg(long, value_name = "site|app")]
        kind: String,
        /// Site domain/URL or application identifier.
        #[arg(long, value_name = "TARGET")]
        target: String,
        /// Duration to record (e.g. 30s, 5m, 300).
        #[arg(long, value_name = "DUR")]
        duration: String,
    },
}

#[derive(Debug, Args)]
struct AllowanceArgs {
    #[command(subcommand)]
    action: AllowanceAction,
}

#[derive(Debug, Clone, Copy, Subcommand)]
enum AllowanceAction {
    /// List today's allowance status for all blocks with allowances.
    List,
}

#[derive(Debug, Args)]
struct BreaksArgs {
    #[command(subcommand)]
    action: BreaksAction,
}

#[derive(Debug, Subcommand)]
enum BreaksAction {
    /// List active work/break cycles across blocks.
    List,
    /// End the current break immediately and reset back to the work phase.
    Skip {
        /// Block ID or name.
        target: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FrozenModeArg {
    Lock,
    Logout,
    Allowlist,
}

impl From<FrozenModeArg> for FrozenMode {
    fn from(arg: FrozenModeArg) -> Self {
        match arg {
            FrozenModeArg::Lock => Self::Lock,
            FrozenModeArg::Logout => Self::Logout,
            FrozenModeArg::Allowlist => Self::Allowlist,
        }
    }
}

#[derive(Debug, Subcommand)]
enum FreezeAction {
    /// Show current Lockdown session status.
    Status,
    /// Start or extend a non-cancellable Lockdown session.
    Start {
        /// Enforcement mode (`lock`, `logout`, or `allowlist`).
        #[arg(long, value_enum)]
        mode: FrozenModeArg,
        /// Session duration (e.g. 30m, 2h, 1h30m, 3600).
        #[arg(long, conflicts_with = "until")]
        duration: Option<String>,
        /// End timestamp as RFC 3339 UTC (e.g. 2027-01-01T00:00:00Z).
        #[arg(long, conflicts_with = "duration")]
        until: Option<String>,
        /// Allowed application rule (repeatable, only valid in `allowlist` mode).
        #[arg(long = "allow-app")]
        allow_apps: Vec<String>,
    },
    /// Clear an expired Lockdown session record (fails while active).
    Cancel,
    /// Query whether PAM login is allowed for a user right now.
    CheckLogin {
        /// Target username.
        username: String,
        /// Optional numeric UID.
        #[arg(long)]
        uid: Option<u32>,
        /// Optional PAM service name (e.g. login, sshd, gdm).
        #[arg(long)]
        service: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Blocklist,
    Allowlist,
}

impl From<ModeArg> for Mode {
    fn from(arg: ModeArg) -> Self {
        match arg {
            ModeArg::Blocklist => Self::Blocklist,
            ModeArg::Allowlist => Self::Allowlist,
        }
    }
}

#[derive(Debug, Args, Default)]
struct ProofArgs {
    /// Password proof for password-locked blocks.
    #[arg(long)]
    password: Option<String>,

    /// Challenge id returned by `bastionctl lock challenge`.
    #[arg(long, requires = "random_text")]
    challenge_id: Option<Uuid>,

    /// Random text typed back to satisfy a random-text lock.
    #[arg(long, requires = "challenge_id")]
    random_text: Option<String>,
}

impl ProofArgs {
    fn into_proof(self) -> Result<ClientProof> {
        match (self.password, self.challenge_id, self.random_text) {
            (Some(_), Some(_), _) => bail!("supply either --password or --random-text, not both"),
            (Some(password), None, None) => Ok(ClientProof::Password { password }),
            (None, Some(challenge_id), Some(typed)) => Ok(ClientProof::RandomText { challenge_id, typed }),
            (None, None, None) => Ok(ClientProof::None),
            _ => unreachable!("clap enforces challenge_id/random_text pairing"),
        }
    }
}

#[derive(Debug, Subcommand)]
enum BlockAction {
    /// List all blocks.
    List,
    /// Show details of a block by id or name.
    Show { target: String },
    /// Create a new block.
    Add {
        /// Human-readable block name.
        name: String,
        /// Website matching mode.
        #[arg(long, value_enum, default_value_t = ModeArg::Blocklist)]
        mode: ModeArg,
        /// Website rule (repeatable, e.g. reddit.com, *.x.com, youtube.com/shorts, keyword:casino).
        #[arg(long = "web")]
        web_rules: Vec<String>,
        /// Application rule (repeatable, e.g. steam, /usr/bin/steam, sha256:..., flatpak:..., snap:..., appimage:..., desktop:...).
        #[arg(long = "app")]
        app_rules: Vec<String>,
        /// Weekly schedule slot (repeatable, e.g. "mon-fri 09:00-17:00").
        #[arg(long = "schedule")]
        schedule: Vec<String>,
        /// Prevent weakening edits while any schedule slot is active.
        #[arg(long)]
        schedule_lock: bool,
        /// Create the block in disabled state.
        #[arg(long)]
        disabled: bool,
        /// Optional time allowance before enforcement engages (e.g. 30m, 1h, 2d).
        #[arg(long, value_name = "DUR")]
        allowance: Option<String>,
        /// Allowance refill period: `daily`, `weekly`, `rolling:<DUR>`, or `session` (requires `--allowance`).
        #[arg(long, value_name = "PERIOD")]
        allowance_period: Option<String>,
        /// Count background/unfocused tabs and apps toward the allowance (requires `--allowance`).
        #[arg(long)]
        count_background: bool,
        /// Work interval duration for periodic breaks (requires `--break-duration`).
        #[arg(long, value_name = "DUR")]
        break_work: Option<String>,
        /// Break interval duration for periodic breaks (requires `--break-work`).
        #[arg(long, value_name = "DUR")]
        break_duration: Option<String>,
    },
    /// Delete a block.
    Rm {
        target: String,
        #[command(flatten)]
        proof: ProofArgs,
    },
    /// Enable a block.
    Enable { target: String },
    /// Disable a block.
    Disable {
        target: String,
        #[command(flatten)]
        proof: ProofArgs,
    },
}

#[derive(Debug, Subcommand)]
enum LockAction {
    /// Lock a block for a duration (e.g. 30m, 2h, 1h30m, 3600).
    Timer { target: String, duration: String },
    /// Lock a block until an RFC 3339 UTC timestamp (e.g. 2027-01-01T00:00:00Z).
    Until { target: String, timestamp: String },
    /// Lock a block with a random-text typing challenge of the given length.
    RandomText { target: String, length: u16 },
    /// Lock a block until the machine restarts.
    Restart { target: String },
    /// Lock a block with a password.
    Password { target: String, password: String },
    /// Request a random-text challenge for unlocking a random-text-locked block.
    Challenge { target: String },
    /// Remove a block's lock (requires proof if engaged).
    Unlock {
        target: String,
        #[command(flatten)]
        proof: ProofArgs,
    },
}

#[cfg(target_os = "macos")]
const SYSTEM_SOCKET_PATH: &str = "/var/run/bastiond/bastiond.sock";
#[cfg(all(unix, not(target_os = "macos")))]
const SYSTEM_SOCKET_PATH: &str = "/run/bastiond/bastiond.sock";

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

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    match run(cli).await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            if json {
                let obj = serde_json::json!({ "kind": "client_error", "message": err.to_string() });
                println!("{}", serde_json::to_string_pretty(&obj).unwrap_or_else(|_| obj.to_string()));
            } else {
                eprintln!("error: {err:#}");
            }
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<bool> {
    let socket = cli.socket.unwrap_or_else(default_socket_path);
    let mut client = Client::connect(&socket)
        .await
        .with_context(|| format!("failed to connect to bastiond at `{}`", socket.display()))?;

    let response = match cli.command {
        Command::Status => client.call(&Request::Status).await?,
        Command::Block { action } => dispatch_block(&mut client, action).await?,
        Command::Lock { action } => dispatch_lock(&mut client, action).await?,
        Command::Check { domain } => client.call(&Request::CheckDomain { host: domain }).await?,
        Command::CheckUrl { url } => client.call(&Request::CheckUrl { url }).await?,
        Command::CheckApp { target, exe, name, sha256, flatpak, snap, appimage, desktop } => {
            let req = build_check_app_request(target, exe, name, sha256, flatpak, snap, appimage, desktop)?;
            client.call(&req).await?
        }
        Command::Freeze { action } => dispatch_freeze(&mut client, action).await?,
        Command::Stats(args) => dispatch_stats(&mut client, args.action).await?,
        Command::Allowance(args) => dispatch_allowance(&mut client, args.action).await?,
        Command::Breaks(args) => dispatch_breaks(&mut client, args.action).await?,
        Command::Export { output } => {
            let response = client.call(&Request::ExportBlocks { source: Some(ExportSource::Desktop) }).await?;
            return handle_export_response(response, output.as_deref(), cli.json);
        }
        Command::Import { input, mode, on_duplicate, dry_run } => {
            let raw = read_import_input(&input)?;
            let req = if dry_run {
                Request::PreviewImportBlocks { json: raw, mode: mode.into(), duplicate_strategy: on_duplicate.into() }
            } else {
                Request::ImportBlocks { json: raw, mode: mode.into(), duplicate_strategy: on_duplicate.into() }
            };
            client.call(&req).await?
        }
        Command::Sync { action } => {
            let req = match action {
                SyncAction::Status => Request::GetSyncStatus,
                SyncAction::Enable { listen, name } => {
                    Request::ConfigureSync { enabled: true, listen_addr: listen, device_name: name }
                }
                SyncAction::Disable => Request::ConfigureSync { enabled: false, listen_addr: None, device_name: None },
                SyncAction::PairCode { endpoint, ttl_secs } => Request::CreateSyncPairing { endpoint, ttl_secs },
                SyncAction::Pair { uri, endpoint } => {
                    Request::PairSyncPeer { pairing_uri: uri, endpoint_override: endpoint }
                }
                SyncAction::Now { peer, endpoint } => Request::SyncWithPeer { peer_id: peer, endpoint },
                SyncAction::Remove { peer_id } => Request::RemoveSyncPeer { peer_id },
            };
            client.call(&req).await?
        }
    };

    print_response(&response, cli.json);
    Ok(!matches!(response, Response::Error { .. }))
}

#[expect(clippy::too_many_arguments, reason = "maps CLI check-app target and flags into Request::CheckApp")]
fn build_check_app_request(
    target: Option<String>,
    mut exe: Option<String>,
    mut name: Option<String>,
    sha256: Option<String>,
    flatpak_id: Option<String>,
    snap_name: Option<String>,
    appimage: Option<String>,
    desktop_id: Option<String>,
) -> Result<Request> {
    if let Some(target) = target {
        if target.starts_with('/') {
            if exe.is_some() {
                bail!("cannot specify both a path target `{target}` and `--exe`");
            }
            exe = Some(target);
        } else {
            if name.is_some() {
                bail!("cannot specify both a name target `{target}` and `--name`");
            }
            name = Some(target);
        }
    }

    if [&exe, &name, &sha256, &flatpak_id, &snap_name, &appimage, &desktop_id]
        .into_iter()
        .all(|v| v.as_deref().is_none_or(|s| s.trim().is_empty()))
    {
        bail!(
            "at least one application identifier must be provided (pass a target or one of --exe, --name, --sha256, --flatpak, --snap, --appimage, --desktop)"
        );
    }

    Ok(Request::CheckApp { exe, name, sha256, flatpak_id, snap_name, appimage, desktop_id })
}

async fn dispatch_freeze(client: &mut Client, action: FreezeAction) -> Result<Response> {
    let req = build_freeze_request(action)?;
    Ok(client.call(&req).await?)
}

fn build_freeze_request(action: FreezeAction) -> Result<Request> {
    match action {
        FreezeAction::Status => Ok(Request::GetFrozen),
        FreezeAction::Start { mode, duration, until, allow_apps } => {
            let (duration_secs, until_ts) = match (duration, until) {
                (Some(d), None) => (Some(parse_duration_secs(&d)?), None),
                (None, Some(ts)) => {
                    let parsed: Timestamp = ts.parse().with_context(|| format!("invalid RFC 3339 timestamp `{ts}`"))?;
                    (None, Some(parsed))
                }
                (None, None) => bail!("supply either `--duration` or `--until`"),
                (Some(_), Some(_)) => bail!("supply either `--duration` or `--until`, not both"),
            };
            let allowed_apps: Vec<AppRule> = allow_apps
                .iter()
                .map(|r| r.parse().with_context(|| format!("invalid app rule `{r}`")))
                .collect::<Result<_>>()?;
            Ok(Request::StartFrozen { mode: mode.into(), duration_secs, until: until_ts, allowed_apps })
        }
        FreezeAction::Cancel => Ok(Request::CancelFrozen),
        FreezeAction::CheckLogin { username, uid, service } => Ok(Request::CheckLogin { username, uid, service }),
    }
}

async fn dispatch_stats(client: &mut Client, action: StatsAction) -> Result<Response> {
    let req = build_stats_request(action)?;
    Ok(client.call(&req).await?)
}

fn build_stats_request(action: StatsAction) -> Result<Request> {
    match action {
        StatsAction::Today { date } => Ok(Request::GetDailyReport { date }),
        StatsAction::Range { from, to } => Ok(Request::GetUsageRange { start_date: from, end_date: to }),
        StatsAction::Record { kind, target, duration } => {
            let kind = UsageKind::from_str(&kind)?;
            let duration_secs = parse_duration_u32(&duration)?;
            Ok(Request::ReportUsage { kind, target, url: None, duration_secs, background: false })
        }
    }
}

async fn dispatch_allowance(client: &mut Client, action: AllowanceAction) -> Result<Response> {
    let req = build_allowance_request(action);
    Ok(client.call(&req).await?)
}

fn build_allowance_request(action: AllowanceAction) -> Request {
    match action {
        AllowanceAction::List => Request::GetAllowances,
    }
}

async fn dispatch_breaks(client: &mut Client, action: BreaksAction) -> Result<Response> {
    match action {
        BreaksAction::List => Ok(client.call(&Request::GetBreaks).await?),
        BreaksAction::Skip { target } => {
            let block = resolve_block(client, &target).await?;
            Ok(client.call(&Request::SkipBreak { id: block.id }).await?)
        }
    }
}

async fn dispatch_block(client: &mut Client, action: BlockAction) -> Result<Response> {
    match action {
        BlockAction::List => Ok(client.call(&Request::ListBlocks).await?),
        BlockAction::Show { target } => {
            let block = resolve_block(client, &target).await?;
            Ok(Response::Block(block))
        }
        BlockAction::Add {
            name,
            mode,
            web_rules,
            app_rules,
            schedule,
            schedule_lock,
            disabled,
            allowance,
            allowance_period,
            count_background,
            break_work,
            break_duration,
        } => {
            let settings = build_block_add_settings(
                name,
                mode,
                &web_rules,
                &app_rules,
                &schedule,
                schedule_lock,
                disabled,
                allowance.as_deref(),
                allowance_period.as_deref(),
                count_background,
                break_work.as_deref(),
                break_duration.as_deref(),
            )?;
            Ok(client.call(&Request::CreateBlock { settings, lock: None }).await?)
        }
        BlockAction::Rm { target, proof } => {
            let block = resolve_block(client, &target).await?;
            Ok(client.call(&Request::DeleteBlock { id: block.id, proof: proof.into_proof()? }).await?)
        }
        BlockAction::Enable { target } => {
            let mut block = resolve_block(client, &target).await?;
            block.settings.enabled = true;
            Ok(client
                .call(&Request::UpdateBlock {
                    id: block.id,
                    settings: block.settings,
                    lock: None,
                    proof: ClientProof::None,
                })
                .await?)
        }
        BlockAction::Disable { target, proof } => {
            let mut block = resolve_block(client, &target).await?;
            block.settings.enabled = false;
            Ok(client
                .call(&Request::UpdateBlock {
                    id: block.id,
                    settings: block.settings,
                    lock: None,
                    proof: proof.into_proof()?,
                })
                .await?)
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "maps CLI block add flags into BlockSettings")]
fn build_block_add_settings(
    name: String,
    mode: ModeArg,
    web_rules: &[String],
    app_rules: &[String],
    schedule: &[String],
    schedule_lock: bool,
    disabled: bool,
    allowance: Option<&str>,
    allowance_period: Option<&str>,
    count_background: bool,
    break_work: Option<&str>,
    break_duration: Option<&str>,
) -> Result<BlockSettings> {
    let web_rules: Vec<WebRule> = web_rules
        .iter()
        .map(|r| r.parse().with_context(|| format!("invalid web rule `{r}`")))
        .collect::<Result<_>>()?;
    let app_rules: Vec<AppRule> = app_rules
        .iter()
        .map(|r| r.parse().with_context(|| format!("invalid app rule `{r}`")))
        .collect::<Result<_>>()?;
    let schedule = if schedule.is_empty() {
        Schedule::Always
    } else {
        let mut slots = Vec::new();
        for spec in schedule {
            slots.extend(parse_slots(spec).with_context(|| format!("invalid schedule `{spec}`"))?);
        }
        Schedule::Weekly(slots)
    };
    if count_background && allowance.is_none() {
        bail!("--count-background requires --allowance");
    }
    if allowance_period.is_some() && allowance.is_none() {
        bail!("--allowance-period requires --allowance");
    }
    let allowance = match allowance {
        Some(dur) => {
            let refill_period = match allowance_period {
                Some(period) => parse_refill_period(period)?,
                None => RefillPeriod::Daily,
            };
            let cfg = DailyAllowance { daily_limit_secs: parse_duration_u32(dur)?, count_background, refill_period };
            cfg.validate()
                .with_context(|| format!("invalid allowance for period `{}`", format_refill_period(refill_period)))?;
            Some(cfg)
        }
        None => None,
    };
    let breaks = match (break_work, break_duration) {
        (Some(work), Some(brk)) => {
            Some(BreakConfig { work_secs: parse_duration_u32(work)?, break_secs: parse_duration_u32(brk)? })
        }
        (Some(_), None) | (None, Some(_)) => {
            bail!("both `--break-work` and `--break-duration` are required together")
        }
        (None, None) => None,
    };
    Ok(BlockSettings {
        name,
        mode: mode.into(),
        web_rules,
        app_rules,
        enabled: !disabled,
        schedule,
        schedule_lock,
        allowance,
        breaks,
    })
}

async fn dispatch_lock(client: &mut Client, action: LockAction) -> Result<Response> {
    match action {
        LockAction::Timer { target, duration } => {
            let block = resolve_block(client, &target).await?;
            let duration_secs = parse_duration_secs(&duration)?;
            Ok(client
                .call(&Request::SetLock {
                    id: block.id,
                    lock: LockSpec::Timer { duration_secs },
                    proof: ClientProof::None,
                })
                .await?)
        }
        LockAction::Until { target, timestamp } => {
            let block = resolve_block(client, &target).await?;
            let end: Timestamp =
                timestamp.parse().with_context(|| format!("invalid RFC 3339 timestamp `{timestamp}`"))?;
            Ok(client
                .call(&Request::SetLock { id: block.id, lock: LockSpec::Until { end }, proof: ClientProof::None })
                .await?)
        }
        LockAction::RandomText { target, length } => {
            let block = resolve_block(client, &target).await?;
            Ok(client
                .call(&Request::SetLock {
                    id: block.id,
                    lock: LockSpec::RandomText { length },
                    proof: ClientProof::None,
                })
                .await?)
        }
        LockAction::Restart { target } => {
            let block = resolve_block(client, &target).await?;
            Ok(client
                .call(&Request::SetLock { id: block.id, lock: LockSpec::Restart, proof: ClientProof::None })
                .await?)
        }
        LockAction::Password { target, password } => {
            let block = resolve_block(client, &target).await?;
            Ok(client
                .call(&Request::SetLock {
                    id: block.id,
                    lock: LockSpec::Password { password },
                    proof: ClientProof::None,
                })
                .await?)
        }
        LockAction::Challenge { target } => {
            let block = resolve_block(client, &target).await?;
            Ok(client.call(&Request::RequestRandomTextChallenge { id: block.id }).await?)
        }
        LockAction::Unlock { target, proof } => {
            let block = resolve_block(client, &target).await?;
            Ok(client.call(&Request::Unlock { id: block.id, proof: proof.into_proof()? }).await?)
        }
    }
}

async fn resolve_block(client: &mut Client, target: &str) -> Result<BlockInfo> {
    if let Ok(id) = target.parse::<Uuid>() {
        return match client.call(&Request::GetBlock { id }).await? {
            Response::Block(info) => Ok(info),
            Response::Error { error } => bail!("{error}"),
            other => bail!("unexpected daemon response: {other:?}"),
        };
    }
    let blocks = match client.call(&Request::ListBlocks).await? {
        Response::Blocks { blocks } => blocks,
        Response::Error { error } => bail!("{error}"),
        other => bail!("unexpected daemon response: {other:?}"),
    };
    let mut matches: Vec<BlockInfo> = blocks.into_iter().filter(|b| b.settings.name == target).collect();
    match matches.len() {
        0 => bail!("no block named `{target}`"),
        1 => Ok(matches.pop().expect("len is 1")),
        _ => {
            let ids: Vec<String> = matches.iter().map(|b| b.id.to_string()).collect();
            bail!("multiple blocks named `{target}`; specify an id: {}", ids.join(", "));
        }
    }
}

fn parse_duration_secs(input: &str) -> Result<i64> {
    let s = input.trim();
    if s.is_empty() {
        bail!("duration must not be empty");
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
        let value: i64 = num.parse().with_context(|| format!("invalid duration `{input}`"))?;
        num.clear();
        let mult: i64 = match ch {
            's' | 'S' => 1,
            'm' | 'M' => 60,
            'h' | 'H' => 3600,
            'd' | 'D' => 86_400,
            _ => bail!("unknown duration unit `{ch}` in `{input}` (use s, m, h, d)"),
        };
        total =
            total.checked_add(value.checked_mul(mult).context("duration overflow")?).context("duration overflow")?;
    }
    if !num.is_empty() {
        bail!("trailing number without unit in duration `{input}`");
    }
    Ok(total)
}

fn parse_duration_u32(input: &str) -> Result<u32> {
    let secs = parse_duration_secs(input)?;
    u32::try_from(secs).with_context(|| format!("duration `{input}` ({secs}s) is out of range"))
}

fn parse_refill_period(input: &str) -> Result<RefillPeriod> {
    let trimmed = input.trim();
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "daily" => Ok(RefillPeriod::Daily),
        "weekly" => Ok(RefillPeriod::Weekly),
        "session" | "per-block-session" | "per_block_session" => Ok(RefillPeriod::PerBlockSession),
        _ => {
            if let Some(dur) = lower.strip_prefix("rolling:") {
                let window_secs = parse_duration_u32(dur)
                    .with_context(|| format!("invalid rolling window duration `{dur}` in `{input}`"))?;
                let period = RefillPeriod::RollingWindow { window_secs };
                period.validate().with_context(|| format!("invalid rolling window `{input}`"))?;
                Ok(period)
            } else {
                bail!("invalid allowance period `{input}` (expected daily, weekly, rolling:<DUR>, or session)")
            }
        }
    }
}

fn format_window_compact(secs: u32) -> String {
    if secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

fn format_refill_period(period: RefillPeriod) -> String {
    match period {
        RefillPeriod::Daily => "daily".to_owned(),
        RefillPeriod::Weekly => "weekly".to_owned(),
        RefillPeriod::RollingWindow { window_secs } => format!("rolling {}", format_window_compact(window_secs)),
        RefillPeriod::PerBlockSession => "per-session".to_owned(),
    }
}

fn print_response(response: &Response, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(response).expect("response is serialisable"));
        return;
    }
    match response {
        Response::Status(status) => print_status(status),
        Response::Blocks { blocks } => print_block_list(blocks),
        Response::Block(block) => print_block_detail(block),
        Response::Deleted { id } => println!("Deleted block {id}"),
        Response::RandomTextChallenge { challenge_id, block_id, text } => {
            println!("Challenge for block {block_id}:");
            println!("  id:   {challenge_id}");
            println!("  text: {text}");
        }
        Response::DomainCheck { host, blocked, matched_blocks } => {
            if *blocked {
                println!("{host}: blocked");
                if !matched_blocks.is_empty() {
                    let ids: Vec<String> = matched_blocks.iter().map(ToString::to_string).collect();
                    println!("  matched blocks: {}", ids.join(", "));
                }
            } else {
                println!("{host}: allowed");
            }
        }
        Response::UrlCheck { blocked, matched_blocks, matched_block_names, .. }
        | Response::AppCheck { blocked, matched_blocks, matched_block_names } => {
            println!("{}", format_block_check(*blocked, matched_blocks, matched_block_names));
        }
        Response::HeartbeatAck { server_time, active_web_blocks, next_heartbeat_secs, .. } => {
            println!(
                "heartbeat ack at {server_time} (active_web_blocks={active_web_blocks}, next={next_heartbeat_secs}s)"
            );
        }
        Response::Frozen(frozen) => println!("{}", format_frozen_status(frozen)),
        Response::LoginCheck { allowed, reason, frozen_until } => {
            println!("{}", format_login_check(*allowed, reason.as_deref(), *frozen_until));
        }
        Response::UsageRecorded { recorded_secs, triggered_blocks, .. } => {
            println!("{}", format_usage_recorded(*recorded_secs, triggered_blocks));
        }
        Response::DailyReport(report) => println!("{}", format_daily_report(report)),
        Response::UsageRange { reports } => println!("{}", format_usage_range(reports)),
        Response::Allowances { allowances } => println!("{}", format_allowances(allowances)),
        Response::Breaks { breaks } => println!("{}", format_breaks(breaks)),
        Response::BreakStatus(status) => println!("{}", format_break_status(status)),
        Response::ExportedBlocks { envelope } => {
            println!("{}", serde_json::to_string_pretty(envelope).expect("envelope is serialisable"));
        }
        Response::ImportPreview(preview) => println!("{}", format_import_preview(preview, true)),
        Response::ImportApplied { preview } => println!("{}", format_import_preview(preview, false)),
        Response::SyncStatus(status) => println!("{}", format_sync_status(status)),
        Response::SyncPairing { offer_uri, expires_at, device_name, endpoints } => {
            println!("Pairing offer for {device_name}");
            if !endpoints.is_empty() {
                println!("Addresses: {}", endpoints.join(", "));
            }
            if let Some(exp) = expires_at {
                println!("Expires at (unix): {exp}");
            }
            println!("{offer_uri}");
        }
        Response::SyncCompleted(result) => println!("{}", format_sync_completed(result)),
        Response::Error { error } => eprintln!("error: {error}"),
    }
}

fn format_sync_status(status: &bastion_ipc::SyncStatus) -> String {
    let mut lines = vec![
        format!("LAN sync: {}", if status.enabled { "enabled" } else { "disabled" }),
        format!("Listening: {} ({})", if status.listening { "yes" } else { "no" }, status.listen_addr),
        format!("Device: {} ({})", status.device_name, status.device_id),
        format!("Local revision: {}", status.local_revision),
    ];
    if let Some(err) = &status.last_sync_error {
        lines.push(format!("Last error: {err}"));
    }
    if let Some(uri) = &status.active_pairing_uri {
        lines.push(format!("Active pairing URI: {uri}"));
    }
    if status.peers.is_empty() {
        lines.push("Paired peers: none".to_owned());
    } else {
        lines.push(format!("Paired peers ({}):", status.peers.len()));
        for peer in &status.peers {
            let sas = if peer.last_sas.is_empty() { "-" } else { &peer.last_sas };
            lines.push(format!(
                "  - {} ({}) endpoint={} sas={} remote_rev={} local_rev_sent={}",
                peer.peer_name,
                peer.peer_id,
                peer.endpoint,
                sas,
                peer.last_known_remote_revision,
                peer.last_local_revision_sent
            ));
        }
    }
    lines.join("\n")
}

fn format_sync_completed(result: &bastion_ipc::SyncRunResult) -> String {
    let mut lines = vec![format!(
        "Synced with {} ({}) via {} · SAS {}",
        result.peer_name, result.peer_id, result.endpoint, result.sas
    )];
    lines.push(format!(
        "Changes: {} created, {} updated, {} unchanged, {} lock(s) preserved",
        result.created_count, result.updated_count, result.unchanged_count, result.preserved_lock_count
    ));
    lines.push(format!("Revisions: local={} remote={}", result.local_revision, result.remote_revision));
    for warning in &result.warnings {
        lines.push(format!("Warning: {warning}"));
    }
    lines.join("\n")
}

fn handle_export_response(response: Response, output: Option<&std::path::Path>, json: bool) -> Result<bool> {
    match response {
        Response::ExportedBlocks { envelope } => {
            let text = serde_json::to_string_pretty(&envelope).context("failed to serialize export envelope")?;
            match output {
                Some(path) if path != std::path::Path::new("-") => {
                    std::fs::write(path, format!("{text}\n"))
                        .with_context(|| format!("failed to write export file `{}`", path.display()))?;
                    if json {
                        let summary = serde_json::json!({
                            "kind": "exported",
                            "path": path.display().to_string(),
                            "block_count": envelope.blocks.len(),
                            "version": envelope.version,
                        });
                        println!("{}", serde_json::to_string_pretty(&summary)?);
                    } else {
                        println!(
                            "Exported {} block(s) (format v{}) to {}",
                            envelope.blocks.len(),
                            envelope.version,
                            path.display()
                        );
                    }
                }
                _ => println!("{text}"),
            }
            Ok(true)
        }
        other => {
            print_response(&other, json);
            Ok(false)
        }
    }
}

fn read_import_input(path: &std::path::Path) -> Result<String> {
    if path == std::path::Path::new("-") {
        use std::io::Read as _;
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf).context("failed to read import JSON from stdin")?;
        Ok(buf)
    } else {
        std::fs::read_to_string(path).with_context(|| format!("failed to read import file `{}`", path.display()))
    }
}

fn format_import_preview(preview: &ImportPreview, dry_run: bool) -> String {
    let verb = if dry_run { "Import preview" } else { "Import applied" };
    let mode = match preview.mode {
        ImportMode::Merge => "merge",
        ImportMode::Replace => "replace",
    };
    let dup = match preview.duplicate_strategy {
        DuplicateStrategy::Skip => "skip",
        DuplicateStrategy::Update => "update",
        DuplicateStrategy::Rename => "rename",
    };
    let mut lines = vec![
        format!("{verb} (mode={mode}, on_duplicate={dup}, file_blocks={}):", preview.total_in_file),
        format!(
            "  create={}, update={}, rename={}, skip={}, delete={}, rejected={}",
            preview.create_count,
            preview.update_count,
            preview.rename_count,
            preview.skip_count,
            preview.delete_count,
            preview.rejected_count
        ),
    ];
    for item in &preview.items {
        let action = match item.action {
            ImportActionKind::Create => "create",
            ImportActionKind::Update => "update",
            ImportActionKind::Rename => "rename",
            ImportActionKind::Skip => "skip",
            ImportActionKind::Delete => "delete",
            ImportActionKind::Reject => "REJECT",
        };
        let label = match &item.target_name {
            Some(target) if target != &item.name => format!("{} -> {target}", item.name),
            _ => item.name.clone(),
        };
        let mut line = format!(
            "  [{action}] {label} ({} web, {} app, {})",
            item.web_rule_count, item.app_rule_count, item.lock_label
        );
        if let Some(reason) = &item.reason {
            line.push_str(" — ");
            line.push_str(reason);
        }
        lines.push(line);
        if let Some(warning) = &item.warning {
            lines.push(format!("    warning: {warning}"));
        }
    }
    if !preview.can_apply {
        lines.push("Result: blocked by lock protection; no changes were made.".to_owned());
    }
    lines.join("\n")
}

fn print_status(status: &DaemonStatus) {
    println!("{}", format_status(status));
}

fn format_status(status: &DaemonStatus) -> String {
    let mut lines = vec![
        format!("bastiond v{} (protocol v{})", status.daemon_version, status.protocol_version),
        format!("boot id: {}", status.boot_id),
        format!("now:     {}", status.now),
        format!(
            "blocks:  {} total, {} active, {} locked",
            status.block_count, status.active_block_count, status.locked_block_count
        ),
        format!("web:     {}", format_web_enforcer(&status.web_enforcer)),
        format!("browser: {}", format_browser_enforcer(&status.browser_enforcer)),
    ];
    for hb in &status.browser_enforcer.active_heartbeats {
        lines.push(format!("  heartbeat: {}", format_browser_heartbeat(hb)));
    }
    for prompt in &status.browser_enforcer.extension_prompts {
        lines.push(format!("  prompt:    {}", format_extension_prompt(prompt)));
    }
    lines.push(format!("app:     {}", format_app_enforcer(&status.app_enforcer)));
    lines.push(format!("clock:   {}", format_clock_guard(&status.clock_guard)));
    lines.push(format!("tamper:  {}", format_tamper_guard(&status.tamper_guard)));
    lines.push(format!("frozen:  {}", format_frozen_summary(&status.frozen)));
    lines.push(format!("session: {}", format_session_locker(&status.session_locker)));
    lines.push(format!("window:  {}", format_window_tracker(&status.window_tracker)));
    let tracking = match status.app_allowance_tracking_mode {
        AppAllowanceTrackingMode::ForegroundOnly => "tracking: foreground-only",
        AppAllowanceTrackingMode::ProcFallback => {
            "tracking: /proc fallback (active window tracking unavailable; all running matching apps count toward allowances)"
        }
    };
    lines.push(tracking.to_owned());
    lines.push(format!(
        "limits:  {} active allowances, {} active breaks",
        status.active_allowance_count, status.active_break_count
    ));
    lines.join("\n")
}

fn format_window_tracker(tracker: &WindowTrackerStatus) -> String {
    let state = if tracker.active { "active" } else { "inactive" };
    let mut parts = vec![format!("{} ({state})", tracker.kind)];
    if let Some(detail) = &tracker.detail {
        parts.push(detail.clone());
    }
    parts.join(", ")
}

fn format_frozen_summary(frozen: &FrozenStatus) -> String {
    if !frozen.active {
        return "inactive".to_owned();
    }
    let mode = frozen.mode.map_or_else(|| "unknown".to_owned(), |m| m.to_string());
    let mut parts = vec![format!("active (mode={mode})"), format!("remaining={}s", frozen.remaining_secs)];
    if let Some(end) = frozen.end {
        parts.push(format!("until={end}"));
    }
    if !frozen.allowed_apps.is_empty() {
        parts.push(format!("allowed_apps={}", frozen.allowed_apps.len()));
    }
    parts.join(", ")
}

fn format_session_locker(locker: &SessionLockerStatus) -> String {
    let kind = match locker.kind {
        SessionLockerKind::None => "none",
        SessionLockerKind::Logind => "logind",
        SessionLockerKind::MacosSession => "macos_session",
        SessionLockerKind::WindowsSession => "windows_session",
    };
    let state = if locker.active { "active" } else { "inactive" };
    let mut parts = vec![format!("{kind} ({state})")];
    if let Some(mode) = locker.mode {
        parts.push(format!("mode={mode}"));
    }
    parts.push(format!("relocks={}", locker.relock_count));
    parts.push(format!("terminated={}", locker.terminated_session_count));
    if let Some(detail) = &locker.detail {
        parts.push(detail.clone());
    }
    parts.join(", ")
}

fn format_frozen_status(frozen: &FrozenStatus) -> String {
    if !frozen.active {
        return "frozen: inactive".to_owned();
    }
    let mode = frozen.mode.map_or_else(|| "unknown".to_owned(), |m| m.to_string());
    let mut lines = vec!["frozen:       active".to_owned(), format!("mode:         {mode}")];
    if let Some(started_at) = frozen.started_at {
        lines.push(format!("started_at:   {started_at}"));
    }
    if let Some(end) = frozen.end {
        lines.push(format!("end:          {end}"));
    }
    lines.push(format!("remaining:    {}s", frozen.remaining_secs));
    if frozen.mode == Some(FrozenMode::Allowlist) || !frozen.allowed_apps.is_empty() {
        let apps = if frozen.allowed_apps.is_empty() {
            "(none)".to_owned()
        } else {
            frozen.allowed_apps.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
        };
        lines.push(format!("allowed_apps: {apps}"));
    }
    lines.join("\n")
}

fn format_login_check(allowed: bool, reason: Option<&str>, frozen_until: Option<Timestamp>) -> String {
    let base = if allowed { "login: allowed" } else { "login: denied" };
    let mut details = Vec::new();
    if let Some(reason) = reason {
        details.push(format!("reason={reason}"));
    }
    if let Some(until) = frozen_until {
        details.push(format!("frozen_until={until}"));
    }
    if details.is_empty() { base.to_owned() } else { format!("{base} ({})", details.join(", ")) }
}

fn format_block_check(blocked: bool, matched_blocks: &[Uuid], matched_block_names: &[String]) -> String {
    if !blocked {
        return "ALLOWED".to_owned();
    }
    if !matched_block_names.is_empty() {
        return format!("BLOCKED ({})", matched_block_names.join(", "));
    }
    if !matched_blocks.is_empty() {
        let ids: Vec<String> = matched_blocks.iter().map(ToString::to_string).collect();
        return format!("BLOCKED ({})", ids.join(", "));
    }
    "BLOCKED".to_owned()
}

fn format_app_enforcer(app: &AppEnforcerStatus) -> String {
    let kind = match app.kind {
        AppEnforcerKind::None => "none",
        AppEnforcerKind::Fanotify => "fanotify",
        AppEnforcerKind::ProcConnector => "proc_connector",
        AppEnforcerKind::MacosProcessMonitor => "macos_process_monitor",
        AppEnforcerKind::WindowsProcessMonitor => "windows_process_monitor",
    };
    let state = if app.active { "active" } else { "inactive" };
    let mut parts = vec![format!("{kind} ({state})")];
    if app.blocked_exec_count > 0 {
        parts.push(format!("blocked_execs={}", app.blocked_exec_count));
    }
    if let Some(detail) = &app.detail {
        parts.push(detail.clone());
    }
    parts.join(", ")
}

fn format_clock_guard(clock: &ClockGuardStatus) -> String {
    let state = if clock.active { "active" } else { "inactive" };
    let mut parts = vec![state.to_owned()];
    if clock.tamper_detected {
        parts.push("TAMPER DETECTED".to_owned());
    }
    if clock.clock_jump_count > 0 {
        parts.push(format!("jumps={}", clock.clock_jump_count));
    }
    if clock.clock_skew_secs != 0 {
        parts.push(format!("skew={}s", clock.clock_skew_secs));
    }
    if let Some(detail) = &clock.detail {
        parts.push(detail.clone());
    }
    parts.join(", ")
}

fn format_tamper_guard(tamper: &TamperGuardStatus) -> String {
    let state = if tamper.active { "active" } else { "inactive" };
    let mut parts = vec![
        state.to_owned(),
        format!("watched={}", tamper.watched_paths),
        format!("immutable={}", tamper.immutable_paths),
        format!("repairs={}", tamper.repair_count),
    ];
    if let Some(detail) = &tamper.detail {
        parts.push(detail.clone());
    }
    parts.join(", ")
}

fn format_browser_enforcer(browser: &BrowserEnforcerStatus) -> String {
    let policy_state = if browser.policy_active { "active" } else { "inactive" };
    let hb_state = if browser.heartbeat_enforcement_active { "active" } else { "inactive" };
    let mut parts = vec![format!("policy={policy_state}"), format!("heartbeat={hb_state}")];
    if !browser.managed_browsers.is_empty() {
        let browsers: Vec<String> = browser.managed_browsers.iter().map(ToString::to_string).collect();
        parts.push(format!("managed=[{}]", browsers.join(", ")));
    }
    if let Some(detail) = &browser.detail {
        parts.push(detail.clone());
    }
    parts.join(", ")
}

fn format_browser_heartbeat(hb: &BrowserHeartbeatInfo) -> String {
    let health = if hb.healthy { "healthy" } else { "stale" };
    match &hb.profile_id {
        Some(profile) => {
            format!("{} v{} [profile {}] (age {}s, {health})", hb.browser, hb.extension_version, profile, hb.age_secs)
        }
        None => format!("{} v{} (age {}s, {health})", hb.browser, hb.extension_version, hb.age_secs),
    }
}

fn format_extension_prompt(prompt: &BrowserExtensionPrompt) -> String {
    let mut parts = vec![
        format!("{} extension {}", prompt.browser, prompt.state),
        format!("remaining={}s", prompt.grace_remaining_secs),
        format!("total={}s", prompt.grace_total_secs),
    ];
    if prompt.locked_block_active {
        parts.push("locked".to_owned());
    }
    if !prompt.profiles.is_empty() {
        parts.push(format!("profiles=[{}]", prompt.profiles.join(", ")));
    }
    if let Some(age) = prompt.heartbeat_age_secs {
        parts.push(format!("heartbeat_age={age}s"));
    }
    parts.join(", ")
}

fn format_web_enforcer(web: &WebEnforcerStatus) -> String {
    let kind = match web.kind {
        WebEnforcerKind::None => "none",
        WebEnforcerKind::DnsNftables => "dns_nftables",
        WebEnforcerKind::DnsPf => "dns_pf",
        WebEnforcerKind::DnsWfp => "dns_wfp",
        WebEnforcerKind::HostsFallback => "hosts_fallback",
    };
    let state = if web.active { "active" } else { "inactive" };
    let mut parts = vec![format!("{kind} ({state})")];
    if let Some(addr) = &web.dns_listen_addr {
        parts.push(format!("dns={addr}"));
    }
    if let Some(detail) = &web.detail {
        parts.push(detail.clone());
    }
    parts.join(", ")
}

fn print_block_list(blocks: &[BlockInfo]) {
    println!("{}", format_block_list(blocks));
}

fn format_block_list(blocks: &[BlockInfo]) -> String {
    if blocks.is_empty() {
        return "No blocks configured.".to_owned();
    }
    let lines: Vec<String> = blocks
        .iter()
        .map(|b| {
            let state = if b.active {
                "active"
            } else if b.settings.enabled {
                "scheduled"
            } else {
                "disabled"
            };
            let lock = format_lock(&b.lock, b.locked);
            let mut parts = vec![format!("{}  {:<20}  {:<9}  lock: {}", b.id, b.settings.name, state, lock)];
            if let Some(allowance) = &b.allowance_status {
                parts.push(format!("allowance: {}", format_allowance_summary(allowance)));
            }
            if let Some(brk) = &b.break_status {
                parts.push(format!("break: {}", format_break_summary(brk)));
            }
            parts.join("  ")
        })
        .collect();
    lines.join("\n")
}

fn print_block_detail(b: &BlockInfo) {
    println!("{}", format_block(b));
}

fn format_block(b: &BlockInfo) -> String {
    let mut lines = vec![
        format!("id:            {}", b.id),
        format!("name:          {}", b.settings.name),
        format!("enabled:       {}", b.settings.enabled),
        format!("active:        {}", b.active),
        format!("mode:          {:?}", b.settings.mode),
        format!("schedule:      {}", b.settings.schedule),
        format!("schedule_lock: {}", b.settings.schedule_lock),
        format!("lock:          {}", format_lock(&b.lock, b.locked)),
    ];
    if let Some(allowance) = &b.allowance_status {
        lines.push(format!("allowance:     {}", format_allowance_summary(allowance)));
    } else if let Some(cfg) = &b.settings.allowance {
        let suffix = if cfg.count_background { " [counts background]" } else { "" };
        let period = format_refill_period(cfg.refill_period);
        lines.push(format!("allowance:     {}s ({period}){suffix}", cfg.daily_limit_secs));
    }
    if let Some(brk) = &b.break_status {
        lines.push(format!(
            "breaks:        {} (work={}s, break={}s)",
            format_break_summary(brk),
            brk.work_secs,
            brk.break_secs
        ));
    } else if let Some(cfg) = &b.settings.breaks {
        lines.push(format!("breaks:        work={}s, break={}s", cfg.work_secs, cfg.break_secs));
    }
    if !b.settings.web_rules.is_empty() {
        let rules: Vec<String> = b.settings.web_rules.iter().map(ToString::to_string).collect();
        lines.push(format!("web_rules:     {}", rules.join(", ")));
    }
    if !b.settings.app_rules.is_empty() {
        let rules: Vec<String> = b.settings.app_rules.iter().map(ToString::to_string).collect();
        lines.push(format!("app_rules:     {}", rules.join(", ")));
    }
    lines.join("\n")
}

fn format_allowance_summary(a: &AllowanceStatus) -> String {
    let state = if a.exhausted { "exhausted".to_owned() } else { format!("{}s remaining", a.remaining_secs) };
    let suffix = if a.count_background { " [counts background]" } else { "" };
    let period = format_refill_period(a.refill_period);
    format!("{}s / {}s [{period}] ({state}){suffix}", a.used_secs, a.daily_limit_secs)
}

fn format_break_summary(b: &BreakStatus) -> String {
    format!("{} ({}s remaining)", b.phase, b.remaining_secs)
}

fn format_usage_recorded(recorded_secs: u32, triggered_blocks: &[Uuid]) -> String {
    if triggered_blocks.is_empty() {
        format!("Recorded {recorded_secs}s of usage.")
    } else {
        let ids: Vec<String> = triggered_blocks.iter().map(ToString::to_string).collect();
        format!("Recorded {recorded_secs}s of usage (triggered blocks: {}).", ids.join(", "))
    }
}

fn format_daily_report(report: &DailyReport) -> String {
    let mut lines = vec![
        format!("date:            {}", report.date),
        format!("total_site_secs: {}s", report.total_site_secs),
        format!("total_app_secs:  {}s", report.total_app_secs),
        "top sites:".to_owned(),
    ];
    if report.sites.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for entry in &report.sites {
            lines.push(format!("  {:<30} {}s", entry.target, entry.total_secs));
        }
    }
    lines.push("top apps:".to_owned());
    if report.apps.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for entry in &report.apps {
            lines.push(format!("  {:<30} {}s", entry.target, entry.total_secs));
        }
    }
    lines.join("\n")
}

fn format_usage_range(reports: &[DailyReport]) -> String {
    if reports.is_empty() {
        return "No usage recorded in range.".to_owned();
    }
    let lines: Vec<String> = reports
        .iter()
        .map(|r| {
            let total = r.total_site_secs + r.total_app_secs;
            format!("{}  sites: {}s  apps: {}s  total: {}s", r.date, r.total_site_secs, r.total_app_secs, total)
        })
        .collect();
    lines.join("\n")
}

fn format_allowances(allowances: &[AllowanceStatus]) -> String {
    if allowances.is_empty() {
        return "No allowances configured.".to_owned();
    }
    let lines: Vec<String> = allowances
        .iter()
        .map(|a| format!("{}  {:<20}  {}  {}", a.block_id, a.block_name, a.date, format_allowance_summary(a)))
        .collect();
    lines.join("\n")
}

fn format_breaks(breaks: &[BreakStatus]) -> String {
    if breaks.is_empty() {
        return "No break schedules configured.".to_owned();
    }
    let lines: Vec<String> = breaks.iter().map(format_break_status).collect();
    lines.join("\n")
}

fn format_break_status(b: &BreakStatus) -> String {
    format!(
        "{}  {:<20}  {}  (work={}s, break={}s)",
        b.block_id,
        b.block_name,
        format_break_summary(b),
        b.work_secs,
        b.break_secs
    )
}

fn format_lock(lock: &LockInfo, engaged: bool) -> String {
    let base = match lock {
        LockInfo::None => "none".to_owned(),
        LockInfo::Until { end } => format!("until {end}"),
        LockInfo::RandomText { length } => format!("random_text ({length} chars)"),
        LockInfo::Restart { boot_id } => format!("restart (boot {boot_id})"),
        LockInfo::Password => "password".to_owned(),
    };
    if engaged { format!("{base} [engaged]") } else { base }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration_secs("45").unwrap(), 45);
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("15m").unwrap(), 900);
        assert_eq!(parse_duration_secs("2h").unwrap(), 7200);
        assert_eq!(parse_duration_secs("1h30m").unwrap(), 5400);
        assert_eq!(parse_duration_secs("1d2h5s").unwrap(), 86_400 + 7200 + 5);
        assert!(parse_duration_secs("").is_err());
        assert!(parse_duration_secs("10x").is_err());
        assert!(parse_duration_secs("1h30").is_err());
    }

    #[test]
    fn formats_web_enforcer_status() {
        assert_eq!(format_web_enforcer(&WebEnforcerStatus::default()), "none (inactive)");

        let active = WebEnforcerStatus {
            kind: WebEnforcerKind::DnsNftables,
            active: true,
            dns_listen_addr: Some("127.0.0.1:5353".to_owned()),
            detail: Some("nftables active".to_owned()),
        };
        assert_eq!(format_web_enforcer(&active), "dns_nftables (active), dns=127.0.0.1:5353, nftables active");
    }

    #[test]
    fn formats_block_check_output() {
        assert_eq!(format_block_check(false, &[], &[]), "ALLOWED");
        assert_eq!(
            format_block_check(true, &[Uuid::from_u128(1)], &["Focus".to_owned(), "Social".to_owned()]),
            "BLOCKED (Focus, Social)"
        );
        let id = Uuid::from_u128(7);
        assert_eq!(format_block_check(true, &[id], &[]), format!("BLOCKED ({id})"));
        assert_eq!(format_block_check(true, &[], &[]), "BLOCKED");
    }

    #[test]
    fn formats_app_enforcer_status() {
        assert_eq!(format_app_enforcer(&AppEnforcerStatus::default()), "none (inactive)");

        let fanotify = AppEnforcerStatus {
            kind: AppEnforcerKind::Fanotify,
            active: true,
            blocked_exec_count: 5,
            detail: Some("fanotify FAN_OPEN_EXEC_PERM".to_owned()),
        };
        assert_eq!(format_app_enforcer(&fanotify), "fanotify (active), blocked_execs=5, fanotify FAN_OPEN_EXEC_PERM");

        let proc_cn = AppEnforcerStatus {
            kind: AppEnforcerKind::ProcConnector,
            active: false,
            blocked_exec_count: 0,
            detail: None,
        };
        assert_eq!(format_app_enforcer(&proc_cn), "proc_connector (inactive)");
    }

    #[test]
    fn builds_check_app_request_and_validates_conflicts() {
        let req = build_check_app_request(Some("/usr/bin/steam".to_owned()), None, None, None, None, None, None, None)
            .expect("path target routes to exe");
        assert_eq!(
            req,
            Request::CheckApp {
                exe: Some("/usr/bin/steam".to_owned()),
                name: None,
                sha256: None,
                flatpak_id: None,
                snap_name: None,
                appimage: None,
                desktop_id: None,
            }
        );

        let req = build_check_app_request(Some("steam".to_owned()), None, None, None, None, None, None, None)
            .expect("bare target routes to name");
        assert_eq!(
            req,
            Request::CheckApp {
                exe: None,
                name: Some("steam".to_owned()),
                sha256: None,
                flatpak_id: None,
                snap_name: None,
                appimage: None,
                desktop_id: None,
            }
        );

        assert!(
            build_check_app_request(
                Some("/usr/bin/steam".to_owned()),
                Some("/usr/bin/other".to_owned()),
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            build_check_app_request(
                Some("steam".to_owned()),
                None,
                Some("other".to_owned()),
                None,
                None,
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(build_check_app_request(None, None, None, None, None, None, None, None).is_err());
    }

    #[test]
    fn formats_browser_enforcer_and_heartbeats() {
        use bastion_ipc::BrowserKind;

        assert_eq!(format_browser_enforcer(&BrowserEnforcerStatus::default()), "policy=inactive, heartbeat=inactive");

        let active = BrowserEnforcerStatus {
            policy_active: true,
            heartbeat_enforcement_active: true,
            managed_browsers: vec![BrowserKind::Chrome, BrowserKind::Firefox],
            active_heartbeats: vec![BrowserHeartbeatInfo {
                browser: BrowserKind::Chrome,
                extension_version: "0.1.0".to_owned(),
                profile_id: None,
                age_secs: 3,
                healthy: true,
            }],
            extension_prompts: Vec::new(),
            detail: Some("policies installed".to_owned()),
        };
        assert_eq!(
            format_browser_enforcer(&active),
            "policy=active, heartbeat=active, managed=[chrome, firefox], policies installed"
        );
        assert_eq!(format_browser_heartbeat(&active.active_heartbeats[0]), "chrome v0.1.0 (age 3s, healthy)");
        let stale = BrowserHeartbeatInfo {
            browser: BrowserKind::Firefox,
            extension_version: "0.2.0".to_owned(),
            profile_id: Some("Profile 1".to_owned()),
            age_secs: 20,
            healthy: false,
        };
        assert_eq!(format_browser_heartbeat(&stale), "firefox v0.2.0 [profile Profile 1] (age 20s, stale)");

        let prompt = BrowserExtensionPrompt {
            browser: BrowserKind::Chrome,
            state: bastion_ipc::ExtensionPromptState::Missing,
            ever_connected: false,
            grace_total_secs: 300,
            grace_remaining_secs: 298,
            deadline_at_secs: Some(1_800_000_000),
            locked_block_active: true,
            heartbeat_age_secs: None,
            profiles: Vec::new(),
        };
        assert_eq!(format_extension_prompt(&prompt), "chrome extension missing, remaining=298s, total=300s, locked");
        let disabled = BrowserExtensionPrompt {
            browser: BrowserKind::Firefox,
            state: bastion_ipc::ExtensionPromptState::Disabled,
            ever_connected: true,
            grace_total_secs: 60,
            grace_remaining_secs: 59,
            deadline_at_secs: Some(1_800_000_060),
            locked_block_active: false,
            heartbeat_age_secs: Some(16),
            profiles: vec!["Default".to_owned(), "Profile 1".to_owned()],
        };
        assert_eq!(
            format_extension_prompt(&disabled),
            "firefox extension disabled, remaining=59s, total=60s, profiles=[Default, Profile 1], heartbeat_age=16s"
        );
    }

    #[test]
    fn formats_clock_guard_status() {
        assert_eq!(format_clock_guard(&ClockGuardStatus::default()), "inactive");

        let active_clean = ClockGuardStatus {
            active: true,
            clock_jump_count: 0,
            clock_skew_secs: 0,
            tamper_detected: false,
            detail: None,
        };
        assert_eq!(format_clock_guard(&active_clean), "active");

        let tampered = ClockGuardStatus {
            active: true,
            clock_jump_count: 2,
            clock_skew_secs: -15,
            tamper_detected: true,
            detail: Some("backward jump detected".to_owned()),
        };
        assert_eq!(
            format_clock_guard(&tampered),
            "active, TAMPER DETECTED, jumps=2, skew=-15s, backward jump detected"
        );
    }

    #[test]
    fn formats_tamper_guard_status() {
        assert_eq!(format_tamper_guard(&TamperGuardStatus::default()), "inactive, watched=0, immutable=0, repairs=0");

        let active = TamperGuardStatus {
            active: true,
            watched_paths: 4,
            immutable_paths: 3,
            repair_count: 2,
            detail: Some("inotify + chattr +i".to_owned()),
        };
        assert_eq!(format_tamper_guard(&active), "active, watched=4, immutable=3, repairs=2, inotify + chattr +i");
    }

    #[test]
    fn parses_freeze_subcommands_and_builds_requests() {
        let status_cli = Cli::try_parse_from(["bastionctl", "freeze", "status"]).unwrap();
        let Command::Freeze { action } = status_cli.command else { panic!("expected freeze command") };
        assert_eq!(build_freeze_request(action).unwrap(), Request::GetFrozen);

        let start_dur_cli =
            Cli::try_parse_from(["bastionctl", "freeze", "start", "--mode", "lock", "--duration", "30m"]).unwrap();
        let Command::Freeze { action } = start_dur_cli.command else { panic!("expected freeze command") };
        assert_eq!(
            build_freeze_request(action).unwrap(),
            Request::StartFrozen {
                mode: FrozenMode::Lock,
                duration_secs: Some(1800),
                until: None,
                allowed_apps: vec![],
            }
        );

        let start_until_cli = Cli::try_parse_from([
            "bastionctl",
            "freeze",
            "start",
            "--mode",
            "allowlist",
            "--until",
            "2027-01-01T00:00:00Z",
            "--allow-app",
            "firefox",
            "--allow-app",
            "desktop:org.mozilla.firefox",
        ])
        .unwrap();
        let Command::Freeze { action } = start_until_cli.command else { panic!("expected freeze command") };
        assert_eq!(
            build_freeze_request(action).unwrap(),
            Request::StartFrozen {
                mode: FrozenMode::Allowlist,
                duration_secs: None,
                until: Some("2027-01-01T00:00:00Z".parse().unwrap()),
                allowed_apps: vec!["firefox".parse().unwrap(), "desktop:org.mozilla.firefox".parse().unwrap()],
            }
        );

        // Missing both --duration and --until is rejected cleanly.
        let missing_cli = Cli::try_parse_from(["bastionctl", "freeze", "start", "--mode", "logout"]).unwrap();
        let Command::Freeze { action } = missing_cli.command else { panic!("expected freeze command") };
        let err = build_freeze_request(action).unwrap_err();
        assert!(err.to_string().contains("--duration") && err.to_string().contains("--until"));

        // Supplying both --duration and --until is rejected by clap conflict rules.
        assert!(
            Cli::try_parse_from([
                "bastionctl",
                "freeze",
                "start",
                "--mode",
                "lock",
                "--duration",
                "10m",
                "--until",
                "2027-01-01T00:00:00Z",
            ])
            .is_err()
        );

        let cancel_cli = Cli::try_parse_from(["bastionctl", "freeze", "cancel"]).unwrap();
        let Command::Freeze { action } = cancel_cli.command else { panic!("expected freeze command") };
        assert_eq!(build_freeze_request(action).unwrap(), Request::CancelFrozen);

        let check_login_cli =
            Cli::try_parse_from(["bastionctl", "freeze", "check-login", "alice", "--uid", "1000", "--service", "sshd"])
                .unwrap();
        let Command::Freeze { action } = check_login_cli.command else { panic!("expected freeze command") };
        assert_eq!(
            build_freeze_request(action).unwrap(),
            Request::CheckLogin { username: "alice".to_owned(), uid: Some(1000), service: Some("sshd".to_owned()) }
        );
    }

    #[test]
    fn formats_frozen_session_locker_and_login_check() {
        assert_eq!(format_frozen_summary(&FrozenStatus::default()), "inactive");
        assert_eq!(format_frozen_status(&FrozenStatus::default()), "frozen: inactive");

        let active_frozen = FrozenStatus {
            active: true,
            mode: Some(FrozenMode::Allowlist),
            started_at: Some(Timestamp::from_second(100).unwrap()),
            end: Some(Timestamp::from_second(700).unwrap()),
            remaining_secs: 600,
            allowed_apps: vec!["firefox".parse().unwrap(), "alacritty".parse().unwrap()],
        };
        assert_eq!(
            format_frozen_summary(&active_frozen),
            "active (mode=allowlist), remaining=600s, until=1970-01-01T00:11:40Z, allowed_apps=2"
        );
        let detail = format_frozen_status(&active_frozen);
        assert!(detail.contains("frozen:       active"));
        assert!(detail.contains("mode:         allowlist"));
        assert!(detail.contains("started_at:   1970-01-01T00:01:40Z"));
        assert!(detail.contains("end:          1970-01-01T00:11:40Z"));
        assert!(detail.contains("remaining:    600s"));
        assert!(detail.contains("allowed_apps: firefox, alacritty"));

        assert_eq!(format_session_locker(&SessionLockerStatus::default()), "none (inactive), relocks=0, terminated=0");
        let active_locker = SessionLockerStatus {
            kind: SessionLockerKind::Logind,
            active: true,
            mode: Some(FrozenMode::Logout),
            relock_count: 3,
            terminated_session_count: 1,
            detail: Some("logind dbus active".to_owned()),
        };
        assert_eq!(
            format_session_locker(&active_locker),
            "logind (active), mode=logout, relocks=3, terminated=1, logind dbus active"
        );

        assert_eq!(format_login_check(true, None, None), "login: allowed");
        assert_eq!(
            format_login_check(false, Some("frozen logout active"), Some(Timestamp::from_second(700).unwrap())),
            "login: denied (reason=frozen logout active, frozen_until=1970-01-01T00:11:40Z)"
        );
    }

    fn parse_block_add(args: &[&str]) -> Result<BlockSettings> {
        let cli = Cli::try_parse_from(args).unwrap();
        let Command::Block {
            action:
                BlockAction::Add {
                    name,
                    mode,
                    web_rules,
                    app_rules,
                    schedule,
                    schedule_lock,
                    disabled,
                    allowance,
                    allowance_period,
                    count_background,
                    break_work,
                    break_duration,
                },
        } = cli.command
        else {
            panic!("expected block add");
        };
        build_block_add_settings(
            name,
            mode,
            &web_rules,
            &app_rules,
            &schedule,
            schedule_lock,
            disabled,
            allowance.as_deref(),
            allowance_period.as_deref(),
            count_background,
            break_work.as_deref(),
            break_duration.as_deref(),
        )
    }

    #[test]
    fn parses_block_add_allowance_and_breaks_and_rejects_partial_breaks() {
        let settings = parse_block_add(&[
            "bastionctl",
            "block",
            "add",
            "social",
            "--web",
            "reddit.com",
            "--allowance",
            "30m",
            "--break-work",
            "25m",
            "--break-duration",
            "5m",
        ])
        .unwrap();
        assert_eq!(
            settings.allowance,
            Some(DailyAllowance {
                daily_limit_secs: 1800,
                count_background: false,
                refill_period: RefillPeriod::Daily
            })
        );
        assert_eq!(settings.breaks, Some(BreakConfig { work_secs: 1500, break_secs: 300 }));

        let bg_settings = parse_block_add(&[
            "bastionctl",
            "block",
            "add",
            "social-bg",
            "--web",
            "reddit.com",
            "--allowance",
            "30m",
            "--count-background",
        ])
        .unwrap();
        assert_eq!(
            bg_settings.allowance,
            Some(DailyAllowance { daily_limit_secs: 1800, count_background: true, refill_period: RefillPeriod::Daily })
        );

        let err = parse_block_add(&["bastionctl", "block", "add", "focus", "--count-background"]).unwrap_err();
        assert!(err.to_string().contains("--count-background requires --allowance"));

        let err = parse_block_add(&["bastionctl", "block", "add", "focus", "--break-work", "25m"]).unwrap_err();
        assert!(err.to_string().contains("--break-work") && err.to_string().contains("--break-duration"));

        let err = parse_block_add(&["bastionctl", "block", "add", "focus", "--break-duration", "5m"]).unwrap_err();
        assert!(err.to_string().contains("--break-work") && err.to_string().contains("--break-duration"));
    }

    #[test]
    fn rejects_combined_web_rule_list() {
        let err = parse_block_add(&[
            "bastionctl",
            "block",
            "add",
            "social",
            "--web",
            "youtube.com/shorts, *.x.com, reddit.com",
        ])
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("youtube.com/shorts, *.x.com, reddit.com"), "unexpected error: {msg}");
        assert!(msg.contains("own rule") || msg.contains("separately"), "unexpected error: {msg}");
    }

    #[test]
    fn parses_block_add_allowance_refill_periods_and_rejects_invalid() {
        let err =
            parse_block_add(&["bastionctl", "block", "add", "focus", "--allowance-period", "weekly"]).unwrap_err();
        assert!(err.to_string().contains("--allowance-period requires --allowance"));

        let weekly = parse_block_add(&[
            "bastionctl",
            "block",
            "add",
            "weekly-block",
            "--allowance",
            "2d",
            "--allowance-period",
            "Weekly",
        ])
        .unwrap();
        assert_eq!(
            weekly.allowance,
            Some(DailyAllowance {
                daily_limit_secs: 2 * 86_400,
                count_background: false,
                refill_period: RefillPeriod::Weekly,
            })
        );

        let rolling = parse_block_add(&[
            "bastionctl",
            "block",
            "add",
            "rolling-block",
            "--allowance",
            "30m",
            "--allowance-period",
            "rolling:2h",
        ])
        .unwrap();
        assert_eq!(
            rolling.allowance,
            Some(DailyAllowance {
                daily_limit_secs: 1800,
                count_background: false,
                refill_period: RefillPeriod::RollingWindow { window_secs: 7200 },
            })
        );

        for alias in ["session", "per-block-session", "per_block_session", "SESSION"] {
            let sess = parse_block_add(&[
                "bastionctl",
                "block",
                "add",
                "session-block",
                "--allowance",
                "1h",
                "--allowance-period",
                alias,
            ])
            .unwrap();
            assert_eq!(
                sess.allowance,
                Some(DailyAllowance {
                    daily_limit_secs: 3600,
                    count_background: false,
                    refill_period: RefillPeriod::PerBlockSession,
                })
            );
        }

        for bad in ["monthly", "rolling:0s", "rolling:8d", "rolling:abc"] {
            assert!(
                parse_block_add(&[
                    "bastionctl",
                    "block",
                    "add",
                    "bad-period",
                    "--allowance",
                    "10m",
                    "--allowance-period",
                    bad,
                ])
                .is_err(),
                "expected `{bad}` to fail"
            );
        }
    }

    #[test]
    fn parses_stats_allowance_and_breaks_subcommands() {
        let today_default = Cli::try_parse_from(["bastionctl", "stats", "today"]).unwrap();
        let Command::Stats(args) = today_default.command else { panic!("expected stats") };
        assert_eq!(build_stats_request(args.action).unwrap(), Request::GetDailyReport { date: None });

        let today_date = Cli::try_parse_from(["bastionctl", "stats", "today", "--date", "2026-12-18"]).unwrap();
        let Command::Stats(args) = today_date.command else { panic!("expected stats") };
        assert_eq!(
            build_stats_request(args.action).unwrap(),
            Request::GetDailyReport { date: Some("2026-12-18".to_owned()) }
        );

        let range = Cli::try_parse_from(["bastionctl", "stats", "range", "--from", "2026-12-01", "--to", "2026-12-18"])
            .unwrap();
        let Command::Stats(args) = range.command else { panic!("expected stats") };
        assert_eq!(
            build_stats_request(args.action).unwrap(),
            Request::GetUsageRange { start_date: "2026-12-01".to_owned(), end_date: "2026-12-18".to_owned() }
        );

        let record = Cli::try_parse_from([
            "bastionctl",
            "stats",
            "record",
            "--kind",
            "site",
            "--target",
            "reddit.com",
            "--duration",
            "5m",
        ])
        .unwrap();
        let Command::Stats(args) = record.command else { panic!("expected stats") };
        assert_eq!(
            build_stats_request(args.action).unwrap(),
            Request::ReportUsage {
                kind: UsageKind::Site,
                target: "reddit.com".to_owned(),
                url: None,
                duration_secs: 300,
                background: false,
            }
        );

        let record_app = Cli::try_parse_from([
            "bastionctl",
            "stats",
            "record",
            "--kind",
            "app",
            "--target",
            "steam",
            "--duration",
            "90",
        ])
        .unwrap();
        let Command::Stats(args) = record_app.command else { panic!("expected stats") };
        assert_eq!(
            build_stats_request(args.action).unwrap(),
            Request::ReportUsage {
                kind: UsageKind::App,
                target: "steam".to_owned(),
                url: None,
                duration_secs: 90,
                background: false,
            }
        );

        let bad_kind = Cli::try_parse_from([
            "bastionctl",
            "stats",
            "record",
            "--kind",
            "invalid",
            "--target",
            "steam",
            "--duration",
            "10s",
        ])
        .unwrap();
        let Command::Stats(args) = bad_kind.command else { panic!("expected stats") };
        assert!(build_stats_request(args.action).is_err());

        let allowance = Cli::try_parse_from(["bastionctl", "allowance", "list"]).unwrap();
        let Command::Allowance(args) = allowance.command else { panic!("expected allowance") };
        assert_eq!(build_allowance_request(args.action), Request::GetAllowances);

        let breaks_list = Cli::try_parse_from(["bastionctl", "breaks", "list"]).unwrap();
        let Command::Breaks(args) = breaks_list.command else { panic!("expected breaks") };
        assert!(matches!(args.action, BreaksAction::List));

        let breaks_skip = Cli::try_parse_from(["bastionctl", "breaks", "skip", "pomodoro"]).unwrap();
        let Command::Breaks(args) = breaks_skip.command else { panic!("expected breaks") };
        match args.action {
            BreaksAction::Skip { target } => assert_eq!(target, "pomodoro"),
            BreaksAction::List => panic!("expected breaks skip"),
        }
    }

    #[test]
    fn formats_stats_and_usage_responses() {
        use bastion_core::UsageEntry;

        let id = Uuid::from_u128(42);
        assert_eq!(format_usage_recorded(120, &[]), "Recorded 120s of usage.");
        assert_eq!(format_usage_recorded(60, &[id]), format!("Recorded 60s of usage (triggered blocks: {id})."));

        let report = DailyReport {
            date: "2026-12-18".to_owned(),
            total_site_secs: 900,
            total_app_secs: 600,
            sites: vec![UsageEntry { kind: UsageKind::Site, target: "reddit.com".to_owned(), total_secs: 900 }],
            apps: vec![UsageEntry { kind: UsageKind::App, target: "firefox".to_owned(), total_secs: 600 }],
        };
        let report_out = format_daily_report(&report);
        assert!(report_out.contains("date:            2026-12-18"));
        assert!(report_out.contains("total_site_secs: 900s"));
        assert!(report_out.contains("total_app_secs:  600s"));
        assert!(report_out.contains("reddit.com"));
        assert!(report_out.contains("900s"));
        assert!(report_out.contains("firefox"));
        assert!(report_out.contains("600s"));

        let empty_report = DailyReport {
            date: "2026-12-19".to_owned(),
            total_site_secs: 0,
            total_app_secs: 0,
            sites: vec![],
            apps: vec![],
        };
        assert_eq!(format_usage_range(&[]), "No usage recorded in range.");
        let range_out = format_usage_range(&[report.clone(), empty_report]);
        assert!(range_out.contains("2026-12-18  sites: 900s  apps: 600s  total: 1500s"));
        assert!(range_out.contains("2026-12-19  sites: 0s  apps: 0s  total: 0s"));

        let json_resp = Response::DailyReport(report);
        let serialized = serde_json::to_string_pretty(&json_resp).unwrap();
        assert!(serialized.contains("\"kind\": \"daily_report\""));
    }

    #[test]
    fn formats_allowances_breaks_and_blocks() {
        use bastion_core::BreakPhase;

        let id = Uuid::from_u128(42);
        let allowance_remaining = AllowanceStatus {
            block_id: id,
            block_name: "social".to_owned(),
            date: "2026-12-18".to_owned(),
            daily_limit_secs: 1800,
            used_secs: 600,
            remaining_secs: 1200,
            exhausted: false,
            count_background: false,
            refill_period: RefillPeriod::Daily,
        };
        let allowance_exhausted = AllowanceStatus {
            block_id: Uuid::from_u128(43),
            block_name: "video".to_owned(),
            date: "2026-12-18".to_owned(),
            daily_limit_secs: 600,
            used_secs: 600,
            remaining_secs: 0,
            exhausted: true,
            count_background: true,
            refill_period: RefillPeriod::RollingWindow { window_secs: 7200 },
        };
        assert_eq!(format_allowances(&[]), "No allowances configured.");
        let allowances_out = format_allowances(&[allowance_remaining.clone(), allowance_exhausted.clone()]);
        assert!(allowances_out.contains("social"));
        assert!(allowances_out.contains("600s / 1800s [daily] (1200s remaining)"));
        assert!(!allowances_out.lines().next().unwrap().contains("[counts background]"));
        assert!(allowances_out.contains("video"));
        assert!(allowances_out.contains("600s / 600s [rolling 2h] (exhausted) [counts background]"));

        let brk = BreakStatus {
            block_id: id,
            block_name: "pomodoro".to_owned(),
            work_secs: 1500,
            break_secs: 300,
            phase: BreakPhase::Break,
            remaining_secs: 240,
            anchor: Timestamp::from_second(1_000).unwrap(),
        };
        assert_eq!(format_breaks(&[]), "No break schedules configured.");
        let breaks_out = format_breaks(std::slice::from_ref(&brk));
        assert!(breaks_out.contains("pomodoro"));
        assert!(breaks_out.contains("break (240s remaining)"));
        assert!(breaks_out.contains("work=1500s, break=300s"));
        assert_eq!(format_break_status(&brk), breaks_out);

        let mut settings = BlockSettings::new("social");
        settings.allowance = Some(DailyAllowance {
            daily_limit_secs: 1800,
            count_background: false,
            refill_period: RefillPeriod::Daily,
        });
        settings.breaks = Some(BreakConfig { work_secs: 1500, break_secs: 300 });
        let block_info = BlockInfo {
            id,
            settings,
            lock: LockInfo::None,
            active: true,
            locked: false,
            allowance_status: Some(allowance_remaining),
            break_status: Some(brk),
        };
        let list_out = format_block_list(std::slice::from_ref(&block_info));
        assert!(list_out.contains("allowance: 600s / 1800s [daily] (1200s remaining)"));
        assert!(list_out.contains("break: break (240s remaining)"));
        let detail_out = format_block(&block_info);
        assert!(detail_out.contains("allowance:     600s / 1800s [daily] (1200s remaining)"));
        assert!(detail_out.contains("breaks:        break (240s remaining) (work=1500s, break=300s)"));

        let mut bg_settings = BlockSettings::new("video");
        bg_settings.allowance = Some(DailyAllowance {
            daily_limit_secs: 600,
            count_background: true,
            refill_period: RefillPeriod::RollingWindow { window_secs: 7200 },
        });
        let bg_block = BlockInfo {
            id: Uuid::from_u128(43),
            settings: bg_settings.clone(),
            lock: LockInfo::None,
            active: true,
            locked: false,
            allowance_status: Some(allowance_exhausted),
            break_status: None,
        };
        assert!(format_block(&bg_block).contains("[counts background]"));
        let bg_block_no_status = BlockInfo { allowance_status: None, ..bg_block };
        assert!(format_block(&bg_block_no_status).contains("allowance:     600s (rolling 2h) [counts background]"));
    }

    #[test]
    fn formats_status_tracking_and_limits() {
        use bastion_ipc::WindowTrackerKind;

        let mut status = DaemonStatus {
            daemon_version: "0.1.0".to_owned(),
            protocol_version: 1,
            boot_id: "boot-1".to_owned(),
            now: Timestamp::from_second(1_000).unwrap(),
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
            window_tracker: WindowTrackerStatus {
                kind: WindowTrackerKind::Hyprland,
                active: true,
                detail: Some("hyprctl activewindow".to_owned()),
            },
            app_allowance_tracking_mode: AppAllowanceTrackingMode::ForegroundOnly,
            active_allowance_count: 2,
            active_break_count: 1,
        };
        let status_out = format_status(&status);
        assert!(status_out.contains("window:  hyprland (active), hyprctl activewindow"));
        assert!(status_out.contains("tracking: foreground-only"));
        assert!(status_out.contains("limits:  2 active allowances, 1 active breaks"));

        status.app_allowance_tracking_mode = AppAllowanceTrackingMode::ProcFallback;
        let fallback_out = format_status(&status);
        assert!(fallback_out.contains("tracking: /proc fallback"));
    }

    #[test]
    fn formats_macos_and_windows_enforcer_variants() {
        use bastion_ipc::WindowTrackerKind;

        let pf = WebEnforcerStatus {
            kind: WebEnforcerKind::DnsPf,
            active: true,
            dns_listen_addr: Some("127.0.0.1:53535".to_owned()),
            detail: Some("pf anchor active".to_owned()),
        };
        assert_eq!(format_web_enforcer(&pf), "dns_pf (active), dns=127.0.0.1:53535, pf anchor active");

        let wfp = WebEnforcerStatus {
            kind: WebEnforcerKind::DnsWfp,
            active: true,
            dns_listen_addr: Some("127.0.0.1:53535".to_owned()),
            detail: Some("WFP rules active".to_owned()),
        };
        assert_eq!(format_web_enforcer(&wfp), "dns_wfp (active), dns=127.0.0.1:53535, WFP rules active");

        let mac_app = AppEnforcerStatus {
            kind: AppEnforcerKind::MacosProcessMonitor,
            active: true,
            blocked_exec_count: 2,
            detail: Some("ps monitor".to_owned()),
        };
        assert_eq!(format_app_enforcer(&mac_app), "macos_process_monitor (active), blocked_execs=2, ps monitor");

        let win_app = AppEnforcerStatus {
            kind: AppEnforcerKind::WindowsProcessMonitor,
            active: true,
            blocked_exec_count: 4,
            detail: Some("Win32 monitor".to_owned()),
        };
        assert_eq!(format_app_enforcer(&win_app), "windows_process_monitor (active), blocked_execs=4, Win32 monitor");

        let mac_session = SessionLockerStatus {
            kind: SessionLockerKind::MacosSession,
            active: true,
            mode: Some(FrozenMode::Lock),
            relock_count: 1,
            terminated_session_count: 0,
            detail: Some("CGSession".to_owned()),
        };
        assert_eq!(
            format_session_locker(&mac_session),
            "macos_session (active), mode=lock, relocks=1, terminated=0, CGSession"
        );

        let win_session = SessionLockerStatus {
            kind: SessionLockerKind::WindowsSession,
            active: true,
            mode: Some(FrozenMode::Logout),
            relock_count: 0,
            terminated_session_count: 2,
            detail: Some("logoff".to_owned()),
        };
        assert_eq!(
            format_session_locker(&win_session),
            "windows_session (active), mode=logout, relocks=0, terminated=2, logoff"
        );

        let mac_wt =
            WindowTrackerStatus { kind: WindowTrackerKind::Macos, active: true, detail: Some("osascript".to_owned()) };
        assert_eq!(format_window_tracker(&mac_wt), "macos (active), osascript");

        let win_wt = WindowTrackerStatus {
            kind: WindowTrackerKind::Windows,
            active: true,
            detail: Some("GetForegroundWindow".to_owned()),
        };
        assert_eq!(format_window_tracker(&win_wt), "windows (active), GetForegroundWindow");
    }

    #[test]
    fn parses_export_and_import_cli_commands_and_formats_preview() {
        let export_cli = Cli::try_parse_from(["bastionctl", "export", "out.json"]).unwrap();
        assert!(
            matches!(export_cli.command, Command::Export { output: Some(p) } if p == std::path::Path::new("out.json"))
        );

        let import_cli = Cli::try_parse_from([
            "bastionctl",
            "import",
            "in.json",
            "--mode",
            "replace",
            "--on-duplicate",
            "rename",
            "--dry-run",
        ])
        .unwrap();
        assert!(matches!(
            import_cli.command,
            Command::Import {
                input,
                mode: ImportModeArg::Replace,
                on_duplicate: DuplicateStrategyArg::Rename,
                dry_run: true,
            } if input == std::path::Path::new("in.json")
        ));

        let preview = ImportPreview {
            mode: ImportMode::Replace,
            duplicate_strategy: DuplicateStrategy::Update,
            total_in_file: 1,
            create_count: 0,
            update_count: 0,
            rename_count: 0,
            skip_count: 0,
            delete_count: 0,
            rejected_count: 1,
            can_apply: false,
            warnings: Vec::new(),
            items: vec![bastion_core::ImportItemSummary {
                action: ImportActionKind::Reject,
                block_id: None,
                existing_id: Some(Uuid::from_u128(1)),
                name: "Locked".to_owned(),
                target_name: None,
                web_rule_count: 2,
                app_rule_count: 0,
                lock_label: "Password (secret stripped)".to_owned(),
                reason: Some("deleting the block is not allowed: the block is password-locked".to_owned()),
                warning: None,
            }],
        };
        let rendered = format_import_preview(&preview, true);
        assert!(rendered.contains("Import preview (mode=replace, on_duplicate=update, file_blocks=1):"));
        assert!(rendered.contains("[REJECT] Locked"));
        assert!(rendered.contains("blocked by lock protection"));
    }
}
