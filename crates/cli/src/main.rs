//! `bastionctl`: command-line client for `bastiond`.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context as _, Result, bail};
use bastion_core::schedule::parse_slots;
use bastion_core::{AppRule, BlockSettings, FrozenMode, Mode, Schedule, WebRule};
use bastion_ipc::{
    AppEnforcerKind, AppEnforcerStatus, BlockInfo, BrowserEnforcerStatus, BrowserHeartbeatInfo, Client, ClientProof,
    ClockGuardStatus, DaemonStatus, FrozenStatus, LockInfo, LockSpec, Request, Response, SessionLockerKind,
    SessionLockerStatus, TamperGuardStatus, WebEnforcerKind, WebEnforcerStatus,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use jiff::Timestamp;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(name = "bastionctl", version, about = "Command-line client for bastiond")]
struct Cli {
    /// Path to the bastiond Unix socket.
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
    /// Manage Frozen Turkey mode (temporary lockdown, logout, or app allowlist).
    Freeze {
        #[command(subcommand)]
        action: FreezeAction,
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
    /// Show current Frozen Turkey session status.
    Status,
    /// Start or extend a non-cancellable Frozen Turkey session.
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
    /// Clear an expired Frozen Turkey session record (fails while active).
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

const SYSTEM_SOCKET_PATH: &str = "/run/bastiond/bastiond.sock";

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

async fn dispatch_block(client: &mut Client, action: BlockAction) -> Result<Response> {
    match action {
        BlockAction::List => Ok(client.call(&Request::ListBlocks).await?),
        BlockAction::Show { target } => {
            let block = resolve_block(client, &target).await?;
            Ok(Response::Block(block))
        }
        BlockAction::Add { name, mode, web_rules, app_rules, schedule, schedule_lock, disabled } => {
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
                for spec in &schedule {
                    slots.extend(parse_slots(spec).with_context(|| format!("invalid schedule `{spec}`"))?);
                }
                Schedule::Weekly(slots)
            };
            let settings = BlockSettings {
                name,
                mode: mode.into(),
                web_rules,
                app_rules,
                enabled: !disabled,
                schedule,
                schedule_lock,
            };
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
        Response::HeartbeatAck { server_time, active_web_blocks, next_heartbeat_secs } => {
            println!(
                "heartbeat ack at {server_time} (active_web_blocks={active_web_blocks}, next={next_heartbeat_secs}s)"
            );
        }
        Response::Frozen(frozen) => println!("{}", format_frozen_status(frozen)),
        Response::LoginCheck { allowed, reason, frozen_until } => {
            println!("{}", format_login_check(*allowed, reason.as_deref(), *frozen_until));
        }
        Response::Error { error } => eprintln!("error: {error}"),
    }
}

fn print_status(status: &DaemonStatus) {
    println!("bastiond v{} (protocol v{})", status.daemon_version, status.protocol_version);
    println!("boot id: {}", status.boot_id);
    println!("now:     {}", status.now);
    println!(
        "blocks:  {} total, {} active, {} locked",
        status.block_count, status.active_block_count, status.locked_block_count
    );
    println!("web:     {}", format_web_enforcer(&status.web_enforcer));
    println!("browser: {}", format_browser_enforcer(&status.browser_enforcer));
    for hb in &status.browser_enforcer.active_heartbeats {
        println!("  heartbeat: {}", format_browser_heartbeat(hb));
    }
    println!("app:     {}", format_app_enforcer(&status.app_enforcer));
    println!("clock:   {}", format_clock_guard(&status.clock_guard));
    println!("tamper:  {}", format_tamper_guard(&status.tamper_guard));
    println!("frozen:  {}", format_frozen_summary(&status.frozen));
    println!("session: {}", format_session_locker(&status.session_locker));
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
    format!("{} v{} (age {}s, {health})", hb.browser, hb.extension_version, hb.age_secs)
}

fn format_web_enforcer(web: &WebEnforcerStatus) -> String {
    let kind = match web.kind {
        WebEnforcerKind::None => "none",
        WebEnforcerKind::DnsNftables => "dns_nftables",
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
    if blocks.is_empty() {
        println!("No blocks configured.");
        return;
    }
    for b in blocks {
        let state = if b.active {
            "active"
        } else if b.settings.enabled {
            "scheduled"
        } else {
            "disabled"
        };
        let lock = format_lock(&b.lock, b.locked);
        println!("{}  {:<20}  {:<9}  lock: {}", b.id, b.settings.name, state, lock);
    }
}

fn print_block_detail(b: &BlockInfo) {
    println!("id:            {}", b.id);
    println!("name:          {}", b.settings.name);
    println!("enabled:       {}", b.settings.enabled);
    println!("active:        {}", b.active);
    println!("mode:          {:?}", b.settings.mode);
    println!("schedule:      {}", b.settings.schedule);
    println!("schedule_lock: {}", b.settings.schedule_lock);
    println!("lock:          {}", format_lock(&b.lock, b.locked));
    if !b.settings.web_rules.is_empty() {
        let rules: Vec<String> = b.settings.web_rules.iter().map(ToString::to_string).collect();
        println!("web_rules:     {}", rules.join(", "));
    }
    if !b.settings.app_rules.is_empty() {
        let rules: Vec<String> = b.settings.app_rules.iter().map(ToString::to_string).collect();
        println!("app_rules:     {}", rules.join(", "));
    }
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
                age_secs: 3,
                healthy: true,
            }],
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
            age_secs: 20,
            healthy: false,
        };
        assert_eq!(format_browser_heartbeat(&stale), "firefox v0.2.0 (age 20s, stale)");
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
}
