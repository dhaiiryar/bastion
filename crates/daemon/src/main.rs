//! `bastiond`: the privileged daemon that owns all bastion state and policy decisions.

mod clock;
mod heartbeat;
mod server;
mod state;
mod store;

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use bastion_core::stats::MAX_USAGE_CHUNK_SECS;
use bastion_core::{FrozenSession, PolicySnapshot};
use bastion_platform::{
    ActiveWindowTracker, AppBlocker, BrowserPolicyEnforcer, BrowserProcessController, ClockGuard, NoopAppBlocker,
    NoopBrowserPolicyEnforcer, NoopBrowserProcessController, NoopClockGuard, NoopSessionLocker, NoopTamperGuard,
    NoopWebBlocker, NoopWindowTracker, SessionLocker, TamperGuard, WebBlocker,
};
use bastion_platform_linux::{
    BYPASS_FWMARK, BoottimeClockGuard, BrowserPolicyConfig, DEFAULT_CHROMIUM_EXTENSION_ID,
    DEFAULT_FIREFOX_EXTENSION_ID, DEFAULT_HOSTS_PATH, DEFAULT_NMH_BINARY_PATH, DEFAULT_NMH_HOST_NAME, DnsConfig,
    DnsNftablesWebBlocker, FanotifyAppBlocker, HostsWebBlocker, LinuxBrowserPolicyEnforcer, LinuxClockGuard,
    LinuxTamperGuard, LinuxWindowTracker, LogindSessionLocker, ProcConnectorAppBlocker, ProcfsBrowserController,
    discover_upstreams,
};
use clap::{Parser, ValueEnum};
use jiff::ZonedDateTime;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::clock::ClockTracker;
use crate::heartbeat::HeartbeatConfig;
use crate::server::Enforcers;
use crate::state::{DaemonState, count_locked_blocks, read_boot_id};
use crate::store::Store;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum WebEnforcerMode {
    Auto,
    Dns,
    Hosts,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BrowserEnforcerMode {
    Auto,
    Enforce,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum AppEnforcerMode {
    Auto,
    Fanotify,
    ProcConnector,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ClockGuardMode {
    Auto,
    Linux,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TamperGuardMode {
    Auto,
    Enforce,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum SessionLockerMode {
    Auto,
    Logind,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum WindowTrackerMode {
    Auto,
    None,
}

#[derive(Debug, Parser)]
#[command(name = "bastiond", version, about = "Bastion daemon")]
struct Args {
    /// Path to the Unix domain socket.
    #[arg(long, env = "BASTIOND_SOCKET")]
    socket: Option<PathBuf>,

    /// Path to the SQLite state database.
    #[arg(long, env = "BASTIOND_DB")]
    db: Option<PathBuf>,

    /// Override the kernel boot id (for testing).
    #[arg(long, env = "BASTIOND_BOOT_ID", hide = true)]
    boot_id: Option<String>,

    /// Web-blocking enforcement backend.
    #[arg(long, value_enum, default_value_t = WebEnforcerMode::Auto, env = "BASTIOND_WEB_ENFORCER")]
    web_enforcer: WebEnforcerMode,

    /// Local IPv4 listen address for the DNS sinkhole/forwarder.
    #[arg(long, default_value = "127.0.0.1:53535", env = "BASTIOND_DNS_LISTEN")]
    dns_listen: SocketAddr,

    /// Upstream DNS servers (comma-separated); auto-discovered if omitted.
    #[arg(long = "upstream-dns", env = "BASTIOND_UPSTREAM_DNS", value_delimiter = ',')]
    upstream_dns: Vec<SocketAddr>,

    /// Hosts file path used by the `/etc/hosts` fallback backend.
    #[arg(long, default_value = DEFAULT_HOSTS_PATH, env = "BASTIOND_HOSTS_FILE")]
    hosts_file: PathBuf,

    /// Override the schedule re-evaluation interval in seconds (for testing).
    #[arg(long, env = "BASTIOND_SCHEDULE_TICK_SECS", hide = true)]
    schedule_tick_secs: Option<NonZeroU64>,

    /// Browser extension policy and heartbeat enforcement mode.
    #[arg(long, value_enum, default_value_t = BrowserEnforcerMode::Auto, env = "BASTIOND_BROWSER_ENFORCER")]
    browser_enforcer: BrowserEnforcerMode,

    /// Path to the Native Messaging Host executable recorded in browser manifests.
    #[arg(long, default_value = DEFAULT_NMH_BINARY_PATH, env = "BASTIOND_NMH_BINARY")]
    nmh_binary: PathBuf,

    /// Chromium extension ID allowed by NMH manifests and Chromium policies.
    #[arg(long, env = "BASTIOND_CHROMIUM_EXTENSION_ID")]
    chromium_extension_id: Option<String>,

    /// Optional CRX update URL used to force-install the Chromium extension.
    #[arg(long, env = "BASTIOND_CHROMIUM_UPDATE_URL")]
    chromium_update_url: Option<String>,

    /// Firefox extension ID allowed by Mozilla NMH manifests and Firefox policies.
    #[arg(long, default_value = DEFAULT_FIREFOX_EXTENSION_ID, env = "BASTIOND_FIREFOX_EXTENSION_ID")]
    firefox_extension_id: String,

    /// Optional XPI install URL used to force-install the Firefox extension.
    #[arg(long, env = "BASTIOND_FIREFOX_INSTALL_URL")]
    firefox_install_url: Option<String>,

    /// Override filesystem root for browser policy files (for testing).
    #[arg(long, env = "BASTIOND_BROWSER_POLICY_ROOT", hide = true)]
    browser_policy_root: Option<PathBuf>,

    /// Heartbeat staleness timeout in seconds.
    #[arg(long, default_value_t = 15, env = "BASTIOND_HEARTBEAT_TIMEOUT_SECS")]
    heartbeat_timeout_secs: u64,

    /// Grace period in seconds before terminating a browser missing a healthy heartbeat.
    #[arg(long, default_value_t = 10, env = "BASTIOND_HEARTBEAT_GRACE_SECS")]
    heartbeat_grace_secs: u64,

    /// Interval in seconds between heartbeat enforcement checks.
    #[arg(long, default_value_t = 2, env = "BASTIOND_HEARTBEAT_CHECK_SECS", hide = true)]
    heartbeat_check_secs: u64,

    /// Application-blocking enforcement backend.
    #[arg(long, value_enum, default_value_t = AppEnforcerMode::Auto, env = "BASTIOND_APP_ENFORCER")]
    app_enforcer: AppEnforcerMode,

    /// Clock tamper guard backend.
    #[arg(long, value_enum, default_value_t = ClockGuardMode::Auto, env = "BASTIOND_CLOCK_GUARD")]
    clock_guard: ClockGuardMode,

    /// File tamper guard backend.
    #[arg(long, value_enum, default_value_t = TamperGuardMode::Auto, env = "BASTIOND_TAMPER_GUARD")]
    tamper_guard: TamperGuardMode,

    /// Session-locking backend for Frozen Turkey modes.
    #[arg(long, value_enum, default_value_t = SessionLockerMode::Auto, env = "BASTIOND_SESSION_LOCKER")]
    session_locker: SessionLockerMode,

    /// Active desktop window tracking backend.
    #[arg(long, value_enum, default_value_t = WindowTrackerMode::Auto, env = "BASTIOND_WINDOW_TRACKER")]
    window_tracker: WindowTrackerMode,

    /// Interval in seconds between active window polls for usage tracking (0 disables polling).
    #[arg(long, default_value_t = 5, env = "BASTIOND_STATS_POLL_SECS")]
    stats_poll_secs: u64,

    /// Interval in seconds between periodic enforcer tamper/drift checks.
    #[arg(long, default_value_t = 10, env = "BASTIOND_NFT_CHECK_SECS", hide = true)]
    nft_check_secs: u64,

    /// Check whether any blocks are currently locked (exits 1 if locked, 0 otherwise).
    #[arg(long)]
    check_locks: bool,
}

fn default_socket_path() -> PathBuf {
    if rustix::process::geteuid().is_root() {
        return PathBuf::from("/run/bastiond/bastiond.sock");
    }
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        return PathBuf::from(runtime_dir).join("bastiond.sock");
    }
    let uid = rustix::process::geteuid().as_raw();
    PathBuf::from(format!("/tmp/bastiond-{uid}.sock"))
}

fn default_db_path() -> PathBuf {
    if rustix::process::geteuid().is_root() {
        return PathBuf::from("/var/lib/bastiond/state.db");
    }
    if let Ok(data_home) = std::env::var("XDG_DATA_HOME")
        && !data_home.is_empty()
    {
        return PathBuf::from(data_home).join("bastiond/state.db");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(".local/share/bastiond/state.db");
    }
    let uid = rustix::process::geteuid().as_raw();
    PathBuf::from(format!("/tmp/bastiond-{uid}.db"))
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    let args = Args::parse();
    let socket_path = args.socket.clone().unwrap_or_else(default_socket_path);
    let db_path = args.db.clone().unwrap_or_else(default_db_path);

    if args.check_locks {
        return check_locks(&socket_path, &db_path, args.boot_id.as_deref(), args.clock_guard).await;
    }

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    run_daemon(&args, &socket_path, &db_path).await
}

async fn run_daemon(args: &Args, socket_path: &Path, db_path: &Path) -> Result<ExitCode> {
    let clock_jump_notify = Arc::new(Notify::new());
    let (state, clock_tracker) = load_daemon_state(args, db_path, Arc::clone(&clock_jump_notify))?;

    let initial_snapshot = state.policy_snapshot();
    let initial_frozen = state.active_frozen().cloned();
    let tamper_notify = Arc::new(Notify::new());
    let (enforcers, browser_controller) =
        match init_all_enforcers(args, &initial_snapshot, initial_frozen.as_ref(), Arc::clone(&tamper_notify)).await {
            Ok(pair) => pair,
            Err(err) => {
                let _ = clock_tracker.shutdown();
                return Err(err);
            }
        };
    let initial_managed_paths =
        server::collect_managed_paths(enforcers.web.as_ref(), enforcers.browser_policy.as_ref());
    if let Err(err) = enforcers.tamper.update_targets(&initial_managed_paths, state.has_active_protections()) {
        warn!(error = %err, "failed to set initial tamper guard targets");
    }

    let tracker = state.heartbeat_tracker();
    let state = Arc::new(Mutex::new(state));
    let apply_lock = Arc::new(AsyncMutex::new(()));
    let schedule_notify = Arc::new(Notify::new());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn({
        let shutdown_tx = shutdown_tx.clone();
        async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        }
    });

    let background_tasks = spawn_background_tasks(
        args,
        &state,
        &enforcers,
        &apply_lock,
        &schedule_notify,
        tracker,
        browser_controller,
        tamper_notify,
        clock_jump_notify,
        &shutdown_rx,
    );

    let serve_result = server::serve(
        socket_path,
        Arc::clone(&state),
        enforcers.clone(),
        Arc::clone(&apply_lock),
        schedule_notify,
        shutdown_rx,
    )
    .await;

    let _ = shutdown_tx.send(true);
    for (name, handle) in background_tasks {
        if let Err(err) = handle.await {
            warn!(error = %err, task = name, "background task panicked");
        }
    }

    let has_active_protections = {
        let guard = state.lock().expect("daemon state mutex poisoned");
        if let Err(err) = guard.persist_clock_anchor() {
            warn!(error = %err, "failed to persist clock anchor on shutdown");
        }
        guard.has_active_protections()
    };
    shutdown_all_enforcers(&enforcers, &apply_lock, has_active_protections).await;
    if let Err(err) = clock_tracker.shutdown() {
        warn!(error = %err, "clock guard shutdown failed");
    }

    serve_result.map(|()| ExitCode::SUCCESS)
}

#[expect(
    clippy::too_many_arguments,
    reason = "wires shared state, enforcers, and shutdown signals to background tasks"
)]
fn spawn_background_tasks(
    args: &Args,
    state: &Arc<Mutex<DaemonState>>,
    enforcers: &Enforcers,
    apply_lock: &Arc<AsyncMutex<()>>,
    schedule_notify: &Arc<Notify>,
    tracker: Arc<Mutex<crate::heartbeat::HeartbeatTracker>>,
    browser_controller: Arc<dyn BrowserProcessController>,
    tamper_notify: Arc<Notify>,
    clock_jump_notify: Arc<Notify>,
    shutdown_rx: &watch::Receiver<bool>,
) -> Vec<(&'static str, tokio::task::JoinHandle<()>)> {
    let mut tasks = vec![
        (
            "schedule-ticker",
            spawn_schedule_ticker(
                Arc::clone(state),
                enforcers.clone(),
                Arc::clone(apply_lock),
                Arc::clone(schedule_notify),
                shutdown_rx.clone(),
                args.schedule_tick_secs,
            ),
        ),
        (
            "heartbeat-enforcer",
            spawn_heartbeat_loop(
                Arc::clone(state),
                tracker,
                browser_controller,
                shutdown_rx.clone(),
                Duration::from_secs(args.heartbeat_check_secs.max(1)),
            ),
        ),
        (
            "tamper-repair",
            spawn_tamper_loop(
                Arc::clone(state),
                enforcers.clone(),
                Arc::clone(apply_lock),
                tamper_notify,
                clock_jump_notify,
                shutdown_rx.clone(),
                Duration::from_secs(args.nft_check_secs.max(1)),
            ),
        ),
    ];
    if enforcers.window_tracker.status().active && args.stats_poll_secs > 0 {
        tasks.push((
            "window-tracker",
            spawn_window_tracker_loop(
                Arc::clone(state),
                enforcers.clone(),
                Arc::clone(apply_lock),
                Arc::clone(schedule_notify),
                shutdown_rx.clone(),
                args.stats_poll_secs,
            ),
        ));
    }
    tasks
}

fn load_daemon_state(
    args: &Args,
    db_path: &Path,
    clock_jump_notify: Arc<Notify>,
) -> Result<(DaemonState, Arc<ClockTracker>)> {
    let boot_id = match args.boot_id.clone() {
        Some(id) => id,
        None => read_boot_id()?,
    };
    let heartbeat_config = HeartbeatConfig {
        timeout: Duration::from_secs(args.heartbeat_timeout_secs),
        grace: Duration::from_secs(args.heartbeat_grace_secs),
        recommended_interval_secs: (args.heartbeat_timeout_secs / 3).clamp(1, 30),
        sigkill_delay: Duration::from_secs(2),
    };
    let store = Store::open(db_path)?;
    let persisted_anchor = store.load_clock_anchor()?;
    let clock_guard = init_clock_guard(args, clock_jump_notify)?;
    let clock_tracker = Arc::new(ClockTracker::new(clock_guard, boot_id.clone(), persisted_anchor));

    let state = match DaemonState::load_with_config(
        store,
        boot_id.clone(),
        Arc::clone(&clock_tracker),
        heartbeat_config,
        is_heartbeat_enforcement_enabled(args),
    ) {
        Ok(state) => state,
        Err(err) => {
            let _ = clock_tracker.shutdown();
            return Err(err);
        }
    };
    if let Err(err) = state.persist_clock_anchor() {
        warn!(error = %err, "failed to persist initial clock anchor");
    }
    info!(
        version = env!("CARGO_PKG_VERSION"),
        boot_id = %boot_id,
        db = %db_path.display(),
        blocks = state.block_count(),
        "loaded daemon state"
    );
    Ok((state, clock_tracker))
}

async fn init_all_enforcers(
    args: &Args,
    initial_snapshot: &PolicySnapshot,
    initial_frozen: Option<&FrozenSession>,
    tamper_notify: Arc<Notify>,
) -> Result<(Enforcers, Arc<dyn BrowserProcessController>)> {
    let web_enforcer = init_enforcer(args, initial_snapshot).await?;
    let (browser_policy, browser_controller) =
        match init_browser_enforcers(args, initial_snapshot.has_active_web_blocks()).await {
            Ok(pair) => pair,
            Err(err) => {
                shutdown_enforcer(web_enforcer).await;
                return Err(err);
            }
        };
    let app_enforcer = match init_app_enforcer(args, initial_snapshot).await {
        Ok(enforcer) => enforcer,
        Err(err) => {
            shutdown_enforcer(web_enforcer).await;
            let _ = tokio::task::spawn_blocking(move || browser_policy.shutdown()).await;
            return Err(err);
        }
    };
    let tamper_guard = match init_tamper_guard(args, tamper_notify) {
        Ok(guard) => guard,
        Err(err) => {
            shutdown_enforcer(web_enforcer).await;
            let _ = tokio::task::spawn_blocking(move || browser_policy.shutdown()).await;
            shutdown_app_enforcer(app_enforcer).await;
            return Err(err);
        }
    };
    let session_locker = match init_session_locker(args, initial_frozen).await {
        Ok(locker) => locker,
        Err(err) => {
            shutdown_enforcer(web_enforcer).await;
            let _ = tokio::task::spawn_blocking(move || browser_policy.shutdown()).await;
            shutdown_app_enforcer(app_enforcer).await;
            let _ = tokio::task::spawn_blocking(move || tamper_guard.shutdown(false)).await;
            return Err(err);
        }
    };
    let window_tracker = init_window_tracker(args);
    Ok((
        Enforcers {
            web: web_enforcer,
            browser_policy,
            app: app_enforcer,
            tamper: tamper_guard,
            session_locker,
            window_tracker,
        },
        browser_controller,
    ))
}

fn init_window_tracker(args: &Args) -> Arc<dyn ActiveWindowTracker> {
    match args.window_tracker {
        WindowTrackerMode::None => Arc::new(NoopWindowTracker::with_detail("disabled via --window-tracker none")),
        WindowTrackerMode::Auto => Arc::new(LinuxWindowTracker::detect()),
    }
}

async fn check_locks(
    socket_path: &Path,
    db_path: &Path,
    boot_id_override: Option<&str>,
    clock_mode: ClockGuardMode,
) -> Result<ExitCode> {
    if let Ok(mut client) = bastion_ipc::Client::connect(socket_path).await
        && let Ok(bastion_ipc::Response::Status(status)) = client.call(&bastion_ipc::Request::Status).await
    {
        return Ok(if status.locked_block_count > 0 || status.frozen.active {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        });
    }

    let Some(store) = Store::open_read_only(db_path)? else {
        return Ok(ExitCode::SUCCESS);
    };
    let boot_id = match boot_id_override {
        Some(id) => id.to_owned(),
        None => read_boot_id()?,
    };
    let blocks = store.load_all()?;
    let persisted = store.load_clock_anchor()?;
    let frozen = store.load_frozen_session()?;
    let clock_guard: Arc<dyn ClockGuard> = if clock_mode == ClockGuardMode::None {
        Arc::new(NoopClockGuard::new())
    } else {
        Arc::new(BoottimeClockGuard::new())
    };
    let clock = ClockTracker::new(clock_guard, boot_id.clone(), persisted);
    let now = clock.effective_now();
    let ctx = bastion_core::Context { now, local: clock.effective_local(), boot_id: &boot_id };
    let locked_count = count_locked_blocks(&blocks, &ctx);
    let has_active_frozen = frozen.is_some_and(|session| session.is_active(now));
    Ok(if locked_count > 0 || has_active_frozen { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn init_clock_guard(args: &Args, clock_jump_notify: Arc<Notify>) -> Result<Arc<dyn ClockGuard>> {
    let cb: bastion_platform_linux::clock_guard::JumpCallback = Arc::new(move || {
        clock_jump_notify.notify_one();
    });
    match args.clock_guard {
        ClockGuardMode::None => Ok(Arc::new(NoopClockGuard::with_detail("disabled via --clock-guard none"))),
        ClockGuardMode::Linux => {
            let guard = LinuxClockGuard::start(Some(cb)).context("failed to start Linux clock guard")?;
            Ok(Arc::new(guard))
        }
        ClockGuardMode::Auto => match LinuxClockGuard::start(Some(cb)) {
            Ok(guard) => Ok(Arc::new(guard)),
            Err(err) => {
                warn!(error = %err, "Linux clock guard unavailable; falling back to noop");
                Ok(Arc::new(NoopClockGuard::with_detail(format!("clock guard unavailable: {err}"))))
            }
        },
    }
}

fn init_tamper_guard(args: &Args, tamper_notify: Arc<Notify>) -> Result<Arc<dyn TamperGuard>> {
    let cb: bastion_platform_linux::tamper::TamperCallback = Arc::new(move || {
        tamper_notify.notify_one();
    });
    match args.tamper_guard {
        TamperGuardMode::None => Ok(Arc::new(NoopTamperGuard::with_detail("disabled via --tamper-guard none"))),
        TamperGuardMode::Enforce => {
            let guard = LinuxTamperGuard::start(Some(cb)).context("failed to start Linux tamper guard")?;
            Ok(Arc::new(guard))
        }
        TamperGuardMode::Auto => {
            let should_enable = rustix::process::geteuid().is_root()
                || args.hosts_file != Path::new(DEFAULT_HOSTS_PATH)
                || args.browser_policy_root.is_some();
            if !should_enable {
                return Ok(Arc::new(NoopTamperGuard::with_detail(
                    "running unprivileged without managed file overrides; tamper guard disabled",
                )));
            }
            match LinuxTamperGuard::start(Some(cb)) {
                Ok(guard) => Ok(Arc::new(guard)),
                Err(err) => {
                    warn!(error = %err, "Linux tamper guard unavailable; falling back to noop");
                    Ok(Arc::new(NoopTamperGuard::with_detail(format!("tamper guard unavailable: {err}"))))
                }
            }
        }
    }
}

fn spawn_tamper_loop(
    state: Arc<Mutex<DaemonState>>,
    enforcers: Enforcers,
    apply_lock: Arc<AsyncMutex<()>>,
    tamper_notify: Arc<Notify>,
    clock_jump_notify: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
    check_interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = clock_jump_notify.notified() => {
                    if let Err(err) = server::sync_policy(&state, &enforcers, &apply_lock).await {
                        error!(error = %err, "failed to sync policy after wall-clock jump");
                    }
                    if let Err(err) = state.lock().expect("daemon state mutex poisoned").persist_clock_anchor() {
                        warn!(error = %err, "failed to persist clock anchor after wall-clock jump");
                    }
                }
                () = tamper_notify.notified() => {
                    if let Err(err) = server::repair_policy(&state, &enforcers, &apply_lock).await {
                        warn!(error = %err, "failed to repair tampered policy after file event");
                    }
                }
                () = tokio::time::sleep(check_interval) => {
                    if let Err(err) = server::repair_policy(&state, &enforcers, &apply_lock).await {
                        warn!(error = %err, "periodic policy tamper check/repair failed");
                    }
                }
            }
        }
    })
}

fn spawn_schedule_ticker(
    state: Arc<Mutex<DaemonState>>,
    enforcers: Enforcers,
    apply_lock: Arc<AsyncMutex<()>>,
    schedule_notify: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
    tick_override: Option<NonZeroU64>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (mut last_snapshot, mut last_frozen) = {
            let guard = state.lock().expect("daemon state mutex poisoned");
            (guard.policy_snapshot(), guard.active_frozen().cloned())
        };
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let tick_delay = next_tick_duration(tick_override);
            let (frozen_delay, break_delay, midnight_delay) = {
                let guard = state.lock().expect("daemon state mutex poisoned");
                let now = guard.effective_now();
                let local = guard.effective_local();
                let frozen_delay = guard.active_frozen().map(|session| {
                    let secs = u64::try_from(session.remaining_secs(now).max(0)).unwrap_or(0);
                    // Add 1s so effective_now is past session.end when woken, avoiding sub-second spin.
                    Duration::from_secs(secs.saturating_add(1).max(1))
                });
                let break_delay = guard.next_break_transition_delay(now, local);
                let midnight_delay = guard.seconds_until_next_midnight();
                (frozen_delay, break_delay, midnight_delay)
            };
            let mut delay = tick_delay.min(midnight_delay);
            if let Some(rem) = frozen_delay {
                delay = delay.min(rem);
            }
            if let Some(rem) = break_delay {
                delay = delay.min(rem);
            }
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = schedule_notify.notified() => {
                    let mut guard = state.lock().expect("daemon state mutex poisoned");
                    guard.ensure_current_allowance_date();
                    last_snapshot = guard.policy_snapshot();
                    last_frozen = guard.active_frozen().cloned();
                }
                () = tokio::time::sleep(delay) => {
                    let (snapshot, active_frozen) = {
                        let mut guard = state.lock().expect("daemon state mutex poisoned");
                        guard.ensure_current_allowance_date();
                        (guard.policy_snapshot(), guard.active_frozen().cloned())
                    };
                    if snapshot != last_snapshot || active_frozen != last_frozen {
                        if let Err(err) = server::sync_policy(&state, &enforcers, &apply_lock).await {
                            error!(error = %err, "failed to apply policy on schedule tick");
                        } else {
                            last_snapshot = snapshot;
                            last_frozen = active_frozen;
                        }
                    }
                    if let Err(err) = state.lock().expect("daemon state mutex poisoned").persist_clock_anchor() {
                        warn!(error = %err, "failed to persist clock anchor");
                    }
                }
            }
        }
    })
}

fn spawn_window_tracker_loop(
    state: Arc<Mutex<DaemonState>>,
    enforcers: Enforcers,
    apply_lock: Arc<AsyncMutex<()>>,
    schedule_notify: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
    poll_secs: u64,
) -> tokio::task::JoinHandle<()> {
    let clamped_secs = poll_secs.clamp(1, u64::from(MAX_USAGE_CHUNK_SECS));
    let poll_secs_u32 = u32::try_from(clamped_secs).unwrap_or(MAX_USAGE_CHUNK_SECS);
    let poll_interval = Duration::from_secs(clamped_secs);
    tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(poll_interval) => {
                    let tracker = Arc::clone(&enforcers.window_tracker);
                    let window_res = tokio::task::spawn_blocking(move || tracker.active_window()).await;
                    match window_res {
                        Ok(Ok(Some(win))) => {
                            let triggered = {
                                let mut guard = state.lock().expect("daemon state mutex poisoned");
                                guard.record_active_window_usage(&win, poll_secs_u32)
                            };
                            match triggered {
                                Ok(triggered_blocks) if !triggered_blocks.is_empty() => {
                                    info!(
                                        ?triggered_blocks,
                                        app_id = %win.app_id,
                                        "daily allowance exhausted via active window tracking"
                                    );
                                    if let Err(err) = server::sync_policy(&state, &enforcers, &apply_lock).await {
                                        error!(error = %err, "failed to apply policy after allowance exhaustion");
                                    }
                                    schedule_notify.notify_one();
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    warn!(error = %err, "failed to record active window usage");
                                }
                            }
                        }
                        Ok(Ok(None)) => {}
                        Ok(Err(err)) => {
                            warn!(error = %err, "active window poll failed");
                        }
                        Err(err) => {
                            warn!(error = %err, "active window poll task panicked");
                        }
                    }
                }
            }
        }
    })
}

fn spawn_heartbeat_loop(
    state: Arc<Mutex<DaemonState>>,
    tracker: Arc<Mutex<crate::heartbeat::HeartbeatTracker>>,
    controller: Arc<dyn BrowserProcessController>,
    mut shutdown_rx: watch::Receiver<bool>,
    check_interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(check_interval) => {
                    let active_web_blocks = state.lock().expect("daemon state mutex poisoned").has_active_web_blocks();
                    let tracker = Arc::clone(&tracker);
                    let controller = Arc::clone(&controller);
                    let res = tokio::task::spawn_blocking(move || {
                        let mut guard = tracker.lock().expect("heartbeat tracker mutex poisoned");
                        guard.evaluate_and_enforce(Instant::now(), active_web_blocks, controller.as_ref())
                    })
                    .await;
                    match res {
                        Ok(Ok(terminated)) if !terminated.is_empty() => {
                            warn!(?terminated, "terminated browsers missing extension heartbeat");
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(err)) => {
                            warn!(error = %err, "heartbeat enforcement check failed");
                        }
                        Err(err) => {
                            warn!(error = %err, "heartbeat enforcement task panicked");
                        }
                    }
                }
            }
        }
    })
}

async fn shutdown_all_enforcers(enforcers: &Enforcers, apply_lock: &AsyncMutex<()>, has_active_protections: bool) {
    let _apply_guard = apply_lock.lock().await;
    match tokio::task::spawn_blocking({
        let enforcers = enforcers.clone();
        move || {
            if has_active_protections {
                let web_shutdown = enforcers.web.shutdown_preserving_files();
                let browser_shutdown = enforcers.browser_policy.shutdown_preserving_files();
                let app_shutdown = enforcers.app.shutdown();
                let tamper_shutdown = enforcers.tamper.shutdown(true);
                let session_shutdown = enforcers.session_locker.shutdown();
                let window_shutdown = enforcers.window_tracker.shutdown();
                (web_shutdown, browser_shutdown, app_shutdown, tamper_shutdown, session_shutdown, window_shutdown)
            } else {
                let tamper_shutdown = enforcers.tamper.shutdown(false);
                let web_shutdown = enforcers.web.shutdown();
                let browser_shutdown = enforcers.browser_policy.shutdown();
                let app_shutdown = enforcers.app.shutdown();
                let session_shutdown = enforcers.session_locker.shutdown();
                let window_shutdown = enforcers.window_tracker.shutdown();
                (web_shutdown, browser_shutdown, app_shutdown, tamper_shutdown, session_shutdown, window_shutdown)
            }
        }
    })
    .await
    {
        Ok((web_shutdown, browser_shutdown, app_shutdown, tamper_shutdown, session_shutdown, window_shutdown)) => {
            if let Err(err) = web_shutdown {
                warn!(error = %err, "web enforcer shutdown failed");
            }
            if let Err(err) = browser_shutdown {
                warn!(error = %err, "browser policy enforcer shutdown failed");
            }
            if let Err(err) = app_shutdown {
                warn!(error = %err, "app enforcer shutdown failed");
            }
            if let Err(err) = tamper_shutdown {
                warn!(error = %err, "tamper guard shutdown failed");
            }
            if let Err(err) = session_shutdown {
                warn!(error = %err, "session locker shutdown failed");
            }
            if let Err(err) = window_shutdown {
                warn!(error = %err, "window tracker shutdown failed");
            }
        }
        Err(err) => warn!(error = %err, "enforcer shutdown task panicked"),
    }
}

async fn apply_initial_session_locker(
    locker: &Arc<dyn SessionLocker>,
    initial_frozen: Option<&FrozenSession>,
) -> Result<()> {
    let locker_ref = Arc::clone(locker);
    let frozen = initial_frozen.cloned();
    tokio::task::spawn_blocking(move || locker_ref.apply(frozen.as_ref()))
        .await
        .context("initial session locker apply task panicked")
        .and_then(|res| res.context("failed to apply initial frozen session"))
}

async fn shutdown_session_locker(locker: Arc<dyn SessionLocker>) {
    let _ = tokio::task::spawn_blocking(move || locker.shutdown()).await;
}

async fn apply_initial_session_locker_or_shutdown(
    locker: Arc<dyn SessionLocker>,
    initial_frozen: Option<&FrozenSession>,
) -> Result<Arc<dyn SessionLocker>> {
    if let Err(err) = apply_initial_session_locker(&locker, initial_frozen).await {
        shutdown_session_locker(locker).await;
        return Err(err);
    }
    Ok(locker)
}

async fn init_session_locker(args: &Args, initial_frozen: Option<&FrozenSession>) -> Result<Arc<dyn SessionLocker>> {
    match args.session_locker {
        SessionLockerMode::None => {
            let locker: Arc<dyn SessionLocker> =
                Arc::new(NoopSessionLocker::with_detail("disabled via --session-locker none"));
            apply_initial_session_locker_or_shutdown(locker, initial_frozen).await
        }
        SessionLockerMode::Logind => {
            let logind = tokio::task::spawn_blocking(LogindSessionLocker::start)
                .await
                .context("logind session locker start task panicked")?
                .context("failed to start logind session locker")?;
            let locker: Arc<dyn SessionLocker> = Arc::new(logind);
            apply_initial_session_locker_or_shutdown(locker, initial_frozen).await
        }
        SessionLockerMode::Auto => {
            if !rustix::process::geteuid().is_root() {
                let locker: Arc<dyn SessionLocker> =
                    Arc::new(NoopSessionLocker::with_detail("running unprivileged; session locking disabled"));
                return apply_initial_session_locker_or_shutdown(locker, initial_frozen).await;
            }
            let started = tokio::task::spawn_blocking(LogindSessionLocker::start)
                .await
                .context("logind session locker start task panicked")?;
            let locker: Arc<dyn SessionLocker> = match started {
                Ok(logind) => {
                    let logind_arc: Arc<dyn SessionLocker> = Arc::new(logind);
                    match apply_initial_session_locker(&logind_arc, initial_frozen).await {
                        Ok(()) => return Ok(logind_arc),
                        Err(err) => {
                            warn!(error = %err, "initial logind session locker apply failed; falling back to noop");
                            shutdown_session_locker(logind_arc).await;
                            Arc::new(NoopSessionLocker::with_detail(format!("session locker unavailable: {err}")))
                        }
                    }
                }
                Err(err) => {
                    warn!(error = %err, "logind session locker unavailable; falling back to noop");
                    Arc::new(NoopSessionLocker::with_detail(format!("session locker unavailable: {err}")))
                }
            };
            apply_initial_session_locker_or_shutdown(locker, initial_frozen).await
        }
    }
}

fn build_dns_config(args: &Args) -> Result<DnsConfig> {
    if !args.dns_listen.is_ipv4() {
        bail!("--dns-listen must be an IPv4 socket address (got `{}`)", args.dns_listen);
    }
    let listen_v6 = Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), args.dns_listen.port()));
    let upstreams = if args.upstream_dns.is_empty() { discover_upstreams() } else { args.upstream_dns.clone() };
    Ok(DnsConfig {
        listen_v4: args.dns_listen,
        listen_v6,
        upstreams,
        upstream_mark: Some(BYPASS_FWMARK),
        blocked_ttl: bastion_platform_linux::DEFAULT_BLOCKED_TTL_SECS,
    })
}

fn is_heartbeat_enforcement_enabled(args: &Args) -> bool {
    match args.browser_enforcer {
        BrowserEnforcerMode::None => false,
        BrowserEnforcerMode::Enforce => true,
        BrowserEnforcerMode::Auto => rustix::process::geteuid().is_root(),
    }
}

fn build_browser_policy_config(args: &Args) -> BrowserPolicyConfig {
    BrowserPolicyConfig {
        root_dir: args.browser_policy_root.clone().unwrap_or_else(|| PathBuf::from("/")),
        nmh_host_name: DEFAULT_NMH_HOST_NAME.to_owned(),
        nmh_binary_path: args.nmh_binary.clone(),
        chromium_extension_id: args
            .chromium_extension_id
            .clone()
            .or_else(|| Some(DEFAULT_CHROMIUM_EXTENSION_ID.to_owned())),
        chromium_update_url: args.chromium_update_url.clone(),
        firefox_extension_id: args.firefox_extension_id.clone(),
        firefox_install_url: args.firefox_install_url.clone(),
        manage_all_targets: args.browser_policy_root.is_some(),
    }
}

async fn init_browser_enforcers(
    args: &Args,
    active_web_blocks: bool,
) -> Result<(Arc<dyn BrowserPolicyEnforcer>, Arc<dyn BrowserProcessController>)> {
    let (policy_enforcer, process_controller): (Arc<dyn BrowserPolicyEnforcer>, Arc<dyn BrowserProcessController>) =
        match args.browser_enforcer {
            BrowserEnforcerMode::None => (
                Arc::new(NoopBrowserPolicyEnforcer::with_detail("disabled via --browser-enforcer none")),
                Arc::new(NoopBrowserProcessController::new()),
            ),
            BrowserEnforcerMode::Enforce => (
                Arc::new(LinuxBrowserPolicyEnforcer::new(build_browser_policy_config(args))),
                Arc::new(ProcfsBrowserController::new()),
            ),
            BrowserEnforcerMode::Auto => {
                if rustix::process::geteuid().is_root() {
                    (
                        Arc::new(LinuxBrowserPolicyEnforcer::new(build_browser_policy_config(args))),
                        Arc::new(ProcfsBrowserController::new()),
                    )
                } else if args.browser_policy_root.is_some() {
                    (
                        Arc::new(LinuxBrowserPolicyEnforcer::new(build_browser_policy_config(args))),
                        Arc::new(NoopBrowserProcessController::new()),
                    )
                } else {
                    (
                        Arc::new(NoopBrowserPolicyEnforcer::with_detail(
                            "running unprivileged; browser policy enforcement disabled",
                        )),
                        Arc::new(NoopBrowserProcessController::new()),
                    )
                }
            }
        };

    let policy_ref = Arc::clone(&policy_enforcer);
    let apply_res = tokio::task::spawn_blocking(move || policy_ref.apply(active_web_blocks))
        .await
        .context("initial browser policy apply task panicked")
        .and_then(|res| res.context("failed to apply initial browser policy"));

    if let Err(err) = apply_res {
        let policy_ref = Arc::clone(&policy_enforcer);
        let _ = tokio::task::spawn_blocking(move || policy_ref.shutdown()).await;
        return Err(err);
    }

    Ok((policy_enforcer, process_controller))
}

async fn apply_initial_app(enforcer: &Arc<dyn AppBlocker>, snapshot: &PolicySnapshot) -> Result<()> {
    let enforcer_ref = Arc::clone(enforcer);
    let snapshot = snapshot.clone();
    tokio::task::spawn_blocking(move || enforcer_ref.apply(&snapshot))
        .await
        .context("initial app policy apply task panicked")
        .and_then(|res| res.context("failed to apply initial app policy"))
}

async fn shutdown_app_enforcer(enforcer: Arc<dyn AppBlocker>) {
    let _ = tokio::task::spawn_blocking(move || enforcer.shutdown()).await;
}

async fn apply_initial_app_or_shutdown(
    enforcer: Arc<dyn AppBlocker>,
    initial_snapshot: &PolicySnapshot,
) -> Result<Arc<dyn AppBlocker>> {
    if let Err(err) = apply_initial_app(&enforcer, initial_snapshot).await {
        shutdown_app_enforcer(enforcer).await;
        return Err(err);
    }
    Ok(enforcer)
}

async fn init_app_enforcer(args: &Args, initial_snapshot: &PolicySnapshot) -> Result<Arc<dyn AppBlocker>> {
    match args.app_enforcer {
        AppEnforcerMode::None => {
            let enforcer: Arc<dyn AppBlocker> =
                Arc::new(NoopAppBlocker::with_detail("disabled via --app-enforcer none"));
            apply_initial_app_or_shutdown(enforcer, initial_snapshot).await
        }
        AppEnforcerMode::Fanotify => {
            let enforcer: Arc<dyn AppBlocker> = Arc::new(FanotifyAppBlocker::start()?);
            apply_initial_app_or_shutdown(enforcer, initial_snapshot).await
        }
        AppEnforcerMode::ProcConnector => {
            let enforcer: Arc<dyn AppBlocker> = Arc::new(ProcConnectorAppBlocker::start()?);
            apply_initial_app_or_shutdown(enforcer, initial_snapshot).await
        }
        AppEnforcerMode::Auto => {
            if !rustix::process::geteuid().is_root() {
                let enforcer: Arc<dyn AppBlocker> =
                    Arc::new(NoopAppBlocker::with_detail("running unprivileged; app enforcement disabled"));
                return apply_initial_app_or_shutdown(enforcer, initial_snapshot).await;
            }
            match FanotifyAppBlocker::start() {
                Ok(fanotify) => {
                    let fanotify_arc: Arc<dyn AppBlocker> = Arc::new(fanotify);
                    match apply_initial_app(&fanotify_arc, initial_snapshot).await {
                        Ok(()) => return Ok(fanotify_arc),
                        Err(err) => {
                            warn!(
                                error = %err,
                                "initial fanotify app policy apply failed; falling back to proc_connector"
                            );
                            shutdown_app_enforcer(fanotify_arc).await;
                        }
                    }
                }
                Err(err) => {
                    warn!(error = %err, "fanotify app enforcer unavailable; falling back to proc_connector");
                }
            }
            let fallback: Arc<dyn AppBlocker> = match ProcConnectorAppBlocker::start() {
                Ok(proc_cn) => {
                    let proc_cn_arc: Arc<dyn AppBlocker> = Arc::new(proc_cn);
                    match apply_initial_app(&proc_cn_arc, initial_snapshot).await {
                        Ok(()) => return Ok(proc_cn_arc),
                        Err(err) => {
                            warn!(
                                error = %err,
                                "initial proc_connector app policy apply failed; falling back to noop"
                            );
                            shutdown_app_enforcer(proc_cn_arc).await;
                            Arc::new(NoopAppBlocker::with_detail(format!("app enforcement unavailable: {err}")))
                        }
                    }
                }
                Err(err) => {
                    warn!(error = %err, "proc_connector app enforcer unavailable; falling back to noop");
                    Arc::new(NoopAppBlocker::with_detail(format!("app enforcement unavailable: {err}")))
                }
            };
            apply_initial_app_or_shutdown(fallback, initial_snapshot).await
        }
    }
}

async fn apply_initial(enforcer: &Arc<dyn WebBlocker>, snapshot: &PolicySnapshot) -> Result<()> {
    let enforcer_ref = Arc::clone(enforcer);
    let snapshot = snapshot.clone();
    tokio::task::spawn_blocking(move || enforcer_ref.apply(&snapshot))
        .await
        .context("initial web policy apply task panicked")
        .and_then(|res| res.context("failed to apply initial web policy"))
}

async fn shutdown_enforcer(enforcer: Arc<dyn WebBlocker>) {
    let _ = tokio::task::spawn_blocking(move || enforcer.shutdown()).await;
}

async fn apply_initial_or_shutdown(
    enforcer: Arc<dyn WebBlocker>,
    initial_snapshot: &PolicySnapshot,
) -> Result<Arc<dyn WebBlocker>> {
    if let Err(err) = apply_initial(&enforcer, initial_snapshot).await {
        shutdown_enforcer(enforcer).await;
        return Err(err);
    }
    Ok(enforcer)
}

async fn init_enforcer(args: &Args, initial_snapshot: &PolicySnapshot) -> Result<Arc<dyn WebBlocker>> {
    match args.web_enforcer {
        WebEnforcerMode::None => {
            let enforcer: Arc<dyn WebBlocker> =
                Arc::new(NoopWebBlocker::with_detail("disabled via --web-enforcer none"));
            apply_initial_or_shutdown(enforcer, initial_snapshot).await
        }
        WebEnforcerMode::Hosts => {
            let enforcer: Arc<dyn WebBlocker> = Arc::new(HostsWebBlocker::new(&args.hosts_file));
            apply_initial_or_shutdown(enforcer, initial_snapshot).await
        }
        WebEnforcerMode::Dns => {
            let config = build_dns_config(args)?;
            let enforcer: Arc<dyn WebBlocker> = Arc::new(DnsNftablesWebBlocker::start(config).await?);
            apply_initial_or_shutdown(enforcer, initial_snapshot).await
        }
        WebEnforcerMode::Auto => {
            if !rustix::process::geteuid().is_root() {
                let enforcer: Arc<dyn WebBlocker> =
                    Arc::new(NoopWebBlocker::with_detail("running unprivileged; web enforcement disabled"));
                return apply_initial_or_shutdown(enforcer, initial_snapshot).await;
            }
            let config = build_dns_config(args)?;
            match DnsNftablesWebBlocker::start(config).await {
                Ok(dns_enforcer) => {
                    let dns_arc: Arc<dyn WebBlocker> = Arc::new(dns_enforcer);
                    match apply_initial(&dns_arc, initial_snapshot).await {
                        Ok(()) => return Ok(dns_arc),
                        Err(err) => {
                            warn!(error = %err, "initial DNS+nftables policy apply failed; falling back to /etc/hosts");
                            shutdown_enforcer(dns_arc).await;
                        }
                    }
                }
                Err(err) => {
                    warn!(error = %err, "DNS+nftables enforcer unavailable; falling back to /etc/hosts");
                }
            }
            let fallback: Arc<dyn WebBlocker> = Arc::new(HostsWebBlocker::new(&args.hosts_file));
            apply_initial_or_shutdown(fallback, initial_snapshot).await
        }
    }
}

fn next_tick_duration(override_secs: Option<NonZeroU64>) -> Duration {
    if let Some(secs) = override_secs {
        return Duration::from_secs(secs.get());
    }
    let second = u64::try_from(ZonedDateTime::now().second()).unwrap_or(0);
    let until_minute = Duration::from_secs(60u64.saturating_sub(second)) + Duration::from_millis(100);
    until_minute.max(Duration::from_secs(1))
}

async fn wait_for_shutdown_signal() {
    let mut sigterm = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("received SIGINT");
        }
        _ = sigterm.recv() => {
            info!("received SIGTERM");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_tick_secs_rejects_zero_and_accepts_positive() {
        assert!(Args::try_parse_from(["bastiond", "--schedule-tick-secs", "0"]).is_err());
        let args = Args::try_parse_from(["bastiond", "--schedule-tick-secs", "5"]).expect("positive tick accepted");
        assert_eq!(args.schedule_tick_secs, NonZeroU64::new(5));
        assert_eq!(next_tick_duration(args.schedule_tick_secs), Duration::from_secs(5));
    }

    #[test]
    fn parses_app_enforcer_flag_variants() {
        let default_args = Args::try_parse_from(["bastiond"]).expect("default args");
        assert_eq!(default_args.app_enforcer, AppEnforcerMode::Auto);

        for (flag, expected) in [
            ("auto", AppEnforcerMode::Auto),
            ("fanotify", AppEnforcerMode::Fanotify),
            ("proc-connector", AppEnforcerMode::ProcConnector),
            ("none", AppEnforcerMode::None),
        ] {
            let parsed = Args::try_parse_from(["bastiond", "--app-enforcer", flag]).expect("parse app-enforcer");
            assert_eq!(parsed.app_enforcer, expected);
        }
    }

    #[test]
    fn parses_clock_tamper_and_check_locks_flags() {
        let default_args = Args::try_parse_from(["bastiond"]).expect("default args");
        assert_eq!(default_args.clock_guard, ClockGuardMode::Auto);
        assert_eq!(default_args.tamper_guard, TamperGuardMode::Auto);
        assert_eq!(default_args.nft_check_secs, 10);
        assert!(!default_args.check_locks);

        for (flag, expected) in
            [("auto", ClockGuardMode::Auto), ("linux", ClockGuardMode::Linux), ("none", ClockGuardMode::None)]
        {
            let parsed = Args::try_parse_from(["bastiond", "--clock-guard", flag]).expect("parse clock-guard");
            assert_eq!(parsed.clock_guard, expected);
        }

        for (flag, expected) in
            [("auto", TamperGuardMode::Auto), ("enforce", TamperGuardMode::Enforce), ("none", TamperGuardMode::None)]
        {
            let parsed = Args::try_parse_from(["bastiond", "--tamper-guard", flag]).expect("parse tamper-guard");
            assert_eq!(parsed.tamper_guard, expected);
        }

        let parsed = Args::try_parse_from(["bastiond", "--check-locks", "--nft-check-secs", "3"]).expect("parse flags");
        assert!(parsed.check_locks);
        assert_eq!(parsed.nft_check_secs, 3);
    }

    #[test]
    fn parses_session_locker_flag_variants() {
        let default_args = Args::try_parse_from(["bastiond"]).expect("default args");
        assert_eq!(default_args.session_locker, SessionLockerMode::Auto);

        for (flag, expected) in [
            ("auto", SessionLockerMode::Auto),
            ("logind", SessionLockerMode::Logind),
            ("none", SessionLockerMode::None),
        ] {
            let parsed = Args::try_parse_from(["bastiond", "--session-locker", flag]).expect("parse session-locker");
            assert_eq!(parsed.session_locker, expected);
        }
    }

    #[test]
    fn parses_window_tracker_and_stats_poll_flags() {
        let default_args = Args::try_parse_from(["bastiond"]).expect("default args");
        assert_eq!(default_args.window_tracker, WindowTrackerMode::Auto);
        assert_eq!(default_args.stats_poll_secs, 5);

        for (flag, expected) in [("auto", WindowTrackerMode::Auto), ("none", WindowTrackerMode::None)] {
            let parsed = Args::try_parse_from(["bastiond", "--window-tracker", flag]).expect("parse window-tracker");
            assert_eq!(parsed.window_tracker, expected);
        }

        let parsed = Args::try_parse_from(["bastiond", "--stats-poll-secs", "0"]).expect("parse stats-poll-secs");
        assert_eq!(parsed.stats_poll_secs, 0);
    }
}
