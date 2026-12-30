//! `bastiond`: the privileged daemon that owns all bastion state and policy decisions.

mod clock;
mod heartbeat;
mod platform;
mod server;
mod state;
mod store;
mod sync_service;

use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use bastion_core::stats::MAX_USAGE_CHUNK_SECS;
use bastion_core::{FrozenSession, PolicySnapshot};
use bastion_platform::BrowserProcessController;
use clap::{Parser, ValueEnum};
use jiff::ZonedDateTime;
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tracing::{debug, error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::clock::ClockTracker;
use crate::heartbeat::HeartbeatConfig;
use crate::platform::{
    check_locks_clock_guard, default_db_path, default_firefox_extension_id, default_hosts_path,
    default_nmh_binary_path, default_socket_path, init_app_enforcer, init_browser_enforcers, init_clock_guard,
    init_session_locker, init_tamper_guard, init_web_enforcer, init_window_tracker, is_heartbeat_enforcement_enabled,
    shutdown_app_enforcer, shutdown_web_enforcer, wait_for_shutdown_signal,
};
use crate::server::Enforcers;
use crate::state::{DaemonState, count_locked_blocks, read_boot_id};
use crate::store::Store;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum WebEnforcerMode {
    Auto,
    Dns,
    Hosts,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum BrowserEnforcerMode {
    Auto,
    Enforce,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum AppEnforcerMode {
    Auto,
    Fanotify,
    ProcConnector,
    ProcessMonitor,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ClockGuardMode {
    Auto,
    Linux,
    Macos,
    Windows,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum TamperGuardMode {
    Auto,
    Enforce,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum SessionLockerMode {
    Auto,
    Logind,
    Macos,
    Windows,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum WindowTrackerMode {
    Auto,
    None,
}

#[derive(Debug, Parser)]
#[command(name = "bastiond", version, about = "Bastion daemon")]
pub(crate) struct Args {
    /// Path to the IPC socket or named pipe.
    #[arg(long, env = "BASTIOND_SOCKET")]
    pub(crate) socket: Option<PathBuf>,

    /// Path to the SQLite state database.
    #[arg(long, env = "BASTIOND_DB")]
    pub(crate) db: Option<PathBuf>,

    /// Override the kernel boot id (for testing).
    #[arg(long, env = "BASTIOND_BOOT_ID", hide = true)]
    pub(crate) boot_id: Option<String>,

    /// Web-blocking enforcement backend.
    #[arg(long, value_enum, default_value_t = WebEnforcerMode::Auto, env = "BASTIOND_WEB_ENFORCER")]
    pub(crate) web_enforcer: WebEnforcerMode,

    /// Local IPv4 listen address for the DNS sinkhole/forwarder.
    #[arg(long, default_value = "127.0.0.1:53535", env = "BASTIOND_DNS_LISTEN")]
    pub(crate) dns_listen: SocketAddr,

    /// Upstream DNS servers (comma-separated); auto-discovered if omitted.
    #[arg(long = "upstream-dns", env = "BASTIOND_UPSTREAM_DNS", value_delimiter = ',')]
    pub(crate) upstream_dns: Vec<SocketAddr>,

    /// Hosts file path used by the `/etc/hosts` fallback backend.
    #[arg(long, default_value = default_hosts_path(), env = "BASTIOND_HOSTS_FILE")]
    pub(crate) hosts_file: PathBuf,

    /// Override the schedule re-evaluation interval in seconds (for testing).
    #[arg(long, env = "BASTIOND_SCHEDULE_TICK_SECS", hide = true)]
    pub(crate) schedule_tick_secs: Option<NonZeroU64>,

    /// Browser extension policy and heartbeat enforcement mode.
    #[arg(long, value_enum, default_value_t = BrowserEnforcerMode::Auto, env = "BASTIOND_BROWSER_ENFORCER")]
    pub(crate) browser_enforcer: BrowserEnforcerMode,

    /// Path to the Native Messaging Host executable recorded in browser manifests.
    #[arg(long, default_value = default_nmh_binary_path(), env = "BASTIOND_NMH_BINARY")]
    pub(crate) nmh_binary: PathBuf,

    /// Chromium extension ID allowed by NMH manifests and Chromium policies.
    #[arg(long, env = "BASTIOND_CHROMIUM_EXTENSION_ID")]
    pub(crate) chromium_extension_id: Option<String>,

    /// Optional CRX update URL used to force-install the Chromium extension.
    #[arg(long, env = "BASTIOND_CHROMIUM_UPDATE_URL")]
    pub(crate) chromium_update_url: Option<String>,

    /// Firefox extension ID allowed by Mozilla NMH manifests and Firefox policies.
    #[arg(long, default_value = default_firefox_extension_id(), env = "BASTIOND_FIREFOX_EXTENSION_ID")]
    pub(crate) firefox_extension_id: String,

    /// Optional XPI install URL used to force-install the Firefox extension.
    #[arg(long, env = "BASTIOND_FIREFOX_INSTALL_URL")]
    pub(crate) firefox_install_url: Option<String>,

    /// Override filesystem root for browser policy files (for testing).
    #[arg(long, env = "BASTIOND_BROWSER_POLICY_ROOT", hide = true)]
    pub(crate) browser_policy_root: Option<PathBuf>,

    /// Override procfs root used for browser process discovery (for testing).
    #[arg(long, env = "BASTIOND_BROWSER_PROC_ROOT", hide = true)]
    pub(crate) browser_proc_root: Option<PathBuf>,

    /// Heartbeat staleness timeout in seconds.
    #[arg(long, default_value_t = 15, env = "BASTIOND_HEARTBEAT_TIMEOUT_SECS")]
    pub(crate) heartbeat_timeout_secs: u64,

    /// Grace period in seconds before terminating a previously connected browser whose heartbeat stopped.
    #[arg(long, default_value_t = 60, env = "BASTIOND_HEARTBEAT_GRACE_SECS")]
    pub(crate) heartbeat_grace_secs: u64,

    /// First-install window in seconds before terminating a browser that has never connected the extension.
    #[arg(long, default_value_t = 300, env = "BASTIOND_EXTENSION_INSTALL_GRACE_SECS")]
    pub(crate) extension_install_grace_secs: u64,

    /// Interval in seconds between heartbeat enforcement checks.
    #[arg(long, default_value_t = 2, env = "BASTIOND_HEARTBEAT_CHECK_SECS", hide = true)]
    pub(crate) heartbeat_check_secs: u64,

    /// Application-blocking enforcement backend.
    #[arg(long, value_enum, default_value_t = AppEnforcerMode::Auto, env = "BASTIOND_APP_ENFORCER")]
    pub(crate) app_enforcer: AppEnforcerMode,

    /// Clock tamper guard backend.
    #[arg(long, value_enum, default_value_t = ClockGuardMode::Auto, env = "BASTIOND_CLOCK_GUARD")]
    pub(crate) clock_guard: ClockGuardMode,

    /// File tamper guard backend.
    #[arg(long, value_enum, default_value_t = TamperGuardMode::Auto, env = "BASTIOND_TAMPER_GUARD")]
    pub(crate) tamper_guard: TamperGuardMode,

    /// Session-locking backend for Lockdown modes.
    #[arg(long, value_enum, default_value_t = SessionLockerMode::Auto, env = "BASTIOND_SESSION_LOCKER")]
    pub(crate) session_locker: SessionLockerMode,

    /// Active desktop window tracking backend.
    #[arg(long, value_enum, default_value_t = WindowTrackerMode::Auto, env = "BASTIOND_WINDOW_TRACKER")]
    pub(crate) window_tracker: WindowTrackerMode,

    /// Interval in seconds between active window polls for usage tracking (0 disables polling).
    #[arg(long, default_value_t = 5, env = "BASTIOND_STATS_POLL_SECS")]
    pub(crate) stats_poll_secs: u64,

    /// Interval in seconds between periodic enforcer tamper/drift checks.
    #[arg(long, default_value_t = 10, env = "BASTIOND_NFT_CHECK_SECS", hide = true)]
    pub(crate) nft_check_secs: u64,

    /// Check whether any blocks are currently locked (exits 1 if locked, 0 otherwise).
    #[arg(long)]
    pub(crate) check_locks: bool,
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
    let initial_needs_browser_policy = state.needs_browser_policy();
    let initial_frozen = state.active_frozen().cloned();
    let tamper_notify = Arc::new(Notify::new());
    let (enforcers, browser_controller) = match init_all_enforcers(
        args,
        &initial_snapshot,
        initial_needs_browser_policy,
        initial_frozen.as_ref(),
        Arc::clone(&tamper_notify),
    )
    .await
    {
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

    let state = Arc::new(Mutex::new(state));
    let apply_lock = Arc::new(AsyncMutex::new(()));
    let schedule_notify = Arc::new(Notify::new());
    let sync_config_notify = Arc::new(Notify::new());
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
        &sync_config_notify,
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
        sync_config_notify,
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
    sync_config_notify: &Arc<Notify>,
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
        (
            "lan-sync-listener",
            sync_service::spawn_sync_listener_loop(
                Arc::clone(state),
                enforcers.clone(),
                Arc::clone(apply_lock),
                Arc::clone(schedule_notify),
                Arc::clone(sync_config_notify),
                shutdown_rx.clone(),
            ),
        ),
    ];
    if args.stats_poll_secs > 0 {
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
        install_grace: Duration::from_secs(args.extension_install_grace_secs),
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
    initial_needs_browser_policy: bool,
    initial_frozen: Option<&FrozenSession>,
    tamper_notify: Arc<Notify>,
) -> Result<(Enforcers, Arc<dyn BrowserProcessController>)> {
    let web_enforcer = init_web_enforcer(args, initial_snapshot).await?;
    let (browser_policy, browser_controller) = match init_browser_enforcers(args, initial_needs_browser_policy).await {
        Ok(pair) => pair,
        Err(err) => {
            shutdown_web_enforcer(web_enforcer).await;
            return Err(err);
        }
    };
    let app_enforcer = match init_app_enforcer(args, initial_snapshot).await {
        Ok(enforcer) => enforcer,
        Err(err) => {
            shutdown_web_enforcer(web_enforcer).await;
            let _ = tokio::task::spawn_blocking(move || browser_policy.shutdown()).await;
            return Err(err);
        }
    };
    let tamper_guard = match init_tamper_guard(args, tamper_notify) {
        Ok(guard) => guard,
        Err(err) => {
            shutdown_web_enforcer(web_enforcer).await;
            let _ = tokio::task::spawn_blocking(move || browser_policy.shutdown()).await;
            shutdown_app_enforcer(app_enforcer).await;
            return Err(err);
        }
    };
    let session_locker = match init_session_locker(args, initial_frozen).await {
        Ok(locker) => locker,
        Err(err) => {
            shutdown_web_enforcer(web_enforcer).await;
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
    let clock_guard = check_locks_clock_guard(clock_mode);
    let clock = ClockTracker::new(clock_guard, boot_id.clone(), persisted);
    let now = clock.effective_now();
    let ctx = bastion_core::Context { now, local: clock.effective_local(), boot_id: &boot_id };
    let locked_count = count_locked_blocks(&blocks, &ctx);
    let has_active_frozen = frozen.is_some_and(|session| session.is_active(now));
    Ok(if locked_count > 0 || has_active_frozen { ExitCode::from(1) } else { ExitCode::SUCCESS })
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
            let (frozen_delay, break_delay, refill_delay, midnight_delay) = {
                let guard = state.lock().expect("daemon state mutex poisoned");
                let now = guard.effective_now();
                let local = guard.effective_local();
                let frozen_delay = guard.active_frozen().map(|session| {
                    let secs = u64::try_from(session.remaining_secs(now).max(0)).unwrap_or(0);
                    // Add 1s so effective_now is past session.end when woken, avoiding sub-second spin.
                    Duration::from_secs(secs.saturating_add(1).max(1))
                });
                let break_delay = guard.next_break_transition_delay(now, local);
                let refill_delay = guard.next_allowance_refill_delay(now, local);
                let midnight_delay = guard.seconds_until_next_midnight();
                (frozen_delay, break_delay, refill_delay, midnight_delay)
            };
            let mut delay = tick_delay.min(midnight_delay);
            if let Some(rem) = frozen_delay {
                delay = delay.min(rem);
            }
            if let Some(rem) = break_delay {
                delay = delay.min(rem);
            }
            if let Some(rem) = refill_delay {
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
                    let max_external_age = Duration::from_secs(clamped_secs.saturating_mul(2));
                    run_window_tracking_tick(
                        &state,
                        &enforcers,
                        &apply_lock,
                        &schedule_notify,
                        max_external_age,
                        poll_secs_u32,
                    )
                    .await;
                }
            }
        }
    })
}

async fn run_window_tracking_tick(
    state: &Arc<Mutex<DaemonState>>,
    enforcers: &Enforcers,
    apply_lock: &Arc<AsyncMutex<()>>,
    schedule_notify: &Arc<Notify>,
    max_external_age: Duration,
    poll_secs_u32: u32,
) {
    let tracker_active = enforcers.window_tracker.status().active;
    let bg_freshness = Duration::from_secs(u64::from(poll_secs_u32));
    let empty_excluded = std::collections::HashSet::new();
    let (fallback_needed, has_bg_app_blocks) = {
        let guard = state.lock().expect("daemon state mutex poisoned");
        (
            !tracker_active && guard.should_run_proc_allowance_fallback(max_external_age),
            if tracker_active {
                !guard.active_background_allowance_app_blocks_excluding(&empty_excluded).is_empty()
            } else {
                !guard.active_background_allowance_app_blocks(bg_freshness).is_empty()
            },
        )
    };
    if !tracker_active && !fallback_needed && !has_bg_app_blocks {
        return;
    }

    if is_session_locked(enforcers).await {
        return;
    }

    let window_opt = if tracker_active { poll_active_window(enforcers).await } else { None };

    if let Some(win) = window_opt {
        let (triggered, bg_blocks) = {
            let mut guard = state.lock().expect("daemon state mutex poisoned");
            match guard.record_active_window_usage_with_matches(&win, poll_secs_u32) {
                Ok((triggered, matched)) => {
                    let bg_blocks = guard.active_background_allowance_app_blocks_excluding(&matched);
                    (Ok(triggered), bg_blocks)
                }
                Err(err) => {
                    let bg_blocks = guard.active_background_allowance_app_blocks_excluding(&empty_excluded);
                    (Err(err), bg_blocks)
                }
            }
        };
        match triggered {
            Ok(triggered_blocks) if !triggered_blocks.is_empty() => {
                info!(
                    ?triggered_blocks,
                    app_id = %win.app_id,
                    "daily allowance exhausted via active window tracking"
                );
                if let Err(err) = server::sync_policy(state, enforcers, apply_lock).await {
                    error!(error = %err, "failed to apply policy after allowance exhaustion");
                }
                schedule_notify.notify_one();
            }
            Ok(_) => {}
            Err(err) => {
                warn!(error = %err, "failed to record active window usage");
            }
        }
        if !bg_blocks.is_empty() {
            run_proc_allowance_scan(
                state,
                enforcers,
                apply_lock,
                schedule_notify,
                poll_secs_u32,
                bg_blocks,
                true,
                "background allowance",
            )
            .await;
        }
        return;
    }

    let scan_plan = {
        let mut guard = state.lock().expect("daemon state mutex poisoned");
        if tracker_active {
            let bg_blocks = guard.active_background_allowance_app_blocks_excluding(&empty_excluded);
            (!bg_blocks.is_empty()).then_some((bg_blocks, true, "background allowance"))
        } else if guard.should_run_proc_allowance_fallback(max_external_age) {
            guard.note_proc_fallback_run();
            Some((guard.active_allowance_app_blocks(), false, "/proc fallback"))
        } else {
            let bg_blocks = guard.active_background_allowance_app_blocks(bg_freshness);
            (!bg_blocks.is_empty()).then_some((bg_blocks, true, "background allowance"))
        }
    };
    if let Some((blocks, only_subset, log_context)) = scan_plan {
        run_proc_allowance_scan(
            state,
            enforcers,
            apply_lock,
            schedule_notify,
            poll_secs_u32,
            blocks,
            only_subset,
            log_context,
        )
        .await;
    }
}

async fn is_session_locked(enforcers: &Enforcers) -> bool {
    let locker = Arc::clone(&enforcers.session_locker);
    match tokio::task::spawn_blocking(move || locker.is_session_locked()).await {
        Ok(Ok(true)) => {
            debug!("skipping allowance usage tick while session is locked");
            true
        }
        Ok(Ok(false)) => false,
        Ok(Err(err)) => {
            debug!(error = %err, "session lock check failed; proceeding as unlocked");
            false
        }
        Err(err) => {
            debug!(error = %err, "session lock check task failed; proceeding as unlocked");
            false
        }
    }
}

async fn poll_active_window(enforcers: &Enforcers) -> Option<bastion_platform::ActiveWindow> {
    let tracker = Arc::clone(&enforcers.window_tracker);
    match tokio::task::spawn_blocking(move || tracker.active_window()).await {
        Ok(Ok(win)) => win,
        Ok(Err(err)) => {
            warn!(error = %err, "active window poll failed");
            None
        }
        Err(err) => {
            warn!(error = %err, "active window poll task panicked");
            None
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared /proc scan helper for fallback and background-only allowance modes"
)]
async fn run_proc_allowance_scan(
    state: &Arc<Mutex<DaemonState>>,
    enforcers: &Enforcers,
    apply_lock: &Arc<AsyncMutex<()>>,
    schedule_notify: &Arc<Notify>,
    poll_secs_u32: u32,
    blocks: Vec<(bastion_core::BlockId, Vec<bastion_core::AppRule>)>,
    only_subset: bool,
    log_context: &str,
) {
    if blocks.is_empty() {
        return;
    }

    let only_blocks: Option<std::collections::HashSet<bastion_core::BlockId>> =
        only_subset.then(|| blocks.iter().map(|(id, _)| *id).collect());
    let needs_sha256 =
        blocks.iter().any(|(_, rules)| rules.iter().any(|r| matches!(r, bastion_core::AppRule::Sha256(_))));
    let scan_res = tokio::task::spawn_blocking(move || {
        let identities = crate::platform::scan_running_app_identities(needs_sha256);
        let mut resolved = std::collections::HashMap::new();
        for (block_id, rules) in blocks {
            let expanded = crate::platform::resolve_desktop_app_rules(&rules);
            if !expanded.is_empty() {
                resolved.insert(block_id, expanded);
            }
        }
        (identities, resolved)
    })
    .await;

    match scan_res {
        Ok((identities, resolved)) if !identities.is_empty() => {
            let triggered = {
                let borrowed: Vec<_> =
                    identities.iter().map(crate::platform::ScannedAppIdentity::as_identity).collect();
                let mut guard = state.lock().expect("daemon state mutex poisoned");
                guard.record_scanned_allowance_usage_filtered(&borrowed, &resolved, poll_secs_u32, only_blocks.as_ref())
            };
            match triggered {
                Ok(triggered_blocks) if !triggered_blocks.is_empty() => {
                    info!(?triggered_blocks, context = log_context, "daily allowance exhausted via /proc scanning");
                    if let Err(err) = server::sync_policy(state, enforcers, apply_lock).await {
                        error!(error = %err, "failed to apply policy after allowance exhaustion");
                    }
                    schedule_notify.notify_one();
                }
                Ok(_) => {}
                Err(err) => {
                    warn!(error = %err, context = log_context, "failed to record /proc app usage");
                }
            }
        }
        Ok(_) => {}
        Err(err) => {
            warn!(error = %err, context = log_context, "/proc allowance scan task panicked");
        }
    }
}

fn spawn_heartbeat_loop(
    state: Arc<Mutex<DaemonState>>,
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
                    let state = Arc::clone(&state);
                    let controller = Arc::clone(&controller);
                    let res = tokio::task::spawn_blocking(move || {
                        let mut guard = state.lock().expect("daemon state mutex poisoned");
                        guard.evaluate_browser_extensions(controller.as_ref())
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

fn next_tick_duration(override_secs: Option<NonZeroU64>) -> Duration {
    if let Some(secs) = override_secs {
        return Duration::from_secs(secs.get());
    }
    let second = u64::try_from(ZonedDateTime::now().second()).unwrap_or(0);
    let until_minute = Duration::from_secs(60u64.saturating_sub(second)) + Duration::from_millis(100);
    until_minute.max(Duration::from_secs(1))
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
    fn heartbeat_flag_defaults_and_overrides_match_spec() {
        let defaults = Args::try_parse_from(["bastiond"]).expect("default args");
        assert_eq!(defaults.heartbeat_timeout_secs, 15);
        assert_eq!(defaults.heartbeat_grace_secs, 60);
        assert_eq!(defaults.extension_install_grace_secs, 300);
        assert_eq!(defaults.heartbeat_check_secs, 2);

        let overridden = Args::try_parse_from([
            "bastiond",
            "--heartbeat-timeout-secs",
            "20",
            "--heartbeat-grace-secs",
            "90",
            "--extension-install-grace-secs",
            "120",
            "--heartbeat-check-secs",
            "3",
        ])
        .expect("override args");
        assert_eq!(overridden.heartbeat_timeout_secs, 20);
        assert_eq!(overridden.heartbeat_grace_secs, 90);
        assert_eq!(overridden.extension_install_grace_secs, 120);
        assert_eq!(overridden.heartbeat_check_secs, 3);
    }

    #[test]
    fn parses_app_enforcer_flag_variants() {
        let default_args = Args::try_parse_from(["bastiond"]).expect("default args");
        assert_eq!(default_args.app_enforcer, AppEnforcerMode::Auto);

        for (flag, expected) in [
            ("auto", AppEnforcerMode::Auto),
            ("fanotify", AppEnforcerMode::Fanotify),
            ("proc-connector", AppEnforcerMode::ProcConnector),
            ("process-monitor", AppEnforcerMode::ProcessMonitor),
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

        for (flag, expected) in [
            ("auto", ClockGuardMode::Auto),
            ("linux", ClockGuardMode::Linux),
            ("macos", ClockGuardMode::Macos),
            ("windows", ClockGuardMode::Windows),
            ("none", ClockGuardMode::None),
        ] {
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
            ("macos", SessionLockerMode::Macos),
            ("windows", SessionLockerMode::Windows),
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

    #[derive(Debug)]
    struct MockSessionLocker {
        locked: bool,
        queries: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl bastion_platform::SessionLocker for MockSessionLocker {
        fn apply(&self, _frozen: Option<&FrozenSession>) -> Result<(), bastion_platform::PlatformError> {
            Ok(())
        }

        fn shutdown(&self) -> Result<(), bastion_platform::PlatformError> {
            Ok(())
        }

        fn status(&self) -> bastion_platform::SessionLockerStatus {
            bastion_platform::SessionLockerStatus::default()
        }

        fn is_session_locked(&self) -> Result<bool, bastion_platform::PlatformError> {
            self.queries.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(self.locked)
        }
    }

    #[derive(Debug)]
    struct MockWindowTracker {
        active: bool,
        window: Option<bastion_platform::ActiveWindow>,
        polls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl bastion_platform::ActiveWindowTracker for MockWindowTracker {
        fn active_window(&self) -> Result<Option<bastion_platform::ActiveWindow>, bastion_platform::PlatformError> {
            self.polls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(self.window.clone())
        }

        fn status(&self) -> bastion_platform::WindowTrackerStatus {
            bastion_platform::WindowTrackerStatus {
                kind: if self.active {
                    bastion_platform::WindowTrackerKind::Hyprland
                } else {
                    bastion_platform::WindowTrackerKind::None
                },
                active: self.active,
                detail: None,
            }
        }
    }

    fn create_allowance_block(
        state: &mut DaemonState,
        name: &str,
        app_rule: &str,
        daily_limit_secs: u32,
        count_background: bool,
    ) -> bastion_core::BlockId {
        let mut settings = bastion_core::BlockSettings::new(name);
        settings.app_rules = vec![app_rule.parse().expect("parse app rule")];
        settings.allowance = Some(bastion_core::DailyAllowance {
            daily_limit_secs,
            count_background,
            refill_period: bastion_core::RefillPeriod::Daily,
        });
        let (resp, _) = state.handle(
            bastion_ipc::Request::CreateBlock { settings, lock: None },
            1000,
            bastion_platform::WebEnforcerStatus::default(),
            bastion_platform::BrowserPolicyStatus::default(),
            bastion_platform::AppEnforcerStatus::default(),
            bastion_platform::TamperGuardStatus::default(),
            bastion_platform::SessionLockerStatus::default(),
            bastion_platform::WindowTrackerStatus::default(),
        );
        let bastion_ipc::Response::Block(block) = resp else {
            panic!("expected block response");
        };
        block.id
    }

    fn make_test_state_with_allowance_block(
        app_rule: &str,
        daily_limit_secs: u32,
    ) -> (tempfile::TempDir, Arc<Mutex<DaemonState>>, bastion_core::BlockId) {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let store = Store::open(&dir.path().join("state.db")).expect("open store");
        let mut state = DaemonState::load(store, "boot-lock-test".to_owned()).expect("load state");
        let id = create_allowance_block(&mut state, "app-allowance", app_rule, daily_limit_secs, false);
        (dir, Arc::new(Mutex::new(state)), id)
    }

    fn block_used_secs(state: &Arc<Mutex<DaemonState>>, block_id: bastion_core::BlockId) -> u32 {
        let mut guard = state.lock().expect("state lock");
        let (resp, _) = guard.handle(
            bastion_ipc::Request::ListBlocks,
            1000,
            bastion_platform::WebEnforcerStatus::default(),
            bastion_platform::BrowserPolicyStatus::default(),
            bastion_platform::AppEnforcerStatus::default(),
            bastion_platform::TamperGuardStatus::default(),
            bastion_platform::SessionLockerStatus::default(),
            bastion_platform::WindowTrackerStatus::default(),
        );
        let bastion_ipc::Response::Blocks { blocks } = resp else {
            panic!("expected blocks response");
        };
        blocks.into_iter().find(|b| b.id == block_id).and_then(|b| b.allowance_status).map_or(0, |a| a.used_secs)
    }

    fn make_enforcers(
        session_locker: Arc<dyn bastion_platform::SessionLocker>,
        window_tracker: Arc<dyn bastion_platform::ActiveWindowTracker>,
    ) -> Enforcers {
        Enforcers {
            web: Arc::new(bastion_platform::NoopWebBlocker::new()),
            browser_policy: Arc::new(bastion_platform::NoopBrowserPolicyEnforcer::new()),
            app: Arc::new(bastion_platform::NoopAppBlocker::new()),
            tamper: Arc::new(bastion_platform::NoopTamperGuard::new()),
            session_locker,
            window_tracker,
        }
    }

    #[tokio::test]
    async fn window_tracking_tick_skips_active_window_usage_when_session_locked() {
        let (_dir, state, block_id) = make_test_state_with_allowance_block("firefox", 10);
        let lock_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let window_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let enforcers = make_enforcers(
            Arc::new(MockSessionLocker { locked: true, queries: Arc::clone(&lock_queries) }),
            Arc::new(MockWindowTracker {
                active: true,
                window: Some(bastion_platform::ActiveWindow {
                    app_id: "firefox".to_owned(),
                    process_name: Some("firefox".to_owned()),
                    exe_path: None,
                    title: None,
                }),
                polls: Arc::clone(&window_polls),
            }),
        );
        let apply_lock = Arc::new(AsyncMutex::new(()));
        let schedule_notify = Arc::new(Notify::new());

        run_window_tracking_tick(&state, &enforcers, &apply_lock, &schedule_notify, Duration::from_secs(10), 10).await;

        assert_eq!(lock_queries.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(window_polls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(block_used_secs(&state, block_id), 0);
    }

    #[tokio::test]
    async fn window_tracking_tick_records_active_window_usage_when_session_unlocked() {
        let (_dir, state, block_id) = make_test_state_with_allowance_block("firefox", 60);
        let lock_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let window_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let enforcers = make_enforcers(
            Arc::new(MockSessionLocker { locked: false, queries: Arc::clone(&lock_queries) }),
            Arc::new(MockWindowTracker {
                active: true,
                window: Some(bastion_platform::ActiveWindow {
                    app_id: "firefox".to_owned(),
                    process_name: Some("firefox".to_owned()),
                    exe_path: None,
                    title: None,
                }),
                polls: Arc::clone(&window_polls),
            }),
        );
        let apply_lock = Arc::new(AsyncMutex::new(()));
        let schedule_notify = Arc::new(Notify::new());

        run_window_tracking_tick(&state, &enforcers, &apply_lock, &schedule_notify, Duration::from_secs(10), 5).await;

        assert_eq!(lock_queries.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(window_polls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(block_used_secs(&state, block_id), 5);
    }

    #[cfg(target_os = "linux")]
    struct ChildGuard(std::process::Child);

    #[cfg(target_os = "linux")]
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn window_tracking_tick_skips_proc_fallback_when_session_locked() {
        let child = ChildGuard(std::process::Command::new("sleep").arg("30").spawn().expect("spawn sleep"));
        let child_comm = std::fs::read_to_string(format!("/proc/{}/comm", child.0.id())).expect("read child comm");
        let (_dir, state, block_id) = make_test_state_with_allowance_block(child_comm.trim(), 60);
        let lock_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let window_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let enforcers = make_enforcers(
            Arc::new(MockSessionLocker { locked: true, queries: Arc::clone(&lock_queries) }),
            Arc::new(MockWindowTracker { active: false, window: None, polls: Arc::clone(&window_polls) }),
        );
        let apply_lock = Arc::new(AsyncMutex::new(()));
        let schedule_notify = Arc::new(Notify::new());

        assert!(state.lock().expect("state lock").should_run_proc_allowance_fallback(Duration::from_secs(10)));

        run_window_tracking_tick(&state, &enforcers, &apply_lock, &schedule_notify, Duration::from_secs(10), 5).await;

        assert_eq!(lock_queries.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(window_polls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(block_used_secs(&state, block_id), 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn window_tracking_tick_runs_proc_fallback_when_session_unlocked() {
        let child = ChildGuard(std::process::Command::new("sleep").arg("30").spawn().expect("spawn sleep"));
        let child_comm = std::fs::read_to_string(format!("/proc/{}/comm", child.0.id())).expect("read child comm");
        let (_dir, state, block_id) = make_test_state_with_allowance_block(child_comm.trim(), 60);
        let lock_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let window_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let enforcers = make_enforcers(
            Arc::new(MockSessionLocker { locked: false, queries: Arc::clone(&lock_queries) }),
            Arc::new(MockWindowTracker { active: false, window: None, polls: Arc::clone(&window_polls) }),
        );
        let apply_lock = Arc::new(AsyncMutex::new(()));
        let schedule_notify = Arc::new(Notify::new());

        assert!(state.lock().expect("state lock").should_run_proc_allowance_fallback(Duration::from_secs(10)));

        run_window_tracking_tick(&state, &enforcers, &apply_lock, &schedule_notify, Duration::from_secs(10), 5).await;

        assert_eq!(lock_queries.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(window_polls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(block_used_secs(&state, block_id), 5);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn window_tracking_tick_scans_background_apps_without_double_counting_or_counting_fg_only() {
        let child = ChildGuard(std::process::Command::new("sleep").arg("30").spawn().expect("spawn sleep"));
        let child_comm = std::fs::read_to_string(format!("/proc/{}/comm", child.0.id())).expect("read child comm");
        let comm = child_comm.trim();

        let dir = tempfile::TempDir::new().expect("temp dir");
        let store = Store::open(&dir.path().join("state.db")).expect("open store");
        let mut daemon_state = DaemonState::load(store, "boot-bg-scan".to_owned()).expect("load state");
        let bg_id = create_allowance_block(&mut daemon_state, "bg-app", comm, 60, true);
        let fg_only_id = create_allowance_block(&mut daemon_state, "fg-only-app", comm, 60, false);
        let state = Arc::new(Mutex::new(daemon_state));

        let lock_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let window_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let apply_lock = Arc::new(AsyncMutex::new(()));
        let schedule_notify = Arc::new(Notify::new());

        // When another window is focused, only count_background: true block drains via /proc.
        let other_window_enforcers = make_enforcers(
            Arc::new(MockSessionLocker { locked: false, queries: Arc::clone(&lock_queries) }),
            Arc::new(MockWindowTracker {
                active: true,
                window: Some(bastion_platform::ActiveWindow {
                    app_id: "other-app".to_owned(),
                    process_name: Some("other-app".to_owned()),
                    exe_path: None,
                    title: None,
                }),
                polls: Arc::clone(&window_polls),
            }),
        );
        run_window_tracking_tick(
            &state,
            &other_window_enforcers,
            &apply_lock,
            &schedule_notify,
            Duration::from_secs(10),
            5,
        )
        .await;
        assert_eq!(block_used_secs(&state, bg_id), 5);
        assert_eq!(block_used_secs(&state, fg_only_id), 0);

        // When the app itself IS focused, both drain by 5s once (no double-counting bg_id).
        let focused_enforcers = make_enforcers(
            Arc::new(MockSessionLocker { locked: false, queries: Arc::clone(&lock_queries) }),
            Arc::new(MockWindowTracker {
                active: true,
                window: Some(bastion_platform::ActiveWindow {
                    app_id: comm.to_owned(),
                    process_name: Some(comm.to_owned()),
                    exe_path: None,
                    title: None,
                }),
                polls: Arc::clone(&window_polls),
            }),
        );
        run_window_tracking_tick(&state, &focused_enforcers, &apply_lock, &schedule_notify, Duration::from_secs(10), 5)
            .await;
        assert_eq!(block_used_secs(&state, bg_id), 10);
        assert_eq!(block_used_secs(&state, fg_only_id), 5);

        // When session is locked, background app scanning is also skipped.
        let locked_enforcers = make_enforcers(
            Arc::new(MockSessionLocker { locked: true, queries: Arc::clone(&lock_queries) }),
            Arc::new(MockWindowTracker {
                active: true,
                window: Some(bastion_platform::ActiveWindow {
                    app_id: "other-app".to_owned(),
                    process_name: Some("other-app".to_owned()),
                    exe_path: None,
                    title: None,
                }),
                polls: Arc::clone(&window_polls),
            }),
        );
        run_window_tracking_tick(&state, &locked_enforcers, &apply_lock, &schedule_notify, Duration::from_secs(10), 5)
            .await;
        assert_eq!(block_used_secs(&state, bg_id), 10);
        assert_eq!(block_used_secs(&state, fg_only_id), 5);
        drop(dir);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn active_tracker_returning_none_keeps_fg_only_and_skips_fg_blocks() {
        let child = ChildGuard(std::process::Command::new("sleep").arg("30").spawn().expect("spawn sleep"));
        let child_comm = std::fs::read_to_string(format!("/proc/{}/comm", child.0.id())).expect("read child comm");
        let comm = child_comm.trim();

        let dir = tempfile::TempDir::new().expect("temp dir");
        let store = Store::open(&dir.path().join("state.db")).expect("open store");
        let mut daemon_state = DaemonState::load(store, "boot-tracker-none".to_owned()).expect("load state");
        let bg_id = create_allowance_block(&mut daemon_state, "bg-app", comm, 60, true);
        let fg_only_id = create_allowance_block(&mut daemon_state, "fg-only-app", comm, 60, false);
        let state = Arc::new(Mutex::new(daemon_state));

        let lock_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let window_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let enforcers = make_enforcers(
            Arc::new(MockSessionLocker { locked: false, queries: Arc::clone(&lock_queries) }),
            Arc::new(MockWindowTracker { active: true, window: None, polls: Arc::clone(&window_polls) }),
        );
        let apply_lock = Arc::new(AsyncMutex::new(()));
        let schedule_notify = Arc::new(Notify::new());

        run_window_tracking_tick(&state, &enforcers, &apply_lock, &schedule_notify, Duration::from_secs(10), 5).await;

        assert_eq!(window_polls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(block_used_secs(&state, bg_id), 5);
        assert_eq!(block_used_secs(&state, fg_only_id), 0);
        assert_eq!(
            state.lock().expect("state lock").app_allowance_tracking_mode(true, Duration::from_secs(15)),
            bastion_ipc::AppAllowanceTrackingMode::ForegroundOnly
        );
        drop(dir);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unfocusing_background_app_credits_immediately_on_next_tick() {
        let child = ChildGuard(std::process::Command::new("sleep").arg("30").spawn().expect("spawn sleep"));
        let child_comm = std::fs::read_to_string(format!("/proc/{}/comm", child.0.id())).expect("read child comm");
        let comm = child_comm.trim();

        let dir = tempfile::TempDir::new().expect("temp dir");
        let store = Store::open(&dir.path().join("state.db")).expect("open store");
        let mut daemon_state = DaemonState::load(store, "boot-unfocus".to_owned()).expect("load state");
        let bg_id = create_allowance_block(&mut daemon_state, "bg-app", comm, 60, true);
        let state = Arc::new(Mutex::new(daemon_state));

        let lock_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let window_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let apply_lock = Arc::new(AsyncMutex::new(()));
        let schedule_notify = Arc::new(Notify::new());

        // Tick 1: app is focused -> credited 5s via foreground window tracking.
        let focused = make_enforcers(
            Arc::new(MockSessionLocker { locked: false, queries: Arc::clone(&lock_queries) }),
            Arc::new(MockWindowTracker {
                active: true,
                window: Some(bastion_platform::ActiveWindow {
                    app_id: comm.to_owned(),
                    process_name: Some(comm.to_owned()),
                    exe_path: None,
                    title: None,
                }),
                polls: Arc::clone(&window_polls),
            }),
        );
        run_window_tracking_tick(&state, &focused, &apply_lock, &schedule_notify, Duration::from_secs(10), 5).await;
        assert_eq!(block_used_secs(&state, bg_id), 5);

        // Tick 2 (immediately after unfocusing): credited +5s via /proc with no dropped tick.
        let unfocused = make_enforcers(
            Arc::new(MockSessionLocker { locked: false, queries: Arc::clone(&lock_queries) }),
            Arc::new(MockWindowTracker {
                active: true,
                window: Some(bastion_platform::ActiveWindow {
                    app_id: "other-app".to_owned(),
                    process_name: Some("other-app".to_owned()),
                    exe_path: None,
                    title: None,
                }),
                polls: Arc::clone(&window_polls),
            }),
        );
        run_window_tracking_tick(&state, &unfocused, &apply_lock, &schedule_notify, Duration::from_secs(10), 5).await;
        assert_eq!(block_used_secs(&state, bg_id), 10);
        drop(dir);
    }
}
