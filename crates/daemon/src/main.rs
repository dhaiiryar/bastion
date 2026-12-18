//! `bastiond`: the privileged daemon that owns all bastion state and policy decisions.

mod heartbeat;
mod server;
mod state;
mod store;

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use bastion_core::PolicySnapshot;
use bastion_platform::{
    AppBlocker, BrowserPolicyEnforcer, BrowserProcessController, NoopAppBlocker, NoopBrowserPolicyEnforcer,
    NoopBrowserProcessController, NoopWebBlocker, WebBlocker,
};
use bastion_platform_linux::{
    BYPASS_FWMARK, BrowserPolicyConfig, DEFAULT_CHROMIUM_EXTENSION_ID, DEFAULT_FIREFOX_EXTENSION_ID,
    DEFAULT_HOSTS_PATH, DEFAULT_NMH_BINARY_PATH, DEFAULT_NMH_HOST_NAME, DnsConfig, DnsNftablesWebBlocker,
    FanotifyAppBlocker, HostsWebBlocker, LinuxBrowserPolicyEnforcer, ProcConnectorAppBlocker, ProcfsBrowserController,
    discover_upstreams,
};
use clap::{Parser, ValueEnum};
use jiff::ZonedDateTime;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::heartbeat::HeartbeatConfig;
use crate::server::Enforcers;
use crate::state::{DaemonState, read_boot_id};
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
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let args = Args::parse();
    let socket_path = args.socket.clone().unwrap_or_else(default_socket_path);
    let db_path = args.db.clone().unwrap_or_else(default_db_path);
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
    let heartbeat_enforcement_enabled = is_heartbeat_enforcement_enabled(&args);

    let store = Store::open(&db_path)?;
    let state = DaemonState::load_with_config(store, boot_id.clone(), heartbeat_config, heartbeat_enforcement_enabled)?;
    info!(
        version = env!("CARGO_PKG_VERSION"),
        boot_id = %boot_id,
        db = %db_path.display(),
        blocks = state.block_count(),
        "loaded daemon state"
    );

    let initial_snapshot = state.policy_snapshot();
    let web_enforcer = init_enforcer(&args, &initial_snapshot).await?;
    let (browser_policy, browser_controller) =
        match init_browser_enforcers(&args, initial_snapshot.has_active_web_blocks()).await {
            Ok(pair) => pair,
            Err(err) => {
                shutdown_enforcer(web_enforcer).await;
                return Err(err);
            }
        };
    let app_enforcer = match init_app_enforcer(&args, &initial_snapshot).await {
        Ok(enforcer) => enforcer,
        Err(err) => {
            shutdown_enforcer(web_enforcer).await;
            let _ = tokio::task::spawn_blocking(move || browser_policy.shutdown()).await;
            return Err(err);
        }
    };
    let enforcers = Enforcers { web: web_enforcer, browser_policy, app: app_enforcer };

    let tracker = state.heartbeat_tracker();
    let state = Arc::new(Mutex::new(state));
    let apply_lock = Arc::new(AsyncMutex::new(()));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn({
        let shutdown_tx = shutdown_tx.clone();
        async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        }
    });

    let ticker_handle = spawn_schedule_ticker(
        Arc::clone(&state),
        enforcers.clone(),
        Arc::clone(&apply_lock),
        shutdown_rx.clone(),
        args.schedule_tick_secs,
    );
    let heartbeat_handle = spawn_heartbeat_loop(
        Arc::clone(&state),
        tracker,
        browser_controller,
        shutdown_rx.clone(),
        Duration::from_secs(args.heartbeat_check_secs.max(1)),
    );

    let serve_result =
        server::serve(&socket_path, Arc::clone(&state), enforcers.clone(), Arc::clone(&apply_lock), shutdown_rx).await;

    let _ = shutdown_tx.send(true);
    if let Err(err) = ticker_handle.await {
        warn!(error = %err, "schedule-ticker task panicked");
    }
    if let Err(err) = heartbeat_handle.await {
        warn!(error = %err, "heartbeat-enforcer task panicked");
    }
    shutdown_all_enforcers(&enforcers, &apply_lock).await;

    serve_result
}

fn spawn_schedule_ticker(
    state: Arc<Mutex<DaemonState>>,
    enforcers: Enforcers,
    apply_lock: Arc<AsyncMutex<()>>,
    mut shutdown_rx: watch::Receiver<bool>,
    tick_override: Option<NonZeroU64>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let delay = next_tick_duration(tick_override);
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(delay) => {
                    if let Err(err) = server::sync_policy(&state, &enforcers, &apply_lock).await {
                        error!(error = %err, "failed to apply policy on schedule tick");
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

async fn shutdown_all_enforcers(enforcers: &Enforcers, apply_lock: &AsyncMutex<()>) {
    let _apply_guard = apply_lock.lock().await;
    match tokio::task::spawn_blocking({
        let enforcers = enforcers.clone();
        move || (enforcers.web.shutdown(), enforcers.browser_policy.shutdown(), enforcers.app.shutdown())
    })
    .await
    {
        Ok((web_shutdown, browser_shutdown, app_shutdown)) => {
            if let Err(err) = web_shutdown {
                warn!(error = %err, "web enforcer shutdown failed");
            }
            if let Err(err) = browser_shutdown {
                warn!(error = %err, "browser policy enforcer shutdown failed");
            }
            if let Err(err) = app_shutdown {
                warn!(error = %err, "app enforcer shutdown failed");
            }
        }
        Err(err) => warn!(error = %err, "enforcer shutdown task panicked"),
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
}
