//! OS-specific daemon paths, privilege checks, boot ID, signal handling, and enforcer wiring.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use bastion_core::{FrozenSession, PolicySnapshot};
use bastion_platform::{
    ActiveWindowTracker, AppBlocker, BrowserPolicyEnforcer, BrowserProcessController, ClockGuard, NoopAppBlocker,
    NoopBrowserPolicyEnforcer, NoopBrowserProcessController, NoopClockGuard, NoopSessionLocker, NoopTamperGuard,
    NoopWebBlocker, NoopWindowTracker, SessionLocker, TamperGuard, WebBlocker,
};
use bastion_platform_common::{DEFAULT_BLOCKED_TTL_SECS, DEFAULT_HOSTS_PATH, DnsConfig};
use tokio::sync::Notify;
use tracing::{info, warn};

use crate::{
    AppEnforcerMode, Args, BrowserEnforcerMode, ClockGuardMode, SessionLockerMode, TamperGuardMode, WebEnforcerMode,
    WindowTrackerMode,
};

#[cfg(target_os = "linux")]
mod imp {
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use anyhow::{Context as _, Result, bail};
    use bastion_core::{FrozenSession, PolicySnapshot};
    use bastion_platform::{
        ActiveWindowTracker, AppBlocker, BrowserPolicyEnforcer, BrowserProcessController, ClockGuard, NoopAppBlocker,
        NoopClockGuard, NoopSessionLocker, SessionLocker, TamperGuard, WebBlocker,
    };
    use bastion_platform_common::{DnsConfig, HostsWebBlocker};
    use bastion_platform_linux::{
        BYPASS_FWMARK, BoottimeClockGuard, BrowserPolicyConfig, DEFAULT_CHROMIUM_EXTENSION_ID,
        DEFAULT_FIREFOX_EXTENSION_ID, DEFAULT_NMH_BINARY_PATH, DEFAULT_NMH_HOST_NAME, DnsNftablesWebBlocker,
        FanotifyAppBlocker, LinuxBrowserPolicyEnforcer, LinuxClockGuard, LinuxTamperGuard, LinuxWindowTracker,
        LogindSessionLocker, ProcConnectorAppBlocker, ProcfsBrowserController, discover_upstreams, linux_hosts_blocker,
    };
    use tokio::sync::Notify;
    use tracing::warn;

    use crate::{AppEnforcerMode, Args, ClockGuardMode, SessionLockerMode};

    pub(super) const DEFAULT_NMH_BINARY: &str = DEFAULT_NMH_BINARY_PATH;
    pub(super) const DEFAULT_FIREFOX_EXT_ID: &str = DEFAULT_FIREFOX_EXTENSION_ID;

    pub(super) fn is_privileged() -> bool {
        rustix::process::geteuid().is_root()
    }

    pub(super) fn default_socket_path() -> PathBuf {
        if is_privileged() {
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

    pub(super) fn default_db_path() -> PathBuf {
        if is_privileged() {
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

    pub(super) fn read_boot_id() -> Result<String> {
        let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let trimmed = raw.trim().to_owned();
        anyhow::ensure!(!trimmed.is_empty(), "/proc/sys/kernel/random/boot_id was empty");
        Ok(trimmed)
    }

    pub(super) fn hosts_blocker(path: &Path) -> HostsWebBlocker {
        linux_hosts_blocker(path)
    }

    pub(super) fn discover_dns_upstreams() -> Vec<SocketAddr> {
        discover_upstreams()
    }

    pub(super) const UPSTREAM_MARK: Option<u32> = Some(BYPASS_FWMARK);

    pub(super) async fn start_dns_blocker(config: DnsConfig, _hosts_file: &Path) -> Result<Arc<dyn WebBlocker>> {
        let blocker = DnsNftablesWebBlocker::start(config).await?;
        Ok(Arc::new(blocker))
    }

    pub(super) fn browser_policy_enforcer(args: &Args) -> Arc<dyn BrowserPolicyEnforcer> {
        let config = BrowserPolicyConfig {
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
        };
        Arc::new(LinuxBrowserPolicyEnforcer::new(config))
    }

    pub(super) fn browser_process_controller(args: &Args) -> Arc<dyn BrowserProcessController> {
        match &args.browser_proc_root {
            Some(root) => Arc::new(ProcfsBrowserController::with_proc_root(root)),
            None => Arc::new(ProcfsBrowserController::new()),
        }
    }

    pub(super) async fn init_app_enforcer(
        args: &Args,
        initial_snapshot: &PolicySnapshot,
    ) -> Result<Arc<dyn AppBlocker>> {
        match args.app_enforcer {
            AppEnforcerMode::None => unreachable!("handled by caller"),
            AppEnforcerMode::Fanotify => {
                let enforcer: Arc<dyn AppBlocker> = Arc::new(FanotifyAppBlocker::start()?);
                super::apply_initial_app_or_shutdown(enforcer, initial_snapshot).await
            }
            AppEnforcerMode::ProcConnector => {
                let enforcer: Arc<dyn AppBlocker> = Arc::new(ProcConnectorAppBlocker::start()?);
                super::apply_initial_app_or_shutdown(enforcer, initial_snapshot).await
            }
            AppEnforcerMode::ProcessMonitor => {
                bail!("--app-enforcer process-monitor is only supported on macOS and Windows")
            }
            AppEnforcerMode::Auto => {
                if !is_privileged() {
                    let enforcer: Arc<dyn AppBlocker> =
                        Arc::new(NoopAppBlocker::with_detail("running unprivileged; app enforcement disabled"));
                    return super::apply_initial_app_or_shutdown(enforcer, initial_snapshot).await;
                }
                match FanotifyAppBlocker::start() {
                    Ok(fanotify) => {
                        let fanotify_arc: Arc<dyn AppBlocker> = Arc::new(fanotify);
                        match super::apply_initial_app(&fanotify_arc, initial_snapshot).await {
                            Ok(()) => return Ok(fanotify_arc),
                            Err(err) => {
                                warn!(
                                    error = %err,
                                    "initial fanotify app policy apply failed; falling back to proc_connector"
                                );
                                super::shutdown_app_enforcer(fanotify_arc).await;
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
                        match super::apply_initial_app(&proc_cn_arc, initial_snapshot).await {
                            Ok(()) => return Ok(proc_cn_arc),
                            Err(err) => {
                                warn!(
                                    error = %err,
                                    "initial proc_connector app policy apply failed; falling back to noop"
                                );
                                super::shutdown_app_enforcer(proc_cn_arc).await;
                                Arc::new(NoopAppBlocker::with_detail(format!("app enforcement unavailable: {err}")))
                            }
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "proc_connector app enforcer unavailable; falling back to noop");
                        Arc::new(NoopAppBlocker::with_detail(format!("app enforcement unavailable: {err}")))
                    }
                };
                super::apply_initial_app_or_shutdown(fallback, initial_snapshot).await
            }
        }
    }

    pub(super) fn init_clock_guard(args: &Args, clock_jump_notify: Arc<Notify>) -> Result<Arc<dyn ClockGuard>> {
        let cb: bastion_platform_linux::clock_guard::JumpCallback = Arc::new(move || {
            clock_jump_notify.notify_one();
        });
        match args.clock_guard {
            ClockGuardMode::None => unreachable!("handled by caller"),
            ClockGuardMode::Linux => {
                let guard = LinuxClockGuard::start(Some(cb)).context("failed to start Linux clock guard")?;
                Ok(Arc::new(guard))
            }
            ClockGuardMode::Macos => bail!("--clock-guard macos is only supported on macOS"),
            ClockGuardMode::Windows => bail!("--clock-guard windows is only supported on Windows"),
            ClockGuardMode::Auto => match LinuxClockGuard::start(Some(cb)) {
                Ok(guard) => Ok(Arc::new(guard)),
                Err(err) => {
                    warn!(error = %err, "Linux clock guard unavailable; falling back to noop");
                    Ok(Arc::new(NoopClockGuard::with_detail(format!("clock guard unavailable: {err}"))))
                }
            },
        }
    }

    pub(super) fn check_locks_clock_guard(clock_mode: ClockGuardMode) -> Arc<dyn ClockGuard> {
        if clock_mode == ClockGuardMode::None {
            Arc::new(NoopClockGuard::new())
        } else {
            Arc::new(BoottimeClockGuard::new())
        }
    }

    pub(super) fn start_tamper_guard(tamper_notify: Arc<Notify>) -> Result<Arc<dyn TamperGuard>> {
        let cb: bastion_platform_linux::tamper::TamperCallback = Arc::new(move || {
            tamper_notify.notify_one();
        });
        let guard = LinuxTamperGuard::start(Some(cb)).context("failed to start Linux tamper guard")?;
        Ok(Arc::new(guard))
    }

    pub(super) async fn init_session_locker(
        args: &Args,
        initial_frozen: Option<&FrozenSession>,
    ) -> Result<Arc<dyn SessionLocker>> {
        match args.session_locker {
            SessionLockerMode::None => unreachable!("handled by caller"),
            SessionLockerMode::Logind => {
                let logind = tokio::task::spawn_blocking(LogindSessionLocker::start)
                    .await
                    .context("logind session locker start task panicked")?
                    .context("failed to start logind session locker")?;
                let locker: Arc<dyn SessionLocker> = Arc::new(logind);
                super::apply_initial_session_locker_or_shutdown(locker, initial_frozen).await
            }
            SessionLockerMode::Macos => bail!("--session-locker macos is only supported on macOS"),
            SessionLockerMode::Windows => bail!("--session-locker windows is only supported on Windows"),
            SessionLockerMode::Auto => {
                if !is_privileged() {
                    let locker: Arc<dyn SessionLocker> =
                        Arc::new(NoopSessionLocker::with_detail("running unprivileged; session locking disabled"));
                    return super::apply_initial_session_locker_or_shutdown(locker, initial_frozen).await;
                }
                let started = tokio::task::spawn_blocking(LogindSessionLocker::start)
                    .await
                    .context("logind session locker start task panicked")?;
                let locker: Arc<dyn SessionLocker> = match started {
                    Ok(logind) => {
                        let logind_arc: Arc<dyn SessionLocker> = Arc::new(logind);
                        match super::apply_initial_session_locker(&logind_arc, initial_frozen).await {
                            Ok(()) => return Ok(logind_arc),
                            Err(err) => {
                                warn!(
                                    error = %err,
                                    "initial logind session locker apply failed; falling back to noop"
                                );
                                super::shutdown_session_locker(logind_arc).await;
                                Arc::new(NoopSessionLocker::with_detail(format!("session locker unavailable: {err}")))
                            }
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "logind session locker unavailable; falling back to noop");
                        Arc::new(NoopSessionLocker::with_detail(format!("session locker unavailable: {err}")))
                    }
                };
                super::apply_initial_session_locker_or_shutdown(locker, initial_frozen).await
            }
        }
    }

    pub(super) fn detect_window_tracker() -> Arc<dyn ActiveWindowTracker> {
        Arc::new(LinuxWindowTracker::detect())
    }

    pub(super) fn scan_running_app_identities(needs_sha256: bool) -> Vec<super::ScannedAppIdentity> {
        let cache = needs_sha256.then(|| std::sync::Mutex::new(bastion_platform_linux::Sha256Cache::new()));
        bastion_platform_linux::scan_running_processes_in(
            std::path::Path::new("/proc"),
            std::process::id(),
            cache.as_ref(),
        )
        .into_iter()
        .map(|id| super::ScannedAppIdentity {
            exe: id.exe,
            comm: id.comm,
            sha256: id.sha256,
            flatpak_id: id.flatpak_id,
            snap_name: id.snap_name,
            appimage_path: id.appimage_path,
            desktop_id: id.desktop_id,
        })
        .collect()
    }

    pub(super) fn resolve_desktop_app_rules(rules: &[bastion_core::AppRule]) -> Vec<bastion_core::AppRule> {
        let desktop_ids: Vec<String> = rules
            .iter()
            .filter_map(|rule| match rule {
                bastion_core::AppRule::Desktop(id) => Some(id.clone()),
                _ => None,
            })
            .collect();
        if desktop_ids.is_empty() {
            return Vec::new();
        }
        bastion_platform_linux::DesktopResolver::new().resolve_many(&desktop_ids)
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use anyhow::{Context as _, Result, bail};
    use bastion_core::{FrozenSession, PolicySnapshot};
    use bastion_platform::{
        ActiveWindowTracker, AppBlocker, BrowserPolicyEnforcer, BrowserProcessController, ClockGuard, NoopAppBlocker,
        NoopClockGuard, NoopSessionLocker, SessionLocker, TamperGuard, WebBlocker,
    };
    use bastion_platform_common::{DnsConfig, HostsWebBlocker};
    use bastion_platform_macos::{
        DEFAULT_CHROMIUM_EXTENSION_ID, DEFAULT_FIREFOX_EXTENSION_ID, DEFAULT_NMH_BINARY_PATH, DEFAULT_NMH_HOST_NAME,
        DnsPfWebBlocker, MacosAppBlocker, MacosBrowserController, MacosBrowserPolicyConfig, MacosBrowserPolicyEnforcer,
        MacosClockGuard, MacosSessionLocker, MacosTamperGuard, MacosWindowTracker, discover_macos_upstreams,
        macos_hosts_blocker,
    };
    use tokio::sync::Notify;
    use tracing::warn;

    use crate::{AppEnforcerMode, Args, ClockGuardMode, SessionLockerMode};

    pub(super) const DEFAULT_NMH_BINARY: &str = DEFAULT_NMH_BINARY_PATH;
    pub(super) const DEFAULT_FIREFOX_EXT_ID: &str = DEFAULT_FIREFOX_EXTENSION_ID;

    pub(super) fn is_privileged() -> bool {
        rustix::process::geteuid().is_root()
    }

    pub(super) fn default_socket_path() -> PathBuf {
        if is_privileged() {
            return PathBuf::from("/var/run/bastiond/bastiond.sock");
        }
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
            && !runtime_dir.is_empty()
        {
            return PathBuf::from(runtime_dir).join("bastiond.sock");
        }
        let uid = rustix::process::geteuid().as_raw();
        PathBuf::from(format!("/tmp/bastiond-{uid}.sock"))
    }

    pub(super) fn default_db_path() -> PathBuf {
        if is_privileged() {
            return PathBuf::from("/Library/Application Support/Bastion/state.db");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home).join("Library/Application Support/bastiond/state.db");
        }
        let uid = rustix::process::geteuid().as_raw();
        PathBuf::from(format!("/tmp/bastiond-{uid}.db"))
    }

    pub(super) fn read_boot_id() -> Result<String> {
        if let Ok(output) = std::process::Command::new("sysctl").args(["-n", "kern.bootsessionuuid"]).output()
            && output.status.success()
        {
            let trimmed = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
        let output = std::process::Command::new("sysctl").args(["-n", "kern.boottime"]).output()?;
        anyhow::ensure!(output.status.success(), "sysctl -n kern.boottime failed");
        let raw = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        anyhow::ensure!(!raw.is_empty(), "sysctl -n kern.boottime was empty");
        Ok(raw)
    }

    pub(super) fn hosts_blocker(path: &Path) -> HostsWebBlocker {
        macos_hosts_blocker(path)
    }

    pub(super) fn discover_dns_upstreams() -> Vec<SocketAddr> {
        discover_macos_upstreams()
    }

    pub(super) const UPSTREAM_MARK: Option<u32> = None;

    pub(super) async fn start_dns_blocker(config: DnsConfig, _hosts_file: &Path) -> Result<Arc<dyn WebBlocker>> {
        let blocker = DnsPfWebBlocker::start(config).await?;
        Ok(Arc::new(blocker))
    }

    pub(super) fn browser_policy_enforcer(args: &Args) -> Arc<dyn BrowserPolicyEnforcer> {
        let config = MacosBrowserPolicyConfig {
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
        };
        Arc::new(MacosBrowserPolicyEnforcer::new(config))
    }

    pub(super) fn browser_process_controller(_args: &Args) -> Arc<dyn BrowserProcessController> {
        Arc::new(MacosBrowserController::new())
    }

    pub(super) async fn init_app_enforcer(
        args: &Args,
        initial_snapshot: &PolicySnapshot,
    ) -> Result<Arc<dyn AppBlocker>> {
        match args.app_enforcer {
            AppEnforcerMode::None => unreachable!("handled by caller"),
            AppEnforcerMode::Fanotify => bail!("--app-enforcer fanotify is only supported on Linux"),
            AppEnforcerMode::ProcConnector => bail!("--app-enforcer proc-connector is only supported on Linux"),
            AppEnforcerMode::ProcessMonitor => {
                let enforcer: Arc<dyn AppBlocker> = Arc::new(MacosAppBlocker::start()?);
                super::apply_initial_app_or_shutdown(enforcer, initial_snapshot).await
            }
            AppEnforcerMode::Auto => {
                if !is_privileged() {
                    let enforcer: Arc<dyn AppBlocker> =
                        Arc::new(NoopAppBlocker::with_detail("running unprivileged; app enforcement disabled"));
                    return super::apply_initial_app_or_shutdown(enforcer, initial_snapshot).await;
                }
                let fallback: Arc<dyn AppBlocker> = match MacosAppBlocker::start() {
                    Ok(blocker) => {
                        let arc: Arc<dyn AppBlocker> = Arc::new(blocker);
                        match super::apply_initial_app(&arc, initial_snapshot).await {
                            Ok(()) => return Ok(arc),
                            Err(err) => {
                                warn!(error = %err, "initial macOS app policy apply failed; falling back to noop");
                                super::shutdown_app_enforcer(arc).await;
                                Arc::new(NoopAppBlocker::with_detail(format!("app enforcement unavailable: {err}")))
                            }
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "macOS app enforcer unavailable; falling back to noop");
                        Arc::new(NoopAppBlocker::with_detail(format!("app enforcement unavailable: {err}")))
                    }
                };
                super::apply_initial_app_or_shutdown(fallback, initial_snapshot).await
            }
        }
    }

    pub(super) fn init_clock_guard(args: &Args, clock_jump_notify: Arc<Notify>) -> Result<Arc<dyn ClockGuard>> {
        let cb: bastion_platform_macos::clock_guard::JumpCallback = Arc::new(move || {
            clock_jump_notify.notify_one();
        });
        match args.clock_guard {
            ClockGuardMode::None => unreachable!("handled by caller"),
            ClockGuardMode::Linux => bail!("--clock-guard linux is only supported on Linux"),
            ClockGuardMode::Windows => bail!("--clock-guard windows is only supported on Windows"),
            ClockGuardMode::Macos => {
                let guard = MacosClockGuard::start(Some(cb)).context("failed to start macOS clock guard")?;
                Ok(Arc::new(guard))
            }
            ClockGuardMode::Auto => match MacosClockGuard::start(Some(cb)) {
                Ok(guard) => Ok(Arc::new(guard)),
                Err(err) => {
                    warn!(error = %err, "macOS clock guard unavailable; falling back to noop");
                    Ok(Arc::new(NoopClockGuard::with_detail(format!("clock guard unavailable: {err}"))))
                }
            },
        }
    }

    pub(super) fn check_locks_clock_guard(_clock_mode: ClockGuardMode) -> Arc<dyn ClockGuard> {
        Arc::new(NoopClockGuard::new())
    }

    pub(super) fn start_tamper_guard(tamper_notify: Arc<Notify>) -> Result<Arc<dyn TamperGuard>> {
        let cb: bastion_platform_macos::tamper::TamperCallback = Arc::new(move || {
            tamper_notify.notify_one();
        });
        let guard = MacosTamperGuard::start(Some(cb)).context("failed to start macOS tamper guard")?;
        Ok(Arc::new(guard))
    }

    pub(super) async fn init_session_locker(
        args: &Args,
        initial_frozen: Option<&FrozenSession>,
    ) -> Result<Arc<dyn SessionLocker>> {
        match args.session_locker {
            SessionLockerMode::None => unreachable!("handled by caller"),
            SessionLockerMode::Logind => bail!("--session-locker logind is only supported on Linux"),
            SessionLockerMode::Windows => bail!("--session-locker windows is only supported on Windows"),
            SessionLockerMode::Macos => {
                let locker_inner = tokio::task::spawn_blocking(MacosSessionLocker::start)
                    .await
                    .context("macOS session locker start task panicked")?
                    .context("failed to start macOS session locker")?;
                let locker: Arc<dyn SessionLocker> = Arc::new(locker_inner);
                super::apply_initial_session_locker_or_shutdown(locker, initial_frozen).await
            }
            SessionLockerMode::Auto => {
                if !is_privileged() {
                    let locker: Arc<dyn SessionLocker> =
                        Arc::new(NoopSessionLocker::with_detail("running unprivileged; session locking disabled"));
                    return super::apply_initial_session_locker_or_shutdown(locker, initial_frozen).await;
                }
                let started = tokio::task::spawn_blocking(MacosSessionLocker::start)
                    .await
                    .context("macOS session locker start task panicked")?;
                let locker: Arc<dyn SessionLocker> = match started {
                    Ok(locker_inner) => {
                        let locker_arc: Arc<dyn SessionLocker> = Arc::new(locker_inner);
                        match super::apply_initial_session_locker(&locker_arc, initial_frozen).await {
                            Ok(()) => return Ok(locker_arc),
                            Err(err) => {
                                warn!(
                                    error = %err,
                                    "initial macOS session locker apply failed; falling back to noop"
                                );
                                super::shutdown_session_locker(locker_arc).await;
                                Arc::new(NoopSessionLocker::with_detail(format!("session locker unavailable: {err}")))
                            }
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "macOS session locker unavailable; falling back to noop");
                        Arc::new(NoopSessionLocker::with_detail(format!("session locker unavailable: {err}")))
                    }
                };
                super::apply_initial_session_locker_or_shutdown(locker, initial_frozen).await
            }
        }
    }

    pub(super) fn detect_window_tracker() -> Arc<dyn ActiveWindowTracker> {
        Arc::new(MacosWindowTracker::new())
    }

    pub(super) fn scan_running_app_identities(_needs_sha256: bool) -> Vec<super::ScannedAppIdentity> {
        Vec::new()
    }

    pub(super) fn resolve_desktop_app_rules(_rules: &[bastion_core::AppRule]) -> Vec<bastion_core::AppRule> {
        Vec::new()
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, OnceLock};

    use anyhow::{Context as _, Result, bail};
    use bastion_core::{FrozenSession, PolicySnapshot};
    use bastion_platform::{
        ActiveWindowTracker, AppBlocker, BrowserPolicyEnforcer, BrowserProcessController, ClockGuard, NoopAppBlocker,
        NoopClockGuard, NoopSessionLocker, SessionLocker, TamperGuard, WebBlocker,
    };
    use bastion_platform_common::{DnsConfig, HostsWebBlocker};
    use bastion_platform_windows::{
        DEFAULT_CHROMIUM_EXTENSION_ID, DEFAULT_FIREFOX_EXTENSION_ID, DEFAULT_NMH_BINARY_PATH, DEFAULT_NMH_HOST_NAME,
        DnsWfpWebBlocker, RegistryValue, WindowsAppBlocker, WindowsBrowserController, WindowsBrowserPolicyConfig,
        WindowsBrowserPolicyEnforcer, WindowsClockGuard, WindowsSessionLocker, WindowsTamperGuard,
        WindowsWindowTracker, discover_windows_upstreams, parse_reg_query_value, windows_hosts_blocker,
    };
    use tokio::sync::Notify;
    use tracing::warn;

    use crate::{AppEnforcerMode, Args, ClockGuardMode, SessionLockerMode};

    pub(super) const DEFAULT_NMH_BINARY: &str = DEFAULT_NMH_BINARY_PATH;
    pub(super) const DEFAULT_FIREFOX_EXT_ID: &str = DEFAULT_FIREFOX_EXTENSION_ID;

    pub(super) fn is_privileged() -> bool {
        static PRIVILEGED: OnceLock<bool> = OnceLock::new();
        *PRIVILEGED.get_or_init(|| {
            let groups = std::process::Command::new("whoami")
                .args(["/groups", "/fo", "csv", "/nh"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            let user = std::process::Command::new("whoami")
                .args(["/user", "/fo", "csv", "/nh"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            super::parse_windows_privileged(&groups, &user)
        })
    }

    pub(super) fn default_socket_path() -> PathBuf {
        PathBuf::from(r"\\.\pipe\bastiond")
    }

    pub(super) fn default_db_path() -> PathBuf {
        if is_privileged() {
            if let Ok(program_data) = std::env::var("ProgramData")
                && !program_data.trim().is_empty()
            {
                return PathBuf::from(program_data).join("Bastion").join("state.db");
            }
            return PathBuf::from(r"C:\ProgramData\Bastion\state.db");
        }
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
            && !local_app_data.trim().is_empty()
        {
            return PathBuf::from(local_app_data).join("Bastion").join("state.db");
        }
        std::env::temp_dir().join("bastiond-state.db")
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "Windows boot identity always falls back to the host ID; signature matches Linux and macOS"
    )]
    pub(super) fn read_boot_id() -> Result<String> {
        if let Ok(output) = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')",
            ])
            .output()
            && output.status.success()
        {
            let trimmed = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
        if let Ok(output) = std::process::Command::new("reg")
            .args(["query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid"])
            .output()
            && output.status.success()
        {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(RegistryValue::Sz(guid)) = parse_reg_query_value(&stdout, Some("MachineGuid"))
                && !guid.trim().is_empty()
            {
                return Ok(format!("win-{guid}"));
            }
        }
        let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "windows-host".to_owned());
        Ok(format!("win-{host}"))
    }

    pub(super) fn hosts_blocker(path: &Path) -> HostsWebBlocker {
        windows_hosts_blocker(path)
    }

    pub(super) fn discover_dns_upstreams() -> Vec<SocketAddr> {
        discover_windows_upstreams()
    }

    pub(super) const UPSTREAM_MARK: Option<u32> = None;

    pub(super) async fn start_dns_blocker(config: DnsConfig, hosts_file: &Path) -> Result<Arc<dyn WebBlocker>> {
        let blocker = DnsWfpWebBlocker::start(config).await?.with_hosts_blocker(windows_hosts_blocker(hosts_file));
        Ok(Arc::new(blocker))
    }

    pub(super) fn browser_policy_enforcer(args: &Args) -> Arc<dyn BrowserPolicyEnforcer> {
        let config = WindowsBrowserPolicyConfig {
            root_dir: args.browser_policy_root.clone().unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\Bastion")),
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
        };
        Arc::new(WindowsBrowserPolicyEnforcer::new(config))
    }

    pub(super) fn browser_process_controller(_args: &Args) -> Arc<dyn BrowserProcessController> {
        Arc::new(WindowsBrowserController::new())
    }

    pub(super) async fn init_app_enforcer(
        args: &Args,
        initial_snapshot: &PolicySnapshot,
    ) -> Result<Arc<dyn AppBlocker>> {
        match args.app_enforcer {
            AppEnforcerMode::None => unreachable!("handled by caller"),
            AppEnforcerMode::Fanotify => bail!("--app-enforcer fanotify is only supported on Linux"),
            AppEnforcerMode::ProcConnector => bail!("--app-enforcer proc-connector is only supported on Linux"),
            AppEnforcerMode::ProcessMonitor => {
                let enforcer: Arc<dyn AppBlocker> = Arc::new(WindowsAppBlocker::start()?);
                super::apply_initial_app_or_shutdown(enforcer, initial_snapshot).await
            }
            AppEnforcerMode::Auto => {
                if !is_privileged() {
                    let enforcer: Arc<dyn AppBlocker> =
                        Arc::new(NoopAppBlocker::with_detail("running unprivileged; app enforcement disabled"));
                    return super::apply_initial_app_or_shutdown(enforcer, initial_snapshot).await;
                }
                let fallback: Arc<dyn AppBlocker> = match WindowsAppBlocker::start() {
                    Ok(blocker) => {
                        let arc: Arc<dyn AppBlocker> = Arc::new(blocker);
                        match super::apply_initial_app(&arc, initial_snapshot).await {
                            Ok(()) => return Ok(arc),
                            Err(err) => {
                                warn!(error = %err, "initial Windows app policy apply failed; falling back to noop");
                                super::shutdown_app_enforcer(arc).await;
                                Arc::new(NoopAppBlocker::with_detail(format!("app enforcement unavailable: {err}")))
                            }
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "Windows app enforcer unavailable; falling back to noop");
                        Arc::new(NoopAppBlocker::with_detail(format!("app enforcement unavailable: {err}")))
                    }
                };
                super::apply_initial_app_or_shutdown(fallback, initial_snapshot).await
            }
        }
    }

    pub(super) fn init_clock_guard(args: &Args, clock_jump_notify: Arc<Notify>) -> Result<Arc<dyn ClockGuard>> {
        let cb: bastion_platform_windows::clock_guard::JumpCallback = Arc::new(move || {
            clock_jump_notify.notify_one();
        });
        match args.clock_guard {
            ClockGuardMode::None => unreachable!("handled by caller"),
            ClockGuardMode::Linux => bail!("--clock-guard linux is only supported on Linux"),
            ClockGuardMode::Macos => bail!("--clock-guard macos is only supported on macOS"),
            ClockGuardMode::Windows => {
                let guard = WindowsClockGuard::start(Some(cb)).context("failed to start Windows clock guard")?;
                Ok(Arc::new(guard))
            }
            ClockGuardMode::Auto => match WindowsClockGuard::start(Some(cb)) {
                Ok(guard) => Ok(Arc::new(guard)),
                Err(err) => {
                    warn!(error = %err, "Windows clock guard unavailable; falling back to noop");
                    Ok(Arc::new(NoopClockGuard::with_detail(format!("clock guard unavailable: {err}"))))
                }
            },
        }
    }

    pub(super) fn check_locks_clock_guard(_clock_mode: ClockGuardMode) -> Arc<dyn ClockGuard> {
        Arc::new(NoopClockGuard::new())
    }

    pub(super) fn start_tamper_guard(tamper_notify: Arc<Notify>) -> Result<Arc<dyn TamperGuard>> {
        let cb: bastion_platform_windows::tamper::TamperCallback = Arc::new(move || {
            tamper_notify.notify_one();
        });
        let guard = WindowsTamperGuard::start(Some(cb)).context("failed to start Windows tamper guard")?;
        Ok(Arc::new(guard))
    }

    pub(super) async fn init_session_locker(
        args: &Args,
        initial_frozen: Option<&FrozenSession>,
    ) -> Result<Arc<dyn SessionLocker>> {
        match args.session_locker {
            SessionLockerMode::None => unreachable!("handled by caller"),
            SessionLockerMode::Logind => bail!("--session-locker logind is only supported on Linux"),
            SessionLockerMode::Macos => bail!("--session-locker macos is only supported on macOS"),
            SessionLockerMode::Windows => {
                let locker_inner = tokio::task::spawn_blocking(WindowsSessionLocker::start)
                    .await
                    .context("Windows session locker start task panicked")?
                    .context("failed to start Windows session locker")?;
                let locker: Arc<dyn SessionLocker> = Arc::new(locker_inner);
                super::apply_initial_session_locker_or_shutdown(locker, initial_frozen).await
            }
            SessionLockerMode::Auto => {
                if !is_privileged() {
                    let locker: Arc<dyn SessionLocker> =
                        Arc::new(NoopSessionLocker::with_detail("running unprivileged; session locking disabled"));
                    return super::apply_initial_session_locker_or_shutdown(locker, initial_frozen).await;
                }
                let started = tokio::task::spawn_blocking(WindowsSessionLocker::start)
                    .await
                    .context("Windows session locker start task panicked")?;
                let locker: Arc<dyn SessionLocker> = match started {
                    Ok(locker_inner) => {
                        let locker_arc: Arc<dyn SessionLocker> = Arc::new(locker_inner);
                        match super::apply_initial_session_locker(&locker_arc, initial_frozen).await {
                            Ok(()) => return Ok(locker_arc),
                            Err(err) => {
                                warn!(
                                    error = %err,
                                    "initial Windows session locker apply failed; falling back to noop"
                                );
                                super::shutdown_session_locker(locker_arc).await;
                                Arc::new(NoopSessionLocker::with_detail(format!("session locker unavailable: {err}")))
                            }
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "Windows session locker unavailable; falling back to noop");
                        Arc::new(NoopSessionLocker::with_detail(format!("session locker unavailable: {err}")))
                    }
                };
                super::apply_initial_session_locker_or_shutdown(locker, initial_frozen).await
            }
        }
    }

    pub(super) fn detect_window_tracker() -> Arc<dyn ActiveWindowTracker> {
        Arc::new(WindowsWindowTracker::new())
    }

    pub(super) fn scan_running_app_identities(_needs_sha256: bool) -> Vec<super::ScannedAppIdentity> {
        Vec::new()
    }

    pub(super) fn resolve_desktop_app_rules(_rules: &[bastion_core::AppRule]) -> Vec<bastion_core::AppRule> {
        Vec::new()
    }
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_privileged(groups_csv: &str, user_csv: &str) -> bool {
    let is_system =
        user_csv.to_ascii_uppercase().contains("S-1-5-18") || groups_csv.to_ascii_uppercase().contains("S-1-5-18");
    if is_system {
        return true;
    }
    for line in groups_csv.lines() {
        let upper = line.to_ascii_uppercase();
        if upper.contains("S-1-5-32-544") && upper.contains("ENABLED") && !upper.contains("DENY ONLY") {
            return true;
        }
    }
    false
}

pub(crate) fn is_privileged() -> bool {
    imp::is_privileged()
}

pub(crate) fn default_socket_path() -> PathBuf {
    imp::default_socket_path()
}

pub(crate) fn default_db_path() -> PathBuf {
    imp::default_db_path()
}

pub(crate) const fn default_hosts_path() -> &'static str {
    DEFAULT_HOSTS_PATH
}

pub(crate) const fn default_nmh_binary_path() -> &'static str {
    imp::DEFAULT_NMH_BINARY
}

pub(crate) const fn default_firefox_extension_id() -> &'static str {
    imp::DEFAULT_FIREFOX_EXT_ID
}

pub(crate) fn read_boot_id() -> Result<String> {
    imp::read_boot_id()
}

pub(crate) async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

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

    #[cfg(windows)]
    {
        let _ = tokio::signal::ctrl_c().await;
        info!("received Ctrl-C shutdown signal");
    }
}

fn build_dns_config(args: &Args) -> Result<DnsConfig> {
    if !args.dns_listen.is_ipv4() {
        bail!("--dns-listen must be an IPv4 socket address (got `{}`)", args.dns_listen);
    }
    let listen_v6 = Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), args.dns_listen.port()));
    let upstreams =
        if args.upstream_dns.is_empty() { imp::discover_dns_upstreams() } else { args.upstream_dns.clone() };
    Ok(DnsConfig {
        listen_v4: args.dns_listen,
        listen_v6,
        upstreams,
        upstream_mark: imp::UPSTREAM_MARK,
        blocked_ttl: DEFAULT_BLOCKED_TTL_SECS,
    })
}

async fn apply_initial_web(enforcer: &Arc<dyn WebBlocker>, snapshot: &PolicySnapshot) -> Result<()> {
    let enforcer_ref = Arc::clone(enforcer);
    let snapshot = snapshot.clone();
    tokio::task::spawn_blocking(move || enforcer_ref.apply(&snapshot))
        .await
        .context("initial web policy apply task panicked")
        .and_then(|res| res.context("failed to apply initial web policy"))
}

pub(crate) async fn shutdown_web_enforcer(enforcer: Arc<dyn WebBlocker>) {
    let _ = tokio::task::spawn_blocking(move || enforcer.shutdown()).await;
}

async fn apply_initial_web_or_shutdown(
    enforcer: Arc<dyn WebBlocker>,
    initial_snapshot: &PolicySnapshot,
) -> Result<Arc<dyn WebBlocker>> {
    if let Err(err) = apply_initial_web(&enforcer, initial_snapshot).await {
        shutdown_web_enforcer(enforcer).await;
        return Err(err);
    }
    Ok(enforcer)
}

pub(crate) async fn init_web_enforcer(args: &Args, initial_snapshot: &PolicySnapshot) -> Result<Arc<dyn WebBlocker>> {
    match args.web_enforcer {
        WebEnforcerMode::None => {
            let enforcer: Arc<dyn WebBlocker> =
                Arc::new(NoopWebBlocker::with_detail("disabled via --web-enforcer none"));
            apply_initial_web_or_shutdown(enforcer, initial_snapshot).await
        }
        WebEnforcerMode::Hosts => {
            let enforcer: Arc<dyn WebBlocker> = Arc::new(imp::hosts_blocker(&args.hosts_file));
            apply_initial_web_or_shutdown(enforcer, initial_snapshot).await
        }
        WebEnforcerMode::Dns => {
            let config = build_dns_config(args)?;
            let enforcer = imp::start_dns_blocker(config, &args.hosts_file).await?;
            apply_initial_web_or_shutdown(enforcer, initial_snapshot).await
        }
        WebEnforcerMode::Auto => {
            if !is_privileged() {
                let enforcer: Arc<dyn WebBlocker> =
                    Arc::new(NoopWebBlocker::with_detail("running unprivileged; web enforcement disabled"));
                return apply_initial_web_or_shutdown(enforcer, initial_snapshot).await;
            }
            let config = build_dns_config(args)?;
            match imp::start_dns_blocker(config, &args.hosts_file).await {
                Ok(dns_arc) => match apply_initial_web(&dns_arc, initial_snapshot).await {
                    Ok(()) => return Ok(dns_arc),
                    Err(err) => {
                        warn!(error = %err, "initial DNS firewall policy apply failed; falling back to hosts file");
                        shutdown_web_enforcer(dns_arc).await;
                    }
                },
                Err(err) => {
                    warn!(error = %err, "DNS firewall enforcer unavailable; falling back to hosts file");
                }
            }
            let fallback: Arc<dyn WebBlocker> = Arc::new(imp::hosts_blocker(&args.hosts_file));
            apply_initial_web_or_shutdown(fallback, initial_snapshot).await
        }
    }
}

pub(crate) fn is_heartbeat_enforcement_enabled(args: &Args) -> bool {
    match args.browser_enforcer {
        BrowserEnforcerMode::None => false,
        BrowserEnforcerMode::Enforce => true,
        BrowserEnforcerMode::Auto => is_privileged(),
    }
}

pub(crate) async fn init_browser_enforcers(
    args: &Args,
    active_web_blocks: bool,
) -> Result<(Arc<dyn BrowserPolicyEnforcer>, Arc<dyn BrowserProcessController>)> {
    let (policy_enforcer, process_controller): (Arc<dyn BrowserPolicyEnforcer>, Arc<dyn BrowserProcessController>) =
        match args.browser_enforcer {
            BrowserEnforcerMode::None => (
                Arc::new(NoopBrowserPolicyEnforcer::with_detail("disabled via --browser-enforcer none")),
                Arc::new(NoopBrowserProcessController::new()),
            ),
            BrowserEnforcerMode::Enforce => (imp::browser_policy_enforcer(args), imp::browser_process_controller(args)),
            BrowserEnforcerMode::Auto => {
                if is_privileged() {
                    (imp::browser_policy_enforcer(args), imp::browser_process_controller(args))
                } else if args.browser_policy_root.is_some() {
                    (imp::browser_policy_enforcer(args), Arc::new(NoopBrowserProcessController::new()))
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

pub(crate) async fn shutdown_app_enforcer(enforcer: Arc<dyn AppBlocker>) {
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

pub(crate) async fn init_app_enforcer(args: &Args, initial_snapshot: &PolicySnapshot) -> Result<Arc<dyn AppBlocker>> {
    if args.app_enforcer == AppEnforcerMode::None {
        let enforcer: Arc<dyn AppBlocker> = Arc::new(NoopAppBlocker::with_detail("disabled via --app-enforcer none"));
        return apply_initial_app_or_shutdown(enforcer, initial_snapshot).await;
    }
    imp::init_app_enforcer(args, initial_snapshot).await
}

pub(crate) fn init_clock_guard(args: &Args, clock_jump_notify: Arc<Notify>) -> Result<Arc<dyn ClockGuard>> {
    if args.clock_guard == ClockGuardMode::None {
        return Ok(Arc::new(NoopClockGuard::with_detail("disabled via --clock-guard none")));
    }
    imp::init_clock_guard(args, clock_jump_notify)
}

pub(crate) fn check_locks_clock_guard(clock_mode: ClockGuardMode) -> Arc<dyn ClockGuard> {
    imp::check_locks_clock_guard(clock_mode)
}

pub(crate) fn init_tamper_guard(args: &Args, tamper_notify: Arc<Notify>) -> Result<Arc<dyn TamperGuard>> {
    match args.tamper_guard {
        TamperGuardMode::None => Ok(Arc::new(NoopTamperGuard::with_detail("disabled via --tamper-guard none"))),
        TamperGuardMode::Enforce => imp::start_tamper_guard(tamper_notify),
        TamperGuardMode::Auto => {
            let should_enable = is_privileged()
                || args.hosts_file != Path::new(default_hosts_path())
                || args.browser_policy_root.is_some();
            if !should_enable {
                return Ok(Arc::new(NoopTamperGuard::with_detail(
                    "running unprivileged without managed file overrides; tamper guard disabled",
                )));
            }
            match imp::start_tamper_guard(tamper_notify) {
                Ok(guard) => Ok(guard),
                Err(err) => {
                    warn!(error = %err, "tamper guard unavailable; falling back to noop");
                    Ok(Arc::new(NoopTamperGuard::with_detail(format!("tamper guard unavailable: {err}"))))
                }
            }
        }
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

pub(crate) async fn init_session_locker(
    args: &Args,
    initial_frozen: Option<&FrozenSession>,
) -> Result<Arc<dyn SessionLocker>> {
    if args.session_locker == SessionLockerMode::None {
        let locker: Arc<dyn SessionLocker> =
            Arc::new(NoopSessionLocker::with_detail("disabled via --session-locker none"));
        return apply_initial_session_locker_or_shutdown(locker, initial_frozen).await;
    }
    imp::init_session_locker(args, initial_frozen).await
}

pub(crate) fn init_window_tracker(args: &Args) -> Arc<dyn ActiveWindowTracker> {
    match args.window_tracker {
        WindowTrackerMode::None => Arc::new(NoopWindowTracker::with_detail("disabled via --window-tracker none")),
        WindowTrackerMode::Auto => imp::detect_window_tracker(),
    }
}

/// Owned application identity returned by the daemon's running-process fallback scanner.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ScannedAppIdentity {
    pub(crate) exe: Option<PathBuf>,
    pub(crate) comm: String,
    pub(crate) sha256: Option<String>,
    pub(crate) flatpak_id: Option<String>,
    pub(crate) snap_name: Option<String>,
    pub(crate) appimage_path: Option<PathBuf>,
    pub(crate) desktop_id: Option<String>,
}

impl ScannedAppIdentity {
    pub(crate) fn as_identity(&self) -> bastion_core::AppIdentity<'_> {
        bastion_core::AppIdentity {
            exe: self.exe.as_deref(),
            comm: &self.comm,
            sha256: self.sha256.as_deref(),
            flatpak_id: self.flatpak_id.as_deref(),
            snap_name: self.snap_name.as_deref(),
            appimage_path: self.appimage_path.as_deref(),
            desktop_id: self.desktop_id.as_deref(),
            android_package: None,
        }
    }
}

pub(crate) fn scan_running_app_identities(needs_sha256: bool) -> Vec<ScannedAppIdentity> {
    imp::scan_running_app_identities(needs_sha256)
}

pub(crate) fn resolve_desktop_app_rules(rules: &[bastion_core::AppRule]) -> Vec<bastion_core::AppRule> {
    imp::resolve_desktop_app_rules(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_privilege_parser_checks_admin_enabled_and_system() {
        let elevated_groups =
            r#""BUILTIN\Administrators","Alias","S-1-5-32-544","Mandatory group, Enabled by default, Enabled group""#;
        let denied_groups = r#""BUILTIN\Administrators","Alias","S-1-5-32-544","Group used for deny only""#;
        let normal_user = r#""CORP\alice","S-1-5-21-100-200-300-1001""#;
        let system_user = r#""nt authority\system","S-1-5-18""#;

        assert!(parse_windows_privileged(elevated_groups, normal_user));
        assert!(!parse_windows_privileged(denied_groups, normal_user));
        assert!(parse_windows_privileged("", system_user));
        assert!(!parse_windows_privileged("", normal_user));
    }
}
