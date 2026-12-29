//! IPC listener (Unix sockets on Unix, named pipes on Windows) and per-connection request loop.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result};
use bastion_ipc::{IpcError, Request, Response, read_frame, server_handshake, write_frame};
use bastion_platform::{
    ActiveWindowTracker, AppBlocker, AppEnforcerStatus, BrowserPolicyEnforcer, BrowserPolicyStatus, PlatformError,
    SessionLocker, SessionLockerStatus, TamperGuard, TamperGuardStatus, WebBlocker, WebEnforcerStatus,
    WindowTrackerStatus,
};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(windows)]
use tokio::net::windows::named_pipe::ServerOptions;
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tracing::{debug, error, info, warn};

use crate::state::DaemonState;

#[derive(Clone, Debug)]
pub(crate) struct Enforcers {
    pub(crate) web: Arc<dyn WebBlocker>,
    pub(crate) browser_policy: Arc<dyn BrowserPolicyEnforcer>,
    pub(crate) app: Arc<dyn AppBlocker>,
    pub(crate) tamper: Arc<dyn TamperGuard>,
    pub(crate) session_locker: Arc<dyn SessionLocker>,
    pub(crate) window_tracker: Arc<dyn ActiveWindowTracker>,
}

struct SuppressGuard<'a>(&'a dyn TamperGuard);

impl<'a> SuppressGuard<'a> {
    fn new(tamper: &'a dyn TamperGuard) -> Self {
        tamper.set_suppressed(true);
        Self(tamper)
    }
}

impl Drop for SuppressGuard<'_> {
    fn drop(&mut self) {
        self.0.set_suppressed(false);
    }
}

pub(crate) fn collect_managed_paths(web: &dyn WebBlocker, browser_policy: &dyn BrowserPolicyEnforcer) -> Vec<PathBuf> {
    let mut paths = web.managed_paths();
    paths.extend(browser_policy.managed_paths());
    paths
}

/// Serializes policy snapshot reads and enforcer application so older snapshots cannot overwrite newer ones.
pub(crate) async fn sync_policy(
    state: &Arc<Mutex<DaemonState>>,
    enforcers: &Enforcers,
    apply_lock: &Arc<AsyncMutex<()>>,
) -> Result<(), PlatformError> {
    let _apply_guard = apply_lock.lock().await;
    let _suppress = SuppressGuard::new(enforcers.tamper.as_ref());
    let (snapshot, needs_browser_policy, active_frozen, has_protections) = {
        let guard = state.lock().expect("daemon state mutex poisoned");
        let snapshot = guard.policy_snapshot();
        let needs_browser_policy = guard.needs_browser_policy();
        let active_frozen = guard.active_frozen().cloned();
        let has_protections = guard.has_active_protections();
        if let Err(err) = guard.persist_clock_anchor() {
            warn!(error = %err, "failed to persist clock anchor");
        }
        (snapshot, needs_browser_policy, active_frozen, has_protections)
    };
    let web_ref = Arc::clone(&enforcers.web);
    let browser_ref = Arc::clone(&enforcers.browser_policy);
    let app_ref = Arc::clone(&enforcers.app);
    let tamper_ref = Arc::clone(&enforcers.tamper);
    let session_locker_ref = Arc::clone(&enforcers.session_locker);
    tokio::task::spawn_blocking(move || {
        let web_apply = web_ref.apply(&snapshot);
        let browser_apply = browser_ref.apply(needs_browser_policy);
        let app_apply = app_ref.apply(&snapshot);
        let session_apply = session_locker_ref.apply(active_frozen.as_ref());
        if web_apply.is_err()
            && let Err(err) = &browser_apply
        {
            warn!(error = %err, "browser policy apply also failed");
        }
        if (web_apply.is_err() || browser_apply.is_err())
            && let Err(err) = &app_apply
        {
            warn!(error = %err, "app enforcer apply also failed");
        }
        if (web_apply.is_err() || browser_apply.is_err() || app_apply.is_err())
            && let Err(err) = &session_apply
        {
            warn!(error = %err, "session locker apply also failed");
        }
        web_apply?;
        browser_apply?;
        app_apply?;
        session_apply?;

        let managed_paths = collect_managed_paths(web_ref.as_ref(), browser_ref.as_ref());
        if let Err(err) = tamper_ref.update_targets(&managed_paths, has_protections) {
            warn!(error = %err, "failed to update tamper guard targets");
        }
        Ok(())
    })
    .await
    .map_err(|err| PlatformError::Unavailable(format!("enforcer apply task panicked: {err}")))?
}

/// Checks and repairs any tampered enforcement state under `apply_lock` with tamper suppression active.
pub(crate) async fn repair_policy(
    state: &Arc<Mutex<DaemonState>>,
    enforcers: &Enforcers,
    apply_lock: &Arc<AsyncMutex<()>>,
) -> Result<bool, PlatformError> {
    let _apply_guard = apply_lock.lock().await;
    let _suppress = SuppressGuard::new(enforcers.tamper.as_ref());
    let (snapshot, needs_browser_policy, has_protections) = {
        let guard = state.lock().expect("daemon state mutex poisoned");
        let snapshot = guard.policy_snapshot();
        let needs_browser_policy = guard.needs_browser_policy();
        let has_protections = guard.has_active_protections();
        if let Err(err) = guard.persist_clock_anchor() {
            warn!(error = %err, "failed to persist clock anchor");
        }
        (snapshot, needs_browser_policy, has_protections)
    };
    let web_ref = Arc::clone(&enforcers.web);
    let browser_ref = Arc::clone(&enforcers.browser_policy);
    let tamper_ref = Arc::clone(&enforcers.tamper);
    tokio::task::spawn_blocking(move || {
        let web_repair = web_ref.repair(&snapshot);
        let browser_repair = browser_ref.repair(needs_browser_policy);
        if web_repair.is_err()
            && let Err(err) = &browser_repair
        {
            warn!(error = %err, "browser policy repair also failed");
        }
        let web_repaired = web_repair?;
        let browser_repaired = browser_repair?;
        let repaired = web_repaired || browser_repaired;
        if repaired || has_protections {
            if repaired {
                tamper_ref.record_repair();
                warn!(web_repaired, browser_repaired, "repaired tampered enforcement state");
            }
            let managed_paths = collect_managed_paths(web_ref.as_ref(), browser_ref.as_ref());
            if let Err(err) = tamper_ref.update_targets(&managed_paths, has_protections) {
                warn!(error = %err, "failed to refresh tamper guard targets");
            }
        }
        Ok(repaired)
    })
    .await
    .map_err(|err| PlatformError::Unavailable(format!("enforcer repair task panicked: {err}")))?
}

#[cfg(unix)]
pub async fn serve(
    socket_path: &Path,
    state: Arc<Mutex<DaemonState>>,
    enforcers: Enforcers,
    apply_lock: Arc<AsyncMutex<()>>,
    schedule_notify: Arc<Notify>,
    sync_config_notify: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create socket directory `{}`", parent.display()))?;
    }
    if socket_path.exists() {
        std::fs::remove_file(socket_path)
            .with_context(|| format!("failed to remove stale socket `{}`", socket_path.display()))?;
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("failed to bind Unix socket `{}`", socket_path.display()))?;
    // Allow unprivileged local clients when running as root; restrict to owner in dev mode.
    let mode = if crate::platform::is_privileged() { 0o666 } else { 0o600 };
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("failed to set permissions on `{}`", socket_path.display()))?;
    info!(socket = %socket_path.display(), mode = format_args!("{mode:#o}"), "bastiond listening");

    loop {
        tokio::select! {
            accept = listener.accept() => {
                match accept {
                    Ok((stream, _addr)) => {
                        let peer_uid = match stream.peer_cred() {
                            Ok(cred) => {
                                info!(uid = cred.uid(), gid = cred.gid(), pid = ?cred.pid(), "client connected");
                                cred.uid()
                            }
                            Err(err) => {
                                warn!(error = %err, "failed to read peer credentials via SO_PEERCRED");
                                rustix::process::geteuid().as_raw()
                            }
                        };
                        let state = Arc::clone(&state);
                        let enforcers = enforcers.clone();
                        let apply_lock = Arc::clone(&apply_lock);
                        let schedule_notify = Arc::clone(&schedule_notify);
                        let sync_config_notify = Arc::clone(&sync_config_notify);
                        tokio::spawn(async move {
                            handle_stream(stream, peer_uid, state, enforcers, apply_lock, schedule_notify, sync_config_notify).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "failed to accept connection");
                    }
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    info!("shutdown requested; stopping listener");
                    break;
                }
            }
        }
    }

    drop(listener);
    if let Err(err) = std::fs::remove_file(socket_path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        warn!(socket = %socket_path.display(), error = %err, "failed to remove socket on shutdown");
    }
    Ok(())
}

#[cfg(windows)]
pub async fn serve(
    socket_path: &Path,
    state: Arc<Mutex<DaemonState>>,
    enforcers: Enforcers,
    apply_lock: Arc<AsyncMutex<()>>,
    schedule_notify: Arc<Notify>,
    sync_config_notify: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(socket_path)
        .with_context(|| format!("failed to create named pipe `{}`", socket_path.display()))?;
    info!(pipe = %socket_path.display(), "bastiond listening");

    loop {
        tokio::select! {
            accept = server.connect() => {
                match accept {
                    Ok(()) => {
                        let connected_client = server;
                        server = ServerOptions::new()
                            .create(socket_path)
                            .with_context(|| format!("failed to create named pipe instance `{}`", socket_path.display()))?;
                        let state = Arc::clone(&state);
                        let enforcers = enforcers.clone();
                        let apply_lock = Arc::clone(&apply_lock);
                        let schedule_notify = Arc::clone(&schedule_notify);
                        let sync_config_notify = Arc::clone(&sync_config_notify);
                        tokio::spawn(async move {
                            handle_stream(connected_client, 0, state, enforcers, apply_lock, schedule_notify, sync_config_notify).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "failed to accept named pipe connection");
                    }
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    info!("shutdown requested; stopping named pipe listener");
                    break;
                }
            }
        }
    }

    Ok(())
}

async fn should_skip_locked_window_report(
    request: &Request,
    state: &Arc<Mutex<DaemonState>>,
    enforcers: &Enforcers,
) -> bool {
    if !matches!(request, Request::ReportWindowUsage { .. }) {
        return false;
    }
    let locker = Arc::clone(&enforcers.session_locker);
    match tokio::task::spawn_blocking(move || locker.is_session_locked()).await {
        Ok(Ok(true)) => {
            state.lock().expect("daemon state mutex poisoned").note_external_window_report();
            debug!("ignoring reported window usage while session is locked");
            true
        }
        Ok(Ok(false)) => false,
        Ok(Err(err)) => {
            debug!(error = %err, "session lock check failed; processing reported window usage");
            false
        }
        Err(err) => {
            debug!(error = %err, "session lock check task failed; processing reported window usage");
            false
        }
    }
}

#[expect(clippy::too_many_lines, reason = "dispatches IPC requests including async outbound LAN sync")]
async fn handle_stream<S>(
    stream: S,
    peer_uid: u32,
    state: Arc<Mutex<DaemonState>>,
    enforcers: Enforcers,
    apply_lock: Arc<AsyncMutex<()>>,
    schedule_notify: Arc<Notify>,
    sync_config_notify: Arc<Notify>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    if let Err(err) = server_handshake(&mut reader, &mut write_half, env!("CARGO_PKG_VERSION")).await {
        warn!(error = %err, "IPC handshake failed");
        return;
    }

    loop {
        let request: Request = match read_frame(&mut reader).await {
            Ok(Some(req)) => req,
            Ok(None) => {
                debug!("client disconnected");
                break;
            }
            Err(IpcError::Closed) => {
                debug!("client closed connection");
                break;
            }
            Err(err) => {
                warn!(error = %err, "failed to read IPC request");
                break;
            }
        };

        let (web_status, browser_status, app_status, tamper_status, session_locker_status, window_tracker_status) =
            if matches!(request, Request::Status) {
                (
                    enforcers.web.status(),
                    enforcers.browser_policy.status(),
                    enforcers.app.status(),
                    enforcers.tamper.status(),
                    enforcers.session_locker.status(),
                    enforcers.window_tracker.status(),
                )
            } else {
                (
                    WebEnforcerStatus::default(),
                    BrowserPolicyStatus::default(),
                    AppEnforcerStatus::default(),
                    TamperGuardStatus::default(),
                    SessionLockerStatus::default(),
                    WindowTrackerStatus::default(),
                )
            };

        let notify_sync_config = matches!(request, Request::ConfigureSync { .. });
        let (response, mutated) = match request {
            Request::PairSyncPeer { pairing_uri, endpoint_override } => {
                match crate::sync_service::run_pair_and_sync(
                    Arc::clone(&state),
                    &enforcers,
                    &apply_lock,
                    &schedule_notify,
                    pairing_uri,
                    endpoint_override,
                )
                .await
                {
                    Ok(res) => (Response::SyncCompleted(res), false),
                    Err(error) => (Response::Error { error }, false),
                }
            }
            Request::SyncWithPeer { peer_id, endpoint } => {
                match crate::sync_service::run_sync_with_peer(
                    Arc::clone(&state),
                    &enforcers,
                    &apply_lock,
                    &schedule_notify,
                    peer_id,
                    endpoint,
                )
                .await
                {
                    Ok(res) => (Response::SyncCompleted(res), false),
                    Err(error) => (Response::Error { error }, false),
                }
            }
            other if should_skip_locked_window_report(&other, &state, &enforcers).await => (
                Response::UsageRecorded {
                    recorded_secs: 0,
                    triggered_blocks: Vec::new(),
                    allowance_remaining_secs: None,
                },
                false,
            ),
            other => {
                let state_ref = Arc::clone(&state);
                match tokio::task::spawn_blocking(move || {
                    let mut guard = state_ref.lock().expect("daemon state mutex poisoned");
                    guard.handle(
                        other,
                        peer_uid,
                        web_status,
                        browser_status,
                        app_status,
                        tamper_status,
                        session_locker_status,
                        window_tracker_status,
                    )
                })
                .await
                {
                    Ok(res) => res,
                    Err(err) => {
                        warn!(error = %err, "request task panicked");
                        break;
                    }
                }
            }
        };

        if notify_sync_config {
            sync_config_notify.notify_one();
        }

        if mutated {
            if let Err(err) = sync_policy(&state, &enforcers, &apply_lock).await {
                error!(error = %err, "failed to apply policy after mutation");
            }
            schedule_notify.notify_one();
        }

        if let Err(err) = write_frame(&mut write_half, &response).await {
            warn!(error = %err, "failed to write IPC response");
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use bastion_core::{Block, BlockSettings, FrozenMode, FrozenSession, Lock, PolicySnapshot};
    use bastion_platform::{
        ClockGuard, NoopAppBlocker, NoopBrowserPolicyEnforcer, NoopSessionLocker, NoopWindowTracker, SessionLockerKind,
        TamperGuard, TamperGuardStatus, WebBlocker, WebEnforcerStatus,
    };
    use jiff::Timestamp;
    use tempfile::TempDir;
    use uuid::Uuid;

    use super::*;
    use crate::clock::ClockTracker;
    use crate::clock::test_support::MockClockGuard;
    use crate::heartbeat::HeartbeatConfig;
    use crate::store::Store;

    #[derive(Debug)]
    struct MockWebBlocker {
        managed: Vec<PathBuf>,
        repaired_next: AtomicBool,
    }

    impl WebBlocker for MockWebBlocker {
        fn apply(&self, _policy: &PolicySnapshot) -> Result<(), PlatformError> {
            Ok(())
        }

        fn shutdown(&self) -> Result<(), PlatformError> {
            Ok(())
        }

        fn status(&self) -> WebEnforcerStatus {
            WebEnforcerStatus::default()
        }

        fn repair(&self, _policy: &PolicySnapshot) -> Result<bool, PlatformError> {
            Ok(self.repaired_next.swap(false, Ordering::AcqRel))
        }

        fn managed_paths(&self) -> Vec<PathBuf> {
            self.managed.clone()
        }
    }

    #[derive(Debug, Default)]
    struct MockTamperGuard {
        suppressed: AtomicBool,
        repair_count: AtomicU64,
        update_calls: Mutex<Vec<(Vec<PathBuf>, bool, bool)>>,
    }

    impl TamperGuard for MockTamperGuard {
        fn update_targets(&self, paths: &[PathBuf], enforce_immutable: bool) -> Result<(), PlatformError> {
            let suppressed_during_call = self.suppressed.load(Ordering::Acquire);
            self.update_calls.lock().expect("mock lock").push((
                paths.to_vec(),
                enforce_immutable,
                suppressed_during_call,
            ));
            Ok(())
        }

        fn set_suppressed(&self, suppressed: bool) {
            self.suppressed.store(suppressed, Ordering::Release);
        }

        fn record_repair(&self) {
            self.repair_count.fetch_add(1, Ordering::Relaxed);
        }

        fn shutdown(&self, _preserve_immutable: bool) -> Result<(), PlatformError> {
            Ok(())
        }

        fn status(&self) -> TamperGuardStatus {
            TamperGuardStatus {
                active: true,
                watched_paths: 0,
                immutable_paths: 0,
                repair_count: self.repair_count.load(Ordering::Relaxed),
                detail: None,
            }
        }
    }

    #[tokio::test]
    async fn repair_policy_refreshes_immutable_targets_when_locked_even_without_content_repair() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("state.db");
        let managed_path = tmp.path().join("hosts");
        let store = Store::open(&db).unwrap();

        let mut block = Block::new(Uuid::from_u128(1), BlockSettings::new("locked"));
        block.lock = Lock::Until { end: Timestamp::from_second(2_000_000_000).unwrap() };
        store.upsert(&block).unwrap();

        let clock_guard = Arc::new(MockClockGuard::new(1_800_000_000, 100));
        let clock = Arc::new(ClockTracker::new(clock_guard, "boot-1".to_owned(), None));
        let state = Arc::new(Mutex::new(
            DaemonState::load_with_config(store, "boot-1".to_owned(), clock, HeartbeatConfig::default(), false)
                .unwrap(),
        ));

        let tamper = Arc::new(MockTamperGuard::default());
        let web =
            Arc::new(MockWebBlocker { managed: vec![managed_path.clone()], repaired_next: AtomicBool::new(false) });
        let enforcers = Enforcers {
            web: Arc::clone(&web) as Arc<dyn WebBlocker>,
            browser_policy: Arc::new(NoopBrowserPolicyEnforcer::new()),
            app: Arc::new(NoopAppBlocker::new()),
            tamper: Arc::clone(&tamper) as Arc<dyn TamperGuard>,
            session_locker: Arc::new(NoopSessionLocker::new()),
            window_tracker: Arc::new(NoopWindowTracker::new()),
        };
        let apply_lock = Arc::new(AsyncMutex::new(()));

        let repaired = repair_policy(&state, &enforcers, &apply_lock).await.unwrap();
        assert!(!repaired);
        assert_eq!(tamper.repair_count.load(Ordering::Relaxed), 0);
        let calls = tamper.update_calls.lock().unwrap().clone();
        assert_eq!(calls, vec![(vec![managed_path], true, true)]);
        assert!(!tamper.suppressed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn sync_policy_persists_high_water_wall_secs() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("state.db");
        let store = Store::open(&db).unwrap();

        let clock_guard = Arc::new(MockClockGuard::new(1_800_000_000, 100));
        let clock =
            Arc::new(ClockTracker::new(Arc::clone(&clock_guard) as Arc<dyn ClockGuard>, "boot-1".to_owned(), None));
        let state = Arc::new(Mutex::new(
            DaemonState::load_with_config(store, "boot-1".to_owned(), clock, HeartbeatConfig::default(), false)
                .unwrap(),
        ));

        clock_guard.wall_secs.store(1_800_000_120, Ordering::Release);
        clock_guard.boottime_secs.store(220, Ordering::Release);

        let enforcers = Enforcers {
            web: Arc::new(MockWebBlocker { managed: Vec::new(), repaired_next: AtomicBool::new(false) }),
            browser_policy: Arc::new(NoopBrowserPolicyEnforcer::new()),
            app: Arc::new(NoopAppBlocker::new()),
            tamper: Arc::new(MockTamperGuard::default()),
            session_locker: Arc::new(NoopSessionLocker::new()),
            window_tracker: Arc::new(NoopWindowTracker::new()),
        };
        let apply_lock = Arc::new(AsyncMutex::new(()));

        sync_policy(&state, &enforcers, &apply_lock).await.unwrap();

        let ro = Store::open_read_only(&db).unwrap().unwrap();
        let anchor = ro.load_clock_anchor().unwrap().unwrap();
        assert_eq!(anchor.high_water_wall_secs, 1_800_000_120);
    }

    #[derive(Debug, Default)]
    struct MockSessionLocker {
        applied: Mutex<Vec<Option<FrozenSession>>>,
        locked: AtomicBool,
    }

    impl SessionLocker for MockSessionLocker {
        fn apply(&self, frozen: Option<&FrozenSession>) -> Result<(), PlatformError> {
            self.applied.lock().expect("mock lock").push(frozen.cloned());
            Ok(())
        }

        fn shutdown(&self) -> Result<(), PlatformError> {
            Ok(())
        }

        fn status(&self) -> SessionLockerStatus {
            SessionLockerStatus { kind: SessionLockerKind::Logind, ..SessionLockerStatus::default() }
        }

        fn is_session_locked(&self) -> Result<bool, PlatformError> {
            Ok(self.locked.load(Ordering::Relaxed))
        }
    }

    #[tokio::test]
    async fn sync_policy_applies_frozen_session_and_protects_tamper_targets() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("state.db");
        let managed_path = tmp.path().join("hosts");
        let store = Store::open(&db).unwrap();
        let frozen = FrozenSession {
            mode: FrozenMode::Lock,
            started_at: Timestamp::from_second(1_800_000_000).unwrap(),
            end: Timestamp::from_second(1_800_003_600).unwrap(),
            allowed_apps: Vec::new(),
        };
        store.save_frozen_session(&frozen).unwrap();

        let clock_guard = Arc::new(MockClockGuard::new(1_800_000_100, 100));
        let clock = Arc::new(ClockTracker::new(clock_guard, "boot-frozen-sync".to_owned(), None));
        let state = Arc::new(Mutex::new(
            DaemonState::load_with_config(
                store,
                "boot-frozen-sync".to_owned(),
                clock,
                HeartbeatConfig::default(),
                false,
            )
            .unwrap(),
        ));

        let tamper = Arc::new(MockTamperGuard::default());
        let session_locker = Arc::new(MockSessionLocker::default());
        let enforcers = Enforcers {
            web: Arc::new(MockWebBlocker {
                managed: vec![managed_path.clone()],
                repaired_next: AtomicBool::new(false),
            }),
            browser_policy: Arc::new(NoopBrowserPolicyEnforcer::new()),
            app: Arc::new(NoopAppBlocker::new()),
            tamper: Arc::clone(&tamper) as Arc<dyn TamperGuard>,
            session_locker: Arc::clone(&session_locker) as Arc<dyn SessionLocker>,
            window_tracker: Arc::new(NoopWindowTracker::new()),
        };
        let apply_lock = Arc::new(AsyncMutex::new(()));

        sync_policy(&state, &enforcers, &apply_lock).await.unwrap();

        assert_eq!(session_locker.applied.lock().unwrap().as_slice(), &[Some(frozen)]);
        assert_eq!(tamper.update_calls.lock().unwrap().as_slice(), &[(vec![managed_path], true, true)]);
    }

    #[tokio::test]
    async fn handle_stream_ignores_report_window_usage_when_session_locked() {
        let tmp = TempDir::new().unwrap();
        let store = Store::open(&tmp.path().join("state.db")).unwrap();
        let mut daemon_state = DaemonState::load(store, "boot-ipc-locked".to_owned()).unwrap();

        let mut settings = BlockSettings::new("firefox-ipc-limit");
        settings.app_rules = vec!["firefox".parse().unwrap()];
        settings.allowance = Some(bastion_core::DailyAllowance {
            daily_limit_secs: 60,
            count_background: false,
            refill_period: bastion_core::RefillPeriod::Daily,
        });
        let (create_resp, _) = daemon_state.handle(
            Request::CreateBlock { settings, lock: None },
            1000,
            WebEnforcerStatus::default(),
            BrowserPolicyStatus::default(),
            AppEnforcerStatus::default(),
            TamperGuardStatus::default(),
            SessionLockerStatus::default(),
            WindowTrackerStatus::default(),
        );
        let Response::Block(block) = create_resp else {
            panic!("expected block");
        };
        assert!(daemon_state.should_run_proc_allowance_fallback(std::time::Duration::from_secs(10)));

        let state = Arc::new(Mutex::new(daemon_state));
        let session_locker =
            Arc::new(MockSessionLocker { applied: Mutex::new(Vec::new()), locked: AtomicBool::new(true) });
        let enforcers = Enforcers {
            web: Arc::new(MockWebBlocker { managed: Vec::new(), repaired_next: AtomicBool::new(false) }),
            browser_policy: Arc::new(NoopBrowserPolicyEnforcer::new()),
            app: Arc::new(NoopAppBlocker::new()),
            tamper: Arc::new(MockTamperGuard::default()),
            session_locker: Arc::clone(&session_locker) as Arc<dyn SessionLocker>,
            window_tracker: Arc::new(NoopWindowTracker::new()),
        };
        let apply_lock = Arc::new(AsyncMutex::new(()));
        let schedule_notify = Arc::new(Notify::new());

        let (client, server) = tokio::io::duplex(8192);
        let server_state = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            handle_stream(server, 1000, server_state, enforcers, apply_lock, schedule_notify, Arc::new(Notify::new()))
                .await;
        });

        let (read_half, mut write_half) = tokio::io::split(client);
        let mut reader = BufReader::new(read_half);
        let hello = bastion_ipc::ClientHello { version: bastion_ipc::PROTOCOL_VERSION };
        write_frame(&mut write_half, &hello).await.unwrap();
        let ack: bastion_ipc::ServerHello = read_frame(&mut reader).await.unwrap().expect("expected ServerHello");
        assert!(ack.compatible);

        let window = bastion_platform::ActiveWindow {
            app_id: "firefox".to_owned(),
            process_name: Some("firefox".to_owned()),
            exe_path: None,
            title: None,
        };
        write_frame(&mut write_half, &Request::ReportWindowUsage { window, duration_secs: 15 }).await.unwrap();
        let resp: Response = read_frame(&mut reader).await.unwrap().expect("expected response");
        assert_eq!(
            resp,
            Response::UsageRecorded { recorded_secs: 0, triggered_blocks: Vec::new(), allowance_remaining_secs: None }
        );

        drop(write_half);
        drop(reader);
        server_task.await.unwrap();

        let mut guard = state.lock().unwrap();
        assert!(!guard.should_run_proc_allowance_fallback(std::time::Duration::from_secs(10)));
        let (list_resp, _) = guard.handle(
            Request::ListBlocks,
            1000,
            WebEnforcerStatus::default(),
            BrowserPolicyStatus::default(),
            AppEnforcerStatus::default(),
            TamperGuardStatus::default(),
            SessionLockerStatus::default(),
            WindowTrackerStatus::default(),
        );
        let Response::Blocks { blocks } = list_resp else {
            panic!("expected blocks");
        };
        let used =
            blocks.into_iter().find(|b| b.id == block.id).and_then(|b| b.allowance_status).map_or(0, |a| a.used_secs);
        assert_eq!(used, 0);
    }
}
