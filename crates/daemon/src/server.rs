//! Unix-socket listener and per-connection request loop.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result};
use bastion_ipc::{IpcError, Request, read_frame, server_handshake, write_frame};
use bastion_platform::{
    AppBlocker, AppEnforcerStatus, BrowserPolicyEnforcer, BrowserPolicyStatus, PlatformError, WebBlocker,
    WebEnforcerStatus,
};
use tokio::io::BufReader;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tracing::{debug, error, info, warn};

use crate::state::DaemonState;

#[derive(Clone, Debug)]
pub(crate) struct Enforcers {
    pub(crate) web: Arc<dyn WebBlocker>,
    pub(crate) browser_policy: Arc<dyn BrowserPolicyEnforcer>,
    pub(crate) app: Arc<dyn AppBlocker>,
}

/// Serializes policy snapshot reads and enforcer application so older snapshots cannot overwrite newer ones.
pub(crate) async fn sync_policy(
    state: &Arc<Mutex<DaemonState>>,
    enforcers: &Enforcers,
    apply_lock: &Arc<AsyncMutex<()>>,
) -> Result<(), PlatformError> {
    let _apply_guard = apply_lock.lock().await;
    let snapshot = state.lock().expect("daemon state mutex poisoned").policy_snapshot();
    let has_active_web_blocks = snapshot.has_active_web_blocks();
    let web_ref = Arc::clone(&enforcers.web);
    let browser_ref = Arc::clone(&enforcers.browser_policy);
    let app_ref = Arc::clone(&enforcers.app);
    tokio::task::spawn_blocking(move || {
        let web_apply = web_ref.apply(&snapshot);
        let browser_apply = browser_ref.apply(has_active_web_blocks);
        let app_apply = app_ref.apply(&snapshot);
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
        web_apply?;
        browser_apply?;
        app_apply
    })
    .await
    .map_err(|err| PlatformError::Unavailable(format!("enforcer apply task panicked: {err}")))?
}

pub async fn serve(
    socket_path: &Path,
    state: Arc<Mutex<DaemonState>>,
    enforcers: Enforcers,
    apply_lock: Arc<AsyncMutex<()>>,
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
    let mode = if rustix::process::geteuid().is_root() { 0o666 } else { 0o600 };
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("failed to set permissions on `{}`", socket_path.display()))?;
    info!(socket = %socket_path.display(), mode = format_args!("{mode:#o}"), "bastiond listening");

    loop {
        tokio::select! {
            accept = listener.accept() => {
                match accept {
                    Ok((stream, _addr)) => {
                        let state = Arc::clone(&state);
                        let enforcers = enforcers.clone();
                        let apply_lock = Arc::clone(&apply_lock);
                        tokio::spawn(async move {
                            handle_connection(stream, state, enforcers, apply_lock).await;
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

async fn handle_connection(
    stream: UnixStream,
    state: Arc<Mutex<DaemonState>>,
    enforcers: Enforcers,
    apply_lock: Arc<AsyncMutex<()>>,
) {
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

    let (read_half, mut write_half) = stream.into_split();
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

        let (web_status, browser_status, app_status) = if matches!(request, Request::Status) {
            (enforcers.web.status(), enforcers.browser_policy.status(), enforcers.app.status())
        } else {
            (WebEnforcerStatus::default(), BrowserPolicyStatus::default(), AppEnforcerStatus::default())
        };

        let state_ref = Arc::clone(&state);
        let (response, mutated) = match tokio::task::spawn_blocking(move || {
            let mut guard = state_ref.lock().expect("daemon state mutex poisoned");
            guard.handle(request, peer_uid, web_status, browser_status, app_status)
        })
        .await
        {
            Ok(res) => res,
            Err(err) => {
                warn!(error = %err, "request task panicked");
                break;
            }
        };

        if mutated && let Err(err) = sync_policy(&state, &enforcers, &apply_lock).await {
            error!(error = %err, "failed to apply policy after mutation");
        }

        if let Err(err) = write_frame(&mut write_half, &response).await {
            warn!(error = %err, "failed to write IPC response");
            break;
        }
    }
}
