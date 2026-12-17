//! Unix-socket listener and per-connection request loop.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result};
use blocker_ipc::{IpcError, Request, read_frame, server_handshake, write_frame};
use tokio::io::BufReader;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::state::DaemonState;

pub async fn serve(
    socket_path: &Path,
    state: Arc<Mutex<DaemonState>>,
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
    info!(socket = %socket_path.display(), mode = format_args!("{mode:#o}"), "blockerd listening");

    loop {
        tokio::select! {
            accept = listener.accept() => {
                match accept {
                    Ok((stream, _addr)) => {
                        let state = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_connection(stream, state).await;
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

async fn handle_connection(stream: UnixStream, state: Arc<Mutex<DaemonState>>) {
    match stream.peer_cred() {
        Ok(cred) => {
            info!(uid = cred.uid(), gid = cred.gid(), pid = ?cred.pid(), "client connected");
        }
        Err(err) => {
            warn!(error = %err, "failed to read peer credentials via SO_PEERCRED");
        }
    }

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

        let state_ref = Arc::clone(&state);
        let response = match tokio::task::spawn_blocking(move || {
            let mut guard = state_ref.lock().expect("daemon state mutex poisoned");
            guard.handle(request)
        })
        .await
        {
            Ok(resp) => resp,
            Err(err) => {
                warn!(error = %err, "request task panicked");
                break;
            }
        };

        if let Err(err) = write_frame(&mut write_half, &response).await {
            warn!(error = %err, "failed to write IPC response");
            break;
        }
    }
}
