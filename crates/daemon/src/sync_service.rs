//! Opt-in zero-server encrypted LAN sync runtime for `bastiond`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bastion_core::ExportSource;
use bastion_ipc::{ApiError, SyncRunResult};
use bastion_sync::{
    PairedPeer, PairingOffer, SyncPayload, build_sync_envelope, handle_responder_stream, sync_as_initiator,
    validate_endpoint,
};
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, watch};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::server::{Enforcers, sync_policy};
use crate::state::DaemonState;

/// Default loopback listen address when LAN sync is first enabled without an explicit address.
pub const DEFAULT_SYNC_LISTEN_ADDR: &str = "127.0.0.1:45821";
/// Caps concurrent incoming sync handshakes so LAN floods cannot exhaust blocking threads.
const MAX_CONCURRENT_INCOMING_SYNCS: usize = 4;

/// Watches daemon sync configuration and runs the opt-in TCP LAN listener only while enabled.
#[expect(clippy::too_many_lines, reason = "manages opt-in TCP listener bind, rebind, shutdown, and accept loop")]
pub(crate) fn spawn_sync_listener_loop(
    state: Arc<Mutex<DaemonState>>,
    enforcers: Enforcers,
    apply_lock: Arc<AsyncMutex<()>>,
    schedule_notify: Arc<Notify>,
    sync_config_notify: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut active_listener: Option<(SocketAddr, TcpListener)> = None;
        let accept_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_INCOMING_SYNCS));

        loop {
            let (enabled, addr_str) = {
                let guard = state.lock().expect("daemon state mutex poisoned");
                let cfg = guard.sync_config();
                (cfg.enabled, cfg.listen_addr.clone())
            };

            if !enabled {
                if let Some((addr, _)) = active_listener.take() {
                    state.lock().expect("daemon state mutex poisoned").set_sync_listening(false);
                    info!(listen_addr = %addr, "stopped LAN sync listener");
                }
                tokio::select! {
                    () = sync_config_notify.notified() => {}
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
                continue;
            }

            let desired_addr: SocketAddr = match addr_str.parse() {
                Ok(addr) => addr,
                Err(err) => {
                    let msg = format!("invalid sync listen address `{addr_str}`: {err}");
                    warn!("{msg}");
                    {
                        let mut guard = state.lock().expect("daemon state mutex poisoned");
                        guard.set_sync_listening(false);
                        guard.set_last_sync_error(Some(msg));
                    }
                    tokio::select! {
                        () = sync_config_notify.notified() => {}
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                    }
                    continue;
                }
            };

            let needs_bind = active_listener.as_ref().is_none_or(|(bound, _)| *bound != desired_addr);
            if needs_bind {
                active_listener = None;
                match TcpListener::bind(desired_addr).await {
                    Ok(listener) => {
                        let bound = listener.local_addr().unwrap_or(desired_addr);
                        {
                            let mut guard = state.lock().expect("daemon state mutex poisoned");
                            guard.set_sync_listening(true);
                            guard.set_last_sync_error(None);
                        }
                        info!(listen_addr = %bound, "LAN sync listener started (opt-in)");
                        active_listener = Some((desired_addr, listener));
                    }
                    Err(err) => {
                        let msg = format!("failed to bind LAN sync listener on `{desired_addr}`: {err}");
                        warn!("{msg}");
                        {
                            let mut guard = state.lock().expect("daemon state mutex poisoned");
                            guard.set_sync_listening(false);
                            guard.set_last_sync_error(Some(msg));
                        }
                        tokio::select! {
                            () = sync_config_notify.notified() => {}
                            () = tokio::time::sleep(Duration::from_secs(5)) => {}
                            changed = shutdown.changed() => {
                                if changed.is_err() || *shutdown.borrow() {
                                    break;
                                }
                            }
                        }
                        continue;
                    }
                }
            }

            let Some((_, ref listener)) = active_listener else {
                continue;
            };
            tokio::select! {
                accept = listener.accept() => {
                    match accept {
                        Ok((stream, peer_addr)) => {
                            let Ok(permit) = Arc::clone(&accept_limit).try_acquire_owned() else {
                                debug!(peer_addr = %peer_addr, "dropped incoming LAN sync: handler limit reached");
                                continue;
                            };
                            let state = Arc::clone(&state);
                            let enforcers = enforcers.clone();
                            let apply_lock = Arc::clone(&apply_lock);
                            let schedule_notify = Arc::clone(&schedule_notify);
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_incoming_sync(stream, peer_addr, state, enforcers, apply_lock, schedule_notify).await;
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "LAN sync accept error");
                        }
                    }
                }
                () = sync_config_notify.notified() => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }

        state.lock().expect("daemon state mutex poisoned").set_sync_listening(false);
    })
}

async fn handle_incoming_sync(
    stream: tokio::net::TcpStream,
    peer_addr: SocketAddr,
    state: Arc<Mutex<DaemonState>>,
    enforcers: Enforcers,
    apply_lock: Arc<AsyncMutex<()>>,
    schedule_notify: Arc<Notify>,
) {
    let std_stream = match stream.into_std() {
        Ok(s) => s,
        Err(err) => {
            warn!(error = %err, "failed to convert incoming sync socket");
            return;
        }
    };
    let _ = std_stream.set_nonblocking(false);
    let _ = std_stream.set_read_timeout(Some(bastion_sync::DEFAULT_IO_TIMEOUT));
    let _ = std_stream.set_write_timeout(Some(bastion_sync::DEFAULT_IO_TIMEOUT));

    let state_for_blocking = Arc::clone(&state);
    let outcome = tokio::task::spawn_blocking(move || {
        let mut s = std_stream;
        let (device_id, device_name) = {
            let guard = state_for_blocking.lock().expect("daemon state mutex poisoned");
            let cfg = guard.sync_config();
            (cfg.device_id, cfg.device_name.clone())
        };
        let matched_psk = std::cell::Cell::new(None);
        let used_pairing = std::cell::Cell::new(false);
        let authenticated = std::cell::Cell::new(false);
        let mut mutated = false;
        let res = handle_responder_stream(
            &mut s,
            device_id,
            &device_name,
            |peer_id| {
                let guard = state_for_blocking.lock().expect("daemon state mutex poisoned");
                let found = guard.lookup_sync_psk(peer_id);
                if let Some((psk, _, is_pairing)) = found {
                    matched_psk.set(Some(psk));
                    used_pairing.set(is_pairing);
                }
                found
            },
            |session, remote| {
                authenticated.set(true);
                let mut guard = state_for_blocking.lock().expect("daemon state mutex poisoned");
                let (reply, changed) = guard
                    .apply_incoming_sync_payload(
                        session.peer_id(),
                        session.peer_name(),
                        session.sas(),
                        &peer_addr.to_string(),
                        matched_psk.get(),
                        used_pairing.get(),
                        remote,
                    )
                    .map_err(|e| bastion_sync::SyncError::Serialization(e.to_string()))?;
                mutated = changed;
                Ok(reply)
            },
        );
        (res, mutated, authenticated.get())
    })
    .await;

    match outcome {
        Ok((Ok(res), mutated, _)) => {
            info!(
                peer_id = %res.peer_id,
                peer_name = %res.peer_name,
                sas = %res.sas,
                paired = res.used_pairing_psk,
                mutated,
                "completed incoming encrypted LAN sync"
            );
            state.lock().expect("daemon state mutex poisoned").set_last_sync_error(None);
            if mutated {
                if let Err(err) = sync_policy(&state, &enforcers, &apply_lock).await {
                    warn!(error = %err, "failed to apply policy after incoming sync");
                }
                schedule_notify.notify_one();
            }
        }
        Ok((Err(err), _, was_authenticated)) => {
            debug!(peer_addr = %peer_addr, authenticated = was_authenticated, error = %err, "rejected incoming LAN sync");
            // Keep real sync errors intact when random unauthenticated LAN hosts fail pre-auth.
            if was_authenticated {
                state.lock().expect("daemon state mutex poisoned").set_last_sync_error(Some(err.to_string()));
            }
        }
        Err(err) => {
            warn!(error = %err, "incoming sync task panicked");
        }
    }
}

/// Runs an outbound encrypted pairing handshake + initial sync exchange.
pub(crate) async fn run_pair_and_sync(
    state: Arc<Mutex<DaemonState>>,
    enforcers: &Enforcers,
    apply_lock: &Arc<AsyncMutex<()>>,
    schedule_notify: &Arc<Notify>,
    pairing_uri: String,
    endpoint_override: Option<String>,
) -> Result<SyncRunResult, ApiError> {
    let offer = PairingOffer::parse(&pairing_uri).map_err(|e| ApiError::InvalidInput { message: e.to_string() })?;
    let now_secs = state.lock().expect("daemon state mutex poisoned").effective_now_secs();
    if offer.is_expired(now_secs) {
        return Err(ApiError::InvalidInput { message: "pairing offer has expired; generate a new one".to_owned() });
    }
    let endpoint = endpoint_override
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| offer.endpoints.first().cloned())
        .ok_or_else(|| ApiError::InvalidInput {
            message: "pairing offer has no LAN address; enter host:port manually".to_owned(),
        })?;
    validate_endpoint(&endpoint).map_err(|e| ApiError::InvalidInput { message: e.to_string() })?;
    let psk = offer.psk_bytes().map_err(|e| ApiError::InvalidInput { message: e.to_string() })?;

    run_outbound_exchange(
        state,
        enforcers,
        apply_lock,
        schedule_notify,
        endpoint,
        psk,
        Some(offer.device_id),
        0,
        Some(offer.device_name),
    )
    .await
}

/// Runs an outbound encrypted sync with an already-paired peer (optionally using a manual `host:port`).
pub(crate) async fn run_sync_with_peer(
    state: Arc<Mutex<DaemonState>>,
    enforcers: &Enforcers,
    apply_lock: &Arc<AsyncMutex<()>>,
    schedule_notify: &Arc<Notify>,
    peer_id: Option<Uuid>,
    endpoint_override: Option<String>,
) -> Result<SyncRunResult, ApiError> {
    let peer: PairedPeer = {
        let guard = state.lock().expect("daemon state mutex poisoned");
        match peer_id {
            Some(id) => guard
                .sync_peer(id)
                .cloned()
                .ok_or_else(|| ApiError::InvalidInput { message: format!("sync peer `{id}` is not paired") })?,
            None => guard
                .first_sync_peer()
                .cloned()
                .ok_or_else(|| ApiError::InvalidInput { message: "no paired sync peer configured".to_owned() })?,
        }
    };
    let endpoint = endpoint_override
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| peer.endpoint.clone());
    validate_endpoint(&endpoint).map_err(|e| ApiError::InvalidInput { message: e.to_string() })?;
    let psk = peer.psk_bytes().map_err(|e| ApiError::InvalidInput { message: e.to_string() })?;

    run_outbound_exchange(
        state,
        enforcers,
        apply_lock,
        schedule_notify,
        endpoint,
        psk,
        Some(peer.peer_id),
        peer.last_known_remote_revision,
        None,
    )
    .await
}

#[expect(clippy::too_many_arguments, reason = "coordinates outbound sync handshake and post-merge state update")]
async fn run_outbound_exchange(
    state: Arc<Mutex<DaemonState>>,
    enforcers: &Enforcers,
    apply_lock: &Arc<AsyncMutex<()>>,
    schedule_notify: &Arc<Notify>,
    endpoint: String,
    psk: [u8; bastion_sync::PSK_LEN],
    expected_peer_id: Option<Uuid>,
    min_remote_rev: u64,
    _peer_name_hint: Option<String>,
) -> Result<SyncRunResult, ApiError> {
    let (local_device_id, local_device_name, local_payload) = {
        let guard = state.lock().expect("daemon state mutex poisoned");
        let cfg = guard.sync_config();
        let blocks = guard.all_blocks_vec();
        let now = guard.effective_now();
        let acked = expected_peer_id.and_then(|id| guard.sync_peer(id)).map_or(0, |p| p.last_known_remote_revision);
        let payload = SyncPayload {
            device_id: cfg.device_id,
            device_name: cfg.device_name.clone(),
            revision: cfg.local_revision,
            acked_peer_revision: acked,
            envelope: build_sync_envelope(&blocks, now, ExportSource::Desktop),
        };
        (cfg.device_id, cfg.device_name.clone(), payload)
    };

    let endpoint_for_task = endpoint.clone();
    let exchange = tokio::task::spawn_blocking(move || {
        sync_as_initiator(
            &endpoint_for_task,
            local_device_id,
            &local_device_name,
            &psk,
            expected_peer_id,
            min_remote_rev,
            &local_payload,
        )
    })
    .await
    .map_err(|e| ApiError::Internal { message: format!("sync task panicked: {e}") })?;

    let exchange = match exchange {
        Ok(res) => res,
        Err(err) => {
            let msg = err.to_string();
            state.lock().expect("daemon state mutex poisoned").set_last_sync_error(Some(msg.clone()));
            return Err(ApiError::InvalidInput { message: msg });
        }
    };

    let (result, mutated) = {
        let mut guard = state.lock().expect("daemon state mutex poisoned");
        guard.apply_outbound_sync_result(
            exchange.peer_id,
            &exchange.peer_name,
            &endpoint,
            psk,
            &exchange.sas,
            &exchange.remote_payload,
        )?
    };
    if mutated {
        if let Err(err) = sync_policy(&state, enforcers, apply_lock).await {
            warn!(error = %err, "failed to apply policy after outbound sync");
        }
        schedule_notify.notify_one();
    }
    Ok(result)
}
