//! `UniFFI` bindings exposing `bastion-sync` (X25519 + HKDF-SHA256 + ChaCha20-Poly1305) to Android.

use bastion_core::{
    Block, Context, ExportSource, SyncMergeOutcome, build_sync_envelope, merge_blocks_strictest_lock_wins,
    parse_and_migrate_export,
};
use bastion_sync::{
    DEFAULT_PAIRING_TTL_SECS, DEFAULT_SYNC_PORT, PairingOffer, SyncPayload, decode_psk, sync_as_initiator,
    validate_endpoint,
};
use jiff::Timestamp;
use uuid::Uuid;

use crate::{MobileFfiError, parse_json, parse_timestamp, resolve_timezone, to_json};

/// Pairing offer returned across `UniFFI` for QR code rendering or manual copy-paste.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSyncPairingOffer {
    pub offer_uri: String,
    pub device_id: String,
    pub device_name: String,
    pub endpoints: Vec<String>,
    pub psk_b64: String,
    pub expires_at: Option<i64>,
}

/// Completed encrypted LAN sync exchange returned to Kotlin for Room persistence.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSyncResult {
    pub peer_id: String,
    pub peer_name: String,
    pub endpoint: String,
    pub psk_b64: String,
    pub sas: String,
    pub remote_revision: u64,
    pub merged_blocks_json: String,
    pub upserts_json: String,
    pub created_count: u32,
    pub updated_count: u32,
    pub unchanged_count: u32,
    pub preserved_lock_count: u32,
    pub warnings: Vec<String>,
}

fn map_sync_error(err: bastion_sync::SyncError) -> MobileFfiError {
    MobileFfiError::Validation { detail: err.to_string() }
}

fn parse_uuid(raw: &str, label: &str) -> Result<Uuid, MobileFfiError> {
    Uuid::parse_str(raw.trim()).map_err(|e| MobileFfiError::Validation { detail: format!("invalid {label}: {e}") })
}

fn to_u32(val: usize) -> u32 {
    u32::try_from(val).unwrap_or(u32::MAX)
}

/// Default TCP port used by opt-in LAN sync.
#[uniffi::export]
pub fn sync_default_port() -> u16 {
    DEFAULT_SYNC_PORT
}

/// Validates a manual `host:port` endpoint string (no URL schemes or cloud relay paths).
#[uniffi::export]
pub fn sync_validate_endpoint(endpoint: String) -> Result<(), MobileFfiError> {
    validate_endpoint(&endpoint).map_err(map_sync_error)
}

/// Generates a short-lived ephemeral pairing offer URI for QR or manual copy-paste.
#[uniffi::export]
pub fn sync_create_pairing_offer(
    device_id: String,
    device_name: String,
    endpoint: Option<String>,
    now_epoch_secs: i64,
    ttl_secs: Option<i64>,
) -> Result<FfiSyncPairingOffer, MobileFfiError> {
    let id = parse_uuid(&device_id, "device id")?;
    let endpoints: Vec<String> = endpoint.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).into_iter().collect();
    let ttl = ttl_secs.unwrap_or(DEFAULT_PAIRING_TTL_SECS).clamp(30, 3600);
    let offer = PairingOffer::generate(id, device_name, endpoints, now_epoch_secs, ttl).map_err(map_sync_error)?;
    Ok(FfiSyncPairingOffer {
        offer_uri: offer.to_uri(),
        device_id: offer.device_id.to_string(),
        device_name: offer.device_name,
        endpoints: offer.endpoints,
        psk_b64: offer.psk_b64,
        expires_at: offer.expires_at,
    })
}

/// Parses and validates a `bastion-sync://v1?...` URI or pairing JSON and checks expiry.
#[uniffi::export]
pub fn sync_parse_pairing_offer(
    raw_uri_or_json: String,
    now_epoch_secs: i64,
) -> Result<FfiSyncPairingOffer, MobileFfiError> {
    let offer = PairingOffer::parse(&raw_uri_or_json).map_err(map_sync_error)?;
    if offer.is_expired(now_epoch_secs) {
        return Err(MobileFfiError::Validation {
            detail: "Pairing offer has expired. Generate a fresh code on the other device.".to_owned(),
        });
    }
    Ok(FfiSyncPairingOffer {
        offer_uri: offer.to_uri(),
        device_id: offer.device_id.to_string(),
        device_name: offer.device_name,
        endpoints: offer.endpoints,
        psk_b64: offer.psk_b64,
        expires_at: offer.expires_at,
    })
}

/// Deterministically merges a remote `bastion.blocks` v1 JSON envelope using strictest-lock-wins.
#[uniffi::export]
pub fn sync_merge_blocks_json(
    local_blocks_json: String,
    remote_envelope_json: String,
    now_epoch_secs: i64,
    tz_id: Option<String>,
    boot_id: String,
) -> Result<String, MobileFfiError> {
    let local: Vec<Block> = parse_json(&local_blocks_json)?;
    let envelope = parse_and_migrate_export(&remote_envelope_json)
        .map_err(|e| MobileFfiError::Validation { detail: e.to_string() })?;
    let now = parse_timestamp(now_epoch_secs)?;
    let tz = resolve_timezone(tz_id.as_deref())?;
    let local_dt = now.to_zoned_datetime(tz).datetime();
    let ctx = Context { now, local: local_dt, boot_id: &boot_id };
    let outcome: SyncMergeOutcome = merge_blocks_strictest_lock_wins(&local, &envelope, &ctx);
    to_json(&outcome)
}

/// Pairs with a desktop `bastiond` (or another peer) using a pairing URI/JSON and performs
/// the initial X25519 + HKDF-SHA256 + ChaCha20-Poly1305 encrypted sync round-trip.
#[uniffi::export]
#[expect(clippy::too_many_arguments, reason = "UniFFI boundary mirrors persisted sync metadata explicitly")]
pub fn sync_pair_with_peer(
    pairing_uri: String,
    endpoint_override: Option<String>,
    local_device_id: String,
    local_device_name: String,
    local_revision: u64,
    local_blocks_json: String,
    now_epoch_secs: i64,
    tz_id: Option<String>,
    boot_id: String,
) -> Result<FfiSyncResult, MobileFfiError> {
    let offer = PairingOffer::parse(&pairing_uri).map_err(map_sync_error)?;
    if offer.is_expired(now_epoch_secs) {
        return Err(MobileFfiError::Validation {
            detail: "Pairing offer has expired. Generate a fresh code on the other device.".to_owned(),
        });
    }
    let endpoint = endpoint_override
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| offer.endpoints.first().cloned())
        .ok_or_else(|| MobileFfiError::Validation {
            detail: "Pairing offer has no LAN address. Enter host:port manually.".to_owned(),
        })?;
    let psk = offer.psk_bytes().map_err(map_sync_error)?;
    execute_sync_exchange(
        endpoint,
        psk,
        Some(offer.device_id),
        0,
        local_device_id,
        local_device_name,
        local_revision,
        local_blocks_json,
        now_epoch_secs,
        tz_id,
        boot_id,
    )
}

/// Syncs with an already-paired peer over encrypted LAN TCP with monotonic anti-rollback checks.
#[uniffi::export]
#[expect(clippy::too_many_arguments, reason = "UniFFI boundary mirrors persisted sync metadata explicitly")]
pub fn sync_with_paired_peer(
    peer_id: String,
    endpoint: String,
    psk_b64: String,
    min_remote_revision: u64,
    local_device_id: String,
    local_device_name: String,
    local_revision: u64,
    local_blocks_json: String,
    now_epoch_secs: i64,
    tz_id: Option<String>,
    boot_id: String,
) -> Result<FfiSyncResult, MobileFfiError> {
    let expected_peer = parse_uuid(&peer_id, "peer id")?;
    let psk = decode_psk(&psk_b64).map_err(map_sync_error)?;
    execute_sync_exchange(
        endpoint,
        psk,
        Some(expected_peer),
        min_remote_revision,
        local_device_id,
        local_device_name,
        local_revision,
        local_blocks_json,
        now_epoch_secs,
        tz_id,
        boot_id,
    )
}

#[expect(clippy::too_many_arguments, reason = "UniFFI boundary mirrors persisted sync metadata explicitly")]
fn execute_sync_exchange(
    endpoint: String,
    psk: [u8; bastion_sync::PSK_LEN],
    expected_peer_id: Option<Uuid>,
    min_remote_revision: u64,
    local_device_id: String,
    local_device_name: String,
    local_revision: u64,
    local_blocks_json: String,
    now_epoch_secs: i64,
    tz_id: Option<String>,
    boot_id: String,
) -> Result<FfiSyncResult, MobileFfiError> {
    validate_endpoint(&endpoint).map_err(map_sync_error)?;
    let device_id = parse_uuid(&local_device_id, "local device id")?;
    let local_blocks: Vec<Block> = parse_json(&local_blocks_json)?;
    let now: Timestamp = parse_timestamp(now_epoch_secs)?;
    let tz = resolve_timezone(tz_id.as_deref())?;
    let local_dt = now.to_zoned_datetime(tz).datetime();

    let local_payload = SyncPayload {
        device_id,
        device_name: local_device_name.trim().to_owned(),
        revision: local_revision,
        acked_peer_revision: min_remote_revision,
        envelope: build_sync_envelope(&local_blocks, now, ExportSource::Android),
    };

    let exchange = sync_as_initiator(
        endpoint.trim(),
        device_id,
        local_device_name.trim(),
        &psk,
        expected_peer_id,
        min_remote_revision,
        &local_payload,
    )
    .map_err(map_sync_error)?;

    let ctx = Context { now, local: local_dt, boot_id: &boot_id };
    let merge = merge_blocks_strictest_lock_wins(&local_blocks, &exchange.remote_payload.envelope, &ctx);

    let authenticated_name = {
        let candidate = exchange.remote_payload.device_name.trim();
        if candidate.is_empty() { exchange.peer_name } else { candidate.to_owned() }
    };
    Ok(FfiSyncResult {
        peer_id: exchange.peer_id.to_string(),
        peer_name: authenticated_name,
        endpoint: endpoint.trim().to_owned(),
        psk_b64: bastion_sync::base64url_encode(&psk),
        sas: exchange.sas,
        remote_revision: exchange.remote_payload.revision,
        merged_blocks_json: to_json(&merge.merged_blocks)?,
        upserts_json: to_json(&merge.upserts)?,
        created_count: to_u32(merge.created_count),
        updated_count: to_u32(merge.updated_count),
        unchanged_count: to_u32(merge.unchanged_count),
        preserved_lock_count: to_u32(merge.preserved_lock_count),
        warnings: merge.warnings,
    })
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use bastion_core::{BlockSettings, Lock};
    use bastion_sync::handle_responder_stream;
    use jiff::SignedDuration;

    use super::*;

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises pairing, lock-conflict merge, offline failure, and direct merge"
    )]
    fn uniffi_sync_pair_merge_and_offline_reconnect_work() {
        let now_secs = 1_800_000_000i64;
        let now = Timestamp::from_second(now_secs).unwrap();
        let desktop_id = Uuid::from_u128(0xD1);
        let android_id = Uuid::from_u128(0xA1);

        let mut d_settings = BlockSettings::new("Focus");
        d_settings.web_rules = vec!["youtube.com".parse().unwrap()];
        let mut desktop_block = Block::new(Uuid::from_u128(50), d_settings);
        desktop_block.lock = Lock::Until { end: now.checked_add(SignedDuration::from_hours(2)).unwrap() };

        let mut a_settings = BlockSettings::new("Focus");
        a_settings.web_rules = vec!["reddit.com".parse().unwrap()];
        a_settings.app_rules = vec!["android:com.reddit.frontpage".parse().unwrap()];
        let mut android_block = Block::new(Uuid::from_u128(50), a_settings);
        android_block.lock = Lock::Until { end: now.checked_add(SignedDuration::from_mins(15)).unwrap() };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let offer = sync_create_pairing_offer(
            desktop_id.to_string(),
            "Work Laptop".to_owned(),
            Some(addr.clone()),
            now_secs,
            Some(300),
        )
        .unwrap();
        let parsed = sync_parse_pairing_offer(offer.offer_uri.clone(), now_secs).unwrap();
        assert_eq!(parsed.device_id, desktop_id.to_string());
        assert!(sync_parse_pairing_offer(offer.offer_uri.clone(), now_secs + 301).is_err());

        let psk = decode_psk(&offer.psk_b64).unwrap();
        let desktop_blocks = vec![desktop_block.clone()];
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let res = handle_responder_stream(
                &mut stream,
                desktop_id,
                "Work Laptop",
                |_| Some((psk, 0, true)),
                |_, remote| {
                    let tz = jiff::tz::TimeZone::UTC;
                    let local_dt = now.to_zoned_datetime(tz).datetime();
                    let ctx = Context { now, local: local_dt, boot_id: "boot-desktop" };
                    let merge = merge_blocks_strictest_lock_wins(&desktop_blocks, &remote.envelope, &ctx);
                    Ok(SyncPayload {
                        device_id: desktop_id,
                        device_name: "Work Laptop".to_owned(),
                        revision: 4,
                        acked_peer_revision: remote.revision,
                        envelope: build_sync_envelope(&merge.merged_blocks, now, ExportSource::Desktop),
                    })
                },
            )
            .unwrap();
            res.sas
        });

        let result = sync_pair_with_peer(
            offer.offer_uri,
            Some(addr.clone()),
            android_id.to_string(),
            "Pixel".to_owned(),
            1,
            serde_json::to_string(&vec![android_block]).unwrap(),
            now_secs,
            Some("UTC".to_owned()),
            "boot-android".to_owned(),
        )
        .unwrap();
        let server_sas = handle.join().unwrap();
        assert_eq!(result.sas, server_sas);
        assert_eq!(result.remote_revision, 4);
        assert_eq!(result.updated_count, 1);
        let merged: Vec<Block> = serde_json::from_str(&result.merged_blocks_json).unwrap();
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].settings.web_rules.len(), 2);
        assert_eq!(merged[0].lock, desktop_block.lock);

        // Listener is now closed; subsequent sync must return an explicit unreachable error.
        let offline = sync_with_paired_peer(
            result.peer_id,
            addr,
            result.psk_b64,
            result.remote_revision,
            android_id.to_string(),
            "Pixel".to_owned(),
            2,
            result.merged_blocks_json,
            now_secs,
            Some("UTC".to_owned()),
            "boot-android".to_owned(),
        );
        assert!(matches!(offline, Err(MobileFfiError::Validation { .. })));

        // Direct merge helper keeps strictest lock and validates envelope.
        let remote_env =
            serde_json::to_string(&build_sync_envelope(&[desktop_block], now, ExportSource::Desktop)).unwrap();
        let merged_json = sync_merge_blocks_json(
            "[]".to_owned(),
            remote_env,
            now_secs,
            Some("UTC".to_owned()),
            "boot-android".to_owned(),
        )
        .unwrap();
        let parsed_merge: SyncMergeOutcome = serde_json::from_str(&merged_json).unwrap();
        assert_eq!(parsed_merge.created_count, 1);
        assert!(matches!(
            sync_merge_blocks_json(
                "[]".to_owned(),
                "not-json".to_owned(),
                now_secs,
                Some("UTC".to_owned()),
                "boot-android".to_owned(),
            ),
            Err(MobileFfiError::Validation { .. })
        ));
    }
}
