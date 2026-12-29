//! Zero-server, opt-in encrypted LAN sync protocol shared by `bastiond` and Bastion Android.
//!
//! Uses `ring` for X25519 ephemeral key agreement, HKDF-SHA256 directional key derivation
//! with transcript binding and 6-digit SAS verification, and ChaCha20-Poly1305 AEAD framing
//! with strict monotonic sequence counters and revision anti-rollback checks.

pub mod encoding;
pub mod pairing;
pub mod protocol;
pub mod transport;

pub use bastion_core::{SyncMergeOutcome, build_sync_envelope, merge_blocks_strictest_lock_wins};
pub use encoding::{base64url_decode, base64url_encode};
pub use pairing::{
    DEFAULT_PAIRING_TTL_SECS, PAIRING_URI_PREFIX, PSK_LEN, PairedPeer, PairedPeerSummary, PairingOffer, decode_psk,
    validate_endpoint,
};
pub use protocol::{
    AEAD_HEADER_LEN, AEAD_TAG_LEN, ClientFinish, ClientHello, DIR_INITIATOR_TO_RESPONDER, DIR_RESPONDER_TO_INITIATOR,
    InitiatorHandshake, MAX_HANDSHAKE_FRAME_BYTES, MAX_WIRE_FRAME_BYTES, ResponderPending, SESSION_ID_LEN,
    SYNC_PROTOCOL_VERSION, ServerHello, SyncPayload, SyncSession, responder_accept,
};
pub use transport::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_IO_TIMEOUT, InitiatorExchangeResult, ResponderExchangeResult, connect_tcp,
    handle_responder_stream, read_json_frame, read_raw_frame, sync_as_initiator, sync_as_initiator_on_stream,
    write_json_frame, write_raw_frame,
};

/// Default TCP port used when opt-in LAN sync is enabled.
pub const DEFAULT_SYNC_PORT: u16 = 45821;

/// Errors returned by the LAN sync pairing, cryptographic, and transport layers.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("invalid pairing payload: {0}")]
    InvalidPairing(String),
    #[error("invalid sync endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("unsupported sync protocol version {found} (supported: {supported})")]
    UnsupportedVersion { found: u32, supported: u32 },
    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),
    #[error("frame exceeds maximum allowed size")]
    FrameTooLarge,
    #[error("invalid frame: {0}")]
    InvalidFrame(String),
    #[error("tampered or unauthenticated frame rejected")]
    TamperedFrame,
    #[error("replayed or out-of-order frame rejected (expected seq {expected}, got {got})")]
    ReplayOrOutOfOrder { expected: u64, got: u64 },
    #[error("stale remote revision rejected (expected >= {min_expected}, got {got})")]
    StaleRevision { min_expected: u64, got: u64 },
    #[error("invalid block envelope: {0}")]
    InvalidEnvelope(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("peer unreachable: {0}")]
    Unreachable(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use bastion_core::{Block, BlockSettings, Context, ExportSource, Lock, Proof, check_change};
    use jiff::SignedDuration;
    use jiff::Timestamp;
    use jiff::civil::date;
    use uuid::Uuid;

    use super::*;

    fn now() -> Timestamp {
        Timestamp::from_second(1_800_000_000).unwrap()
    }

    fn ctx(boot: &str) -> Context<'_> {
        Context { now: now(), local: date(2026, 12, 14).at(12, 0, 0, 0), boot_id: boot }
    }

    fn make_block(id: u128, name: &str, domain: &str) -> Block {
        let mut s = BlockSettings::new(name);
        s.web_rules = vec![domain.parse().unwrap()];
        Block::new(Uuid::from_u128(id), s)
    }

    #[test]
    fn pairing_uri_and_json_round_trip_and_reject_cloud_urls() {
        let id = Uuid::from_u128(0xAA);
        let offer =
            PairingOffer::generate(id, "Work Laptop", vec!["192.168.1.42:45821".to_owned()], 1_800_000_000, 600)
                .unwrap();
        let uri = offer.to_uri();
        assert!(uri.starts_with(PAIRING_URI_PREFIX));
        let parsed = PairingOffer::parse(&uri).unwrap();
        assert_eq!(parsed, offer);
        assert!(!parsed.is_expired(1_800_000_599));
        assert!(parsed.is_expired(1_800_000_601));

        let json = serde_json::to_string(&offer).unwrap();
        assert_eq!(PairingOffer::parse(&json).unwrap(), offer);

        assert!(validate_endpoint("https://relay.example.com:443").is_err());
        assert!(validate_endpoint("192.168.1.10").is_err());
        assert!(validate_endpoint("192.168.1.10:0").is_err());
        assert_eq!(validate_endpoint("[::1]:45821").ok(), Some(()));
    }

    #[test]
    fn handshake_derives_matching_sas_and_rejects_wrong_psk() {
        let psk = [7u8; PSK_LEN];
        let wrong_psk = [8u8; PSK_LEN];
        let client_id = Uuid::from_u128(1);
        let server_id = Uuid::from_u128(2);

        let hs = InitiatorHandshake::start(client_id, "Phone").unwrap();
        let (server_hello, pending) = responder_accept(server_id, "Desktop", hs.client_hello(), &psk).unwrap();

        // Wrong PSK must fail authentication before session establishment.
        let hs_bad = InitiatorHandshake::start(client_id, "Phone").unwrap();
        let (bad_hello, _) = responder_accept(server_id, "Desktop", hs_bad.client_hello(), &wrong_psk).unwrap();
        assert!(matches!(hs_bad.finish(&bad_hello, &psk, Some(server_id)), Err(SyncError::AuthenticationFailed(_))));

        // Tampered server device_name must fail transcript verification.
        let hs_name = InitiatorHandshake::start(client_id, "Phone").unwrap();
        let (mut forged_hello, _) = responder_accept(server_id, "Desktop", hs_name.client_hello(), &psk).unwrap();
        forged_hello.device_name = "Evil Relay".to_owned();
        assert!(matches!(
            hs_name.finish(&forged_hello, &psk, Some(server_id)),
            Err(SyncError::AuthenticationFailed(_))
        ));

        // Matching PSK yields identical 6-digit SAS and bidirectional AEAD session.
        let (finish, mut client_session) = hs.finish(&server_hello, &psk, Some(server_id)).unwrap();
        let mut server_session = pending.verify_finish(&finish).unwrap();
        assert_eq!(client_session.sas().len(), 6);
        assert!(client_session.sas().chars().all(|c| c.is_ascii_digit()));
        assert_eq!(client_session.sas(), server_session.sas());

        // Verify tampered client finish is rejected.
        let (_, pending2) = responder_accept(
            server_id,
            "Desktop",
            InitiatorHandshake::start(client_id, "P").unwrap().client_hello(),
            &psk,
        )
        .unwrap();
        let mut bad_finish = finish.clone();
        bad_finish.auth_tag_b64 = base64url_encode(&[0u8; 32]);
        assert!(matches!(pending2.verify_finish(&bad_finish), Err(SyncError::AuthenticationFailed(_))));

        let ct = client_session.seal(b"hello-bastion").unwrap();
        assert_eq!(server_session.open(&ct).unwrap(), b"hello-bastion");
        let reply = server_session.seal(b"world-bastion").unwrap();
        assert_eq!(client_session.open(&reply).unwrap(), b"world-bastion");
    }

    #[test]
    fn aead_rejects_tampered_wrong_dir_replayed_truncated_and_oversized_frames() {
        let psk = [42u8; PSK_LEN];
        let hs = InitiatorHandshake::start(Uuid::from_u128(10), "Phone").unwrap();
        let (sh, pending) = responder_accept(Uuid::from_u128(20), "Desktop", hs.client_hello(), &psk).unwrap();
        let (fin, mut client) = hs.finish(&sh, &psk, None).unwrap();
        let mut server = pending.verify_finish(&fin).unwrap();

        let frame0 = client.seal(b"first").unwrap();
        let frame1 = client.seal(b"second").unwrap();

        // Out-of-order frame (seq 1 before seq 0) rejected without advancing counter.
        assert!(matches!(server.open(&frame1), Err(SyncError::ReplayOrOutOfOrder { expected: 0, got: 1 })));
        assert_eq!(server.expected_recv_seq(), 0);

        // Wrong direction (reflecting client's own frame back to client) rejected.
        assert!(matches!(client.open(&frame0), Err(SyncError::InvalidFrame(_))));

        // Truncated frame rejected.
        assert!(matches!(server.open(&frame0[..5]), Err(SyncError::InvalidFrame(_))));

        // Tampered header byte (version AAD mismatch) rejected.
        let mut bad_hdr = frame0.clone();
        bad_hdr[0] ^= 0x02;
        assert!(matches!(server.open(&bad_hdr), Err(SyncError::UnsupportedVersion { .. })));

        // Tampered direction byte (AAD mismatch) rejected.
        let mut bad_dir = frame0.clone();
        bad_dir[1] = DIR_RESPONDER_TO_INITIATOR;
        assert!(matches!(server.open(&bad_dir), Err(SyncError::InvalidFrame(_))));

        // Tampered sequence byte (AAD/nonce mismatch) rejected.
        let mut bad_seq = frame0.clone();
        bad_seq[9] ^= 0x01;
        assert!(matches!(server.open(&bad_seq), Err(SyncError::ReplayOrOutOfOrder { expected: 0, got: 1 })));

        // Oversized frame rejected by seal, open, and read_raw_frame.
        let too_big = vec![0u8; MAX_WIRE_FRAME_BYTES + 1];
        assert!(matches!(client.seal(&too_big), Err(SyncError::FrameTooLarge)));
        assert!(matches!(server.open(&too_big), Err(SyncError::FrameTooLarge)));
        let oversized_len = u32::try_from(MAX_WIRE_FRAME_BYTES + 1).unwrap().to_be_bytes();
        let mut cursor = std::io::Cursor::new(oversized_len);
        assert!(matches!(read_raw_frame(&mut cursor, MAX_WIRE_FRAME_BYTES), Err(SyncError::FrameTooLarge)));

        // Tampered ciphertext byte rejected.
        let mut bad_ct = frame0.clone();
        let last = bad_ct.len() - 1;
        bad_ct[last] ^= 0x01;
        assert!(matches!(server.open(&bad_ct), Err(SyncError::TamperedFrame)));
        assert_eq!(server.expected_recv_seq(), 0);

        // Valid seq 0 accepted, then replaying seq 0 rejected.
        assert_eq!(server.open(&frame0).unwrap(), b"first");
        assert!(matches!(server.open(&frame0), Err(SyncError::ReplayOrOutOfOrder { expected: 1, got: 0 })));
        assert_eq!(server.open(&frame1).unwrap(), b"second");
    }

    #[test]
    fn tcp_sync_round_trip_anti_rollback_and_offline_reconnect() {
        let psk = [99u8; PSK_LEN];
        let phone_id = Uuid::from_u128(101);
        let desktop_id = Uuid::from_u128(202);

        let mut desktop_block = make_block(1, "Focus", "x.com");
        desktop_block.lock = Lock::Until { end: now().checked_add(SignedDuration::from_hours(3)).unwrap() };
        let desktop_blocks = vec![desktop_block.clone()];

        let mut phone_block = make_block(1, "Focus", "reddit.com");
        phone_block.lock = Lock::Until { end: now().checked_add(SignedDuration::from_mins(20)).unwrap() };
        let phone_blocks = vec![phone_block.clone()];

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let server_blocks_ref = desktop_blocks.clone();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let res = handle_responder_stream(
                &mut stream,
                desktop_id,
                "Desktop",
                |_peer_id| Some((psk, 2, false)),
                |_session, remote| {
                    let merged = merge_blocks_strictest_lock_wins(&server_blocks_ref, &remote.envelope, &ctx("boot-d"));
                    Ok(SyncPayload {
                        device_id: desktop_id,
                        device_name: "Desktop".to_owned(),
                        revision: 5,
                        acked_peer_revision: remote.revision,
                        envelope: build_sync_envelope(&merged.merged_blocks, now(), ExportSource::Desktop),
                    })
                },
            )
            .unwrap();
            res.sas
        });

        // Stale revision (1 < min 2) must be rejected on responder.
        let listener_stale = TcpListener::bind("127.0.0.1:0").unwrap();
        let stale_addr = listener_stale.local_addr().unwrap().to_string();
        let stale_handle = thread::spawn(move || {
            let (mut stream, _) = listener_stale.accept().unwrap();
            handle_responder_stream(
                &mut stream,
                desktop_id,
                "Desktop",
                |_| Some((psk, 2, false)),
                |_, _| panic!("must not merge stale revision"),
            )
        });
        let stale_payload = SyncPayload {
            device_id: phone_id,
            device_name: "Phone".to_owned(),
            revision: 1,
            acked_peer_revision: 0,
            envelope: build_sync_envelope(&phone_blocks, now(), ExportSource::Android),
        };
        let _ = sync_as_initiator(&stale_addr, phone_id, "Phone", &psk, Some(desktop_id), 0, &stale_payload);
        assert!(matches!(stale_handle.join().unwrap(), Err(SyncError::StaleRevision { min_expected: 2, got: 1 })));

        // Valid sync merges both rules and keeps longer 3h timer lock.
        let phone_payload = SyncPayload {
            device_id: phone_id,
            device_name: "Phone".to_owned(),
            revision: 3,
            acked_peer_revision: 0,
            envelope: build_sync_envelope(&phone_blocks, now(), ExportSource::Android),
        };
        let res = sync_as_initiator(&addr, phone_id, "Phone", &psk, Some(desktop_id), 4, &phone_payload).unwrap();
        let server_sas = handle.join().unwrap();
        assert_eq!(res.sas, server_sas);
        assert_eq!(res.remote_payload.revision, 5);
        let merged = merge_blocks_strictest_lock_wins(&phone_blocks, &res.remote_payload.envelope, &ctx("boot-p"));
        assert_eq!(merged.merged_blocks[0].settings.web_rules.len(), 2);
        assert_eq!(merged.merged_blocks[0].lock, desktop_block.lock);
        assert_eq!(check_change(&phone_block, Some(&merged.merged_blocks[0]), &ctx("boot-p"), &Proof::None), Ok(()));

        // Offline peer (closed port) fails cleanly with Unreachable.
        let offline_err =
            sync_as_initiator(&addr, phone_id, "Phone", &psk, Some(desktop_id), 5, &phone_payload).unwrap_err();
        assert!(matches!(offline_err, SyncError::Unreachable(_)));

        // Initiator-side stale revision rejection (server returns revision 2 < expected 5).
        let listener_init_stale = TcpListener::bind("127.0.0.1:0").unwrap();
        let init_stale_addr = listener_init_stale.local_addr().unwrap().to_string();
        let init_stale_handle = thread::spawn(move || {
            let (mut stream, _) = listener_init_stale.accept().unwrap();
            let _ = handle_responder_stream(
                &mut stream,
                desktop_id,
                "Desktop",
                |_| Some((psk, 0, false)),
                |_, remote| {
                    Ok(SyncPayload {
                        device_id: desktop_id,
                        device_name: "Desktop".to_owned(),
                        revision: 2,
                        acked_peer_revision: remote.revision,
                        envelope: build_sync_envelope(&[], now(), ExportSource::Desktop),
                    })
                },
            );
        });
        let init_stale_err =
            sync_as_initiator(&init_stale_addr, phone_id, "Phone", &psk, Some(desktop_id), 5, &phone_payload)
                .unwrap_err();
        init_stale_handle.join().unwrap();
        assert!(matches!(init_stale_err, SyncError::StaleRevision { min_expected: 5, got: 2 }));
    }
}
