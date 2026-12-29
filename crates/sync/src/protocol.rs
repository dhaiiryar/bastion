//! X25519 + HKDF-SHA256 mutual authenticated handshake and ChaCha20-Poly1305 AEAD framing.

use bastion_core::{ExportEnvelope, parse_and_migrate_export};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::digest::{SHA256, digest};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::hmac::{HMAC_SHA256, Key as HmacKey, sign as hmac_sign, verify as hmac_verify};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::SyncError;
use crate::encoding::{base64url_decode, base64url_encode};
use crate::pairing::PSK_LEN;

/// Protocol version byte carried in handshake messages and every AEAD frame header.
pub const SYNC_PROTOCOL_VERSION: u32 = 1;
const FRAME_VERSION_BYTE: u8 = 1;
/// Direction marker for initiator-to-responder AEAD frames.
pub const DIR_INITIATOR_TO_RESPONDER: u8 = 0x01;
/// Direction marker for responder-to-initiator AEAD frames.
pub const DIR_RESPONDER_TO_INITIATOR: u8 = 0x02;
/// Fixed header size on encrypted frames: version (1) + direction (1) + seq (8).
pub const AEAD_HEADER_LEN: usize = 1 + 1 + 8;
/// Poly1305 authentication tag length.
pub const AEAD_TAG_LEN: usize = 16;
/// Length of the session identifier bound into every frame's AAD.
pub const SESSION_ID_LEN: usize = 16;
/// Maximum encrypted frame payload (matches IPC frame allowance for rich block sets).
pub const MAX_WIRE_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Maximum JSON handshake frame size.
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy)]
struct RawKeyLen(usize);

impl KeyType for RawKeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// First handshake message sent by the initiator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    pub version: u32,
    pub device_id: Uuid,
    pub device_name: String,
    pub eph_pub_b64: String,
    pub nonce_b64: String,
}

/// Second handshake message sent by the responder with transcript-bound auth tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHello {
    pub version: u32,
    pub device_id: Uuid,
    pub device_name: String,
    pub eph_pub_b64: String,
    pub nonce_b64: String,
    pub auth_tag_b64: String,
}

/// Final handshake message proving the initiator holds the pairing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientFinish {
    pub auth_tag_b64: String,
}

/// Encrypted application payload exchanged inside ChaCha20-Poly1305 frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPayload {
    pub device_id: Uuid,
    pub device_name: String,
    pub revision: u64,
    pub acked_peer_revision: u64,
    pub envelope: ExportEnvelope,
}

impl SyncPayload {
    /// Validates the embedded `bastion.blocks` envelope through `bastion-core`.
    pub fn validate(&self) -> Result<(), SyncError> {
        let raw = serde_json::to_string(&self.envelope)
            .map_err(|e| SyncError::Serialization(format!("failed to serialize sync envelope: {e}")))?;
        parse_and_migrate_export(&raw).map_err(|e| SyncError::InvalidEnvelope(e.to_string()))?;
        Ok(())
    }
}

/// Symmetric session keys and strict replay-protection counters derived from one handshake.
pub struct SyncSession {
    send_key: LessSafeKey,
    recv_key: LessSafeKey,
    send_dir: u8,
    recv_dir: u8,
    send_seq: u64,
    recv_expected_seq: u64,
    session_id: [u8; SESSION_ID_LEN],
    sas: String,
    peer_id: Uuid,
    peer_name: String,
}

impl std::fmt::Debug for SyncSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncSession")
            .field("send_dir", &self.send_dir)
            .field("recv_dir", &self.recv_dir)
            .field("send_seq", &self.send_seq)
            .field("recv_expected_seq", &self.recv_expected_seq)
            .field("sas", &self.sas)
            .field("peer_id", &self.peer_id)
            .field("peer_name", &self.peer_name)
            .finish_non_exhaustive()
    }
}

impl SyncSession {
    /// Six-digit Short Authentication String (SAS) derived from the handshake transcript.
    pub fn sas(&self) -> &str {
        &self.sas
    }

    /// Authenticated remote peer identifier.
    pub fn peer_id(&self) -> Uuid {
        self.peer_id
    }

    /// Authenticated remote peer display name.
    pub fn peer_name(&self) -> &str {
        &self.peer_name
    }

    /// Next outbound frame sequence number.
    pub fn next_send_seq(&self) -> u64 {
        self.send_seq
    }

    /// Next inbound frame sequence number expected by replay protection.
    pub fn expected_recv_seq(&self) -> u64 {
        self.recv_expected_seq
    }

    /// Session identifier bound into every frame's AAD.
    pub fn session_id(&self) -> &[u8; SESSION_ID_LEN] {
        &self.session_id
    }

    /// Encrypts and frames `plaintext` with the next monotonic sequence number.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SyncError> {
        if plaintext.len() + AEAD_HEADER_LEN + AEAD_TAG_LEN > MAX_WIRE_FRAME_BYTES {
            return Err(SyncError::FrameTooLarge);
        }
        let seq = self.send_seq;
        if seq == u64::MAX {
            return Err(SyncError::Crypto("sequence counter exhausted; reconnect required".to_owned()));
        }
        let mut out = Vec::with_capacity(AEAD_HEADER_LEN + plaintext.len() + AEAD_TAG_LEN);
        out.push(FRAME_VERSION_BYTE);
        out.push(self.send_dir);
        out.extend_from_slice(&seq.to_be_bytes());
        let body_start = out.len();
        out.extend_from_slice(plaintext);

        let aad_bytes = build_aad(FRAME_VERSION_BYTE, self.send_dir, seq, &self.session_id);
        let nonce = Nonce::assume_unique_for_key(build_nonce(seq));
        let mut body = out.split_off(body_start);
        self.send_key
            .seal_in_place_append_tag(nonce, Aad::from(&aad_bytes), &mut body)
            .map_err(|_| SyncError::Crypto("AEAD encryption failed".to_owned()))?;
        out.extend_from_slice(&body);
        self.send_seq = seq + 1;
        Ok(out)
    }

    /// Verifies and decrypts one AEAD frame, rejecting tampering, wrong direction, or replay.
    pub fn open(&mut self, frame: &[u8]) -> Result<Vec<u8>, SyncError> {
        if frame.len() < AEAD_HEADER_LEN + AEAD_TAG_LEN {
            return Err(SyncError::InvalidFrame("frame is shorter than header plus tag".to_owned()));
        }
        if frame.len() > MAX_WIRE_FRAME_BYTES {
            return Err(SyncError::FrameTooLarge);
        }
        let version = frame[0];
        if version != FRAME_VERSION_BYTE {
            return Err(SyncError::UnsupportedVersion { found: u32::from(version), supported: SYNC_PROTOCOL_VERSION });
        }
        let direction = frame[1];
        if direction != self.recv_dir {
            return Err(SyncError::InvalidFrame("frame direction does not match peer role".to_owned()));
        }
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&frame[2..10]);
        let seq = u64::from_be_bytes(seq_bytes);
        if seq != self.recv_expected_seq {
            return Err(SyncError::ReplayOrOutOfOrder { expected: self.recv_expected_seq, got: seq });
        }

        let aad_bytes = build_aad(version, direction, seq, &self.session_id);
        let nonce = Nonce::assume_unique_for_key(build_nonce(seq));
        let mut buf = frame[AEAD_HEADER_LEN..].to_vec();
        let plaintext = self
            .recv_key
            .open_in_place(nonce, Aad::from(&aad_bytes), &mut buf)
            .map_err(|_| SyncError::TamperedFrame)?;
        self.recv_expected_seq =
            seq.checked_add(1).ok_or_else(|| SyncError::Crypto("receive sequence counter exhausted".to_owned()))?;
        Ok(plaintext.to_vec())
    }

    /// Serializes and encrypts a [`SyncPayload`].
    pub fn seal_payload(&mut self, payload: &SyncPayload) -> Result<Vec<u8>, SyncError> {
        payload.validate()?;
        let raw = serde_json::to_vec(payload)
            .map_err(|e| SyncError::Serialization(format!("failed to encode sync payload: {e}")))?;
        self.seal(&raw)
    }

    /// Decrypts, parses, and validates a [`SyncPayload`].
    pub fn open_payload(&mut self, frame: &[u8]) -> Result<SyncPayload, SyncError> {
        let raw = self.open(frame)?;
        let payload: SyncPayload = serde_json::from_slice(&raw)
            .map_err(|e| SyncError::Serialization(format!("failed to decode sync payload: {e}")))?;
        payload.validate()?;
        Ok(payload)
    }
}

/// Initiator side of the ephemeral X25519 + HKDF-SHA256 handshake.
pub struct InitiatorHandshake {
    device_id: Uuid,
    eph_priv: EphemeralPrivateKey,
    eph_pub: Vec<u8>,
    nonce: [u8; 16],
    hello: ClientHello,
}

impl std::fmt::Debug for InitiatorHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitiatorHandshake")
            .field("device_id", &self.device_id)
            .field("hello", &self.hello)
            .finish_non_exhaustive()
    }
}

impl InitiatorHandshake {
    /// Creates a new initiator handshake state and its [`ClientHello`].
    pub fn start(device_id: Uuid, device_name: impl Into<String>) -> Result<Self, SyncError> {
        let rng = SystemRandom::new();
        let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| SyncError::Crypto("failed to generate ephemeral X25519 key".to_owned()))?;
        let eph_pub = eph_priv
            .compute_public_key()
            .map_err(|_| SyncError::Crypto("failed to compute X25519 public key".to_owned()))?
            .as_ref()
            .to_vec();
        let mut nonce = [0u8; 16];
        rng.fill(&mut nonce).map_err(|_| SyncError::Crypto("failed to generate handshake nonce".to_owned()))?;
        let hello = ClientHello {
            version: SYNC_PROTOCOL_VERSION,
            device_id,
            device_name: device_name.into().trim().to_owned(),
            eph_pub_b64: base64url_encode(&eph_pub),
            nonce_b64: base64url_encode(&nonce),
        };
        Ok(Self { device_id, eph_priv, eph_pub, nonce, hello })
    }

    /// Returns the [`ClientHello`] to send to the responder.
    pub fn client_hello(&self) -> &ClientHello {
        &self.hello
    }

    /// Verifies [`ServerHello`], derives directional AEAD keys, and returns `(ClientFinish, SyncSession)`.
    pub fn finish(
        self,
        server_hello: &ServerHello,
        psk: &[u8; PSK_LEN],
        expected_peer_id: Option<Uuid>,
    ) -> Result<(ClientFinish, SyncSession), SyncError> {
        if server_hello.version != SYNC_PROTOCOL_VERSION {
            return Err(SyncError::UnsupportedVersion {
                found: server_hello.version,
                supported: SYNC_PROTOCOL_VERSION,
            });
        }
        if let Some(expected) = expected_peer_id
            && server_hello.device_id != expected
        {
            return Err(SyncError::AuthenticationFailed("peer device id mismatch".to_owned()));
        }
        let server_pub = decode_fixed::<32>(&server_hello.eph_pub_b64, "server public key")?;
        let server_nonce = decode_fixed::<16>(&server_hello.nonce_b64, "server nonce")?;
        let server_auth = decode_fixed::<32>(&server_hello.auth_tag_b64, "server auth tag")?;

        let transcript = compute_transcript(
            SYNC_PROTOCOL_VERSION,
            self.device_id,
            &self.hello.device_name,
            &self.eph_pub,
            &self.nonce,
            server_hello.device_id,
            &server_hello.device_name,
            &server_pub,
            &server_nonce,
        );
        let peer_key = UnparsedPublicKey::new(&X25519, server_pub);
        let derived = derive_session_secrets(self.eph_priv, &peer_key, psk, &transcript)?;

        let auth_key = HmacKey::new(HMAC_SHA256, &derived.auth_key);
        let server_msg = auth_message(b"server", &transcript);
        hmac_verify(&auth_key, &server_msg, &server_auth)
            .map_err(|_| SyncError::AuthenticationFailed("server authentication tag mismatch".to_owned()))?;

        let client_tag = hmac_sign(&auth_key, &auth_message(b"client", &transcript));
        let finish = ClientFinish { auth_tag_b64: base64url_encode(client_tag.as_ref()) };
        let session = SyncSession {
            send_key: make_aead_key(&derived.i2r_key)?,
            recv_key: make_aead_key(&derived.r2i_key)?,
            send_dir: DIR_INITIATOR_TO_RESPONDER,
            recv_dir: DIR_RESPONDER_TO_INITIATOR,
            send_seq: 0,
            recv_expected_seq: 0,
            session_id: derived.session_id,
            sas: derived.sas,
            peer_id: server_hello.device_id,
            peer_name: server_hello.device_name.clone(),
        };
        Ok((finish, session))
    }
}

/// Pending responder state awaiting [`ClientFinish`].
pub struct ResponderPending {
    auth_key: [u8; 32],
    transcript: [u8; 32],
    session: SyncSession,
}

impl std::fmt::Debug for ResponderPending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponderPending").field("session", &self.session).finish_non_exhaustive()
    }
}

impl ResponderPending {
    /// Verifies the initiator's auth tag in constant time and promotes the handshake to a live [`SyncSession`].
    pub fn verify_finish(self, finish: &ClientFinish) -> Result<SyncSession, SyncError> {
        let client_auth = decode_fixed::<32>(&finish.auth_tag_b64, "client auth tag")?;
        let key = HmacKey::new(HMAC_SHA256, &self.auth_key);
        hmac_verify(&key, &auth_message(b"client", &self.transcript), &client_auth)
            .map_err(|_| SyncError::AuthenticationFailed("client authentication tag mismatch".to_owned()))?;
        Ok(self.session)
    }
}

/// Processes a [`ClientHello`] on the responder side and returns `(ServerHello, ResponderPending)`.
pub fn responder_accept(
    device_id: Uuid,
    device_name: impl Into<String>,
    client_hello: &ClientHello,
    psk: &[u8; PSK_LEN],
) -> Result<(ServerHello, ResponderPending), SyncError> {
    if client_hello.version != SYNC_PROTOCOL_VERSION {
        return Err(SyncError::UnsupportedVersion { found: client_hello.version, supported: SYNC_PROTOCOL_VERSION });
    }
    let client_pub = decode_fixed::<32>(&client_hello.eph_pub_b64, "client public key")?;
    let client_nonce = decode_fixed::<16>(&client_hello.nonce_b64, "client nonce")?;

    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| SyncError::Crypto("failed to generate ephemeral X25519 key".to_owned()))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| SyncError::Crypto("failed to compute X25519 public key".to_owned()))?
        .as_ref()
        .to_vec();
    let mut nonce = [0u8; 16];
    rng.fill(&mut nonce).map_err(|_| SyncError::Crypto("failed to generate handshake nonce".to_owned()))?;

    let server_name = device_name.into().trim().to_owned();
    let transcript = compute_transcript(
        SYNC_PROTOCOL_VERSION,
        client_hello.device_id,
        &client_hello.device_name,
        &client_pub,
        &client_nonce,
        device_id,
        &server_name,
        &eph_pub,
        &nonce,
    );
    let peer_key = UnparsedPublicKey::new(&X25519, client_pub);
    let derived = derive_session_secrets(eph_priv, &peer_key, psk, &transcript)?;

    let auth_key = HmacKey::new(HMAC_SHA256, &derived.auth_key);
    let server_tag = hmac_sign(&auth_key, &auth_message(b"server", &transcript));

    let server_hello = ServerHello {
        version: SYNC_PROTOCOL_VERSION,
        device_id,
        device_name: server_name,
        eph_pub_b64: base64url_encode(&eph_pub),
        nonce_b64: base64url_encode(&nonce),
        auth_tag_b64: base64url_encode(server_tag.as_ref()),
    };
    let session = SyncSession {
        send_key: make_aead_key(&derived.r2i_key)?,
        recv_key: make_aead_key(&derived.i2r_key)?,
        send_dir: DIR_RESPONDER_TO_INITIATOR,
        recv_dir: DIR_INITIATOR_TO_RESPONDER,
        send_seq: 0,
        recv_expected_seq: 0,
        session_id: derived.session_id,
        sas: derived.sas,
        peer_id: client_hello.device_id,
        peer_name: client_hello.device_name.clone(),
    };
    Ok((server_hello, ResponderPending { auth_key: derived.auth_key, transcript, session }))
}

struct DerivedSecrets {
    i2r_key: [u8; 32],
    r2i_key: [u8; 32],
    session_id: [u8; SESSION_ID_LEN],
    sas: String,
    auth_key: [u8; 32],
}

fn derive_session_secrets(
    my_priv: EphemeralPrivateKey,
    peer_pub: &UnparsedPublicKey<[u8; 32]>,
    psk: &[u8; PSK_LEN],
    transcript: &[u8; 32],
) -> Result<DerivedSecrets, SyncError> {
    agree_ephemeral(my_priv, peer_pub, |shared_secret| {
        let salt = Salt::new(HKDF_SHA256, psk);
        let prk = salt.extract(shared_secret);
        let i2r_key = expand_bytes::<32>(&prk, b"bastion-sync-v1-i2r", transcript)?;
        let r2i_key = expand_bytes::<32>(&prk, b"bastion-sync-v1-r2i", transcript)?;
        let session_id = expand_bytes::<SESSION_ID_LEN>(&prk, b"bastion-sync-v1-sid", transcript)?;
        let sas_bytes = expand_bytes::<4>(&prk, b"bastion-sync-v1-sas", transcript)?;
        let auth_key = expand_bytes::<32>(&prk, b"bastion-sync-v1-auth", transcript)?;
        let sas_num = u32::from_be_bytes(sas_bytes) % 1_000_000;
        Ok(DerivedSecrets { i2r_key, r2i_key, session_id, sas: format!("{sas_num:06}"), auth_key })
    })
    .map_err(|_| SyncError::Crypto("X25519 key agreement failed".to_owned()))?
}

fn auth_message(role: &[u8], transcript: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(role.len() + transcript.len());
    msg.extend_from_slice(role);
    msg.extend_from_slice(transcript);
    msg
}

fn expand_bytes<const N: usize>(
    prk: &ring::hkdf::Prk,
    label: &[u8],
    transcript: &[u8; 32],
) -> Result<[u8; N], SyncError> {
    let info: [&[u8]; 2] = [label, transcript];
    let okm = prk.expand(&info, RawKeyLen(N)).map_err(|_| SyncError::Crypto("HKDF expansion failed".to_owned()))?;
    let mut out = [0u8; N];
    okm.fill(&mut out).map_err(|_| SyncError::Crypto("HKDF fill failed".to_owned()))?;
    Ok(out)
}

#[expect(clippy::too_many_arguments, reason = "binds full handshake transcript including both device names")]
fn compute_transcript(
    version: u32,
    client_id: Uuid,
    client_name: &str,
    client_pub: &[u8],
    client_nonce: &[u8; 16],
    server_id: Uuid,
    server_name: &str,
    server_pub: &[u8],
    server_nonce: &[u8; 16],
) -> [u8; 32] {
    let client_name_bytes = client_name.as_bytes();
    let server_name_bytes = server_name.as_bytes();
    let mut data = Vec::with_capacity(
        32 + 4 + 16 + 4 + client_name_bytes.len() + 32 + 16 + 16 + 4 + server_name_bytes.len() + 32 + 16,
    );
    data.extend_from_slice(b"bastion-sync-v1-transcript");
    data.extend_from_slice(&version.to_be_bytes());
    data.extend_from_slice(client_id.as_bytes());
    data.extend_from_slice(&(u32::try_from(client_name_bytes.len()).unwrap_or(u32::MAX)).to_be_bytes());
    data.extend_from_slice(client_name_bytes);
    data.extend_from_slice(client_pub);
    data.extend_from_slice(client_nonce);
    data.extend_from_slice(server_id.as_bytes());
    data.extend_from_slice(&(u32::try_from(server_name_bytes.len()).unwrap_or(u32::MAX)).to_be_bytes());
    data.extend_from_slice(server_name_bytes);
    data.extend_from_slice(server_pub);
    data.extend_from_slice(server_nonce);
    let d = digest(&SHA256, &data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn make_aead_key(bytes: &[u8; 32]) -> Result<LessSafeKey, SyncError> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, bytes)
        .map_err(|_| SyncError::Crypto("invalid ChaCha20-Poly1305 key".to_owned()))?;
    Ok(LessSafeKey::new(unbound))
}

fn build_nonce(seq: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

fn build_aad(
    version: u8,
    direction: u8,
    seq: u64,
    session_id: &[u8; SESSION_ID_LEN],
) -> [u8; 1 + 1 + 8 + SESSION_ID_LEN] {
    let mut aad = [0u8; 1 + 1 + 8 + SESSION_ID_LEN];
    aad[0] = version;
    aad[1] = direction;
    aad[2..10].copy_from_slice(&seq.to_be_bytes());
    aad[10..].copy_from_slice(session_id);
    aad
}

fn decode_fixed<const N: usize>(raw: &str, label: &str) -> Result<[u8; N], SyncError> {
    let bytes = base64url_decode(raw)?;
    if bytes.len() != N {
        return Err(SyncError::AuthenticationFailed(format!("{label} must be {N} bytes (got {})", bytes.len())));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}
