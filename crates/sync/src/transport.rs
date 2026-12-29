//! Blocking TCP length-prefixed framing helpers shared by desktop and Android.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs as _};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::SyncError;
use crate::pairing::{PSK_LEN, validate_endpoint};
use crate::protocol::{
    ClientFinish, ClientHello, InitiatorHandshake, MAX_HANDSHAKE_FRAME_BYTES, MAX_WIRE_FRAME_BYTES, ServerHello,
    SyncPayload, SyncSession, responder_accept,
};

/// Default TCP connect timeout for manual LAN sync.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default TCP read/write timeout for sync handshakes and frames.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Writes one big-endian length-prefixed frame.
pub fn write_raw_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), SyncError> {
    let len = u32::try_from(payload.len()).map_err(|_| SyncError::FrameTooLarge)?;
    if payload.len() > MAX_WIRE_FRAME_BYTES {
        return Err(SyncError::FrameTooLarge);
    }
    writer.write_all(&len.to_be_bytes()).map_err(SyncError::Io)?;
    writer.write_all(payload).map_err(SyncError::Io)?;
    writer.flush().map_err(SyncError::Io)?;
    Ok(())
}

/// Reads one big-endian length-prefixed frame with an explicit upper bound.
pub fn read_raw_frame<R: Read>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, SyncError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).map_err(SyncError::Io)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(SyncError::InvalidFrame("frame length must be positive".to_owned()));
    }
    if len > max_bytes {
        return Err(SyncError::FrameTooLarge);
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).map_err(SyncError::Io)?;
    Ok(buf)
}

/// Writes a JSON handshake message.
pub fn write_json_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), SyncError> {
    let raw = serde_json::to_vec(value)
        .map_err(|e| SyncError::Serialization(format!("failed to encode handshake message: {e}")))?;
    if raw.len() > MAX_HANDSHAKE_FRAME_BYTES {
        return Err(SyncError::FrameTooLarge);
    }
    write_raw_frame(writer, &raw)
}

/// Reads a JSON handshake message.
pub fn read_json_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, SyncError> {
    let raw = read_raw_frame(reader, MAX_HANDSHAKE_FRAME_BYTES)?;
    serde_json::from_slice(&raw)
        .map_err(|e| SyncError::Serialization(format!("failed to decode handshake message: {e}")))
}

/// Connects to a peer `host:port` endpoint with bounded connect and I/O timeouts.
pub fn connect_tcp(endpoint: &str, connect_timeout: Duration, io_timeout: Duration) -> Result<TcpStream, SyncError> {
    validate_endpoint(endpoint)?;
    let mut addrs = endpoint
        .trim()
        .to_socket_addrs()
        .map_err(|e| SyncError::Unreachable(format!("could not resolve `{endpoint}`: {e}")))?;
    let mut last_err = None;
    for addr in addrs.by_ref() {
        match TcpStream::connect_timeout(&addr, connect_timeout) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(io_timeout));
                let _ = stream.set_write_timeout(Some(io_timeout));
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) => last_err = Some(err),
        }
    }
    let detail = last_err.map_or_else(|| "no resolved addresses".to_owned(), |e| e.to_string());
    Err(SyncError::Unreachable(format!("could not connect to `{endpoint}`: {detail}")))
}

/// Result returned to the initiator after one full encrypted sync round-trip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitiatorExchangeResult {
    pub sas: String,
    pub peer_id: Uuid,
    pub peer_name: String,
    pub remote_payload: SyncPayload,
}

/// Performs initiator handshake + one encrypted request/response [`SyncPayload`] exchange.
pub fn sync_as_initiator(
    endpoint: &str,
    local_device_id: Uuid,
    local_device_name: &str,
    psk: &[u8; PSK_LEN],
    expected_peer_id: Option<Uuid>,
    expected_min_remote_revision: u64,
    local_payload: &SyncPayload,
) -> Result<InitiatorExchangeResult, SyncError> {
    let mut stream = connect_tcp(endpoint, DEFAULT_CONNECT_TIMEOUT, DEFAULT_IO_TIMEOUT)?;
    sync_as_initiator_on_stream(
        &mut stream,
        local_device_id,
        local_device_name,
        psk,
        expected_peer_id,
        expected_min_remote_revision,
        local_payload,
    )
}

/// Same as [`sync_as_initiator`], operating over an already-connected stream.
pub fn sync_as_initiator_on_stream<S: Read + Write>(
    stream: &mut S,
    local_device_id: Uuid,
    local_device_name: &str,
    psk: &[u8; PSK_LEN],
    expected_peer_id: Option<Uuid>,
    expected_min_remote_revision: u64,
    local_payload: &SyncPayload,
) -> Result<InitiatorExchangeResult, SyncError> {
    let hs = InitiatorHandshake::start(local_device_id, local_device_name)?;
    write_json_frame(stream, hs.client_hello())?;
    let server_hello: ServerHello = read_json_frame(stream)?;
    let (finish, mut session) = hs.finish(&server_hello, psk, expected_peer_id)?;
    write_json_frame(stream, &finish)?;

    let out_frame = session.seal_payload(local_payload)?;
    write_raw_frame(stream, &out_frame)?;

    let in_frame = read_raw_frame(stream, MAX_WIRE_FRAME_BYTES)?;
    let remote_payload = session.open_payload(&in_frame)?;
    if remote_payload.device_id != session.peer_id() {
        return Err(SyncError::AuthenticationFailed("sync payload device id does not match handshake".to_owned()));
    }
    if remote_payload.revision < expected_min_remote_revision {
        return Err(SyncError::StaleRevision {
            min_expected: expected_min_remote_revision,
            got: remote_payload.revision,
        });
    }
    Ok(InitiatorExchangeResult {
        sas: session.sas().to_owned(),
        peer_id: session.peer_id(),
        peer_name: session.peer_name().to_owned(),
        remote_payload,
    })
}

/// Result returned to the responder after authenticating and decrypting an initiator payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponderExchangeResult {
    pub sas: String,
    pub peer_id: Uuid,
    pub peer_name: String,
    pub remote_payload: SyncPayload,
    pub used_pairing_psk: bool,
}

/// Accepts a single incoming sync connection, authenticates it against either a paired peer
/// or an active ephemeral pairing PSK, enforces monotonic revision checks, invokes `on_payload`
/// to merge and build the reply payload, and writes back the encrypted response.
pub fn handle_responder_stream<S, Lookup, Merge>(
    stream: &mut S,
    local_device_id: Uuid,
    local_device_name: &str,
    lookup_psk: Lookup,
    on_payload: Merge,
) -> Result<ResponderExchangeResult, SyncError>
where
    S: Read + Write,
    Lookup: FnOnce(Uuid) -> Option<([u8; PSK_LEN], u64, bool)>,
    Merge: FnOnce(&SyncSession, &SyncPayload) -> Result<SyncPayload, SyncError>,
{
    let client_hello: ClientHello = read_json_frame(stream)?;
    let Some((psk, min_remote_rev, used_pairing_psk)) = lookup_psk(client_hello.device_id) else {
        return Err(SyncError::AuthenticationFailed("unknown peer and no active pairing offer".to_owned()));
    };
    let (server_hello, pending) = responder_accept(local_device_id, local_device_name, &client_hello, &psk)?;
    write_json_frame(stream, &server_hello)?;
    let client_finish: ClientFinish = read_json_frame(stream)?;
    let mut session = pending.verify_finish(&client_finish)?;

    let in_frame = read_raw_frame(stream, MAX_WIRE_FRAME_BYTES)?;
    let remote_payload = session.open_payload(&in_frame)?;
    if remote_payload.device_id != session.peer_id() {
        return Err(SyncError::AuthenticationFailed("sync payload device id does not match handshake".to_owned()));
    }
    if remote_payload.revision < min_remote_rev {
        return Err(SyncError::StaleRevision { min_expected: min_remote_rev, got: remote_payload.revision });
    }

    let reply = on_payload(&session, &remote_payload)?;
    let out_frame = session.seal_payload(&reply)?;
    write_raw_frame(stream, &out_frame)?;

    Ok(ResponderExchangeResult {
        sas: session.sas().to_owned(),
        peer_id: session.peer_id(),
        peer_name: session.peer_name().to_owned(),
        remote_payload,
        used_pairing_psk,
    })
}
