//! Ephemeral QR/URI pairing payloads and paired-peer metadata.
//!
//! Pairing payloads carry only the responder's ephemeral device ID, display name,
//! optional LAN `host:port` endpoints, an ephemeral 32-byte pre-shared key (PSK),
//! and an expiry timestamp. No cloud relay URLs, accounts, or block secrets exist.

use jiff::Timestamp;
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::SyncError;
use crate::encoding::{base64url_decode, base64url_encode, percent_decode, percent_encode};

/// URI prefix used for QR codes and copy-paste pairing.
pub const PAIRING_URI_PREFIX: &str = "bastion-sync://v1?";
/// Default lifetime of an ephemeral pairing offer (10 minutes).
pub const DEFAULT_PAIRING_TTL_SECS: i64 = 600;
/// Length of the ephemeral pairing secret in bytes.
pub const PSK_LEN: usize = 32;

/// Ephemeral pairing offer displayed as a QR code or URI string by the listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingOffer {
    pub version: u32,
    pub device_id: Uuid,
    pub device_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    /// Unpadded base64url-encoded 32-byte ephemeral pairing secret.
    pub psk_b64: String,
    /// Optional expiry timestamp in Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

impl PairingOffer {
    /// Generates a new ephemeral pairing offer using the OS CSPRNG.
    pub fn generate(
        device_id: Uuid,
        device_name: impl Into<String>,
        endpoints: Vec<String>,
        now_secs: i64,
        ttl_secs: i64,
    ) -> Result<Self, SyncError> {
        let mut psk = [0u8; PSK_LEN];
        SystemRandom::new()
            .fill(&mut psk)
            .map_err(|_| SyncError::Crypto("failed to generate pairing key".to_owned()))?;
        Self::from_psk(device_id, device_name, endpoints, &psk, now_secs, ttl_secs)
    }

    /// Constructs a pairing offer from explicit PSK bytes (useful for deterministic tests).
    pub fn from_psk(
        device_id: Uuid,
        device_name: impl Into<String>,
        endpoints: Vec<String>,
        psk: &[u8; PSK_LEN],
        now_secs: i64,
        ttl_secs: i64,
    ) -> Result<Self, SyncError> {
        let name = device_name.into().trim().to_owned();
        if name.is_empty() {
            return Err(SyncError::InvalidPairing("device name must not be empty".to_owned()));
        }
        let cleaned_endpoints: Vec<String> =
            endpoints.into_iter().map(|e| e.trim().to_owned()).filter(|e| !e.is_empty()).collect();
        for ep in &cleaned_endpoints {
            validate_endpoint(ep)?;
        }
        let expires_at = (ttl_secs > 0).then(|| now_secs.saturating_add(ttl_secs));
        Ok(Self {
            version: crate::SYNC_PROTOCOL_VERSION,
            device_id,
            device_name: name,
            endpoints: cleaned_endpoints,
            psk_b64: base64url_encode(psk),
            expires_at,
        })
    }

    /// Decodes the 32-byte PSK held by this offer.
    pub fn psk_bytes(&self) -> Result<[u8; PSK_LEN], SyncError> {
        decode_psk(&self.psk_b64)
    }

    /// Returns true if this offer has expired at `now_secs`.
    pub fn is_expired(&self, now_secs: i64) -> bool {
        self.expires_at.is_some_and(|exp| now_secs > exp)
    }

    /// Encodes the offer as a compact `bastion-sync://v1?...` URI for QR codes or manual paste.
    pub fn to_uri(&self) -> String {
        let mut parts = vec![
            format!("id={}", self.device_id),
            format!("name={}", percent_encode(&self.device_name)),
            format!("psk={}", percent_encode(&self.psk_b64)),
        ];
        for ep in &self.endpoints {
            parts.push(format!("addr={}", percent_encode(ep)));
        }
        if let Some(exp) = self.expires_at {
            parts.push(format!("exp={exp}"));
        }
        format!("{PAIRING_URI_PREFIX}{}", parts.join("&"))
    }

    /// Parses a `bastion-sync://v1?...` URI string or JSON representation.
    pub fn parse(raw: &str) -> Result<Self, SyncError> {
        let trimmed = raw.trim();
        if trimmed.starts_with('{') {
            let offer: Self = serde_json::from_str(trimmed)
                .map_err(|e| SyncError::InvalidPairing(format!("invalid pairing JSON: {e}")))?;
            offer.validate()?;
            return Ok(offer);
        }
        let Some(query) = trimmed.strip_prefix(PAIRING_URI_PREFIX) else {
            return Err(SyncError::InvalidPairing(
                "pairing payload must start with `bastion-sync://v1?` or be pairing JSON".to_owned(),
            ));
        };

        let mut device_id: Option<Uuid> = None;
        let mut device_name: Option<String> = None;
        let mut psk_b64: Option<String> = None;
        let mut endpoints = Vec::new();
        let mut expires_at: Option<i64> = None;

        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let Some((k, v)) = pair.split_once('=') else {
                return Err(SyncError::InvalidPairing("malformed query parameter in pairing URI".to_owned()));
            };
            let decoded = percent_decode(v)?;
            match k {
                "id" => {
                    let id = Uuid::parse_str(&decoded)
                        .map_err(|e| SyncError::InvalidPairing(format!("invalid device id: {e}")))?;
                    device_id = Some(id);
                }
                "name" => device_name = Some(decoded),
                "psk" => psk_b64 = Some(decoded),
                "addr" => {
                    validate_endpoint(&decoded)?;
                    endpoints.push(decoded);
                }
                "exp" => {
                    let exp = decoded
                        .parse::<i64>()
                        .map_err(|_| SyncError::InvalidPairing("invalid pairing expiry".to_owned()))?;
                    expires_at = Some(exp);
                }
                _ => {}
            }
        }

        let offer = Self {
            version: crate::SYNC_PROTOCOL_VERSION,
            device_id: device_id.ok_or_else(|| SyncError::InvalidPairing("missing device id".to_owned()))?,
            device_name: device_name
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| SyncError::InvalidPairing("missing device name".to_owned()))?,
            endpoints,
            psk_b64: psk_b64.ok_or_else(|| SyncError::InvalidPairing("missing pairing secret".to_owned()))?,
            expires_at,
        };
        offer.validate()?;
        Ok(offer)
    }

    /// Validates protocol version, device name, endpoints, and PSK byte length.
    pub fn validate(&self) -> Result<(), SyncError> {
        if self.version != crate::SYNC_PROTOCOL_VERSION {
            return Err(SyncError::UnsupportedVersion { found: self.version, supported: crate::SYNC_PROTOCOL_VERSION });
        }
        if self.device_name.trim().is_empty() {
            return Err(SyncError::InvalidPairing("device name must not be empty".to_owned()));
        }
        for ep in &self.endpoints {
            validate_endpoint(ep)?;
        }
        let _ = decode_psk(&self.psk_b64)?;
        Ok(())
    }
}

/// Persisted metadata for an authenticated peer (desktop or Android).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedPeer {
    pub peer_id: Uuid,
    pub peer_name: String,
    /// Last known manual `host:port` endpoint for this peer.
    pub endpoint: String,
    /// Unpadded base64url-encoded 32-byte pairing key (never included in block exports).
    pub psk_b64: String,
    /// Last 6-digit Short Authentication String verified with this peer.
    #[serde(default)]
    pub last_sas: String,
    /// Highest remote revision accepted from this peer (monotonic anti-rollback).
    #[serde(default)]
    pub last_known_remote_revision: u64,
    /// Highest local revision acknowledged by this peer.
    #[serde(default)]
    pub last_local_revision_sent: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<Timestamp>,
    pub created_at: Timestamp,
}

impl PairedPeer {
    /// Decodes the stored 32-byte PSK.
    pub fn psk_bytes(&self) -> Result<[u8; PSK_LEN], SyncError> {
        decode_psk(&self.psk_b64)
    }

    /// Returns a redacted summary safe to show in UI/CLI without exposing the PSK.
    pub fn summary(&self) -> PairedPeerSummary {
        PairedPeerSummary {
            peer_id: self.peer_id,
            peer_name: self.peer_name.clone(),
            endpoint: self.endpoint.clone(),
            last_sas: self.last_sas.clone(),
            last_known_remote_revision: self.last_known_remote_revision,
            last_local_revision_sent: self.last_local_revision_sent,
            last_synced_at: self.last_synced_at,
            created_at: self.created_at,
        }
    }
}

/// Redacted view of a paired peer safe for IPC, CLI, and UI display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedPeerSummary {
    pub peer_id: Uuid,
    pub peer_name: String,
    pub endpoint: String,
    pub last_sas: String,
    pub last_known_remote_revision: u64,
    pub last_local_revision_sent: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<Timestamp>,
    pub created_at: Timestamp,
}

/// Validates a `host:port` LAN endpoint string without permitting URI schemes or cloud paths.
pub fn validate_endpoint(endpoint: &str) -> Result<(), SyncError> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err(SyncError::InvalidEndpoint("endpoint must not be empty".to_owned()));
    }
    if trimmed.contains("://") || trimmed.contains('/') || trimmed.contains('?') || trimmed.contains('@') {
        return Err(SyncError::InvalidEndpoint("use a plain host:port address with no URL scheme or path".to_owned()));
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((h, p)) = rest.split_once("]:") else {
            return Err(SyncError::InvalidEndpoint("IPv6 endpoint must use [addr]:port".to_owned()));
        };
        (h, p)
    } else {
        let Some((h, p)) = trimmed.rsplit_once(':') else {
            return Err(SyncError::InvalidEndpoint("endpoint must include a port (host:port)".to_owned()));
        };
        (h, p)
    };
    if host.trim().is_empty() {
        return Err(SyncError::InvalidEndpoint("endpoint host must not be empty".to_owned()));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| SyncError::InvalidEndpoint("endpoint port must be between 1 and 65535".to_owned()))?;
    if port == 0 {
        return Err(SyncError::InvalidEndpoint("endpoint port must be between 1 and 65535".to_owned()));
    }
    Ok(())
}

/// Decodes an unpadded base64url string into an exact 32-byte PSK.
pub fn decode_psk(raw: &str) -> Result<[u8; PSK_LEN], SyncError> {
    let bytes = base64url_decode(raw)?;
    if bytes.len() != PSK_LEN {
        return Err(SyncError::InvalidPairing(format!("pairing secret must be {PSK_LEN} bytes (got {})", bytes.len())));
    }
    let mut out = [0u8; PSK_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}
