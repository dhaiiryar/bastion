//! Minimal base64url (RFC 4648 §5, unpadded) and URI query percent-encoding helpers.

use crate::SyncError;

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes bytes as unpadded base64url (RFC 4648 section 5).
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(B64_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(B64_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(B64_ALPHABET[(n & 0x3F) as usize] as char);
        }
        i += 3;
    }
    out
}

/// Decodes unpadded base64url (RFC 4648 section 5).
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, SyncError> {
    let trimmed = input.trim().trim_end_matches('=');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.len() % 4 == 1 {
        return Err(SyncError::InvalidPairing("invalid base64url length".to_owned()));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i < bytes.len() {
        let c0 = decode_b64_char(bytes[i])?;
        let c1 = decode_b64_char(bytes[i + 1])?;
        let c2 = if i + 2 < bytes.len() { Some(decode_b64_char(bytes[i + 2])?) } else { None };
        let c3 = if i + 3 < bytes.len() { Some(decode_b64_char(bytes[i + 3])?) } else { None };
        let n = (u32::from(c0) << 18)
            | (u32::from(c1) << 12)
            | (u32::from(c2.unwrap_or(0)) << 6)
            | u32::from(c3.unwrap_or(0));
        out.push(((n >> 16) & 0xFF) as u8);
        if c2.is_some() {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if c3.is_some() {
            out.push((n & 0xFF) as u8);
        }
        i += 4;
    }
    Ok(out)
}

fn decode_b64_char(b: u8) -> Result<u8, SyncError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(SyncError::InvalidPairing("invalid base64url character".to_owned())),
    }
}

/// Percent-encodes a URI query component (unreserved RFC 3986 bytes stay literal).
pub fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0F) as usize] as char);
        }
    }
    out
}

/// Percent-decodes a URI query component strictly as UTF-8.
pub fn percent_decode(input: &str) -> Result<String, SyncError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(SyncError::InvalidPairing("truncated percent-escape".to_owned()));
            }
            let hi = decode_hex(bytes[i + 1])?;
            let lo = decode_hex(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| SyncError::InvalidPairing("pairing URI field is not valid UTF-8".to_owned()))
}

fn decode_hex(b: u8) -> Result<u8, SyncError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(SyncError::InvalidPairing("invalid hex digit in pairing URI".to_owned())),
    }
}
