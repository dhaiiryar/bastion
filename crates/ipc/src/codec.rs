//! Newline-delimited JSON framing over async streams.

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

/// Upper bound on a single JSON line to prevent unbounded memory allocation.
/// Sized to carry JSON-escaped 5 MiB block export/import payloads comfortably.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("frame exceeds maximum size of {MAX_FRAME_BYTES} bytes")]
    FrameTooLarge,
    #[error("connection closed unexpectedly")]
    Closed,
    #[error("protocol version mismatch: client={client}, server={server}")]
    VersionMismatch { client: u32, server: u32 },
}

/// Serialises `value` as a single line of JSON followed by `\n` and flushes.
pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> Result<(), IpcError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut bytes = serde_json::to_vec(value)?;
    if bytes.len() + 1 > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge);
    }
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads one newline-delimited JSON frame.
/// Returns `Ok(None)` on clean EOF before any bytes of the next frame arrive.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>, IpcError>
where
    R: AsyncBufRead + Unpin,
    T: DeserializeOwned,
{
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(IpcError::Closed);
        }
        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let take = newline_pos + 1;
            if total + take > MAX_FRAME_BYTES {
                reader.consume(take);
                return Err(IpcError::FrameTooLarge);
            }
            buf.extend_from_slice(&available[..newline_pos]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if total + len > MAX_FRAME_BYTES {
            reader.consume(len);
            return Err(IpcError::FrameTooLarge);
        }
        buf.extend_from_slice(available);
        total += len;
        reader.consume(len);
    }
    if buf.ends_with(b"\r") {
        buf.pop();
    }
    let value = serde_json::from_slice(&buf)?;
    Ok(Some(value))
}
