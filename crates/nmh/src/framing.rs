//! Native Messaging Host 4-byte length-prefixed framing.

use std::io::ErrorKind;

use anyhow::{Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// Maximum allowed Native Messaging Host message size (1 MiB).
pub const MAX_NMH_MESSAGE_BYTES: usize = 1024 * 1024;

/// Reads a single length-prefixed Native Messaging Host frame.
///
/// Returns `Ok(None)` on clean EOF at byte 0 of the 4-byte native-endian length prefix.
/// Returns an error on a truncated header (< 4 bytes), truncated payload, zero-length frame,
/// or a frame larger than [`MAX_NMH_MESSAGE_BYTES`].
pub async fn read_native_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut offset = 0usize;
    while offset < len_buf.len() {
        let n = reader.read(&mut len_buf[offset..]).await?;
        if n == 0 {
            if offset == 0 {
                return Ok(None);
            }
            return Err(std::io::Error::new(ErrorKind::UnexpectedEof, "truncated native message length header").into());
        }
        offset += n;
    }

    let len = usize::try_from(u32::from_ne_bytes(len_buf))?;
    if len == 0 {
        bail!("native message length must be greater than 0");
    }
    if len > MAX_NMH_MESSAGE_BYTES {
        bail!("native message length {len} exceeds maximum of {MAX_NMH_MESSAGE_BYTES} bytes");
    }

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

/// Writes a single length-prefixed Native Messaging Host frame and flushes `writer`.
pub async fn write_native_message<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.is_empty() {
        bail!("native message payload must not be empty");
    }
    if payload.len() > MAX_NMH_MESSAGE_BYTES {
        bail!("native message length {} exceeds maximum of {MAX_NMH_MESSAGE_BYTES} bytes", payload.len());
    }

    let len = u32::try_from(payload.len())?;
    writer.write_all(&len.to_ne_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[tokio::test]
    async fn round_trip_single_and_multiple_messages() {
        let mut wire = Vec::new();
        let first = br#"{"id":1,"type":"status"}"#;
        let second = br#"{"id":2,"type":"check_url","url":"https://example.com"}"#;

        write_native_message(&mut wire, first).await.expect("write first");
        write_native_message(&mut wire, second).await.expect("write second");

        let mut reader = Cursor::new(wire);
        assert_eq!(read_native_message(&mut reader).await.expect("read first"), Some(first.to_vec()));
        assert_eq!(read_native_message(&mut reader).await.expect("read second"), Some(second.to_vec()));
        assert_eq!(read_native_message(&mut reader).await.expect("read eof"), None);
    }

    #[tokio::test]
    async fn clean_eof_returns_none() {
        let mut reader = Cursor::new(Vec::<u8>::new());
        assert_eq!(read_native_message(&mut reader).await.expect("clean eof"), None);
    }

    #[tokio::test]
    async fn truncated_header_returns_error() {
        for partial in [vec![1u8], vec![1u8, 0], vec![1u8, 0, 0]] {
            let mut reader = Cursor::new(partial);
            let err = read_native_message(&mut reader).await.expect_err("truncated header must fail");
            let io_err = err.downcast_ref::<std::io::Error>().expect("expected io::Error");
            assert_eq!(io_err.kind(), ErrorKind::UnexpectedEof);
        }
    }

    #[tokio::test]
    async fn truncated_payload_returns_error() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&10u32.to_ne_bytes());
        wire.extend_from_slice(b"abc");

        let mut reader = Cursor::new(wire);
        let err = read_native_message(&mut reader).await.expect_err("truncated payload must fail");
        let io_err = err.downcast_ref::<std::io::Error>().expect("expected io::Error");
        assert_eq!(io_err.kind(), ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn zero_length_and_oversized_frames_are_rejected() {
        let mut zero_reader = Cursor::new(0u32.to_ne_bytes().to_vec());
        assert!(read_native_message(&mut zero_reader).await.is_err());

        let mut zero_writer = Vec::new();
        assert!(write_native_message(&mut zero_writer, b"").await.is_err());

        let oversized_len = u32::try_from(MAX_NMH_MESSAGE_BYTES + 1).expect("fits in u32");
        let mut oversized_reader = Cursor::new(oversized_len.to_ne_bytes().to_vec());
        assert!(read_native_message(&mut oversized_reader).await.is_err());

        let oversized_payload = vec![b'x'; MAX_NMH_MESSAGE_BYTES + 1];
        let mut oversized_writer = Vec::new();
        assert!(write_native_message(&mut oversized_writer, &oversized_payload).await.is_err());
    }
}
