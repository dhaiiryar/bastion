//! Async Unix-socket client and server handshake helpers.

use std::path::Path;

use tokio::io::{AsyncBufRead, AsyncWrite, BufReader};
use tokio::net::UnixStream;

use crate::codec::{IpcError, read_frame, write_frame};
use crate::protocol::{ClientHello, PROTOCOL_VERSION, Request, Response, ServerHello};

/// Performs the server side of the protocol version handshake.
pub async fn server_handshake<R, W>(
    reader: &mut R,
    writer: &mut W,
    daemon_version: &str,
) -> Result<ClientHello, IpcError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let hello: ClientHello = read_frame(reader).await?.ok_or(IpcError::Closed)?;
    let compatible = hello.version == PROTOCOL_VERSION;
    let ack = ServerHello { version: PROTOCOL_VERSION, daemon_version: daemon_version.to_owned(), compatible };
    write_frame(writer, &ack).await?;
    if !compatible {
        return Err(IpcError::VersionMismatch { client: hello.version, server: PROTOCOL_VERSION });
    }
    Ok(hello)
}

/// Connected IPC client for `bastiond`.
#[derive(Debug)]
pub struct Client {
    stream: BufReader<UnixStream>,
    server: ServerHello,
}

impl Client {
    /// Connects to the daemon socket and completes the protocol version handshake.
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self, IpcError> {
        let stream = UnixStream::connect(path).await?;
        Self::from_stream(stream).await
    }

    pub async fn from_stream(stream: UnixStream) -> Result<Self, IpcError> {
        let mut stream = BufReader::new(stream);
        write_frame(stream.get_mut(), &ClientHello { version: PROTOCOL_VERSION }).await?;
        let server: ServerHello = read_frame(&mut stream).await?.ok_or(IpcError::Closed)?;
        if !server.compatible || server.version != PROTOCOL_VERSION {
            return Err(IpcError::VersionMismatch { client: PROTOCOL_VERSION, server: server.version });
        }
        Ok(Self { stream, server })
    }

    pub fn server_hello(&self) -> &ServerHello {
        &self.server
    }

    /// Sends one request and awaits its response.
    pub async fn call(&mut self, request: &Request) -> Result<Response, IpcError> {
        write_frame(self.stream.get_mut(), request).await?;
        read_frame(&mut self.stream).await?.ok_or(IpcError::Closed)
    }
}
