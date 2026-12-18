//! Async IPC client and server handshake helpers (Unix sockets on Unix, named pipes on Windows).

use std::path::Path;

use tokio::io::{AsyncBufRead, AsyncWrite, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(windows)]
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};

use crate::codec::{IpcError, read_frame, write_frame};
use crate::protocol::{ClientHello, PROTOCOL_VERSION, Request, Response, ServerHello};

#[cfg(unix)]
type PlatformStream = UnixStream;
#[cfg(windows)]
type PlatformStream = NamedPipeClient;

#[cfg(unix)]
async fn connect_platform(path: &Path) -> Result<PlatformStream, std::io::Error> {
    UnixStream::connect(path).await
}

#[cfg(windows)]
async fn connect_platform(path: &Path) -> Result<PlatformStream, std::io::Error> {
    const ERROR_PIPE_BUSY: i32 = 231;
    const MAX_RETRIES: usize = 20;
    const RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(25);

    let mut attempts = 0usize;
    loop {
        match ClientOptions::new().open(path) {
            Ok(client) => return Ok(client),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < MAX_RETRIES => {
                attempts += 1;
                tokio::time::sleep(RETRY_DELAY).await;
            }
            Err(err) => return Err(err),
        }
    }
}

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
    stream: BufReader<PlatformStream>,
    server: ServerHello,
}

impl Client {
    /// Connects to the daemon IPC endpoint and completes the protocol version handshake.
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self, IpcError> {
        let stream = connect_platform(path.as_ref()).await?;
        Self::from_stream(stream).await
    }

    pub async fn from_stream(stream: PlatformStream) -> Result<Self, IpcError> {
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
