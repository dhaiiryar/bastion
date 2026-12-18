//! Synchronous Unix-socket IPC client for `bastiond` (`check_login`).

use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Default system socket path used by `bastiond`.
pub const DEFAULT_SOCKET_PATH: &str = "/run/bastiond/bastiond.sock";

/// IPC wire protocol version matching `bastion-ipc`.
pub const PROTOCOL_VERSION: u32 = 1;

/// Socket read/write timeout so PAM login checks never stall indefinitely.
pub const IO_TIMEOUT: Duration = Duration::from_secs(2);

const MAX_LINE_BYTES: usize = 64 * 1024;

/// Result returned by `bastiond` for a `check_login` query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginCheckResult {
    pub allowed: bool,
    pub reason: Option<String>,
    pub frozen_until: Option<String>,
}

/// Errors returned by the synchronous PAM IPC client.
#[derive(Debug)]
pub enum ClientError {
    Io(std::io::Error),
    Json(serde_json::Error),
    IncompatibleVersion { server: u32, compatible: bool },
    Closed,
    FrameTooLarge,
    DaemonError(String),
    UnexpectedResponse(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "IPC I/O error: {err}"),
            Self::Json(err) => write!(f, "IPC JSON error: {err}"),
            Self::IncompatibleVersion { server, compatible } => {
                write!(f, "incompatible bastiond protocol version {server} (compatible={compatible})")
            }
            Self::Closed => f.write_str("bastiond closed IPC connection unexpectedly"),
            Self::FrameTooLarge => f.write_str("bastiond IPC response exceeded maximum frame size"),
            Self::DaemonError(msg) => write!(f, "bastiond error: {msg}"),
            Self::UnexpectedResponse(kind) => write!(f, "unexpected bastiond response kind `{kind}`"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ClientError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for ClientError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

#[derive(Serialize)]
struct ClientHello {
    version: u32,
}

#[derive(Deserialize)]
struct ServerHello {
    version: u32,
    compatible: bool,
}

#[derive(Serialize)]
struct CheckLoginRequest<'a> {
    op: &'static str,
    username: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<&'a str>,
}

#[derive(Deserialize)]
struct RawResponse {
    kind: String,
    #[serde(default)]
    allowed: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    frozen_until: Option<String>,
    #[serde(default)]
    error: Option<serde_json::Value>,
}

/// Resolves the `bastiond` socket path from module option, `BASTIOND_SOCKET`, or default.
pub fn resolve_socket_path(configured: Option<&Path>) -> PathBuf {
    if let Some(path) = configured
        && !path.as_os_str().is_empty()
    {
        return path.to_path_buf();
    }
    if let Some(env_path) = std::env::var_os("BASTIOND_SOCKET")
        && !env_path.is_empty()
    {
        return PathBuf::from(env_path);
    }
    PathBuf::from(DEFAULT_SOCKET_PATH)
}

/// Connects synchronously to `socket_path`, performs the protocol handshake, and sends `check_login`.
pub fn check_login(
    socket_path: &Path,
    username: &str,
    uid: Option<u32>,
    service: Option<&str>,
) -> Result<LoginCheckResult, ClientError> {
    let stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let mut reader = BufReader::new(stream);
    write_json_line(reader.get_mut(), &ClientHello { version: PROTOCOL_VERSION })?;

    let hello: ServerHello = read_json_line(&mut reader)?;
    if !hello.compatible || hello.version != PROTOCOL_VERSION {
        return Err(ClientError::IncompatibleVersion { server: hello.version, compatible: hello.compatible });
    }

    let req = CheckLoginRequest { op: "check_login", username, uid, service };
    write_json_line(reader.get_mut(), &req)?;

    let resp: RawResponse = read_json_line(&mut reader)?;
    match resp.kind.as_str() {
        "login_check" => {
            let allowed = resp
                .allowed
                .ok_or_else(|| ClientError::UnexpectedResponse("login_check (missing allowed)".to_owned()))?;
            Ok(LoginCheckResult { allowed, reason: resp.reason, frozen_until: resp.frozen_until })
        }
        "error" => {
            let msg = resp.error.map_or_else(|| "unknown error".to_owned(), |v| v.to_string());
            Err(ClientError::DaemonError(msg))
        }
        _ => Err(ClientError::UnexpectedResponse(resp.kind)),
    }
}

fn write_json_line<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), ClientError> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    writer.write_all(&line)?;
    writer.flush()?;
    Ok(())
}

fn read_json_line<R: BufRead, T: for<'de> Deserialize<'de>>(reader: &mut R) -> Result<T, ClientError> {
    let mut buf = Vec::new();
    let mut limited = reader.take((MAX_LINE_BYTES + 1) as u64);
    let read = limited.read_until(b'\n', &mut buf)?;
    if read == 0 {
        return Err(ClientError::Closed);
    }
    if buf.len() > MAX_LINE_BYTES {
        return Err(ClientError::FrameTooLarge);
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    Ok(serde_json::from_slice(&buf)?)
}
