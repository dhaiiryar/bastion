//! Single-instance coordination over a Unix domain socket for `bastion-gui`.

#[cfg(unix)]
use std::fs::{self, File, OpenOptions, TryLockError};
use std::hash::{Hash, Hasher};
use std::io;
#[cfg(unix)]
use std::io::{ErrorKind, Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::{Duration, Instant};

use iced::Subscription;
#[cfg(unix)]
use iced::futures::SinkExt as _;
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

#[cfg(unix)]
use crate::ipc_client;

#[cfg(unix)]
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
#[cfg(unix)]
const FNV_PRIME: u64 = 0x0100_0000_01b3;
#[cfg(unix)]
const IO_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(unix)]
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
#[cfg(unix)]
const CONNECT_RETRY_TOTAL: Duration = Duration::from_millis(500);
#[cfg(unix)]
const CONNECT_RETRY_INITIAL_DELAY: Duration = Duration::from_millis(10);
#[cfg(unix)]
const CONNECT_RETRY_MAX_DELAY: Duration = Duration::from_millis(50);
#[cfg(unix)]
const MAX_COMMAND_BYTES: u64 = 64;
#[cfg(unix)]
const CMD_SHOW: &[u8] = b"show\n";
#[cfg(unix)]
const CMD_PING: &[u8] = b"ping\n";
#[cfg(unix)]
const RESP_OK: &[u8] = b"ok\n";

/// Events emitted by the single-instance activation listener into the iced loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationEvent {
    /// Another `bastion-gui` launch requested that this instance show and focus its main window.
    Show,
}

/// Outcome of attempting to acquire the single-instance lock socket.
#[derive(Debug)]
pub enum SingleInstanceOutcome {
    /// No other instance was running; this process owns the lock socket.
    Primary(SingleInstanceGuard),
    /// An existing instance was running and has been notified.
    ActivatedExisting,
}

/// Lightweight cloneable handle passed to [`activation_subscription`].
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct ActivationListener {
    inner: Arc<Mutex<Option<UnixListener>>>,
}

#[cfg(unix)]
impl Hash for ActivationListener {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Fixed identity so iced never restarts the subscription across app state updates.
        0_u8.hash(state);
    }
}

/// Owns the single-instance Unix socket and removes it on drop.
#[cfg(unix)]
#[derive(Debug)]
pub struct SingleInstanceGuard {
    path: PathBuf,
    listener: ActivationListener,
    // Held until after `Drop` unlinks `self.path` so no newer instance can bind
    // before we remove our socket. Never unlink the lock file itself to avoid
    // inode-replacement races between concurrent waiters.
    _lock_file: File,
}

#[cfg(unix)]
impl SingleInstanceGuard {
    /// Returns a cloneable handle for the iced activation subscription.
    pub fn listener_handle(&self) -> ActivationListener {
        self.listener.clone()
    }
}

#[cfg(unix)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_file(&self.path)
            && err.kind() != ErrorKind::NotFound
        {
            tracing::debug!(path = %self.path.display(), %err, "failed to remove single-instance socket");
        }
    }
}

/// No-op activation listener handle on non-Unix platforms.
#[cfg(not(unix))]
#[derive(Debug, Clone)]
pub struct ActivationListener;

#[cfg(not(unix))]
impl Hash for ActivationListener {
    fn hash<H: Hasher>(&self, state: &mut H) {
        0_u8.hash(state);
    }
}

/// No-op single-instance guard on non-Unix platforms.
#[cfg(not(unix))]
#[derive(Debug)]
pub struct SingleInstanceGuard;

#[cfg(not(unix))]
impl SingleInstanceGuard {
    /// Returns a no-op activation listener handle on non-Unix platforms.
    pub fn listener_handle(&self) -> ActivationListener {
        ActivationListener
    }
}

#[cfg(unix)]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Returns the single-instance socket path corresponding to `daemon_socket`.
#[cfg(unix)]
pub fn instance_socket_path(daemon_socket: &Path) -> PathBuf {
    let (base_dir, uid_suffix) = match std::env::var("XDG_RUNTIME_DIR") {
        Ok(runtime_dir) if !runtime_dir.is_empty() => (PathBuf::from(runtime_dir), None),
        _ => (PathBuf::from("/tmp"), Some(rustix::process::geteuid().as_raw())),
    };
    let is_default = daemon_socket == ipc_client::default_socket_path();
    let filename = match (is_default, uid_suffix) {
        (true, None) => "bastion-gui.sock".to_owned(),
        (true, Some(uid)) => format!("bastion-gui-{uid}.sock"),
        (false, None) => format!("bastion-gui-{:016x}.sock", fnv1a_64(daemon_socket.as_os_str().as_encoded_bytes())),
        (false, Some(uid)) => {
            format!("bastion-gui-{uid}-{:016x}.sock", fnv1a_64(daemon_socket.as_os_str().as_encoded_bytes()))
        }
    };
    base_dir.join(filename)
}

/// Returns a placeholder single-instance socket path on non-Unix platforms.
#[cfg(not(unix))]
pub fn instance_socket_path(daemon_socket: &Path) -> PathBuf {
    daemon_socket.with_file_name("bastion-gui.sock")
}

#[cfg(unix)]
fn notify_existing(mut stream: UnixStream, start_minimized: bool) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let cmd = if start_minimized { CMD_PING } else { CMD_SHOW };
    let _ = stream.write_all(cmd);
    let _ = stream.flush();
    let mut buf = [0_u8; 16];
    let _ = stream.read(&mut buf);
}

#[cfg(unix)]
fn connect_and_notify_existing(path: &Path, start_minimized: bool) -> io::Result<()> {
    let deadline = Instant::now() + CONNECT_RETRY_TOTAL;
    let mut delay = CONNECT_RETRY_INITIAL_DELAY;

    loop {
        match UnixStream::connect(path) {
            Ok(stream) => {
                notify_existing(stream, start_minimized);
                return Ok(());
            }
            Err(err) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() || !matches!(err.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) {
                    return Err(err);
                }
                std::thread::sleep(delay.min(remaining));
                delay = (delay * 2).min(CONNECT_RETRY_MAX_DELAY);
            }
        }
    }
}

/// Acquires the single-instance socket at `path`, or notifies the already-running instance.
#[cfg(unix)]
pub fn acquire_or_activate(path: &Path, start_minimized: bool) -> io::Result<SingleInstanceOutcome> {
    let lock_path = path.with_extension("lock");
    let lock_file =
        OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&lock_path)?;

    match lock_file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            connect_and_notify_existing(path, start_minimized)?;
            return Ok(SingleInstanceOutcome::ActivatedExisting);
        }
        Err(TryLockError::Error(err)) => return Err(err),
    }

    if let Err(err) = fs::remove_file(path)
        && err.kind() != ErrorKind::NotFound
    {
        return Err(err);
    }

    let listener = match UnixListener::bind(path) {
        Ok(listener) => listener,
        Err(err) => {
            let _ = fs::remove_file(path);
            return Err(err);
        }
    };

    let configure = (|| -> io::Result<()> {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(())
    })();
    if let Err(err) = configure {
        let _ = fs::remove_file(path);
        return Err(err);
    }

    Ok(SingleInstanceOutcome::Primary(SingleInstanceGuard {
        path: path.to_path_buf(),
        listener: ActivationListener { inner: Arc::new(Mutex::new(Some(listener))) },
        _lock_file: lock_file,
    }))
}

/// No-op single-instance check on non-Unix platforms.
#[cfg(not(unix))]
pub fn acquire_or_activate(_path: &Path, _start_minimized: bool) -> io::Result<SingleInstanceOutcome> {
    Ok(SingleInstanceOutcome::Primary(SingleInstanceGuard))
}

/// Iced subscription that accepts secondary-instance activation commands on `listener`.
#[cfg(unix)]
pub fn activation_subscription(listener: ActivationListener) -> Subscription<ActivationEvent> {
    Subscription::run_with(listener, activation_stream)
}

/// No-op activation subscription on non-Unix platforms.
#[cfg(not(unix))]
pub fn activation_subscription(_listener: ActivationListener) -> Subscription<ActivationEvent> {
    Subscription::none()
}

#[cfg(unix)]
fn activation_stream(listener: &ActivationListener) -> impl iced::futures::Stream<Item = ActivationEvent> + use<> {
    let inner = Arc::clone(&listener.inner);
    iced::stream::channel(16, async move |mut output| {
        let std_listener = inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        let Some(std_listener) = std_listener else {
            return;
        };
        let tokio_listener = match tokio::net::UnixListener::from_std(std_listener) {
            Ok(listener) => listener,
            Err(err) => {
                tracing::warn!(%err, "failed to convert single-instance listener to tokio");
                return;
            }
        };

        loop {
            match tokio_listener.accept().await {
                Ok((stream, _)) => {
                    if let Some(event) = handle_activation_connection(stream).await
                        && output.send(event).await.is_err()
                    {
                        break;
                    }
                }
                Err(err) => {
                    tracing::warn!(%err, "error accepting single-instance connection");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                }
            }
        }
    })
}

#[cfg(unix)]
async fn handle_activation_connection(stream: tokio::net::UnixStream) -> Option<ActivationEvent> {
    let (read_half, mut write_half) = stream.into_split();
    let mut limited = BufReader::new(read_half.take(MAX_COMMAND_BYTES));
    let mut line = String::new();
    let read_result = tokio::time::timeout(IO_TIMEOUT, limited.read_line(&mut line)).await;

    match read_result {
        Ok(Ok(n)) if n > 0 => {
            let _ = tokio::time::timeout(IO_TIMEOUT, write_half.write_all(RESP_OK)).await;
            let _ = tokio::time::timeout(IO_TIMEOUT, write_half.shutdown()).await;
            (line.trim() == "show").then_some(ActivationEvent::Show)
        }
        _ => None,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn take_tokio_listener(listener: &ActivationListener) -> tokio::net::UnixListener {
        let std_listener = listener.inner.lock().unwrap().take().expect("listener must be present");
        tokio::net::UnixListener::from_std(std_listener).expect("convert to tokio UnixListener")
    }

    #[tokio::test]
    async fn primary_acquires_and_secondary_show_delivers_event() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("bastion-gui.sock");

        let SingleInstanceOutcome::Primary(guard) = acquire_or_activate(&sock_path, false).unwrap() else {
            panic!("expected Primary");
        };
        let tokio_listener = take_tokio_listener(&guard.listener_handle());

        let client_path = sock_path.clone();
        let client = tokio::task::spawn_blocking(move || acquire_or_activate(&client_path, false).unwrap());

        let (stream, _) = tokio_listener.accept().await.unwrap();
        let event = handle_activation_connection(stream).await;
        assert_eq!(event, Some(ActivationEvent::Show));

        assert!(matches!(client.await.unwrap(), SingleInstanceOutcome::ActivatedExisting));
    }

    #[tokio::test]
    async fn secondary_start_minimized_sends_ping_without_show_event() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("bastion-gui.sock");

        let SingleInstanceOutcome::Primary(guard) = acquire_or_activate(&sock_path, false).unwrap() else {
            panic!("expected Primary");
        };
        let tokio_listener = take_tokio_listener(&guard.listener_handle());

        let client_path = sock_path.clone();
        let client = tokio::task::spawn_blocking(move || acquire_or_activate(&client_path, true).unwrap());

        let (stream, _) = tokio_listener.accept().await.unwrap();
        let event = handle_activation_connection(stream).await;
        assert_eq!(event, None);

        assert!(matches!(client.await.unwrap(), SingleInstanceOutcome::ActivatedExisting));
    }

    #[test]
    fn stale_socket_is_cleaned_up_and_acquired_as_primary() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("stale.sock");
        let lock_path = sock_path.with_extension("lock");

        // Bind then drop the listener without removing the file to leave a stale socket on disk.
        let listener = UnixListener::bind(&sock_path).unwrap();
        drop(listener);
        assert!(sock_path.exists());

        let outcome = acquire_or_activate(&sock_path, false).unwrap();
        assert!(matches!(outcome, SingleInstanceOutcome::Primary(_)));
        assert_eq!(fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn held_lock_waits_for_delayed_socket_bind_and_notifies() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("delayed.sock");
        let lock_path = sock_path.with_extension("lock");

        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .unwrap();
        lock_file.try_lock().unwrap();

        let client_path = sock_path.clone();
        let client = std::thread::spawn(move || acquire_or_activate(&client_path, false));

        // Let the secondary hit WouldBlock and retry while the socket does not yet exist.
        std::thread::sleep(Duration::from_millis(60));
        assert!(!sock_path.exists());

        let listener = UnixListener::bind(&sock_path).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0_u8; 16];
        let n = stream.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], CMD_SHOW);
        stream.write_all(RESP_OK).unwrap();
        drop(stream);

        let outcome = client.join().unwrap().unwrap();
        assert!(matches!(outcome, SingleInstanceOutcome::ActivatedExisting));
    }

    #[test]
    fn concurrent_acquire_selects_exactly_one_primary() {
        const THREADS: usize = 8;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("concurrent.sock");
        let barrier = Arc::new(std::sync::Barrier::new(THREADS));
        let (tx, rx) = std::sync::mpsc::channel();

        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let path = sock_path.clone();
                let barrier = Arc::clone(&barrier);
                let tx = tx.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let outcome = acquire_or_activate(&path, false).unwrap();
                    tx.send(outcome).unwrap();
                })
            })
            .collect();
        drop(tx);

        let mut primary_count = 0;
        let mut activated_count = 0;
        let mut _guard = None;

        for outcome in rx {
            match outcome {
                SingleInstanceOutcome::Primary(guard) => {
                    primary_count += 1;
                    _guard = Some(guard);
                }
                SingleInstanceOutcome::ActivatedExisting => {
                    activated_count += 1;
                }
            }
        }

        for handle in handles {
            handle.join().unwrap();
        }

        assert_eq!(primary_count, 1);
        assert_eq!(activated_count, THREADS - 1);
    }

    #[test]
    fn dropping_guard_removes_socket_file() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("drop.sock");

        let SingleInstanceOutcome::Primary(guard) = acquire_or_activate(&sock_path, false).unwrap() else {
            panic!("expected Primary");
        };
        assert!(sock_path.exists());

        drop(guard);
        assert!(!sock_path.exists());
    }

    #[test]
    fn custom_daemon_socket_produces_distinct_deterministic_hash() {
        let default_sock = ipc_client::default_socket_path();
        let custom_a = PathBuf::from("/tmp/custom-daemon-a.sock");
        let custom_b = PathBuf::from("/tmp/custom-daemon-b.sock");

        let path_default = instance_socket_path(&default_sock);
        let path_a1 = instance_socket_path(&custom_a);
        let path_a2 = instance_socket_path(&custom_a);
        let path_b = instance_socket_path(&custom_b);

        assert_eq!(path_a1, path_a2);
        assert_ne!(path_default, path_a1);
        assert_ne!(path_a1, path_b);
    }
}
