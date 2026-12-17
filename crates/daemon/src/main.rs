//! `blockerd`: the privileged daemon that owns all blocker state and policy decisions.

mod server;
mod state;
mod store;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use clap::Parser;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::state::{DaemonState, read_boot_id};
use crate::store::Store;

#[derive(Debug, Parser)]
#[command(name = "blockerd", version, about = "Blocker daemon")]
struct Args {
    /// Path to the Unix domain socket.
    #[arg(long, env = "BLOCKERD_SOCKET")]
    socket: Option<PathBuf>,

    /// Path to the SQLite state database.
    #[arg(long, env = "BLOCKERD_DB")]
    db: Option<PathBuf>,

    /// Override the kernel boot id (for testing).
    #[arg(long, env = "BLOCKERD_BOOT_ID", hide = true)]
    boot_id: Option<String>,
}

fn default_socket_path() -> PathBuf {
    if rustix::process::geteuid().is_root() {
        return PathBuf::from("/run/blockerd/blockerd.sock");
    }
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        return PathBuf::from(runtime_dir).join("blockerd.sock");
    }
    let uid = rustix::process::geteuid().as_raw();
    PathBuf::from(format!("/tmp/blockerd-{uid}.sock"))
}

fn default_db_path() -> PathBuf {
    if rustix::process::geteuid().is_root() {
        return PathBuf::from("/var/lib/blockerd/state.db");
    }
    if let Ok(data_home) = std::env::var("XDG_DATA_HOME")
        && !data_home.is_empty()
    {
        return PathBuf::from(data_home).join("blockerd/state.db");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(".local/share/blockerd/state.db");
    }
    let uid = rustix::process::geteuid().as_raw();
    PathBuf::from(format!("/tmp/blockerd-{uid}.db"))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let args = Args::parse();
    let socket_path = args.socket.unwrap_or_else(default_socket_path);
    let db_path = args.db.unwrap_or_else(default_db_path);
    let boot_id = match args.boot_id {
        Some(id) => id,
        None => read_boot_id()?,
    };

    let store = Store::open(&db_path)?;
    let state = DaemonState::load(store, boot_id.clone())?;
    info!(
        version = env!("CARGO_PKG_VERSION"),
        boot_id = %boot_id,
        db = %db_path.display(),
        blocks = state.block_count(),
        "loaded daemon state"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    server::serve(&socket_path, Arc::new(Mutex::new(state)), shutdown_rx).await
}

async fn wait_for_shutdown_signal() {
    let mut sigterm = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("received SIGINT");
        }
        _ = sigterm.recv() => {
            info!("received SIGTERM");
        }
    }
}
