//! Binary entry point for `bastion-gui`.

use std::path::PathBuf;

use bastion_gui::{BastionApp, ipc_client};
use clap::Parser;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "bastion-gui", version, about = "Desktop GUI and system tray client for bastiond")]
struct Cli {
    /// Path to the bastiond Unix socket.
    #[arg(long, env = "BASTIOND_SOCKET")]
    socket: Option<PathBuf>,

    /// Start minimized to the system tray without opening the main window.
    #[arg(long)]
    start_minimized: bool,
}

fn main() -> iced::Result {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).init();

    let cli = Cli::parse();
    let socket = cli.socket.unwrap_or_else(ipc_client::default_socket_path);
    let start_minimized = cli.start_minimized;

    iced::daemon(move || BastionApp::boot(socket.clone(), start_minimized), BastionApp::update, BastionApp::view)
        .title(BastionApp::title)
        .theme(BastionApp::theme)
        .style(BastionApp::style)
        .subscription(BastionApp::subscription)
        .run()
}
