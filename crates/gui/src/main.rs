//! Binary entry point for `bastion-gui`.

use std::path::PathBuf;

use bastion_gui::single_instance::{self, SingleInstanceOutcome};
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

    let instance_socket = single_instance::instance_socket_path(&socket);
    let (_guard, activation_listener) = match single_instance::acquire_or_activate(&instance_socket, start_minimized) {
        Ok(SingleInstanceOutcome::ActivatedExisting) => {
            tracing::info!(
                socket = %instance_socket.display(),
                start_minimized,
                "notified existing bastion-gui instance; exiting"
            );
            return Ok(());
        }
        Ok(SingleInstanceOutcome::Primary(guard)) => {
            let listener = guard.listener_handle();
            (Some(guard), Some(listener))
        }
        Err(err) => {
            tracing::warn!(
                socket = %instance_socket.display(),
                %err,
                "failed to acquire single-instance socket; continuing without single-instance guard"
            );
            (None, None)
        }
    };

    iced::daemon(
        move || BastionApp::boot_with_activation(socket.clone(), start_minimized, activation_listener.clone()),
        BastionApp::update,
        BastionApp::view,
    )
    .title(BastionApp::title)
    .theme(BastionApp::theme)
    .scale_factor(BastionApp::scale_factor)
    .style(BastionApp::style)
    .subscription(BastionApp::subscription)
    .run()
}
