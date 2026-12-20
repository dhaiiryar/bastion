//! Desktop GUI and system tray client for `bastiond`.

pub mod app;
pub mod ipc_client;
pub mod schedule_grid;
pub mod single_instance;
pub mod theme;
pub mod tray;
pub mod views;

pub use app::BastionApp;
