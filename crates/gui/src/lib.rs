//! Desktop GUI and system tray client for `bastiond`.

pub mod app;
pub mod extension_prompt;
pub mod icon;
pub mod ipc_client;
pub mod notification;
pub mod reminder;
pub mod schedule_grid;
pub mod settings;
pub mod single_instance;
#[allow(clippy::large_types_passed_by_value, reason = "Palette is a Copy color token struct captured by iced closures")]
pub mod theme;
pub mod tray;
#[allow(
    clippy::large_types_passed_by_value,
    reason = "Palette is a Copy color token struct passed across view helpers"
)]
pub mod views;

pub use app::BastionApp;
