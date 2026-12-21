//! System tray integration (`StatusNotifierItem` via `ksni` on Linux, no-op stub elsewhere).

#[cfg(target_os = "linux")]
use std::fmt;

use bastion_core::FrozenMode;
#[cfg(target_os = "linux")]
use iced::futures::SinkExt as _;
#[cfg(target_os = "linux")]
use ksni::TrayMethods as _;
#[cfg(target_os = "linux")]
use tokio::sync::mpsc::{self, UnboundedSender};

/// Whether a native system tray backend is supported on the current OS.
pub const IS_SUPPORTED: bool = cfg!(target_os = "linux");

/// Visual state represented by the tray shield icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayVisualState {
    Disconnected,
    Idle,
    Active,
    Locked,
}

/// Summary of daemon connectivity, block counts, frozen state, and window visibility for the tray.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TraySummary {
    pub connected: bool,
    pub active_blocks: usize,
    pub locked_blocks: usize,
    pub total_blocks: usize,
    pub frozen_mode: Option<FrozenMode>,
    pub window_visible: bool,
}

impl TraySummary {
    /// Derives the tray icon visual state from current connectivity, frozen state, and block counts.
    pub fn visual_state(&self) -> TrayVisualState {
        if !self.connected {
            TrayVisualState::Disconnected
        } else if self.frozen_mode.is_some() || self.locked_blocks > 0 {
            TrayVisualState::Locked
        } else if self.active_blocks > 0 {
            TrayVisualState::Active
        } else {
            TrayVisualState::Idle
        }
    }

    #[cfg(any(target_os = "linux", test))]
    fn status_title(&self) -> String {
        if !self.connected {
            return "Bastion — Disconnected".to_owned();
        }
        if let Some(mode) = self.frozen_mode {
            return format!("Bastion — Lockdown ({mode})");
        }
        match (self.active_blocks, self.locked_blocks) {
            (0, 0) => "Bastion — Idle".to_owned(),
            (active, 0) => format!("Bastion — {active} active"),
            (0, locked) => format!("Bastion — {locked} locked"),
            (active, locked) => format!("Bastion — {active} active, {locked} locked"),
        }
    }
}

/// Renders a crisp 32x32 ARGB32 Bastion fortress-badger tray icon for `state` with live status eyes.
#[cfg(target_os = "linux")]
pub fn render_shield_icon(state: TrayVisualState) -> ksni::Icon {
    crate::icon::render_tray_icon(state, true)
}

/// Handle for updating or shutting down the active `ksni` tray service.
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct TrayHandle {
    inner: ksni::Handle<BastionTray>,
}

#[cfg(target_os = "linux")]
impl fmt::Debug for TrayHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrayHandle").field("is_closed", &self.inner.is_closed()).finish()
    }
}

#[cfg(target_os = "linux")]
impl TrayHandle {
    /// Replaces the tray summary and signals the desktop host to refresh icon/menu/title.
    pub async fn update_summary(&self, summary: TraySummary) {
        self.inner
            .update(move |tray| {
                tray.summary = summary;
            })
            .await;
    }

    /// Updates whether the tray icon eye color reflects live enforcement status.
    pub async fn set_live_eye_status(&self, live_eye_status: bool) {
        self.inner
            .update(move |tray| {
                tray.live_eye_status = live_eye_status;
            })
            .await;
    }

    /// Gracefully shuts down the tray D-Bus service.
    pub async fn shutdown(&self) {
        self.inner.shutdown().await;
    }
}

/// No-op tray handle on platforms without `StatusNotifierItem` support.
#[cfg(not(target_os = "linux"))]
#[derive(Debug, Clone)]
pub struct TrayHandle;

#[cfg(not(target_os = "linux"))]
impl TrayHandle {
    /// No-op tray summary update on platforms without a tray backend.
    #[allow(clippy::unused_async, reason = "no-op stub matches async Linux TrayHandle signature")]
    pub async fn update_summary(&self, _summary: TraySummary) {}

    /// No-op live eye status update on platforms without a tray backend.
    #[allow(clippy::unused_async, reason = "no-op stub matches async Linux TrayHandle signature")]
    pub async fn set_live_eye_status(&self, _live_eye_status: bool) {}

    /// No-op tray shutdown on platforms without a tray backend.
    #[allow(clippy::unused_async, reason = "no-op stub matches async Linux TrayHandle signature")]
    pub async fn shutdown(&self) {}
}

/// Events emitted by the tray subscription into the iced application loop.
#[derive(Debug, Clone)]
pub enum TrayEvent {
    Ready(TrayHandle),
    ToggleWindow,
    Refresh,
    Quit,
    Unavailable(String),
}

/// `StatusNotifierItem` tray state for `bastion-gui`.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct BastionTray {
    pub summary: TraySummary,
    pub live_eye_status: bool,
    sender: UnboundedSender<TrayEvent>,
}

#[cfg(target_os = "linux")]
impl BastionTray {
    /// Creates a new tray model forwarding user interactions to `sender`.
    pub fn new(summary: TraySummary, sender: UnboundedSender<TrayEvent>) -> Self {
        Self { summary, live_eye_status: true, sender }
    }
}

#[cfg(target_os = "linux")]
impl ksni::Tray for BastionTray {
    fn id(&self) -> String {
        "bastion-gui".to_owned()
    }

    fn title(&self) -> String {
        self.summary.status_title()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![crate::icon::render_tray_icon(self.summary.visual_state(), self.live_eye_status)]
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.sender.send(TrayEvent::ToggleWindow);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::StandardItem;

        let toggle_label = if self.summary.window_visible { "Hide Bastion" } else { "Show Bastion" };
        vec![
            StandardItem { label: self.title(), enabled: false, ..Default::default() }.into(),
            ksni::MenuItem::Separator,
            StandardItem {
                label: toggle_label.to_owned(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.sender.send(TrayEvent::ToggleWindow);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Refresh Status".to_owned(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.sender.send(TrayEvent::Refresh);
                }),
                ..Default::default()
            }
            .into(),
            ksni::MenuItem::Separator,
            StandardItem {
                label: "Quit".to_owned(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.sender.send(TrayEvent::Quit);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

/// Iced subscription that spawns the `ksni` tray service and streams [`TrayEvent`]s.
///
/// If no D-Bus session or `StatusNotifierWatcher` is available, emits
/// [`TrayEvent::Unavailable`] and terminates cleanly without panicking.
#[cfg(target_os = "linux")]
pub fn tray_subscription() -> iced::Subscription<TrayEvent> {
    iced::Subscription::run(tray_stream)
}

/// No-op tray subscription on platforms without `StatusNotifierItem` support.
#[cfg(not(target_os = "linux"))]
pub fn tray_subscription() -> iced::Subscription<TrayEvent> {
    iced::Subscription::none()
}

#[cfg(target_os = "linux")]
fn tray_stream() -> impl iced::futures::Stream<Item = TrayEvent> {
    iced::stream::channel(32, async move |mut output| {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let tray = BastionTray::new(TraySummary::default(), tx);
        match tray.spawn().await {
            Ok(handle) => {
                if output.send(TrayEvent::Ready(TrayHandle { inner: handle })).await.is_err() {
                    return;
                }
                while let Some(event) = rx.recv().await {
                    if output.send(event).await.is_err() {
                        break;
                    }
                }
            }
            Err(err) => {
                let _ = output.send(TrayEvent::Unavailable(err.to_string())).await;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn shield_icon_dimensions_and_distinct_states() {
        let states =
            [TrayVisualState::Disconnected, TrayVisualState::Idle, TrayVisualState::Active, TrayVisualState::Locked];
        let icons: Vec<ksni::Icon> = states.into_iter().map(render_shield_icon).collect();

        for icon in &icons {
            assert_eq!(icon.width, 32);
            assert_eq!(icon.height, 32);
            assert_eq!(icon.data.len(), 32 * 32 * 4);
            // Corner pixel (0, 0) must be transparent.
            assert_eq!(&icon.data[0..4], &[0, 0, 0, 0]);
            // Center pixel (16, 14) must be opaque.
            let center_offset = (14 * 32 + 16) * 4;
            assert_eq!(icon.data[center_offset], 0xFF);
        }

        for i in 0..icons.len() {
            for j in (i + 1)..icons.len() {
                assert_ne!(icons[i].data, icons[j].data, "icons for states {i} and {j} must differ");
            }
        }
    }

    #[test]
    fn tray_summary_visual_state_and_title() {
        let disconnected = TraySummary {
            connected: false,
            active_blocks: 2,
            locked_blocks: 1,
            total_blocks: 2,
            frozen_mode: None,
            window_visible: true,
        };
        assert_eq!(disconnected.visual_state(), TrayVisualState::Disconnected);
        assert_eq!(disconnected.status_title(), "Bastion — Disconnected");

        let idle = TraySummary {
            connected: true,
            active_blocks: 0,
            locked_blocks: 0,
            total_blocks: 2,
            frozen_mode: None,
            window_visible: false,
        };
        assert_eq!(idle.visual_state(), TrayVisualState::Idle);
        assert_eq!(idle.status_title(), "Bastion — Idle");

        let active = TraySummary {
            connected: true,
            active_blocks: 2,
            locked_blocks: 0,
            total_blocks: 3,
            frozen_mode: None,
            window_visible: true,
        };
        assert_eq!(active.visual_state(), TrayVisualState::Active);
        assert_eq!(active.status_title(), "Bastion — 2 active");

        let locked = TraySummary {
            connected: true,
            active_blocks: 2,
            locked_blocks: 1,
            total_blocks: 3,
            frozen_mode: None,
            window_visible: true,
        };
        assert_eq!(locked.visual_state(), TrayVisualState::Locked);
        assert_eq!(locked.status_title(), "Bastion — 2 active, 1 locked");

        let frozen = TraySummary {
            connected: true,
            active_blocks: 0,
            locked_blocks: 0,
            total_blocks: 1,
            frozen_mode: Some(FrozenMode::Logout),
            window_visible: true,
        };
        assert_eq!(frozen.visual_state(), TrayVisualState::Locked);
        assert_eq!(frozen.status_title(), "Bastion — Lockdown (logout)");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tray_menu_and_callbacks_emit_expected_events() {
        use ksni::{MenuItem, Tray as _};
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut tray = BastionTray::new(
            TraySummary {
                connected: true,
                active_blocks: 1,
                locked_blocks: 0,
                total_blocks: 1,
                frozen_mode: None,
                window_visible: true,
            },
            tx,
        );

        assert_eq!(tray.id(), "bastion-gui");
        assert_eq!(tray.title(), "Bastion — 1 active");
        assert_eq!(tray.icon_pixmap().len(), 1);

        tray.activate(0, 0);
        assert!(matches!(rx.try_recv().unwrap(), TrayEvent::ToggleWindow));

        let mut items = tray.menu();
        assert_eq!(items.len(), 6);
        match &items[0] {
            MenuItem::Standard(item) => {
                assert_eq!(item.label, "Bastion — 1 active");
                assert!(!item.enabled);
            }
            other => panic!("expected status item, got {other:?}"),
        }
        assert!(matches!(items[1], MenuItem::Separator));

        if let MenuItem::Standard(item) = &items[2] {
            assert_eq!(item.label, "Hide Bastion");
            assert!(item.enabled);
            (item.activate)(&mut tray);
        } else {
            panic!("expected toggle item");
        }
        assert!(matches!(rx.try_recv().unwrap(), TrayEvent::ToggleWindow));

        if let MenuItem::Standard(item) = &items[3] {
            assert_eq!(item.label, "Refresh Status");
            (item.activate)(&mut tray);
        } else {
            panic!("expected refresh item");
        }
        assert!(matches!(rx.try_recv().unwrap(), TrayEvent::Refresh));

        assert!(matches!(items[4], MenuItem::Separator));

        if let MenuItem::Standard(item) = &items[5] {
            assert_eq!(item.label, "Quit");
            (item.activate)(&mut tray);
        } else {
            panic!("expected quit item");
        }
        assert!(matches!(rx.try_recv().unwrap(), TrayEvent::Quit));

        // When window is hidden, menu label switches to "Show Bastion".
        tray.summary.window_visible = false;
        items = tray.menu();
        match &items[2] {
            MenuItem::Standard(item) => assert_eq!(item.label, "Show Bastion"),
            other => panic!("expected toggle item, got {other:?}"),
        }
    }
}
