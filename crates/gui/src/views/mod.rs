//! View composition, navigation shell, and shared UI components for `bastion-gui`.

mod blocks;
mod dashboard;
mod editor;
mod frozen;
mod modals;
mod stats;
mod tester;

use bastion_core::FrozenMode;
use bastion_ipc::{BlockInfo, LockInfo, SessionLockerKind};
use iced::widget::{button, column, container, opaque, row, rule, scrollable, space, stack, text};
use iced::{Alignment, Color, Element, Font, Length};

use crate::app::{Banner, BannerKind, BastionApp, Message, Page};
use crate::theme;

/// Renders the full application shell, active page, status banner, and optional modal overlay.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let sidebar = view_sidebar(app);

    let mut body = column![].spacing(16).width(Length::Fill);
    if let Some(banner) = &app.banner {
        body = body.push(view_banner(banner));
    }

    let page_content = match app.page {
        Page::Dashboard => dashboard::view(app),
        Page::Blocks => blocks::view(app),
        Page::Editor => editor::view(app),
        Page::Stats => stats::view(app),
        Page::RuleTester => tester::view(app),
        Page::Frozen => frozen::view(app),
    };
    body = body.push(page_content);

    let main_pane = container(scrollable(container(body).padding(24).width(Length::Fill)).height(Length::Fill))
        .width(Length::Fill)
        .height(Length::Fill);

    let shell: Element<'_, Message> = row![sidebar, main_pane].width(Length::Fill).height(Length::Fill).into();

    if let Some(dialog) = &app.lock_dialog {
        let overlay = modals::view_lock_dialog(dialog);
        return stack![shell, wrap_modal_backdrop(overlay)].width(Length::Fill).height(Length::Fill).into();
    }

    if let Some(dialog) = &app.proof_dialog {
        let overlay = modals::view_proof_dialog(dialog);
        return stack![shell, wrap_modal_backdrop(overlay)].width(Length::Fill).height(Length::Fill).into();
    }

    shell
}

fn wrap_modal_backdrop(dialog_card: Element<'_, Message>) -> Element<'_, Message> {
    opaque(
        container(dialog_card)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .padding(24)
            .style(theme::modal_backdrop_style),
    )
}

fn view_sidebar(app: &BastionApp) -> Element<'_, Message> {
    let (status_label, status_color) =
        if app.snapshot.is_some() { ("Connected", theme::GREEN_ACTIVE) } else { ("Disconnected", theme::RED_LOCKED) };

    let brand = column![
        text("BASTION").size(20).color(theme::TEXT_PRIMARY),
        text("Focus & Enforcement").size(12).color(theme::TEXT_MUTED),
    ]
    .spacing(2);

    let status_pill = row![pill_badge(status_label, status_color)].align_y(Alignment::Center);

    let nav_dashboard = nav_button("Dashboard", app.page == Page::Dashboard, Message::Navigate(Page::Dashboard));
    let nav_blocks =
        nav_button("Blocks", matches!(app.page, Page::Blocks | Page::Editor), Message::Navigate(Page::Blocks));
    let nav_stats = nav_button("Stats & Breaks", app.page == Page::Stats, Message::Navigate(Page::Stats));
    let nav_frozen = nav_button("Frozen Turkey", app.page == Page::Frozen, Message::Navigate(Page::Frozen));
    let nav_tester = nav_button("Rule Tester", app.page == Page::RuleTester, Message::Navigate(Page::RuleTester));

    let new_block_btn = button(text("+ New Block").size(14))
        .width(Length::Fill)
        .padding([10, 14])
        .style(theme::primary_button_style)
        .on_press(Message::NewBlockPressed);

    let refresh_label = if app.refreshing { "Refreshing..." } else { "Refresh" };
    let refresh_btn = button(text(refresh_label).size(14))
        .width(Length::Fill)
        .padding([9, 14])
        .style(theme::secondary_button_style)
        .on_press_maybe((!app.refreshing).then_some(Message::RefreshRequested));

    let quit_btn = button(text("Quit").size(14))
        .width(Length::Fill)
        .padding([9, 14])
        .style(theme::danger_button_style)
        .on_press(Message::QuitRequested);

    let socket_caption =
        text(app.socket_path.display().to_string()).size(11).font(Font::MONOSPACE).color(theme::TEXT_MUTED);

    let sidebar_middle = scrollable(
        column![column![nav_dashboard, nav_blocks, nav_stats, nav_frozen, nav_tester].spacing(6), new_block_btn,]
            .spacing(12)
            .width(Length::Fill),
    )
    .height(Length::Fill);

    let content = column![
        brand,
        status_pill,
        rule::horizontal(1),
        sidebar_middle,
        rule::horizontal(1),
        socket_caption,
        refresh_btn,
        quit_btn,
    ]
    .spacing(12)
    .width(Length::Fill)
    .height(Length::Fill);

    container(content).width(220).height(Length::Fill).padding(18).style(theme::sidebar_style).into()
}

fn nav_button(label: &str, active: bool, message: Message) -> Element<'_, Message> {
    button(text(label).size(14))
        .width(Length::Fill)
        .padding([10, 14])
        .style(theme::nav_button_style(active))
        .on_press(message)
        .into()
}

fn view_banner(banner: &Banner) -> Element<'_, Message> {
    let color = match banner.kind {
        BannerKind::Success => theme::GREEN_ACTIVE,
        BannerKind::Error => theme::RED_LOCKED,
    };
    let label = match banner.kind {
        BannerKind::Success => "OK",
        BannerKind::Error => "Error",
    };

    container(
        row![
            pill_badge(label, color),
            text(&banner.message).size(13).color(theme::TEXT_PRIMARY).width(Length::Fill),
            button(text("Dismiss").size(12))
                .padding([4, 10])
                .style(theme::secondary_button_style)
                .on_press(Message::DismissBanner),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([10, 14])
    .style(theme::elevated_card_style)
    .into()
}

/// Renders a rounded status pill tinted with `color`.
pub(super) fn pill_badge<'a>(label: impl Into<String>, color: Color) -> Element<'a, Message> {
    container(text(label.into()).size(12).color(color)).padding([3, 10]).style(theme::badge_style(color)).into()
}

/// Renders a page header with title and optional muted subtitle.
pub(super) fn page_header(title: &str, subtitle: Option<String>) -> Element<'_, Message> {
    let mut col = column![text(title).size(24).color(theme::TEXT_PRIMARY)].spacing(4).width(Length::Fill);
    if let Some(sub) = subtitle {
        col = col.push(text(sub).size(13).color(theme::TEXT_MUTED));
    }
    col.into()
}

/// Renders a key-value metadata row.
pub(super) fn kv_row(label: &str, value: impl Into<String>) -> Element<'_, Message> {
    row![
        text(label).size(13).color(theme::TEXT_MUTED).width(150),
        text(value.into()).size(13).color(theme::TEXT_PRIMARY).width(Length::Fill),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .into()
}

/// Renders a disconnected-daemon instructions card.
pub(super) fn view_disconnected_card(app: &BastionApp) -> Element<'_, Message> {
    let error_msg = app.connection_error.as_deref().unwrap_or("Unable to reach bastiond.");
    container(
        column![
            row![
                text("Daemon Disconnected").size(18).color(theme::TEXT_PRIMARY),
                space::horizontal(),
                pill_badge("Offline", theme::RED_LOCKED),
            ]
            .align_y(Alignment::Center),
            text(error_msg).size(13).color(theme::RED_LOCKED),
            kv_row("Socket path", app.socket_path.display().to_string()),
            text("Start `bastiond` (or pass `--socket <PATH>` / set `BASTIOND_SOCKET`) and click Refresh.")
                .size(13)
                .color(theme::TEXT_MUTED),
            row![
                button(text("Retry Connection").size(14))
                    .padding([8, 16])
                    .style(theme::primary_button_style)
                    .on_press(Message::RefreshRequested),
            ],
        ]
        .spacing(12),
    )
    .width(Length::Fill)
    .padding(20)
    .style(theme::card_style)
    .into()
}

/// Formats a [`LockInfo`] and engagement state matching `bastionctl`.
pub(super) fn format_lock(lock: &LockInfo, engaged: bool) -> String {
    let base = match lock {
        LockInfo::None => "none".to_owned(),
        LockInfo::Until { end } => format!("until {end}"),
        LockInfo::RandomText { length } => format!("random_text ({length} chars)"),
        LockInfo::Restart { boot_id } => format!("restart (boot {boot_id})"),
        LockInfo::Password => "password".to_owned(),
    };
    if engaged { format!("{base} [engaged]") } else { base }
}

/// Returns the state label and theme color for a [`BlockInfo`].
pub(super) fn block_state_badge(block: &BlockInfo) -> (&'static str, Color) {
    if block.active {
        ("Active", theme::GREEN_ACTIVE)
    } else if block.settings.enabled {
        ("Scheduled", theme::AMBER_SCHEDULED)
    } else {
        ("Disabled", theme::SLATE_DISABLED)
    }
}

/// Formats a remaining duration in seconds cleanly for status views.
pub(super) fn format_remaining_secs(secs: i64) -> String {
    let total = secs.max(0);
    let days = total / 86_400;
    let hours = (total % 86_400) / 3600;
    let mins = (total % 3600) / 60;
    let rem = total % 60;
    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m {rem:02}s ({total}s)")
    } else if hours > 0 {
        format!("{hours}h {mins:02}m {rem:02}s ({total}s)")
    } else if mins > 0 {
        format!("{mins}m {rem:02}s ({total}s)")
    } else {
        format!("{rem}s")
    }
}

/// Human-readable label for a [`FrozenMode`].
pub(super) const fn format_frozen_mode(mode: FrozenMode) -> &'static str {
    match mode {
        FrozenMode::Lock => "Lock",
        FrozenMode::Logout => "Logout",
        FrozenMode::Allowlist => "Allowlist",
    }
}

/// Formats a duration in seconds cleanly as `Xh Ym Zs` (omitting leading zero hours/minutes).
pub fn format_duration_hms(total_secs: u64) -> String {
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    if hours > 0 {
        format!("{hours}h {mins:02}m {secs:02}s")
    } else if mins > 0 {
        format!("{mins}m {secs:02}s")
    } else {
        format!("{secs}s")
    }
}

/// Computes a clamped `0.0..=1.0` progress bar ratio from `value` and `total`.
pub(super) fn progress_ratio(value: u64, total: u64) -> f32 {
    if total == 0 {
        return 0.0;
    }
    let clamped = value.min(total);
    let permille = (u128::from(clamped) * 10_000) / u128::from(total);
    let scaled = u16::try_from(permille).unwrap_or(10_000);
    f32::from(scaled) / 10_000.0
}

/// Human-readable label for a [`SessionLockerKind`].
pub(super) const fn format_session_locker_kind(kind: SessionLockerKind) -> &'static str {
    match kind {
        SessionLockerKind::None => "none",
        SessionLockerKind::Logind => "logind",
        SessionLockerKind::MacosSession => "macos_session",
        SessionLockerKind::WindowsSession => "windows_session",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_duration_hms_formats_seconds_minutes_and_hours() {
        assert_eq!(format_duration_hms(0), "0s");
        assert_eq!(format_duration_hms(45), "45s");
        assert_eq!(format_duration_hms(60), "1m 00s");
        assert_eq!(format_duration_hms(65), "1m 05s");
        assert_eq!(format_duration_hms(3599), "59m 59s");
        assert_eq!(format_duration_hms(3600), "1h 00m 00s");
        assert_eq!(format_duration_hms(3661), "1h 01m 01s");
        assert_eq!(format_duration_hms(36_000 + 120 + 9), "10h 02m 09s");
    }
}
