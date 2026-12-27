//! View composition, navigation shell, and shared UI components for `bastion-gui`.

mod blocks;
mod dashboard;
mod editor;
mod frozen;
mod modals;
mod settings;
mod stats;
mod tester;

use bastion_core::{FrozenMode, RefillPeriod};
use bastion_ipc::{BlockInfo, BrowserExtensionPrompt, ExtensionPromptState, LockInfo, SessionLockerKind};
use iced::widget::{button, column, container, opaque, row, rule, scrollable, space, stack, text};
use iced::{Alignment, Color, Element, Length};

use crate::app::{Banner, BannerKind, BastionApp, ExtensionEpisodeKey, Message, Page};
use crate::extension_prompt;
use crate::theme::{self, Palette};

/// Renders the full application shell, active page, status banner, and optional modal overlay.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let p = app.palette();
    let sidebar = view_sidebar(app, p);

    let mut body = column![].spacing(20).width(Length::Fill);
    for prompt in app.extension_prompts() {
        body = body.push(view_extension_warning(prompt, p));
    }
    if let Some(banner) = &app.banner {
        body = body.push(view_banner(banner, p));
    }

    let page_content = match app.page {
        Page::Dashboard => dashboard::view(app),
        Page::Blocks => blocks::view(app),
        Page::Editor => editor::view(app),
        Page::Stats => stats::view(app),
        Page::RuleTester => tester::view(app),
        Page::Frozen => frozen::view(app),
        Page::Settings => settings::view(app),
    };
    body = body.push(page_content);

    let main_pane = container(scrollable(container(body).padding([28, 32]).width(Length::Fill)).height(Length::Fill))
        .width(Length::Fill)
        .height(Length::Fill);

    let shell: Element<'_, Message> = row![sidebar, main_pane].width(Length::Fill).height(Length::Fill).into();

    if let Some(dialog) = &app.lock_dialog {
        let overlay = modals::view_lock_dialog(dialog, p);
        return stack![shell, wrap_modal_backdrop(overlay)].width(Length::Fill).height(Length::Fill).into();
    }

    if let Some(dialog) = &app.proof_dialog {
        let overlay = modals::view_proof_dialog(dialog, p);
        return stack![shell, wrap_modal_backdrop(overlay)].width(Length::Fill).height(Length::Fill).into();
    }

    if let Some(prompt) = app.active_extension_prompt() {
        let overlay = modals::view_extension_prompt_dialog(prompt, p);
        return stack![shell, wrap_modal_backdrop(overlay)].width(Length::Fill).height(Length::Fill).into();
    }

    shell
}

fn view_extension_warning(prompt: &BrowserExtensionPrompt, p: Palette) -> Element<'_, Message> {
    let accent = if prompt.state == ExtensionPromptState::Expired { p.danger } else { p.warn };
    let (badge, action) = match prompt.state {
        ExtensionPromptState::Missing => ("Extension missing", "Install extension"),
        ExtensionPromptState::Disabled => ("Extension disabled", "Enable extension"),
        ExtensionPromptState::Expired => ("Browser closed", "Install extension"),
    };
    let key = ExtensionEpisodeKey::of(prompt);
    container(
        row![
            pill_badge(badge, accent),
            column![
                text(extension_prompt::prompt_title(prompt)).size(13).font(theme::FONT_SEMIBOLD).color(p.text_primary),
                text(extension_prompt::prompt_body(prompt)).size(12).color(p.text_secondary),
            ]
            .spacing(2)
            .width(Length::Fill),
            button(text(action).size(12).font(theme::FONT_SEMIBOLD))
                .padding([6, 12])
                .style(theme::danger_button_style(p))
                .on_press(Message::ShowExtensionPrompt {
                    browser: key.browser,
                    deadline_at_secs: key.deadline_at_secs,
                }),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([10, 14])
    .style(theme::warning_tile_style(accent))
    .into()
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

fn view_sidebar(app: &BastionApp, p: Palette) -> Element<'_, Message> {
    let (status_label, status_color) = match &app.snapshot {
        Some(snap) if snap.status.active_block_count > 0 => {
            (format!("Guarding · {} active", snap.status.active_block_count), p.ok)
        }
        Some(_) => ("Connected".to_owned(), p.ok),
        None => ("Disconnected".to_owned(), p.danger),
    };

    let brand = row![
        theme::bastion_emblem(34.0, p, app.sidebar_eye_color()),
        column![
            text("BASTION").size(16).font(theme::FONT_BOLD).color(p.text_primary),
            row![theme::status_dot(6.0, status_color), text(status_label).size(11).color(p.text_muted)]
                .spacing(6)
                .align_y(Alignment::Center),
        ]
        .spacing(2),
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .padding([2, 4]);

    let new_block_btn = button(
        container(text("+ New Block").size(13).font(theme::FONT_SEMIBOLD)).width(Length::Fill).center_x(Length::Fill),
    )
    .width(Length::Fill)
    .padding([9, 12])
    .style(theme::primary_button_style(p))
    .on_press(Message::NewBlockPressed);

    let block_count = app.snapshot.as_ref().map(|s| s.blocks.len());
    let workspace_group = column![
        nav_group_label("WORKSPACE", p),
        nav_button("Overview", None, p, app.page == Page::Dashboard, Message::Navigate(Page::Dashboard)),
        nav_button(
            "Blocks",
            block_count,
            p,
            matches!(app.page, Page::Blocks | Page::Editor),
            Message::Navigate(Page::Blocks),
        ),
        nav_button("Stats & Breaks", None, p, app.page == Page::Stats, Message::Navigate(Page::Stats)),
    ]
    .spacing(2);

    let enforcement_group = column![
        nav_group_label("ENFORCEMENT", p),
        nav_button("Lockdown", None, p, app.page == Page::Frozen, Message::Navigate(Page::Frozen)),
        nav_button("Rule Tester", None, p, app.page == Page::RuleTester, Message::Navigate(Page::RuleTester)),
    ]
    .spacing(2);

    let system_group = column![
        nav_group_label("SYSTEM", p),
        nav_button("Settings", None, p, app.page == Page::Settings, Message::Navigate(Page::Settings)),
    ]
    .spacing(2);

    let sidebar_middle =
        scrollable(column![workspace_group, enforcement_group, system_group].spacing(14).width(Length::Fill))
            .height(Length::Fill);

    let daemon_version = app
        .snapshot
        .as_ref()
        .map_or_else(|| "bastiond offline".to_owned(), |s| format!("bastiond v{}", s.status.daemon_version));
    let footer_state = if app.snapshot.is_some() { ("● Healthy", p.ok) } else { ("● Offline", p.danger) };
    let daemon_row = row![
        text(daemon_version).size(11).font(theme::FONT_MONO).color(p.text_muted),
        space::horizontal(),
        text(footer_state.0).size(11).color(footer_state.1),
    ]
    .align_y(Alignment::Center)
    .padding([4, 6]);

    let refresh_label = if app.refreshing { "Refreshing..." } else { "Refresh" };
    let footer_actions = row![
        button(
            container(text(refresh_label).size(12).font(theme::FONT_MEDIUM)).width(Length::Fill).center_x(Length::Fill)
        )
        .width(Length::Fill)
        .padding([6, 10])
        .style(theme::quiet_button_style(p))
        .on_press_maybe((!app.refreshing).then_some(Message::RefreshRequested)),
        button(text("Quit").size(12).font(theme::FONT_MEDIUM))
            .padding([6, 12])
            .style(theme::quiet_button_style(p))
            .on_press(Message::QuitRequested),
    ]
    .spacing(6);

    let content = column![
        brand,
        new_block_btn,
        sidebar_middle,
        rule::horizontal(1).style(theme::rule_style(p)),
        daemon_row,
        footer_actions,
    ]
    .spacing(12)
    .width(Length::Fill)
    .height(Length::Fill);

    container(content).width(232).height(Length::Fill).padding([18, 14]).style(theme::sidebar_style(p)).into()
}

fn nav_group_label(label: &str, p: Palette) -> Element<'_, Message> {
    container(text(label).size(10).font(theme::FONT_SEMIBOLD).color(p.text_muted)).padding([6, 10]).into()
}

fn nav_button(label: &str, count: Option<usize>, p: Palette, active: bool, message: Message) -> Element<'_, Message> {
    let mut inner = row![text(label).size(13).font(if active { theme::FONT_SEMIBOLD } else { theme::FONT_MEDIUM })]
        .align_y(Alignment::Center)
        .width(Length::Fill);
    if let Some(n) = count {
        inner = inner.push(space::horizontal()).push(
            text(n.to_string()).size(11).font(theme::FONT_MONO).color(if active {
                p.text_secondary
            } else {
                p.text_muted
            }),
        );
    }

    button(inner)
        .width(Length::Fill)
        .padding([8, 10])
        .style(theme::nav_button_style(p, active))
        .on_press(message)
        .into()
}

fn view_banner(banner: &Banner, p: Palette) -> Element<'_, Message> {
    let color = match banner.kind {
        BannerKind::Success => p.ok,
        BannerKind::Error => p.danger,
    };
    let label = match banner.kind {
        BannerKind::Success => "OK",
        BannerKind::Error => "Error",
    };

    container(
        row![
            pill_badge(label, color),
            text(&banner.message).size(13).color(p.text_primary).width(Length::Fill),
            button(text("Dismiss").size(12).font(theme::FONT_MEDIUM))
                .padding([4, 10])
                .style(theme::quiet_button_style(p))
                .on_press(Message::DismissBanner),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([10, 14])
    .style(theme::elevated_card_style(p))
    .into()
}

/// Renders a rounded status pill tinted with `color`.
pub(super) fn pill_badge<'a>(label: impl Into<String>, color: Color) -> Element<'a, Message> {
    container(text(label.into()).size(11).font(theme::FONT_SEMIBOLD).color(color))
        .padding([3, 9])
        .style(theme::badge_style(color))
        .into()
}

/// Renders a page header with title and optional muted subtitle.
pub(super) fn page_header(p: Palette, title: &str, subtitle: Option<String>) -> Element<'_, Message> {
    let mut col =
        column![text(title).size(24).font(theme::FONT_BOLD).color(p.text_primary)].spacing(4).width(Length::Fill);
    if let Some(sub) = subtitle {
        col = col.push(text(sub).size(13).color(p.text_muted));
    }
    col.into()
}

/// Renders a key-value metadata row.
pub(super) fn kv_row(p: Palette, label: &str, value: impl Into<String>) -> Element<'_, Message> {
    row![
        text(label).size(13).color(p.text_muted).width(150),
        text(value.into()).size(13).color(p.text_primary).width(Length::Fill),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .into()
}

/// Renders a disconnected-daemon instructions card.
pub(super) fn view_disconnected_card(app: &BastionApp) -> Element<'_, Message> {
    let p = app.palette();
    let error_msg = app.connection_error.as_deref().unwrap_or("Unable to reach bastiond.");
    container(
        column![
            row![
                theme::bastion_emblem(42.0, p, p.idle),
                column![
                    text("Daemon Disconnected").size(18).font(theme::FONT_SEMIBOLD).color(p.text_primary),
                    text(error_msg).size(13).color(p.danger),
                ]
                .spacing(3),
                space::horizontal(),
                pill_badge("Offline", p.danger),
            ]
            .spacing(14)
            .align_y(Alignment::Center),
            kv_row(p, "Socket path", app.socket_path.display().to_string()),
            text("Start `bastiond` (or pass `--socket <PATH>` / set `BASTIOND_SOCKET`) and click Retry Connection.")
                .size(13)
                .color(p.text_muted),
            row![
                button(text("Retry Connection").size(13).font(theme::FONT_SEMIBOLD))
                    .padding([8, 16])
                    .style(theme::primary_button_style(p))
                    .on_press(Message::RefreshRequested),
            ],
        ]
        .spacing(14),
    )
    .width(Length::Fill)
    .padding(24)
    .style(theme::card_style(p))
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
pub(super) fn block_state_badge(p: Palette, block: &BlockInfo) -> (&'static str, Color) {
    if block.active {
        ("Active", p.ok)
    } else if block.settings.enabled {
        ("Scheduled", p.warn)
    } else {
        ("Paused", p.idle)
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
        format!("{days}d {hours:02}h {mins:02}m {rem:02}s")
    } else if hours > 0 {
        format!("{hours:02}:{mins:02}:{rem:02}")
    } else if mins > 0 {
        format!("{mins:02}:{rem:02}")
    } else {
        format!("{rem}s")
    }
}

/// Human-readable label for a [`RefillPeriod`].
pub(super) fn format_refill_period(period: RefillPeriod) -> String {
    match period {
        RefillPeriod::Daily => "Daily".to_owned(),
        RefillPeriod::Weekly => "Weekly".to_owned(),
        RefillPeriod::RollingWindow { window_secs } => {
            if window_secs.is_multiple_of(86_400) {
                format!("Rolling {}d", window_secs / 86_400)
            } else if window_secs.is_multiple_of(3600) {
                format!("Rolling {}h", window_secs / 3600)
            } else if window_secs.is_multiple_of(60) {
                format!("Rolling {}m", window_secs / 60)
            } else {
                format!("Rolling {window_secs}s")
            }
        }
        RefillPeriod::PerBlockSession => "Per-Session".to_owned(),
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
