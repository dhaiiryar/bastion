//! Frozen Turkey configuration and live session status view.

use bastion_core::FrozenMode;
use bastion_ipc::{FrozenStatus, SessionLockerStatus};
use iced::widget::{button, column, container, radio, row, rule, space, text, text_input};
use iced::{Alignment, Element, Font, Length};

use super::{
    format_frozen_mode, format_remaining_secs, format_session_locker_kind, kv_row, page_header, pill_badge,
    view_disconnected_card,
};
use crate::app::{BastionApp, FrozenFormState, Message};
use crate::theme;

const DURATION_PRESETS: [&str; 4] = ["15m", "30m", "1h", "2h"];

/// Renders the Frozen Turkey page.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let header = row![
        page_header(
            "Frozen Turkey",
            Some("Non-cancellable temporary system lockdown, session logout, or application allowlist".to_owned()),
        ),
        space::horizontal(),
        button(text("Refresh").size(13))
            .padding([8, 14])
            .style(theme::secondary_button_style)
            .on_press_maybe((!app.refreshing).then_some(Message::RefreshRequested)),
    ]
    .align_y(Alignment::Center);

    let Some(snapshot) = &app.snapshot else {
        return column![header, view_disconnected_card(app)].spacing(16).width(Length::Fill).into();
    };

    let status_card =
        view_status_card(&snapshot.status.frozen, &snapshot.status.session_locker, app.frozen_form.submitting);
    let warning_card = view_warning_card();
    let form_card = view_form_card(&app.frozen_form, &snapshot.status.frozen);

    column![header, status_card, warning_card, form_card].spacing(16).width(Length::Fill).into()
}

fn view_status_card<'a>(
    frozen: &'a FrozenStatus,
    locker: &'a SessionLockerStatus,
    submitting: bool,
) -> Element<'a, Message> {
    let state_badge = if frozen.active {
        pill_badge("Active", theme::RED_LOCKED)
    } else {
        pill_badge("Inactive", theme::SLATE_DISABLED)
    };

    let mut header_row =
        row![text("Session Status").size(16).color(theme::TEXT_PRIMARY), space::horizontal(), state_badge]
            .spacing(8)
            .align_y(Alignment::Center);
    if let Some(mode) = frozen.mode.filter(|_| frozen.active) {
        header_row = header_row.push(pill_badge(format_frozen_mode(mode), theme::AMBER_SCHEDULED));
    }

    let mut body = column![header_row, rule::horizontal(1)].spacing(10);

    if frozen.active {
        let mode_str = frozen.mode.map_or_else(|| "unknown", format_frozen_mode);
        body = body.push(kv_row("Mode", mode_str));
        if let Some(started_at) = frozen.started_at {
            body = body.push(kv_row("Started At", started_at.to_string()));
        }
        if let Some(end) = frozen.end {
            body = body.push(kv_row("Ends At", end.to_string()));
        }
        body = body.push(kv_row("Remaining", format_remaining_secs(frozen.remaining_secs)));

        if frozen.mode == Some(FrozenMode::Allowlist) || !frozen.allowed_apps.is_empty() {
            let apps = if frozen.allowed_apps.is_empty() {
                "None (essential system binaries only)".to_owned()
            } else {
                frozen.allowed_apps.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
            };
            body = body.push(kv_row("Allowed Apps", apps));
        }

        let end_note = frozen.end.map_or_else(
            || "Cancellation is locked until the active timer expires.".to_owned(),
            |end| format!("Cancellation is locked until {end}."),
        );
        body = body.push(
            row![
                text(end_note).size(12).color(theme::AMBER_SCHEDULED).width(Length::Fill),
                button(text("Cancel (Locked until expiry)").size(12))
                    .padding([6, 12])
                    .style(theme::secondary_button_style),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    } else {
        body = body.push(
            row![
                text("No Frozen Turkey session is currently active.")
                    .size(13)
                    .color(theme::TEXT_MUTED)
                    .width(Length::Fill),
                button(text(if submitting { "Clearing..." } else { "Clear Expired Record" }).size(12))
                    .padding([6, 12])
                    .style(theme::secondary_button_style)
                    .on_press_maybe((!submitting).then_some(Message::FrozenCancelSessionPressed)),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    }

    body = body.push(rule::horizontal(1)).push(view_session_locker_section(locker));

    container(body).width(Length::Fill).padding(18).style(theme::card_style).into()
}

fn view_session_locker_section(locker: &SessionLockerStatus) -> Element<'_, Message> {
    let kind = format_session_locker_kind(locker.kind);
    let state = if locker.active { "active" } else { "inactive" };
    let mut col = column![
        text("Session Locker").size(14).color(theme::TEXT_PRIMARY),
        kv_row("Backend", format!("{kind} ({state})")),
        kv_row("Mode", locker.mode.map_or_else(|| "—", format_frozen_mode)),
        kv_row("Relocks", locker.relock_count.to_string()),
        kv_row("Terminated Sessions", locker.terminated_session_count.to_string()),
    ]
    .spacing(6);

    if let Some(detail) = &locker.detail {
        col = col.push(kv_row("Detail", detail.as_str()));
    }

    col.into()
}

fn view_warning_card<'a>() -> Element<'a, Message> {
    container(
        column![
            row![
                pill_badge("IMPORTANT", theme::RED_LOCKED),
                text("Non-Cancellable Session Lock").size(15).color(theme::TEXT_PRIMARY),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            text("Once started, a Frozen Turkey session cannot be cancelled until the timer expires. While active, you may extend the end time or tighten an Allowlist, but cannot shorten the duration, switch modes, or add new allowed apps.")
                .size(13)
                .color(theme::TEXT_PRIMARY),
            text("• Lock: keeps non-root sessions locked and immediately re-locks on unlock attempts.")
                .size(12)
                .color(theme::TEXT_MUTED),
            text("• Logout: terminates non-root user sessions and blocks new non-root PAM logins until expiry (root UID 0 remains allowed).")
                .size(12)
                .color(theme::TEXT_MUTED),
            text("• Allowlist: blocks all applications except the listed apps below and essential system binaries.")
                .size(12)
                .color(theme::TEXT_MUTED),
        ]
        .spacing(8),
    )
    .width(Length::Fill)
    .padding(16)
    .style(theme::elevated_card_style)
    .into()
}

fn view_form_card<'a>(form: &'a FrozenFormState, active_frozen: &'a FrozenStatus) -> Element<'a, Message> {
    let is_active = active_frozen.active;
    let title = if is_active { "Extend Active Frozen Session" } else { "Start Frozen Session" };

    let mut col = column![text(title).size(16).color(theme::TEXT_PRIMARY), rule::horizontal(1)].spacing(12);

    if let Some(err) = &form.validation_error {
        col = col.push(
            container(text(err).size(13).color(theme::RED_LOCKED))
                .width(Length::Fill)
                .padding(10)
                .style(theme::elevated_card_style),
        );
    }

    col = col.push(view_mode_selector(form, is_active)).push(view_duration_section(form, is_active));

    if form.mode == FrozenMode::Allowlist {
        col = col.push(view_allow_apps_section(form, is_active));
    }

    col = col.push(view_confirmation_bar(form, is_active));

    container(col).width(Length::Fill).padding(18).style(theme::card_style).into()
}

fn view_mode_selector(form: &FrozenFormState, is_active: bool) -> Element<'_, Message> {
    if is_active {
        return column![
            text("Enforcement Mode").size(13).color(theme::TEXT_MUTED),
            row![
                pill_badge(format_frozen_mode(form.mode), theme::AMBER_SCHEDULED),
                text("Mode is locked while a Frozen Turkey session is active.").size(12).color(theme::TEXT_MUTED),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(6)
        .into();
    }

    let radios = column![
        radio("Lock (keep non-root sessions locked)", FrozenMode::Lock, Some(form.mode), Message::FrozenModeSelected,),
        radio(
            "Logout (terminate non-root sessions and block PAM logins)",
            FrozenMode::Logout,
            Some(form.mode),
            Message::FrozenModeSelected,
        ),
        radio(
            "Allowlist (allow only listed apps + essential system binaries)",
            FrozenMode::Allowlist,
            Some(form.mode),
            Message::FrozenModeSelected,
        ),
    ]
    .spacing(8);

    column![text("Enforcement Mode").size(13).color(theme::TEXT_MUTED), radios].spacing(8).into()
}

fn view_duration_section(form: &FrozenFormState, is_active: bool) -> Element<'_, Message> {
    let mut presets = row![].spacing(8);
    for preset in DURATION_PRESETS {
        presets = presets.push(
            button(text(preset).size(12))
                .padding([6, 12])
                .style(theme::secondary_button_style)
                .on_press_maybe((!form.submitting).then_some(Message::FrozenPresetSelected(preset))),
        );
    }

    let mut col = column![
        text("Duration (e.g. 15m, 30m, 1h, 2h, 1h30m, or seconds):").size(13).color(theme::TEXT_MUTED),
        text_input("30m", &form.duration_input)
            .on_input(Message::FrozenDurationChanged)
            .on_submit(Message::FrozenArmPressed)
            .padding(9)
            .style(theme::input_style),
        presets,
    ]
    .spacing(8);

    if is_active {
        col = col.push(
            text("Measured from now; enter a duration at least as long as the remaining time to extend the session.")
                .size(12)
                .color(theme::TEXT_MUTED),
        );
    }

    col.into()
}

fn view_allow_apps_section(form: &FrozenFormState, is_active: bool) -> Element<'_, Message> {
    let input_row = row![
        text_input(
            "firefox, /usr/bin/alacritty, flatpak:..., snap:..., appimage:..., desktop:..., sha256:...",
            &form.allow_app_input
        )
        .on_input(Message::FrozenAllowAppInputChanged)
        .on_submit(Message::FrozenAllowAppAdd)
        .padding(9)
        .style(theme::input_style)
        .width(Length::Fill),
        button(text("Add").size(13))
            .padding([9, 16])
            .style(theme::primary_button_style)
            .on_press_maybe((!form.submitting).then_some(Message::FrozenAllowAppAdd)),
    ]
    .spacing(10);

    let mut col = column![
        row![
            text("Allowed Applications").size(14).color(theme::TEXT_PRIMARY),
            space::horizontal(),
            text(format!("{} rule(s)", form.allow_apps.len())).size(12).color(theme::TEXT_MUTED),
        ]
        .align_y(Alignment::Center),
        text("Formats: `firefox`, `/usr/bin/firefox`, `sha256:...`, `flatpak:...`, `snap:...`, `appimage:...`, `desktop:...`.")
            .size(12)
            .color(theme::TEXT_MUTED),
        input_row,
    ]
    .spacing(8);

    if is_active {
        col = col.push(
            text("Active allowlist: removing rules tightens enforcement; adding new rules is rejected until expiry.")
                .size(12)
                .color(theme::AMBER_SCHEDULED),
        );
    }

    if let Some(err) = &form.allow_app_error {
        col = col.push(text(err).size(12).color(theme::RED_LOCKED));
    }

    if form.allow_apps.is_empty() {
        col = col.push(
            text("No user applications added yet (only essential system binaries will be permitted).")
                .size(12)
                .color(theme::TEXT_MUTED),
        );
    } else {
        let mut list = column![].spacing(6);
        for (idx, rule_item) in form.allow_apps.iter().enumerate() {
            list = list.push(
                container(
                    row![
                        text(rule_item.to_string())
                            .size(13)
                            .font(Font::MONOSPACE)
                            .color(theme::TEXT_PRIMARY)
                            .width(Length::Fill),
                        button(text("Remove").size(12))
                            .padding([4, 10])
                            .style(theme::danger_button_style)
                            .on_press_maybe((!form.submitting).then_some(Message::FrozenAllowAppRemove(idx))),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([6, 10])
                .style(theme::elevated_card_style),
            );
        }
        col = col.push(list);
    }

    col.into()
}

fn view_confirmation_bar(form: &FrozenFormState, is_active: bool) -> Element<'_, Message> {
    if !form.confirm_armed {
        let arm_label = if is_active { "Extend Frozen Session" } else { "Start Frozen Session" };
        return row![
            space::horizontal(),
            button(text(arm_label).size(14))
                .padding([10, 20])
                .style(theme::danger_button_style)
                .on_press_maybe((!form.submitting).then_some(Message::FrozenArmPressed)),
        ]
        .into();
    }

    let confirm_label = if form.submitting {
        "Applying..."
    } else if is_active {
        "Confirm Extend"
    } else {
        "Confirm Freeze"
    };

    container(
        row![
            text(format!(
                "Confirm {} Frozen Turkey for `{}`? This cannot be cancelled until it expires.",
                format_frozen_mode(form.mode),
                form.duration_input.trim(),
            ))
            .size(13)
            .color(theme::TEXT_PRIMARY)
            .width(Length::Fill),
            button(text("Cancel").size(13))
                .padding([8, 14])
                .style(theme::secondary_button_style)
                .on_press_maybe((!form.submitting).then_some(Message::FrozenCancelConfirmPressed)),
            button(text(confirm_label).size(13))
                .padding([8, 18])
                .style(theme::danger_button_style)
                .on_press_maybe((!form.submitting).then_some(Message::FrozenStartConfirmed)),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding(12)
    .style(theme::elevated_card_style)
    .into()
}
