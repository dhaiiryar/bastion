//! Frozen Turkey configuration and live session status view.

use bastion_core::FrozenMode;
use bastion_ipc::{FrozenStatus, SessionLockerStatus};
use iced::widget::{button, column, container, radio, row, rule, space, text, text_input};
use iced::{Alignment, Element, Length};

use super::{
    format_frozen_mode, format_remaining_secs, format_session_locker_kind, kv_row, page_header, pill_badge,
    view_disconnected_card,
};
use crate::app::{BastionApp, FrozenFormState, Message};
use crate::theme::{self, Palette};

const DURATION_PRESETS: [&str; 4] = ["15m", "30m", "1h", "2h"];

/// Renders the Frozen Turkey page.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let p = app.palette();
    let header = row![
        page_header(
            p,
            "Frozen Turkey",
            Some("Unbreakable full-session lockdown when willpower isn't enough.".to_owned()),
        ),
        space::horizontal(),
        button(text("Refresh").size(12).font(theme::FONT_MEDIUM))
            .padding([7, 13])
            .style(theme::quiet_button_style(p))
            .on_press_maybe((!app.refreshing).then_some(Message::RefreshRequested)),
    ]
    .align_y(Alignment::Center);

    let Some(snapshot) = &app.snapshot else {
        return column![header, view_disconnected_card(app)].spacing(20).width(Length::Fill).into();
    };

    let status_card =
        view_status_card(app, p, &snapshot.status.frozen, &snapshot.status.session_locker, app.frozen_form.submitting);
    let form_card = view_form_card(p, &app.frozen_form, &snapshot.status.frozen);

    column![header, status_card, form_card].spacing(20).width(Length::Fill).into()
}

fn view_status_card<'a>(
    app: &BastionApp,
    p: Palette,
    frozen: &'a FrozenStatus,
    locker: &'a SessionLockerStatus,
    submitting: bool,
) -> Element<'a, Message> {
    let (heading, sub, badge_label, badge_color) = if frozen.active {
        let mode_str = frozen.mode.map_or_else(|| "unknown", format_frozen_mode);
        (
            format!("Session Lockdown Active · {mode_str}"),
            format!("{} remaining until this freeze can expire.", format_remaining_secs(frozen.remaining_secs)),
            "Active",
            p.danger,
        )
    } else {
        (
            "Session Lockdown Ready".to_owned(),
            "Once armed, Frozen Turkey cannot be cancelled until the timer expires — even after a reboot.".to_owned(),
            "Standby",
            p.idle,
        )
    };

    let mut body = column![
        row![
            theme::bastion_emblem(46.0, p, if frozen.active { p.danger } else { app.sidebar_eye_color() }),
            column![
                text(heading).size(18).font(theme::FONT_SEMIBOLD).color(p.text_primary),
                text(sub).size(13).color(p.text_secondary),
            ]
            .spacing(3)
            .width(Length::Fill),
            pill_badge(badge_label, badge_color),
        ]
        .spacing(16)
        .align_y(Alignment::Center),
        rule::horizontal(1).style(theme::rule_style(p)),
    ]
    .spacing(12);

    if frozen.active {
        if let Some(started_at) = frozen.started_at {
            body = body.push(kv_row(p, "Started At", started_at.to_string()));
        }
        if let Some(end) = frozen.end {
            body = body.push(kv_row(p, "Ends At", end.to_string()));
        }
        if frozen.mode == Some(FrozenMode::Allowlist) || !frozen.allowed_apps.is_empty() {
            let apps = if frozen.allowed_apps.is_empty() {
                "None (essential system binaries only)".to_owned()
            } else {
                frozen.allowed_apps.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
            };
            body = body.push(kv_row(p, "Allowed Apps", apps));
        }
        let end_note = frozen.end.map_or_else(
            || "Cancellation is locked until the active timer expires.".to_owned(),
            |end| format!("Cancellation is locked until {end}."),
        );
        body = body.push(
            row![
                text(end_note).size(12).color(p.warn).width(Length::Fill),
                button(text("Cancel (Locked until expiry)").size(12).font(theme::FONT_MEDIUM))
                    .padding([6, 12])
                    .style(theme::secondary_button_style(p)),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    } else {
        body = body.push(
            row![
                text("No Frozen Turkey session is currently active.").size(13).color(p.text_muted).width(Length::Fill),
                button(
                    text(if submitting { "Clearing..." } else { "Clear Expired Record" })
                        .size(12)
                        .font(theme::FONT_MEDIUM),
                )
                .padding([6, 12])
                .style(theme::quiet_button_style(p))
                .on_press_maybe((!submitting).then_some(Message::FrozenCancelSessionPressed)),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    }

    body = body.push(rule::horizontal(1).style(theme::rule_style(p))).push(view_session_locker_section(p, locker));

    if frozen.active {
        container(body).width(Length::Fill).padding(20).style(theme::hero_card_style(p)).into()
    } else {
        container(body).width(Length::Fill).padding(20).style(theme::card_style(p)).into()
    }
}

fn view_session_locker_section(p: Palette, locker: &SessionLockerStatus) -> Element<'_, Message> {
    let kind = format_session_locker_kind(locker.kind);
    let state = if locker.active { "active" } else { "inactive" };
    let mut col = column![
        text("SESSION LOCKER").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted),
        kv_row(p, "Backend", format!("{kind} ({state})")),
        kv_row(p, "Mode", locker.mode.map_or_else(|| "—", format_frozen_mode)),
        kv_row(p, "Relocks", locker.relock_count.to_string()),
        kv_row(p, "Terminated Sessions", locker.terminated_session_count.to_string()),
    ]
    .spacing(6);

    if let Some(detail) = &locker.detail {
        col = col.push(kv_row(p, "Detail", detail.as_str()));
    }

    col.into()
}

fn view_form_card<'a>(p: Palette, form: &'a FrozenFormState, active_frozen: &'a FrozenStatus) -> Element<'a, Message> {
    let is_active = active_frozen.active;
    let title = if is_active { "EXTEND ACTIVE FROZEN SESSION" } else { "START FROZEN SESSION" };

    let mut col = column![
        text(title).size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted),
        rule::horizontal(1).style(theme::rule_style(p))
    ]
    .spacing(14);

    if let Some(err) = &form.validation_error {
        col = col.push(
            container(text(err).size(13).color(p.danger))
                .width(Length::Fill)
                .padding(10)
                .style(theme::elevated_card_style(p)),
        );
    }

    col = col.push(view_mode_selector(p, form, is_active)).push(view_duration_section(p, form, is_active));

    if form.mode == FrozenMode::Allowlist {
        col = col.push(view_allow_apps_section(p, form, is_active));
    }

    col = col.push(view_confirmation_bar(p, form, is_active));

    container(col).width(Length::Fill).padding(20).style(theme::card_style(p)).into()
}

fn view_mode_selector(p: Palette, form: &FrozenFormState, is_active: bool) -> Element<'_, Message> {
    if is_active {
        return column![
            text("Enforcement Mode").size(13).font(theme::FONT_MEDIUM).color(p.text_muted),
            row![
                pill_badge(format_frozen_mode(form.mode), p.warn),
                text("Mode is locked while a Frozen Turkey session is active.").size(12).color(p.text_muted),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(6)
        .into();
    }

    let radios = column![
        radio("Lock (keep non-root sessions locked)", FrozenMode::Lock, Some(form.mode), Message::FrozenModeSelected)
            .style(theme::radio_style(p)),
        radio(
            "Logout (terminate non-root sessions and block PAM logins)",
            FrozenMode::Logout,
            Some(form.mode),
            Message::FrozenModeSelected,
        )
        .style(theme::radio_style(p)),
        radio(
            "Allowlist (allow only listed apps + essential system binaries)",
            FrozenMode::Allowlist,
            Some(form.mode),
            Message::FrozenModeSelected,
        )
        .style(theme::radio_style(p)),
    ]
    .spacing(8);

    column![text("Enforcement Mode").size(13).font(theme::FONT_MEDIUM).color(p.text_muted), radios].spacing(8).into()
}

fn view_duration_section(p: Palette, form: &FrozenFormState, is_active: bool) -> Element<'_, Message> {
    let mut presets = row![].spacing(8);
    for preset in DURATION_PRESETS {
        let selected = form.duration_input.trim() == preset;
        presets = presets.push(
            button(text(preset).size(12).font(theme::FONT_MEDIUM))
                .padding([6, 12])
                .style(theme::preset_button_style(p, selected))
                .on_press_maybe((!form.submitting).then_some(Message::FrozenPresetSelected(preset))),
        );
    }

    let mut col = column![
        text("Duration (e.g. 15m, 30m, 1h, 2h, 1h30m, or seconds)")
            .size(13)
            .font(theme::FONT_MEDIUM)
            .color(p.text_muted),
        presets,
        text_input("30m", &form.duration_input)
            .on_input(Message::FrozenDurationChanged)
            .on_submit(Message::FrozenArmPressed)
            .padding(9)
            .style(theme::input_style(p)),
    ]
    .spacing(10);

    if is_active {
        col = col.push(
            text("Measured from now; enter a duration at least as long as the remaining time to extend the session.")
                .size(12)
                .color(p.text_muted),
        );
    }

    col.into()
}

fn view_allow_apps_section(p: Palette, form: &FrozenFormState, is_active: bool) -> Element<'_, Message> {
    let input_row = row![
        text_input(
            "firefox, /usr/bin/alacritty, flatpak:..., snap:..., appimage:..., desktop:..., sha256:...",
            &form.allow_app_input
        )
        .on_input(Message::FrozenAllowAppInputChanged)
        .on_submit(Message::FrozenAllowAppAdd)
        .padding(9)
        .style(theme::input_style(p))
        .width(Length::Fill),
        button(text("Add").size(13).font(theme::FONT_SEMIBOLD))
            .padding([9, 16])
            .style(theme::primary_button_style(p))
            .on_press_maybe((!form.submitting).then_some(Message::FrozenAllowAppAdd)),
    ]
    .spacing(10);

    let mut col = column![
        row![
            text("Allowed Applications").size(14).font(theme::FONT_MEDIUM).color(p.text_primary),
            space::horizontal(),
            text(format!("{} rule(s)", form.allow_apps.len())).size(12).color(p.text_muted),
        ]
        .align_y(Alignment::Center),
        input_row,
    ]
    .spacing(8);

    if is_active {
        col = col.push(
            text("Active allowlist: removing rules tightens enforcement; adding new rules is rejected until expiry.")
                .size(12)
                .color(p.warn),
        );
    }

    if let Some(err) = &form.allow_app_error {
        col = col.push(text(err).size(12).color(p.danger));
    }

    if form.allow_apps.is_empty() {
        col = col.push(
            text("No user applications added yet (only essential system binaries will be permitted).")
                .size(12)
                .color(p.text_muted),
        );
    } else {
        let mut list = column![].spacing(6);
        for (idx, rule_item) in form.allow_apps.iter().enumerate() {
            list = list.push(
                container(
                    row![
                        text(rule_item.to_string())
                            .size(13)
                            .font(theme::FONT_MONO)
                            .color(p.text_primary)
                            .width(Length::Fill),
                        button(text("Remove").size(12).font(theme::FONT_MEDIUM))
                            .padding([4, 10])
                            .style(theme::quiet_button_style(p))
                            .on_press_maybe((!form.submitting).then_some(Message::FrozenAllowAppRemove(idx))),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([6, 10])
                .style(theme::elevated_card_style(p)),
            );
        }
        col = col.push(list);
    }

    col.into()
}

fn view_confirmation_bar(p: Palette, form: &FrozenFormState, is_active: bool) -> Element<'_, Message> {
    if !form.confirm_armed {
        let arm_label = if is_active { "Extend Frozen Session →" } else { "Arm Frozen Turkey →" };
        let summary = if is_active {
            "Extends the active lockdown timer".to_owned()
        } else {
            format!("{} lockdown · requires confirmation", format_frozen_mode(form.mode))
        };
        return container(
            row![
                text(summary).size(12).color(p.text_muted).width(Length::Fill),
                button(text(arm_label).size(13).font(theme::FONT_SEMIBOLD))
                    .padding([9, 18])
                    .style(theme::danger_ghost_button_style(p))
                    .on_press_maybe((!form.submitting).then_some(Message::FrozenArmPressed)),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([12, 16])
        .style(theme::elevated_card_style(p))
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
            .color(p.text_primary)
            .width(Length::Fill),
            button(text("Cancel").size(13).font(theme::FONT_MEDIUM))
                .padding([8, 14])
                .style(theme::secondary_button_style(p))
                .on_press_maybe((!form.submitting).then_some(Message::FrozenCancelConfirmPressed)),
            button(text(confirm_label).size(13).font(theme::FONT_SEMIBOLD))
                .padding([8, 18])
                .style(theme::danger_button_style(p))
                .on_press_maybe((!form.submitting).then_some(Message::FrozenStartConfirmed)),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding(14)
    .style(theme::elevated_card_style(p))
    .into()
}
