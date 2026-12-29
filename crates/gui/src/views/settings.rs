//! Appearance, tray icon behavior, block reminders, and daemon connection settings view.

use bastion_core::{DuplicateStrategy, ImportActionKind, ImportMode};
use iced::widget::{button, checkbox, column, container, row, rule, space, text, text_input};
use iced::{Alignment, Background, Border, Color, Element, Length, Theme};

use super::{page_header, pill_badge};
use crate::app::{BastionApp, Message};
use crate::settings::{ThemePreset, UiScale};
use crate::theme::{self, Palette};

/// Renders the Settings page.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let p = app.palette();
    let header = row![
        page_header(
            p,
            "Settings",
            Some("Appearance, tray icon behavior, block reminders, and daemon connection details.".to_owned()),
        ),
        pill_badge("Saved locally", p.ok),
    ]
    .spacing(16)
    .align_y(Alignment::Center);

    column![
        header,
        view_theme_section(app, p),
        view_display_scale_section(app, p),
        view_icon_tray_section(app, p),
        view_block_reminders_section(app, p),
        view_extension_prompt_section(app, p),
        view_transfer_section(app, p),
        view_lan_sync_section(app, p),
        view_daemon_section(app, p),
    ]
    .spacing(22)
    .width(Length::Fill)
    .into()
}

fn view_theme_section(app: &BastionApp, p: Palette) -> Element<'_, Message> {
    let section_head = row![
        text("THEME").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted),
        space::horizontal(),
        text("Applies immediately · no restart required").size(12).color(p.text_muted),
    ]
    .align_y(Alignment::Center);

    let mut cards = row![].spacing(12).width(Length::Fill);
    for preset in ThemePreset::ALL {
        let active = app.settings.theme == preset;
        let card_palette = theme::palette(preset);
        let swatches = preset.swatches();

        let mut swatch_row = row![].spacing(6).align_y(Alignment::Center);
        for rgb in swatches {
            let color = Color::from_rgb8(rgb[0], rgb[1], rgb[2]);
            swatch_row =
                swatch_row.push(container(space::horizontal().width(10).height(10)).width(10).height(10).style(
                    move |_t: &Theme| container::Style {
                        background: Some(Background::Color(color)),
                        border: Border {
                            color: Color::from_rgba(1.0, 1.0, 1.0, 0.2),
                            width: 1.0,
                            radius: iced::border::Radius::from(5.0),
                        },
                        ..container::Style::default()
                    },
                ));
        }

        let preview = container(
            row![theme::bastion_emblem(32.0, card_palette, card_palette.accent), space::horizontal(), swatch_row,]
                .align_y(Alignment::Center)
                .width(Length::Fill),
        )
        .width(Length::Fill)
        .padding([12, 14])
        .style(move |_t: &Theme| container::Style {
            background: Some(Background::Color(Color {
                r: card_palette.bg_surface.r * 0.85 + card_palette.accent.r * 0.15,
                g: card_palette.bg_surface.g * 0.85 + card_palette.accent.g * 0.15,
                b: card_palette.bg_surface.b * 0.85 + card_palette.accent.b * 0.15,
                a: 1.0,
            })),
            border: Border { color: card_palette.border, width: 1.0, radius: iced::border::Radius::from(7.0) },
            ..container::Style::default()
        });

        let mut head_row = row![text(preset.label()).size(14).font(theme::FONT_SEMIBOLD).color(p.text_primary)]
            .spacing(8)
            .align_y(Alignment::Center);
        if active {
            head_row = head_row.push(space::horizontal()).push(pill_badge("Active", p.accent));
        }

        let card_body = column![preview, head_row, text(preset.description()).size(12).color(p.text_secondary),]
            .spacing(10)
            .width(Length::Fill);

        cards = cards.push(
            button(card_body)
                .width(Length::Fill)
                .padding(14)
                .style(theme::theme_card_style(p, active))
                .on_press(Message::SelectTheme(preset)),
        );
    }

    column![section_head, cards].spacing(10).width(Length::Fill).into()
}

fn view_display_scale_section(app: &BastionApp, p: Palette) -> Element<'_, Message> {
    let section_head = text("DISPLAY SCALE").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted);

    let mut scale_buttons = row![].spacing(2).align_y(Alignment::Center);
    for preset in UiScale::ALL {
        let active = app.settings.ui_scale == preset;
        scale_buttons = scale_buttons.push(
            button(text(preset.label()).size(12).font(theme::FONT_MEDIUM))
                .padding([6, 12])
                .style(theme::segmented_button_style(p, active))
                .on_press(Message::SelectUiScale(preset)),
        );
    }

    let segmented = container(scale_buttons).padding(3).style(theme::card_style(p));

    let scale_row = row![
        column![
            text("Interface scale").size(13).font(theme::FONT_MEDIUM).color(p.text_primary),
            text("Scales text and interface elements across the window.").size(12).color(p.text_muted),
        ]
        .spacing(3)
        .width(Length::Fill),
        segmented,
    ]
    .spacing(16)
    .align_y(Alignment::Center);

    let group = container(scale_row).width(Length::Fill).padding([16, 18]).style(theme::list_container_style(p));

    column![section_head, group].spacing(10).width(Length::Fill).into()
}

fn view_icon_tray_section(app: &BastionApp, p: Palette) -> Element<'_, Message> {
    let section_head = text("ICON & TRAY").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted);

    let match_row = column![
        checkbox(app.settings.match_sidebar_mark)
            .label("Match sidebar mark to theme accent")
            .on_toggle(Message::ToggleMatchSidebarMark)
            .style(theme::checkbox_style(p)),
        text("The OS dock and window icon stays on Obsidian & Ember for consistent branding.")
            .size(12)
            .color(p.text_muted),
    ]
    .spacing(4);

    let tray_row = column![
        checkbox(app.settings.live_tray_eye_status)
            .label("Live enforcement status in tray eyes")
            .on_toggle(Message::ToggleLiveTrayEyeStatus)
            .style(theme::checkbox_style(p)),
        text("Color-codes the system tray badger eyes for disconnected, idle, active, and locked states.")
            .size(12)
            .color(p.text_muted),
    ]
    .spacing(4);

    let group = container(column![match_row, rule::horizontal(1).style(theme::rule_style(p)), tray_row].spacing(14))
        .width(Length::Fill)
        .padding([16, 18])
        .style(theme::list_container_style(p));

    column![section_head, group].spacing(10).width(Length::Fill).into()
}

fn view_block_reminders_section(app: &BastionApp, p: Palette) -> Element<'_, Message> {
    let section_head = text("BLOCK REMINDERS").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted);

    let enabled_row =
        column![
        checkbox(app.settings.block_start_reminders_enabled)
            .label("Remind me before a scheduled block starts")
            .on_toggle(Message::ToggleBlockStartReminders)
            .style(theme::checkbox_style(p)),
        text("Sends one desktop notification before each enabled weekly block starts. The desktop app must be running.")
            .size(12)
            .color(p.text_muted),
    ]
        .spacing(4);

    let mut preset_buttons = row![].spacing(2).align_y(Alignment::Center);
    for minutes in [5_u32, 15, 30, 60] {
        let active = app.settings.block_start_reminder_lead_minutes == minutes;
        preset_buttons = preset_buttons.push(
            button(text(format!("{minutes} min")).size(12).font(theme::FONT_MEDIUM))
                .padding([6, 12])
                .style(theme::segmented_button_style(p, active))
                .on_press(Message::SelectBlockReminderLead(minutes)),
        );
    }
    let presets = container(preset_buttons).padding(3).style(theme::card_style(p));

    let lead_row = row![
        column![
            text("Lead time").size(13).font(theme::FONT_MEDIUM).color(p.text_primary),
            text("Any whole number from 1 to 1440 minutes; preset buttons fill the same value.")
                .size(12)
                .color(p.text_muted),
        ]
        .spacing(3)
        .width(Length::Fill),
        presets,
    ]
    .spacing(16)
    .align_y(Alignment::Center);

    let custom_input = text_input("5", &app.block_reminder_lead_input)
        .on_input(Message::BlockReminderLeadInputChanged)
        .on_submit(Message::BlockReminderLeadSubmitted)
        .padding([7, 10])
        .style(theme::input_style(p))
        .width(96);

    let apply_button = button(text("Apply").size(12).font(theme::FONT_MEDIUM))
        .padding([7, 13])
        .style(theme::secondary_button_style(p))
        .on_press(Message::BlockReminderLeadSubmitted);

    let mut custom_col = column![
        row![
            text("Custom").size(12).font(theme::FONT_MEDIUM).color(p.text_secondary),
            custom_input,
            text("min").size(12).color(p.text_secondary),
            apply_button,
        ]
        .spacing(8)
        .align_y(Alignment::Center)
    ]
    .spacing(4);
    if let Some(err) = &app.block_reminder_lead_error {
        custom_col = custom_col.push(text(err).size(12).color(p.danger));
    }

    let group = container(
        column![enabled_row, rule::horizontal(1).style(theme::rule_style(p)), lead_row, custom_col].spacing(14),
    )
    .width(Length::Fill)
    .padding([16, 18])
    .style(theme::list_container_style(p));

    column![section_head, group].spacing(10).width(Length::Fill).into()
}

fn view_extension_prompt_section(app: &BastionApp, p: Palette) -> Element<'_, Message> {
    let section_head = text("BROWSER EXTENSION").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted);

    let enabled_row = column![
        checkbox(app.settings.show_extension_install_dialog)
            .label("Show extension install dialog")
            .on_toggle(Message::ToggleShowExtensionInstallDialog)
            .style(theme::checkbox_style(p)),
        text("When a website block is active and a browser does not have the Bastion extension, show a browser-specific dialog with install steps and a countdown. The warning banner and timer stay active when the dialog is hidden.")
            .size(12)
            .color(p.text_muted),
    ]
    .spacing(4);

    let group = container(enabled_row).width(Length::Fill).padding([16, 18]).style(theme::list_container_style(p));

    column![section_head, group].spacing(10).width(Length::Fill).into()
}

fn view_transfer_section(app: &BastionApp, p: Palette) -> Element<'_, Message> {
    let section_head = row![
        text("BLOCK BACKUP & TRANSFER").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted),
        space::horizontal(),
        text("Versioned JSON · strips secrets and boot IDs").size(12).color(p.text_muted),
    ]
    .align_y(Alignment::Center);

    let t = &app.transfer;
    let export_row = row![
        text_input("bastion-blocks.json", &t.export_path)
            .on_input(Message::TransferExportPathChanged)
            .padding([7, 10])
            .style(theme::input_style(p))
            .width(Length::Fill),
        button(text(if t.busy { "Working..." } else { "Export JSON" }).size(12).font(theme::FONT_MEDIUM))
            .padding([7, 13])
            .style(theme::secondary_button_style(p))
            .on_press_maybe((!t.busy).then_some(Message::TransferExportPressed)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let import_row = row![
        text_input("Path to bastion-blocks.json", &t.import_path)
            .on_input(Message::TransferImportPathChanged)
            .padding([7, 10])
            .style(theme::input_style(p))
            .width(Length::Fill),
        button(text("Preview import").size(12).font(theme::FONT_MEDIUM))
            .padding([7, 13])
            .style(theme::secondary_button_style(p))
            .on_press_maybe((!t.busy).then_some(Message::TransferPreviewPressed)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let mode_toggle = container(
        row![
            button(text("Merge").size(12).font(theme::FONT_MEDIUM))
                .padding([5, 10])
                .style(theme::segmented_button_style(p, t.import_mode == ImportMode::Merge))
                .on_press_maybe((!t.busy).then_some(Message::TransferImportModeSelected(ImportMode::Merge))),
            button(text("Replace").size(12).font(theme::FONT_MEDIUM))
                .padding([5, 10])
                .style(theme::segmented_button_style(p, t.import_mode == ImportMode::Replace))
                .on_press_maybe((!t.busy).then_some(Message::TransferImportModeSelected(ImportMode::Replace))),
        ]
        .spacing(2),
    )
    .padding(3)
    .style(theme::card_style(p));

    let dup_toggle = container(
        row![
            button(text("Skip").size(12).font(theme::FONT_MEDIUM))
                .padding([5, 10])
                .style(theme::segmented_button_style(p, t.duplicate_strategy == DuplicateStrategy::Skip))
                .on_press_maybe((!t.busy).then_some(Message::TransferDuplicateSelected(DuplicateStrategy::Skip))),
            button(text("Update").size(12).font(theme::FONT_MEDIUM))
                .padding([5, 10])
                .style(theme::segmented_button_style(p, t.duplicate_strategy == DuplicateStrategy::Update))
                .on_press_maybe((!t.busy).then_some(Message::TransferDuplicateSelected(DuplicateStrategy::Update))),
            button(text("Keep both").size(12).font(theme::FONT_MEDIUM))
                .padding([5, 10])
                .style(theme::segmented_button_style(p, t.duplicate_strategy == DuplicateStrategy::Rename))
                .on_press_maybe((!t.busy).then_some(Message::TransferDuplicateSelected(DuplicateStrategy::Rename))),
        ]
        .spacing(2),
    )
    .padding(3)
    .style(theme::card_style(p));

    let options_row = row![
        text("Mode").size(12).font(theme::FONT_MEDIUM).color(p.text_secondary),
        mode_toggle,
        space::horizontal(),
        text("Duplicates").size(12).font(theme::FONT_MEDIUM).color(p.text_secondary),
        dup_toggle,
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let mut body = column![
        column![text("Export").size(13).font(theme::FONT_MEDIUM).color(p.text_primary), export_row,].spacing(6),
        rule::horizontal(1).style(theme::rule_style(p)),
        column![text("Import").size(13).font(theme::FONT_MEDIUM).color(p.text_primary), import_row, options_row,]
            .spacing(8),
    ]
    .spacing(14);

    if let Some(status) = &t.status_message {
        body = body.push(text(status).size(12).color(p.ok));
    }
    if let Some(err) = &t.error {
        body = body.push(text(err).size(12).color(p.danger));
    }

    if let Some(preview) = &t.preview {
        body = body.push(rule::horizontal(1).style(theme::rule_style(p)));
        body = body.push(view_transfer_preview(p, preview, t.busy));
    }

    let group = container(body).width(Length::Fill).padding([16, 18]).style(theme::list_container_style(p));
    column![section_head, group].spacing(10).width(Length::Fill).into()
}

fn format_transfer_counts(preview: &bastion_core::ImportPreview) -> String {
    let mut parts = Vec::new();
    if preview.create_count > 0 {
        parts.push(format!("{} create", preview.create_count));
    }
    if preview.update_count > 0 {
        parts.push(format!("{} update", preview.update_count));
    }
    if preview.rename_count > 0 {
        parts.push(format!("{} keep both", preview.rename_count));
    }
    if preview.skip_count > 0 {
        parts.push(format!("{} skip", preview.skip_count));
    }
    if preview.delete_count > 0 {
        parts.push(format!("{} delete", preview.delete_count));
    }
    if preview.rejected_count > 0 {
        parts.push(format!("{} blocked", preview.rejected_count));
    }
    if parts.is_empty() { "No block changes".to_owned() } else { parts.join(" · ") }
}

fn view_transfer_preview(p: Palette, preview: &bastion_core::ImportPreview, busy: bool) -> Element<'_, Message> {
    let mut preview_col = column![
        text(format_transfer_counts(preview)).size(12).font(theme::FONT_SEMIBOLD).color(if preview.can_apply {
            p.text_primary
        } else {
            p.danger
        }),
    ]
    .spacing(6);

    for item in &preview.items {
        let (badge_label, badge_color) = match item.action {
            ImportActionKind::Create => ("Create", p.ok),
            ImportActionKind::Update => ("Update", p.accent),
            ImportActionKind::Rename => ("Keep both", p.accent),
            ImportActionKind::Skip => ("Skip", p.text_muted),
            ImportActionKind::Delete => ("Delete", p.warn),
            ImportActionKind::Reject => ("Blocked", p.danger),
        };
        let title = match &item.target_name {
            Some(target) if target != &item.name => format!("{} -> {target}", item.name),
            _ => item.name.clone(),
        };
        let mut item_col = column![
            row![
                pill_badge(badge_label, badge_color),
                text(title).size(12).font(theme::FONT_MEDIUM).color(p.text_primary),
                space::horizontal(),
                text(format!("{} web · {} app · {}", item.web_rule_count, item.app_rule_count, item.lock_label))
                    .size(11)
                    .color(p.text_muted),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(2);
        if let Some(reason) = &item.reason {
            let color = if item.action == ImportActionKind::Reject { p.danger } else { p.text_muted };
            item_col = item_col.push(text(reason).size(11).color(color));
        }
        if let Some(warning) = &item.warning {
            item_col = item_col.push(text(warning).size(11).color(p.warn));
        }
        preview_col = preview_col.push(item_col);
    }

    let actions = row![
        space::horizontal(),
        button(text("Cancel").size(12).font(theme::FONT_MEDIUM))
            .padding([6, 12])
            .style(theme::quiet_button_style(p))
            .on_press(Message::TransferCancelPreview),
        button(text("Apply import").size(12).font(theme::FONT_SEMIBOLD))
            .padding([6, 14])
            .style(theme::primary_button_style(p))
            .on_press_maybe((preview.can_apply && !busy).then_some(Message::TransferApplyPressed)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    preview_col.push(actions).into()
}

#[expect(clippy::too_many_lines, reason = "renders opt-in LAN sync toggle, config, pairing, and peer rows")]
fn view_lan_sync_section(app: &BastionApp, p: Palette) -> Element<'_, Message> {
    let section_head = row![
        text("ENCRYPTED LAN SYNC").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted),
        space::horizontal(),
        text("Opt-in · direct local network · no cloud relay").size(12).color(p.text_muted),
    ]
    .align_y(Alignment::Center);

    let s = &app.sync_ui;
    let enabled = s.status.as_ref().is_some_and(|st| st.enabled);
    let state_label = match &s.status {
        Some(st) if st.enabled && st.listening => {
            format!("Listening on {} · rev {}", st.listen_addr, st.local_revision)
        }
        Some(st) if st.enabled => format!("Enabled (not listening) · rev {}", st.local_revision),
        Some(st) => format!("Off · rev {}", st.local_revision),
        None => "Status not loaded".to_owned(),
    };

    let toggle_row = row![
        column![
            checkbox(enabled)
                .label("Enable encrypted LAN sync")
                .on_toggle(Message::SyncEnabledToggled)
                .style(theme::checkbox_style(p)),
            text(state_label).size(12).color(p.text_muted),
        ]
        .spacing(4)
        .width(Length::Fill),
        button(text(if s.busy { "Working..." } else { "Refresh" }).size(12).font(theme::FONT_MEDIUM))
            .padding([6, 12])
            .style(theme::secondary_button_style(p))
            .on_press_maybe((!s.busy).then_some(Message::SyncRefreshRequested)),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let config_row = row![
        text_input("Device name", &s.device_name_input)
            .on_input(Message::SyncDeviceNameChanged)
            .padding([7, 10])
            .style(theme::input_style(p))
            .width(Length::Fill),
        text_input("127.0.0.1:45821", &s.listen_addr_input)
            .on_input(Message::SyncListenAddrChanged)
            .padding([7, 10])
            .style(theme::input_style(p))
            .width(Length::Fill),
        button(text("Save").size(12).font(theme::FONT_MEDIUM))
            .padding([7, 13])
            .style(theme::secondary_button_style(p))
            .on_press_maybe((!s.busy).then_some(Message::SyncSaveConfigPressed)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let mut body = column![
        toggle_row,
        config_row,
        rule::horizontal(1).style(theme::rule_style(p)),
        row![
            text("Pair another device").size(13).font(theme::FONT_MEDIUM).color(p.text_primary),
            space::horizontal(),
            button(text("Create pairing code").size(12).font(theme::FONT_MEDIUM))
                .padding([6, 12])
                .style(theme::secondary_button_style(p))
                .on_press_maybe((!s.busy).then_some(Message::SyncCreatePairingPressed)),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(12);

    if let Some(uri) = &s.active_pairing_uri {
        body = body.push(
            column![
                text("Share this one-time pairing URI with Bastion Android (expires automatically):")
                    .size(12)
                    .color(p.text_secondary),
                text(uri).size(11).font(theme::FONT_MONO).color(p.accent),
            ]
            .spacing(4),
        );
    }

    let pair_inputs = row![
        text_input("Paste pairing URI (bastion-sync://v1?...)", &s.pairing_uri_input)
            .on_input(Message::SyncPairingUriChanged)
            .padding([7, 10])
            .style(theme::input_style(p))
            .width(Length::Fill),
        text_input("Manual host:port (optional)", &s.endpoint_override_input)
            .on_input(Message::SyncEndpointOverrideChanged)
            .padding([7, 10])
            .style(theme::input_style(p))
            .width(Length::Fixed(210.0)),
        button(text("Pair and sync").size(12).font(theme::FONT_SEMIBOLD))
            .padding([7, 13])
            .style(theme::primary_button_style(p))
            .on_press_maybe((!s.busy).then_some(Message::SyncPairPeerPressed)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);
    body = body.push(pair_inputs);

    if let Some(msg) = &s.status_message {
        body = body.push(text(msg).size(12).color(p.ok));
    }
    if let Some(err) = &s.error {
        body = body.push(text(err).size(12).color(p.danger));
    }

    if let Some(status) = &s.status
        && !status.peers.is_empty()
    {
        body = body.push(rule::horizontal(1).style(theme::rule_style(p)));
        body = body.push(text("Paired devices").size(13).font(theme::FONT_MEDIUM).color(p.text_primary));
        for peer in &status.peers {
            let sas = if peer.last_sas.is_empty() { "not verified yet" } else { &peer.last_sas };
            let peer_row = row![
                column![
                    text(&peer.peer_name).size(13).font(theme::FONT_MEDIUM).color(p.text_primary),
                    text(format!("{} · code {sas} · remote rev {}", peer.endpoint, peer.last_known_remote_revision))
                        .size(11)
                        .color(p.text_muted),
                ]
                .spacing(2)
                .width(Length::Fill),
                button(text("Sync now").size(12).font(theme::FONT_MEDIUM))
                    .padding([6, 11])
                    .style(theme::secondary_button_style(p))
                    .on_press_maybe((!s.busy).then_some(Message::SyncRunPeerPressed(peer.peer_id))),
                button(text("Remove").size(12).font(theme::FONT_MEDIUM))
                    .padding([6, 11])
                    .style(theme::quiet_button_style(p))
                    .on_press_maybe((!s.busy).then_some(Message::SyncRemovePeerPressed(peer.peer_id))),
            ]
            .spacing(8)
            .align_y(Alignment::Center);
            body = body.push(peer_row);
        }
    }

    let group = container(body).width(Length::Fill).padding([16, 18]).style(theme::list_container_style(p));
    column![section_head, group].spacing(10).width(Length::Fill).into()
}

fn view_daemon_section(app: &BastionApp, p: Palette) -> Element<'_, Message> {
    let section_head = text("DAEMON CONNECTION").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted);

    let socket_row = row![
        column![
            text("Socket path").size(13).font(theme::FONT_MEDIUM).color(p.text_primary),
            text(app.socket_path.display().to_string()).size(12).font(theme::FONT_MONO).color(p.text_muted),
        ]
        .spacing(3)
        .width(Length::Fill),
    ]
    .align_y(Alignment::Center);

    let version_text = app.snapshot.as_ref().map_or_else(
        || "Disconnected".to_owned(),
        |s| format!("bastiond v{} · protocol v{}", s.status.daemon_version, s.status.protocol_version),
    );
    let refresh_label = if app.refreshing { "Refreshing..." } else { "Refresh" };

    let version_row = row![
        column![
            text("Daemon version").size(13).font(theme::FONT_MEDIUM).color(p.text_primary),
            text(version_text).size(12).font(theme::FONT_MONO).color(p.text_muted),
        ]
        .spacing(3)
        .width(Length::Fill),
        button(text(refresh_label).size(12).font(theme::FONT_MEDIUM))
            .padding([6, 12])
            .style(theme::secondary_button_style(p))
            .on_press_maybe((!app.refreshing).then_some(Message::RefreshRequested)),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let group =
        container(column![socket_row, rule::horizontal(1).style(theme::rule_style(p)), version_row].spacing(14))
            .width(Length::Fill)
            .padding([16, 18])
            .style(theme::list_container_style(p));

    column![section_head, group].spacing(10).width(Length::Fill).into()
}
