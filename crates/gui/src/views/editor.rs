//! Create and edit block form view with interactive 7x24 schedule grid.

use bastion_core::Mode;
use bastion_core::schedule::Weekday;
use iced::widget::{button, checkbox, column, container, radio, row, rule, scrollable, space, text, text_input};
use iced::{Alignment, Element, Length};

use super::{page_header, pill_badge};
use crate::app::{AllowancePeriodChoice, BastionApp, EditorState, Message};
use crate::schedule_grid::SchedulePreset;
use crate::theme::{self, Palette};

/// Renders the Block Editor page.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let p = app.palette();
    let editor = &app.editor;
    let is_edit = editor.editing_id.is_some();
    let title = if is_edit { "Edit Block" } else { "New Block" };
    let subtitle = editor.editing_id.map(|id| format!("Editing block {id}"));

    let header = row![
        page_header(p, title, subtitle),
        space::horizontal(),
        button(text("Cancel").size(12).font(theme::FONT_MEDIUM))
            .padding([7, 13])
            .style(theme::quiet_button_style(p))
            .on_press(Message::EditorCancelPressed),
    ]
    .align_y(Alignment::Center);

    let mut content = column![header].spacing(18).width(Length::Fill);

    if editor.was_locked {
        content = content.push(
            container(
                row![
                    pill_badge("Locked", p.danger),
                    text("This block is currently locked. Weakening changes will prompt for unlock proof.")
                        .size(13)
                        .color(p.text_primary),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding(14)
            .style(theme::elevated_card_style(p)),
        );
    }

    if let Some(err) = &editor.validation_error {
        content = content.push(
            container(text(err).size(13).color(p.danger))
                .width(Length::Fill)
                .padding(12)
                .style(theme::elevated_card_style(p)),
        );
    }

    content = content
        .push(view_general_section(p, editor))
        .push(view_web_rules_section(p, editor))
        .push(view_app_rules_section(p, editor))
        .push(view_schedule_section(p, editor))
        .push(view_allowance_and_breaks_section(p, editor))
        .push(view_action_bar(p, editor));

    content.into()
}

fn view_general_section(p: Palette, editor: &EditorState) -> Element<'_, Message> {
    let name_input = text_input("e.g. Focus Workday", &editor.name)
        .on_input(Message::EditorNameChanged)
        .padding(10)
        .style(theme::input_style(p));

    let mode_row = row![
        radio("Blocklist (block listed sites)", Mode::Blocklist, Some(editor.mode), Message::EditorModeChanged)
            .style(theme::radio_style(p)),
        radio("Allowlist (allow only listed sites)", Mode::Allowlist, Some(editor.mode), Message::EditorModeChanged)
            .style(theme::radio_style(p)),
    ]
    .spacing(20)
    .wrap()
    .vertical_spacing(8);

    let enabled_cb = checkbox(editor.enabled)
        .label("Enabled")
        .on_toggle(Message::EditorEnabledToggled)
        .style(theme::checkbox_style(p));
    let sched_lock_cb = checkbox(editor.schedule_lock)
        .label("Schedule Lock (prevent weakening edits while weekly schedule is active)")
        .on_toggle(Message::EditorScheduleLockToggled)
        .style(theme::checkbox_style(p));

    container(
        column![
            text("GENERAL").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted),
            column![text("Block Name").size(13).font(theme::FONT_MEDIUM).color(p.text_secondary), name_input]
                .spacing(6),
            column![text("Website Mode").size(13).font(theme::FONT_MEDIUM).color(p.text_secondary), mode_row]
                .spacing(6),
            row![enabled_cb, sched_lock_cb].spacing(24).wrap().vertical_spacing(8),
        ]
        .spacing(12),
    )
    .width(Length::Fill)
    .padding(18)
    .style(theme::card_style(p))
    .into()
}

fn view_web_rules_section(p: Palette, editor: &EditorState) -> Element<'_, Message> {
    let input_row = row![
        text_input("reddit.com, *.x.com, youtube.com/shorts, keyword:casino", &editor.web_rule_input)
            .on_input(Message::EditorWebRuleInputChanged)
            .on_submit(Message::EditorAddWebRule)
            .padding(9)
            .style(theme::input_style(p))
            .width(Length::Fill),
        button(text("Add").size(13).font(theme::FONT_SEMIBOLD))
            .padding([9, 16])
            .style(theme::primary_button_style(p))
            .on_press(Message::EditorAddWebRule),
    ]
    .spacing(10);

    let mut col = column![
        row![
            text("WEBSITE RULES").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted),
            space::horizontal(),
            text(format!("{} rule(s)", editor.web_rules.len())).size(12).color(p.text_muted),
        ]
        .align_y(Alignment::Center),
        text("Formats: domain (`reddit.com`), wildcard (`*.x.com`), URL path (`youtube.com/shorts`), or `keyword:casino`.")
            .size(12)
            .color(p.text_muted),
        input_row,
    ]
    .spacing(10);

    if let Some(err) = &editor.web_rule_error {
        col = col.push(text(err).size(12).color(p.danger));
    }

    if editor.web_rules.is_empty() {
        col = col.push(text("No website rules added yet.").size(13).color(p.text_muted));
    } else {
        let mut list = column![].spacing(6);
        for (idx, rule_item) in editor.web_rules.iter().enumerate() {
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
                            .on_press(Message::EditorRemoveWebRule(idx)),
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

    container(col).width(Length::Fill).padding(18).style(theme::card_style(p)).into()
}

fn view_app_rules_section(p: Palette, editor: &EditorState) -> Element<'_, Message> {
    let input_row = row![
        text_input(
            "steam, /usr/bin/steam, flatpak:..., snap:..., appimage:..., desktop:..., sha256:...",
            &editor.app_rule_input
        )
        .on_input(Message::EditorAppRuleInputChanged)
        .on_submit(Message::EditorAddAppRule)
        .padding(9)
        .style(theme::input_style(p))
        .width(Length::Fill),
        button(text("Add").size(13).font(theme::FONT_SEMIBOLD))
            .padding([9, 16])
            .style(theme::primary_button_style(p))
            .on_press(Message::EditorAddAppRule),
    ]
    .spacing(10);

    let mut col = column![
        row![
            text("APPLICATION RULES").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted),
            space::horizontal(),
            text(format!("{} rule(s)", editor.app_rules.len())).size(12).color(p.text_muted),
        ]
        .align_y(Alignment::Center),
        text("Formats: `steam`, `/usr/bin/steam`, `sha256:...`, `flatpak:...`, `snap:...`, `appimage:...`, `desktop:...`.")
            .size(12)
            .color(p.text_muted),
        input_row,
    ]
    .spacing(10);

    if let Some(err) = &editor.app_rule_error {
        col = col.push(text(err).size(12).color(p.danger));
    }

    if editor.app_rules.is_empty() {
        col = col.push(text("No application rules added yet.").size(13).color(p.text_muted));
    } else {
        let mut list = column![].spacing(6);
        for (idx, rule_item) in editor.app_rules.iter().enumerate() {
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
                            .on_press(Message::EditorRemoveAppRule(idx)),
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

    container(col).width(Length::Fill).padding(18).style(theme::card_style(p)).into()
}

fn view_schedule_section(p: Palette, editor: &EditorState) -> Element<'_, Message> {
    let kind_row = row![
        radio(
            "Always (active whenever enabled)",
            true,
            Some(editor.schedule_is_always),
            Message::EditorScheduleKindChanged
        )
        .style(theme::radio_style(p)),
        radio(
            "Weekly (active during selected hours)",
            false,
            Some(editor.schedule_is_always),
            Message::EditorScheduleKindChanged
        )
        .style(theme::radio_style(p)),
    ]
    .spacing(20)
    .wrap()
    .vertical_spacing(8);

    let mut col =
        column![text("SCHEDULE").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted), kind_row].spacing(12);

    if !editor.schedule_is_always {
        col = col.push(view_weekly_schedule(p, editor));
    }

    container(col).width(Length::Fill).padding(18).style(theme::card_style(p)).into()
}

fn view_weekly_schedule(p: Palette, editor: &EditorState) -> Element<'_, Message> {
    let presets = row![
        preset_button(p, "Workdays 09-17", SchedulePreset::Workdays),
        preset_button(p, "Evenings 18-23", SchedulePreset::Evenings),
        preset_button(p, "Weekends", SchedulePreset::Weekends),
        preset_button(p, "All", SchedulePreset::AllDay),
        preset_button(p, "Clear", SchedulePreset::Clear),
    ]
    .spacing(8)
    .wrap()
    .vertical_spacing(6);

    let custom_slot_row = row![
        text_input("mon-fri 09:30-17:15", &editor.custom_slot_input)
            .on_input(Message::EditorCustomSlotInputChanged)
            .on_submit(Message::EditorAddCustomSlot)
            .padding(8)
            .style(theme::input_style(p))
            .width(Length::Fill),
        button(text("Add Slot").size(12).font(theme::FONT_MEDIUM))
            .padding([8, 14])
            .style(theme::secondary_button_style(p))
            .on_press(Message::EditorAddCustomSlot),
    ]
    .spacing(10);

    let grid_scroll = view_schedule_grid(p, editor);

    let mut col = column![
        presets,
        grid_scroll,
        rule::horizontal(1).style(theme::rule_style(p)),
        text("Custom or sub-hour slot (e.g. `mon-fri 09:30-17:15`):").size(12).color(p.text_muted),
        custom_slot_row,
    ]
    .spacing(10);

    if let Some(err) = &editor.custom_slot_error {
        col = col.push(text(err).size(12).color(p.danger));
    }

    if !editor.schedule_grid.extra_slots.is_empty() {
        let mut extras = column![text("Sub-hour Slots").size(12).color(p.text_muted)].spacing(4);
        for (idx, slot) in editor.schedule_grid.extra_slots.iter().enumerate() {
            extras = extras.push(
                row![
                    text(slot.to_string()).size(12).font(theme::FONT_MONO).color(p.text_primary).width(Length::Fill),
                    button(text("Remove").size(11).font(theme::FONT_MEDIUM))
                        .padding([3, 8])
                        .style(theme::quiet_button_style(p))
                        .on_press(Message::EditorRemoveExtraSlot(idx)),
                ]
                .align_y(Alignment::Center),
            );
        }
        col = col.push(extras);
    }

    let preview_str = editor.schedule_grid.to_schedule().to_string();
    let preview_display = if preview_str.is_empty() {
        "No slots selected — choose at least one hour or add a custom slot.".to_owned()
    } else {
        preview_str
    };
    col = col.push(
        container(
            column![
                text("Schedule Preview").size(12).color(p.text_muted),
                text(preview_display).size(12).font(theme::FONT_MONO).color(p.text_primary),
            ]
            .spacing(4),
        )
        .width(Length::Fill)
        .padding(10)
        .style(theme::elevated_card_style(p)),
    );

    col.into()
}

fn view_schedule_grid(p: Palette, editor: &EditorState) -> Element<'_, Message> {
    let mut hour_header = row![space::horizontal().width(48)].spacing(2);
    for hour in 0..24 {
        hour_header = hour_header.push(
            container(text(format!("{hour:02}")).size(10).color(p.text_muted))
                .width(Length::Fill)
                .center_x(Length::Fill),
        );
    }

    let mut grid_rows = column![hour_header].spacing(3);
    for (day_idx, day) in Weekday::ALL.iter().enumerate() {
        let day_full = editor.schedule_grid.is_day_full(day_idx);
        let day_btn = button(text(day.to_string().to_uppercase()).size(11).font(theme::FONT_MEDIUM))
            .width(48)
            .padding([4, 6])
            .style(theme::nav_button_style(p, day_full))
            .on_press(Message::EditorToggleScheduleDay(day_idx));

        let mut cells = row![day_btn].spacing(2).align_y(Alignment::Center);
        for hour in 0..24 {
            let active = editor.schedule_grid.cells[day_idx][hour];
            cells = cells.push(
                button(text(""))
                    .width(Length::Fill)
                    .height(22)
                    .style(theme::grid_cell_style(p, active))
                    .on_press(Message::EditorToggleScheduleCell(day_idx, hour)),
            );
        }
        grid_rows = grid_rows.push(cells);
    }

    scrollable(grid_rows.width(Length::Fixed(720.0)))
        .direction(scrollable::Direction::Horizontal(scrollable::Scrollbar::default()))
        .width(Length::Fill)
        .into()
}

fn preset_button(p: Palette, label: &str, preset: SchedulePreset) -> Element<'_, Message> {
    button(text(label).size(12).font(theme::FONT_MEDIUM))
        .padding([6, 10])
        .style(theme::preset_button_style(p, false))
        .on_press(Message::EditorApplyPreset(preset))
        .into()
}

fn view_allowance_and_breaks_section(p: Palette, editor: &EditorState) -> Element<'_, Message> {
    let allowance_col = view_allowance_section(p, editor);
    let breaks_col = view_breaks_section(p, editor);

    container(
        column![
            text("ALLOWANCES & POMODORO BREAKS").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted),
            allowance_col,
            rule::horizontal(1).style(theme::rule_style(p)),
            breaks_col,
        ]
        .spacing(12),
    )
    .width(Length::Fill)
    .padding(18)
    .style(theme::card_style(p))
    .into()
}

fn view_allowance_section(p: Palette, editor: &EditorState) -> Element<'_, Message> {
    let has_allowance = !editor.allowance_mins.trim().is_empty();
    let period_row = row![
        radio(
            "Daily",
            AllowancePeriodChoice::Daily,
            Some(editor.allowance_period),
            Message::EditorAllowancePeriodChanged
        )
        .style(theme::radio_style(p)),
        radio(
            "Weekly",
            AllowancePeriodChoice::Weekly,
            Some(editor.allowance_period),
            Message::EditorAllowancePeriodChanged
        )
        .style(theme::radio_style(p)),
        radio(
            "Rolling Window",
            AllowancePeriodChoice::RollingWindow,
            Some(editor.allowance_period),
            Message::EditorAllowancePeriodChanged
        )
        .style(theme::radio_style(p)),
        radio(
            "Per-Session",
            AllowancePeriodChoice::PerBlockSession,
            Some(editor.allowance_period),
            Message::EditorAllowancePeriodChanged
        )
        .style(theme::radio_style(p)),
    ]
    .spacing(16)
    .wrap()
    .vertical_spacing(8);

    let mut allowance_col = column![
        text("Optional Time Allowance (minutes, or e.g. 30s / 2h / 2d)")
            .size(14)
            .font(theme::FONT_MEDIUM)
            .color(p.text_primary),
        text(
            "Permit up to the configured budget before this block starts enforcing. Choose how the allowance refills. Leave empty for no allowance.",
        )
        .size(12)
        .color(p.text_muted),
        text_input("e.g. 30 (mins, or 30s / 2h / 2d)", &editor.allowance_mins)
            .on_input(Message::EditorAllowanceMinsChanged)
            .padding(9)
            .style(theme::input_style(p))
            .width(240),
        column![
            text("Refill Period").size(12).font(theme::FONT_MEDIUM).color(p.text_secondary),
            period_row,
        ]
        .spacing(6),
    ]
    .spacing(8);

    if editor.allowance_period == AllowancePeriodChoice::RollingWindow {
        allowance_col = allowance_col.push(
            column![
                text("Rolling Window Duration (minutes, or s/m/h/d)").size(12).color(p.text_muted),
                text_input("e.g. 2h (or 120m)", &editor.allowance_window_mins)
                    .on_input(Message::EditorAllowanceWindowMinsChanged)
                    .padding(9)
                    .style(theme::input_style(p))
                    .width(240),
            ]
            .spacing(4),
        );
    }

    allowance_col = allowance_col
        .push(
            checkbox(editor.allowance_count_background && has_allowance)
                .label("Count background tabs and apps (stricter)")
                .on_toggle_maybe(has_allowance.then_some(Message::EditorAllowanceCountBackgroundToggled))
                .style(theme::checkbox_style(p)),
        )
        .push(
            text("Applies once an allowance is set. Counts unfocused/background tabs and apps toward this allowance. Cannot be disabled while the block is locked.")
                .size(12)
                .color(p.text_muted),
        );

    if editor.mode == Mode::Allowlist && has_allowance {
        allowance_col = allowance_col.push(text("Allowance is only valid in Blocklist mode.").size(12).color(p.warn));
    }

    allowance_col.into()
}

fn view_breaks_section(p: Palette, editor: &EditorState) -> Element<'_, Message> {
    column![
        text("Optional Pomodoro Break Cycle (minutes, or s/m/h)")
            .size(14)
            .font(theme::FONT_MEDIUM)
            .color(p.text_primary),
        text("Alternate between enforcement (work) and brief rest windows (break). Leave both empty to disable.")
            .size(12)
            .color(p.text_muted),
        row![
            column![
                text("Work").size(12).color(p.text_muted),
                text_input("e.g. 25 (mins, or 90s)", &editor.break_work_mins)
                    .on_input(Message::EditorBreakWorkMinsChanged)
                    .padding(9)
                    .style(theme::input_style(p)),
            ]
            .spacing(4)
            .width(180),
            column![
                text("Break").size(12).color(p.text_muted),
                text_input("e.g. 5 (mins, or 30s)", &editor.break_break_mins)
                    .on_input(Message::EditorBreakBreakMinsChanged)
                    .padding(9)
                    .style(theme::input_style(p)),
            ]
            .spacing(4)
            .width(180),
        ]
        .spacing(14)
        .wrap()
        .vertical_spacing(8),
    ]
    .spacing(8)
    .into()
}

fn view_action_bar(p: Palette, editor: &EditorState) -> Element<'_, Message> {
    let save_label = if editor.saving {
        "Saving..."
    } else if editor.editing_id.is_some() {
        "Save Changes"
    } else {
        "Create Block"
    };

    row![
        space::horizontal(),
        button(text("Cancel").size(13).font(theme::FONT_MEDIUM))
            .padding([9, 16])
            .style(theme::secondary_button_style(p))
            .on_press_maybe((!editor.saving).then_some(Message::EditorCancelPressed)),
        button(text(save_label).size(13).font(theme::FONT_SEMIBOLD))
            .padding([9, 20])
            .style(theme::primary_button_style(p))
            .on_press_maybe((!editor.saving).then_some(Message::EditorSavePressed)),
    ]
    .spacing(12)
    .into()
}
