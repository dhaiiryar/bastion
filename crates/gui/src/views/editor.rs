//! Create and edit block form view with interactive 7x24 schedule grid.

use bastion_core::Mode;
use bastion_core::schedule::Weekday;
use iced::widget::{button, checkbox, column, container, radio, row, rule, scrollable, space, text, text_input};
use iced::{Alignment, Element, Font, Length};

use super::{page_header, pill_badge};
use crate::app::{BastionApp, EditorState, Message};
use crate::schedule_grid::SchedulePreset;
use crate::theme;

/// Renders the Block Editor page.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let editor = &app.editor;
    let is_edit = editor.editing_id.is_some();
    let title = if is_edit { "Edit Block" } else { "New Block" };
    let subtitle = editor.editing_id.map(|id| format!("Editing block {id}"));

    let header = row![
        page_header(title, subtitle),
        space::horizontal(),
        button(text("Cancel").size(13))
            .padding([8, 14])
            .style(theme::secondary_button_style)
            .on_press(Message::EditorCancelPressed),
    ]
    .align_y(Alignment::Center);

    let mut content = column![header].spacing(16).width(Length::Fill);

    if editor.was_locked {
        content = content.push(
            container(
                row![
                    pill_badge("Locked", theme::RED_LOCKED),
                    text("This block is currently locked. Weakening changes will prompt for unlock proof.")
                        .size(13)
                        .color(theme::TEXT_PRIMARY),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding(14)
            .style(theme::elevated_card_style),
        );
    }

    if let Some(err) = &editor.validation_error {
        content = content.push(
            container(text(err).size(13).color(theme::RED_LOCKED))
                .width(Length::Fill)
                .padding(12)
                .style(theme::elevated_card_style),
        );
    }

    content = content
        .push(view_general_section(editor))
        .push(view_web_rules_section(editor))
        .push(view_app_rules_section(editor))
        .push(view_schedule_section(editor))
        .push(view_allowance_and_breaks_section(editor))
        .push(view_action_bar(editor));

    content.into()
}

fn view_general_section(editor: &EditorState) -> Element<'_, Message> {
    let name_input = text_input("e.g. Focus Workday", &editor.name)
        .on_input(Message::EditorNameChanged)
        .padding(10)
        .style(theme::input_style);

    let mode_row = row![
        radio("Blocklist (block listed sites)", Mode::Blocklist, Some(editor.mode), Message::EditorModeChanged),
        radio("Allowlist (allow only listed sites)", Mode::Allowlist, Some(editor.mode), Message::EditorModeChanged),
    ]
    .spacing(20)
    .wrap()
    .vertical_spacing(8);

    let enabled_cb = checkbox(editor.enabled).label("Enabled").on_toggle(Message::EditorEnabledToggled);
    let sched_lock_cb = checkbox(editor.schedule_lock)
        .label("Schedule Lock (prevent weakening edits while weekly schedule is active)")
        .on_toggle(Message::EditorScheduleLockToggled);

    container(
        column![
            text("General").size(16).color(theme::TEXT_PRIMARY),
            column![text("Block Name").size(13).color(theme::TEXT_MUTED), name_input].spacing(6),
            column![text("Website Mode").size(13).color(theme::TEXT_MUTED), mode_row].spacing(6),
            row![enabled_cb, sched_lock_cb].spacing(24).wrap().vertical_spacing(8),
        ]
        .spacing(12),
    )
    .width(Length::Fill)
    .padding(18)
    .style(theme::card_style)
    .into()
}

fn view_web_rules_section(editor: &EditorState) -> Element<'_, Message> {
    let input_row = row![
        text_input("reddit.com, *.x.com, youtube.com/shorts, keyword:casino", &editor.web_rule_input)
            .on_input(Message::EditorWebRuleInputChanged)
            .on_submit(Message::EditorAddWebRule)
            .padding(9)
            .style(theme::input_style)
            .width(Length::Fill),
        button(text("Add").size(13))
            .padding([9, 16])
            .style(theme::primary_button_style)
            .on_press(Message::EditorAddWebRule),
    ]
    .spacing(10);

    let mut col = column![
        row![
            text("Website Rules").size(16).color(theme::TEXT_PRIMARY),
            space::horizontal(),
            text(format!("{} rule(s)", editor.web_rules.len())).size(12).color(theme::TEXT_MUTED),
        ]
        .align_y(Alignment::Center),
        text("Formats: domain (`reddit.com`), wildcard (`*.x.com`), URL path (`youtube.com/shorts`), or `keyword:casino`.")
            .size(12)
            .color(theme::TEXT_MUTED),
        input_row,
    ]
    .spacing(10);

    if let Some(err) = &editor.web_rule_error {
        col = col.push(text(err).size(12).color(theme::RED_LOCKED));
    }

    if editor.web_rules.is_empty() {
        col = col.push(text("No website rules added yet.").size(13).color(theme::TEXT_MUTED));
    } else {
        let mut list = column![].spacing(6);
        for (idx, rule_item) in editor.web_rules.iter().enumerate() {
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
                            .on_press(Message::EditorRemoveWebRule(idx)),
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

    container(col).width(Length::Fill).padding(18).style(theme::card_style).into()
}

fn view_app_rules_section(editor: &EditorState) -> Element<'_, Message> {
    let input_row = row![
        text_input(
            "steam, /usr/bin/steam, flatpak:..., snap:..., appimage:..., desktop:..., sha256:...",
            &editor.app_rule_input
        )
        .on_input(Message::EditorAppRuleInputChanged)
        .on_submit(Message::EditorAddAppRule)
        .padding(9)
        .style(theme::input_style)
        .width(Length::Fill),
        button(text("Add").size(13))
            .padding([9, 16])
            .style(theme::primary_button_style)
            .on_press(Message::EditorAddAppRule),
    ]
    .spacing(10);

    let mut col = column![
        row![
            text("Application Rules").size(16).color(theme::TEXT_PRIMARY),
            space::horizontal(),
            text(format!("{} rule(s)", editor.app_rules.len())).size(12).color(theme::TEXT_MUTED),
        ]
        .align_y(Alignment::Center),
        text("Formats: `steam`, `/usr/bin/steam`, `sha256:...`, `flatpak:...`, `snap:...`, `appimage:...`, `desktop:...`.")
            .size(12)
            .color(theme::TEXT_MUTED),
        input_row,
    ]
    .spacing(10);

    if let Some(err) = &editor.app_rule_error {
        col = col.push(text(err).size(12).color(theme::RED_LOCKED));
    }

    if editor.app_rules.is_empty() {
        col = col.push(text("No application rules added yet.").size(13).color(theme::TEXT_MUTED));
    } else {
        let mut list = column![].spacing(6);
        for (idx, rule_item) in editor.app_rules.iter().enumerate() {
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
                            .on_press(Message::EditorRemoveAppRule(idx)),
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

    container(col).width(Length::Fill).padding(18).style(theme::card_style).into()
}

fn view_schedule_section(editor: &EditorState) -> Element<'_, Message> {
    let kind_row = row![
        radio(
            "Always (active whenever enabled)",
            true,
            Some(editor.schedule_is_always),
            Message::EditorScheduleKindChanged
        ),
        radio(
            "Weekly (active during selected hours)",
            false,
            Some(editor.schedule_is_always),
            Message::EditorScheduleKindChanged
        ),
    ]
    .spacing(20)
    .wrap()
    .vertical_spacing(8);

    let mut col = column![text("Schedule").size(16).color(theme::TEXT_PRIMARY), kind_row].spacing(12);

    if !editor.schedule_is_always {
        col = col.push(view_weekly_schedule(editor));
    }

    container(col).width(Length::Fill).padding(18).style(theme::card_style).into()
}

fn view_weekly_schedule(editor: &EditorState) -> Element<'_, Message> {
    let presets = row![
        preset_button("Workdays 09-17", SchedulePreset::Workdays),
        preset_button("Evenings 18-23", SchedulePreset::Evenings),
        preset_button("Weekends", SchedulePreset::Weekends),
        preset_button("All", SchedulePreset::AllDay),
        preset_button("Clear", SchedulePreset::Clear),
    ]
    .spacing(8)
    .wrap()
    .vertical_spacing(6);

    let custom_slot_row = row![
        text_input("mon-fri 09:30-17:15", &editor.custom_slot_input)
            .on_input(Message::EditorCustomSlotInputChanged)
            .on_submit(Message::EditorAddCustomSlot)
            .padding(8)
            .style(theme::input_style)
            .width(Length::Fill),
        button(text("Add Slot").size(13))
            .padding([8, 14])
            .style(theme::secondary_button_style)
            .on_press(Message::EditorAddCustomSlot),
    ]
    .spacing(10);

    let grid_scroll = view_schedule_grid(editor);

    let mut col = column![
        presets,
        grid_scroll,
        rule::horizontal(1),
        text("Custom or sub-hour slot (e.g. `mon-fri 09:30-17:15`):").size(12).color(theme::TEXT_MUTED),
        custom_slot_row,
    ]
    .spacing(10);

    if let Some(err) = &editor.custom_slot_error {
        col = col.push(text(err).size(12).color(theme::RED_LOCKED));
    }

    if !editor.schedule_grid.extra_slots.is_empty() {
        let mut extras = column![text("Sub-hour Slots").size(12).color(theme::TEXT_MUTED)].spacing(4);
        for (idx, slot) in editor.schedule_grid.extra_slots.iter().enumerate() {
            extras = extras.push(
                row![
                    text(slot.to_string())
                        .size(12)
                        .font(Font::MONOSPACE)
                        .color(theme::TEXT_PRIMARY)
                        .width(Length::Fill),
                    button(text("Remove").size(11))
                        .padding([3, 8])
                        .style(theme::danger_button_style)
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
                text("Schedule Preview").size(12).color(theme::TEXT_MUTED),
                text(preview_display).size(12).font(Font::MONOSPACE).color(theme::TEXT_PRIMARY),
            ]
            .spacing(4),
        )
        .width(Length::Fill)
        .padding(10)
        .style(theme::elevated_card_style),
    );

    col.into()
}

fn view_schedule_grid(editor: &EditorState) -> Element<'_, Message> {
    let mut hour_header = row![space::horizontal().width(48)].spacing(2);
    for hour in 0..24 {
        hour_header = hour_header.push(
            container(text(format!("{hour:02}")).size(10).color(theme::TEXT_MUTED))
                .width(Length::Fill)
                .center_x(Length::Fill),
        );
    }

    let mut grid_rows = column![hour_header].spacing(3);
    for (day_idx, day) in Weekday::ALL.iter().enumerate() {
        let day_full = editor.schedule_grid.is_day_full(day_idx);
        let day_btn = button(text(day.to_string().to_uppercase()).size(11))
            .width(48)
            .padding([4, 6])
            .style(theme::nav_button_style(day_full))
            .on_press(Message::EditorToggleScheduleDay(day_idx));

        let mut cells = row![day_btn].spacing(2).align_y(Alignment::Center);
        for hour in 0..24 {
            let active = editor.schedule_grid.cells[day_idx][hour];
            cells = cells.push(
                button(text(""))
                    .width(Length::Fill)
                    .height(22)
                    .style(theme::grid_cell_style(active))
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

fn preset_button(label: &str, preset: SchedulePreset) -> Element<'_, Message> {
    button(text(label).size(12))
        .padding([6, 10])
        .style(theme::secondary_button_style)
        .on_press(Message::EditorApplyPreset(preset))
        .into()
}

fn view_allowance_and_breaks_section(editor: &EditorState) -> Element<'_, Message> {
    let mut allowance_col = column![
        text("Optional Daily Allowance (minutes, or e.g. 30s)").size(14).color(theme::TEXT_PRIMARY),
        text(
            "Permit up to N minutes per day (1..=1440, or s/m/h like 30s) before this block starts enforcing. Leave empty for no allowance.",
        )
        .size(12)
        .color(theme::TEXT_MUTED),
        text_input("e.g. 30 (mins, or 30s)", &editor.allowance_mins)
            .on_input(Message::EditorAllowanceMinsChanged)
            .padding(9)
            .style(theme::input_style)
            .width(240),
    ]
    .spacing(8);

    if editor.mode == Mode::Allowlist && !editor.allowance_mins.trim().is_empty() {
        allowance_col = allowance_col
            .push(text("Daily allowance is only valid in Blocklist mode.").size(12).color(theme::AMBER_SCHEDULED));
    }

    let breaks_col = column![
        text("Optional Pomodoro Break Cycle (minutes, or s/m/h)").size(14).color(theme::TEXT_PRIMARY),
        text("Alternate between enforcement (work) and brief rest windows (break). Leave both empty to disable.")
            .size(12)
            .color(theme::TEXT_MUTED),
        row![
            column![
                text("Work").size(12).color(theme::TEXT_MUTED),
                text_input("e.g. 25 (mins, or 90s)", &editor.break_work_mins)
                    .on_input(Message::EditorBreakWorkMinsChanged)
                    .padding(9)
                    .style(theme::input_style),
            ]
            .spacing(4)
            .width(180),
            column![
                text("Break").size(12).color(theme::TEXT_MUTED),
                text_input("e.g. 5 (mins, or 30s)", &editor.break_break_mins)
                    .on_input(Message::EditorBreakBreakMinsChanged)
                    .padding(9)
                    .style(theme::input_style),
            ]
            .spacing(4)
            .width(180),
        ]
        .spacing(14)
        .wrap()
        .vertical_spacing(8),
    ]
    .spacing(8);

    container(
        column![
            text("Allowances & Pomodoro Breaks").size(16).color(theme::TEXT_PRIMARY),
            allowance_col,
            rule::horizontal(1),
            breaks_col,
        ]
        .spacing(12),
    )
    .width(Length::Fill)
    .padding(18)
    .style(theme::card_style)
    .into()
}

fn view_action_bar(editor: &EditorState) -> Element<'_, Message> {
    let save_label = if editor.saving {
        "Saving..."
    } else if editor.editing_id.is_some() {
        "Save Changes"
    } else {
        "Create Block"
    };

    row![
        space::horizontal(),
        button(text("Cancel").size(14))
            .padding([10, 18])
            .style(theme::secondary_button_style)
            .on_press_maybe((!editor.saving).then_some(Message::EditorCancelPressed)),
        button(text(save_label).size(14))
            .padding([10, 20])
            .style(theme::primary_button_style)
            .on_press_maybe((!editor.saving).then_some(Message::EditorSavePressed)),
    ]
    .spacing(12)
    .into()
}
