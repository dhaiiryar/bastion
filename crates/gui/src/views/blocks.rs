//! Block list and detail inspection view (`bastionctl block list/show/enable/disable/rm` parity).

use bastion_core::{BlockId, BreakPhase, Mode};
use bastion_ipc::{BlockInfo, LockInfo};
use iced::widget::{button, column, container, progress_bar, row, rule, space, text};
use iced::{Alignment, Element, Font, Length};

use super::{
    block_state_badge, format_duration_hms, format_lock, kv_row, page_header, pill_badge, progress_ratio,
    view_disconnected_card,
};
use crate::app::{BastionApp, Message};
use crate::theme;

/// Renders the Blocks page.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let count_text = app.snapshot.as_ref().map(|s| format!("{} block(s) configured", s.blocks.len()));
    let header = row![
        page_header("Blocks", count_text),
        space::horizontal(),
        button(text("Refresh").size(13))
            .padding([8, 14])
            .style(theme::secondary_button_style)
            .on_press_maybe((!app.refreshing).then_some(Message::RefreshRequested)),
        button(text("+ New Block").size(13))
            .padding([8, 14])
            .style(theme::primary_button_style)
            .on_press(Message::NewBlockPressed),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let Some(snapshot) = &app.snapshot else {
        return column![header, view_disconnected_card(app)].spacing(16).width(Length::Fill).into();
    };

    if snapshot.blocks.is_empty() {
        return column![header, view_empty_state()].spacing(16).width(Length::Fill).into();
    }

    let mut list = column![].spacing(12).width(Length::Fill);
    for block in &snapshot.blocks {
        let expanded = app.expanded_blocks.contains(&block.id);
        list = list.push(view_block_card(block, expanded, app.skipping_break));
    }

    column![header, list].spacing(16).width(Length::Fill).into()
}

fn view_empty_state<'a>() -> Element<'a, Message> {
    container(
        column![
            text("No blocks configured").size(18).color(theme::TEXT_PRIMARY),
            text("Create a block to filter distracting websites, URLs, or desktop applications.")
                .size(13)
                .color(theme::TEXT_MUTED),
            row![
                button(text("+ Create First Block").size(14))
                    .padding([9, 16])
                    .style(theme::primary_button_style)
                    .on_press(Message::NewBlockPressed),
            ],
        ]
        .spacing(12),
    )
    .width(Length::Fill)
    .padding(24)
    .style(theme::card_style)
    .into()
}

fn view_block_card(block: &BlockInfo, expanded: bool, skipping_break: Option<BlockId>) -> Element<'_, Message> {
    let badges_row = view_block_badges(block);
    let actions = view_block_actions(block, skipping_break);

    let top_row = column![
        container(badges_row).width(Length::Fill),
        row![space::horizontal(), actions].width(Length::Fill).align_y(Alignment::Center),
    ]
    .spacing(8)
    .width(Length::Fill);

    let web_preview = format_rule_preview(&block.settings.web_rules, "web");
    let app_preview = format_rule_preview(&block.settings.app_rules, "app");

    let details_btn_label = if expanded { "Hide Details" } else { "Details" };
    let summary_row = row![
        column![
            text(format!("Schedule: {}  |  Lock: {}", block.settings.schedule, format_lock(&block.lock, block.locked)))
                .size(13)
                .color(theme::TEXT_MUTED),
            text(format!("{web_preview}  •  {app_preview}")).size(12).color(theme::TEXT_MUTED),
        ]
        .spacing(4)
        .width(Length::Fill),
        button(text(details_btn_label).size(12))
            .padding([5, 10])
            .style(theme::secondary_button_style)
            .on_press(Message::ToggleBlockDetails(block.id)),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let mut card_col = column![top_row, summary_row].spacing(10);
    if let Some(allowance) = &block.allowance_status {
        let ratio = progress_ratio(u64::from(allowance.used_secs), u64::from(allowance.daily_limit_secs));
        let bar_color = if allowance.exhausted { theme::RED_LOCKED } else { theme::ACCENT_BLUE };
        card_col = card_col.push(
            row![
                progress_bar(0.0..=1.0, ratio)
                    .girth(5.0)
                    .length(Length::Fill)
                    .style(theme::progress_bar_style(bar_color)),
                text(format!("{} left", format_duration_hms(u64::from(allowance.remaining_secs))))
                    .size(11)
                    .color(theme::TEXT_MUTED),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    }
    if expanded {
        card_col = card_col.push(view_expanded_details(block));
    }

    container(card_col).width(Length::Fill).padding(16).style(theme::card_style).into()
}

fn view_block_badges(block: &BlockInfo) -> Element<'_, Message> {
    let (state_label, state_color) = block_state_badge(block);
    let mode_label = match block.settings.mode {
        Mode::Blocklist => "Blocklist",
        Mode::Allowlist => "Allowlist",
    };

    let mut badges_row = row![
        text(&block.settings.name).size(17).color(theme::TEXT_PRIMARY).wrapping(text::Wrapping::WordOrGlyph),
        pill_badge(state_label, state_color),
        pill_badge(mode_label, theme::ACCENT_BLUE),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    if block.settings.schedule_lock {
        badges_row = badges_row.push(pill_badge("Schedule Lock", theme::AMBER_SCHEDULED));
    }
    if block.locked {
        badges_row = badges_row.push(pill_badge("Locked", theme::RED_LOCKED));
    } else if !matches!(block.lock, LockInfo::None) {
        badges_row = badges_row.push(pill_badge("Lock Disengaged", theme::SLATE_DISABLED));
    }
    if let Some(allowance) = &block.allowance_status {
        if allowance.exhausted {
            badges_row = badges_row.push(pill_badge("Allowance Exhausted", theme::RED_LOCKED));
        } else {
            badges_row = badges_row.push(pill_badge(
                format!(
                    "Allowance: {} / {}",
                    format_duration_hms(u64::from(allowance.used_secs)),
                    format_duration_hms(u64::from(allowance.daily_limit_secs)),
                ),
                theme::ACCENT_BLUE,
            ));
        }
    } else if let Some(cfg) = &block.settings.allowance {
        badges_row = badges_row.push(pill_badge(
            format!("Allowance: {}", format_duration_hms(u64::from(cfg.daily_limit_secs))),
            theme::ACCENT_BLUE,
        ));
    }
    if let Some(brk) = &block.break_status {
        let (phase_label, phase_color) = match brk.phase {
            BreakPhase::Work => ("Work", theme::AMBER_SCHEDULED),
            BreakPhase::Break => ("Break", theme::GREEN_ACTIVE),
        };
        badges_row = badges_row.push(pill_badge(
            format!("{phase_label} ({})", format_duration_hms(u64::from(brk.remaining_secs))),
            phase_color,
        ));
    } else if let Some(cfg) = &block.settings.breaks {
        badges_row = badges_row.push(pill_badge(
            format!(
                "Breaks: {} / {}",
                format_duration_hms(u64::from(cfg.work_secs)),
                format_duration_hms(u64::from(cfg.break_secs)),
            ),
            theme::SLATE_DISABLED,
        ));
    }

    badges_row.wrap().vertical_spacing(6).into()
}

fn view_block_actions(block: &BlockInfo, skipping_break: Option<BlockId>) -> Element<'_, Message> {
    let toggle_label = if block.settings.enabled { "Disable" } else { "Enable" };
    let mut actions = row![
        button(text(toggle_label).size(12))
            .padding([6, 12])
            .style(theme::secondary_button_style)
            .on_press(Message::ToggleBlockEnabled(block.id)),
        button(text("Edit").size(12))
            .padding([6, 12])
            .style(theme::secondary_button_style)
            .on_press(Message::EditBlockPressed(block.id)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    if matches!(block.lock, LockInfo::None) {
        actions = actions.push(
            button(text("Lock").size(12))
                .padding([6, 12])
                .style(theme::secondary_button_style)
                .on_press(Message::OpenLockDialog(block.id)),
        );
    } else if matches!(block.lock, LockInfo::Until { .. } | LockInfo::RandomText { .. }) {
        actions = actions.push(
            button(text("Extend").size(12))
                .padding([6, 12])
                .style(theme::secondary_button_style)
                .on_press(Message::OpenLockDialog(block.id)),
        );
    }

    if !matches!(block.lock, LockInfo::None) {
        actions = actions.push(
            button(text("Unlock").size(12))
                .padding([6, 12])
                .style(theme::secondary_button_style)
                .on_press(Message::OpenUnlockDialog(block.id)),
        );
    }

    if block.break_status.is_some() || block.settings.breaks.is_some() {
        let skipping = skipping_break == Some(block.id);
        let skip_label = if skipping { "Skipping..." } else { "Skip Break" };
        actions = actions.push(
            button(text(skip_label).size(12))
                .padding([6, 12])
                .style(theme::secondary_button_style)
                .on_press_maybe((!skipping).then_some(Message::SkipBreak(block.id))),
        );
    }

    actions = actions.push(
        button(text("Delete").size(12))
            .padding([6, 12])
            .style(theme::danger_button_style)
            .on_press(Message::OpenDeleteDialog(block.id)),
    );

    actions.wrap().vertical_spacing(6).into()
}

fn view_expanded_details(block: &BlockInfo) -> Element<'_, Message> {
    let web_list = if block.settings.web_rules.is_empty() {
        "None".to_owned()
    } else {
        block.settings.web_rules.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
    };
    let app_list = if block.settings.app_rules.is_empty() {
        "None".to_owned()
    } else {
        block.settings.app_rules.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
    };

    let allowance_text = match (&block.settings.allowance, &block.allowance_status) {
        (_, Some(st)) => format!(
            "{} / {} ({} remaining{})",
            format_duration_hms(u64::from(st.used_secs)),
            format_duration_hms(u64::from(st.daily_limit_secs)),
            format_duration_hms(u64::from(st.remaining_secs)),
            if st.exhausted { ", exhausted" } else { "" },
        ),
        (Some(cfg), None) => format!("{}/day", format_duration_hms(u64::from(cfg.daily_limit_secs))),
        (None, None) => "None".to_owned(),
    };
    let breaks_text = match (&block.settings.breaks, &block.break_status) {
        (_, Some(st)) => format!(
            "{} phase ({} left) — {} work / {} break",
            st.phase,
            format_duration_hms(u64::from(st.remaining_secs)),
            format_duration_hms(u64::from(st.work_secs)),
            format_duration_hms(u64::from(st.break_secs)),
        ),
        (Some(cfg), None) => format!(
            "{} work / {} break",
            format_duration_hms(u64::from(cfg.work_secs)),
            format_duration_hms(u64::from(cfg.break_secs)),
        ),
        (None, None) => "None".to_owned(),
    };

    container(
        column![
            rule::horizontal(1),
            row![
                text("ID").size(13).color(theme::TEXT_MUTED).width(150),
                text(block.id.to_string()).size(12).font(Font::MONOSPACE).color(theme::TEXT_PRIMARY),
            ]
            .spacing(8),
            kv_row("Enabled", block.settings.enabled.to_string()),
            kv_row("Active Now", block.active.to_string()),
            kv_row("Mode", format!("{:?}", block.settings.mode)),
            kv_row("Schedule", block.settings.schedule.to_string()),
            kv_row("Schedule Lock", block.settings.schedule_lock.to_string()),
            kv_row("Lock", format_lock(&block.lock, block.locked)),
            kv_row("Daily Allowance", allowance_text),
            kv_row("Pomodoro Breaks", breaks_text),
            kv_row("Web Rules", web_list),
            kv_row("App Rules", app_list),
        ]
        .spacing(6),
    )
    .width(Length::Fill)
    .padding([10, 0])
    .into()
}

fn format_rule_preview<T: ToString>(rules: &[T], kind: &str) -> String {
    if rules.is_empty() {
        return format!("0 {kind} rules");
    }
    let preview: Vec<String> = rules.iter().take(3).map(ToString::to_string).collect();
    let suffix = if rules.len() > 3 { format!(" +{} more", rules.len() - 3) } else { String::new() };
    format!("{} {kind} rule(s): {}{suffix}", rules.len(), preview.join(", "))
}
