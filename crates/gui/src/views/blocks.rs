//! Block list and detail inspection view (`bastionctl block list/show/enable/disable/rm` parity).

use bastion_core::{BlockId, BreakPhase, Mode};
use bastion_ipc::{BlockInfo, LockInfo};
use iced::widget::{button, column, container, progress_bar, row, rule, text};
use iced::{Alignment, Element, Length};

use super::{
    block_state_badge, format_duration_hms, format_lock, format_refill_period, kv_row, page_header, pill_badge,
    progress_ratio, view_disconnected_card,
};
use crate::app::{BastionApp, Message};
use crate::theme::{self, Palette};

/// Renders the Blocks page.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let p = app.palette();
    let count_text = app.snapshot.as_ref().map(|s| format!("{} block(s) configured", s.blocks.len()));
    let header = row![
        page_header(p, "Blocks", count_text),
        row![
            button(text("Refresh").size(12).font(theme::FONT_MEDIUM))
                .padding([7, 13])
                .style(theme::quiet_button_style(p))
                .on_press_maybe((!app.refreshing).then_some(Message::RefreshRequested)),
            button(text("+ New Block").size(12).font(theme::FONT_SEMIBOLD))
                .padding([7, 14])
                .style(theme::secondary_button_style(p))
                .on_press(Message::NewBlockPressed),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ]
    .spacing(16)
    .align_y(Alignment::Center);

    let Some(snapshot) = &app.snapshot else {
        return column![header, view_disconnected_card(app)].spacing(20).width(Length::Fill).into();
    };

    if snapshot.blocks.is_empty() {
        return column![header, view_empty_state(app, p)].spacing(20).width(Length::Fill).into();
    }

    let mut rows = column![].width(Length::Fill);
    for (idx, block) in snapshot.blocks.iter().enumerate() {
        if idx > 0 {
            rows = rows.push(rule::horizontal(1).style(theme::rule_style(p)));
        }
        let expanded = app.expanded_blocks.contains(&block.id);
        rows = rows.push(view_block_row(p, block, expanded, app.skipping_break));
    }

    column![header, container(rows).width(Length::Fill).style(theme::list_container_style(p))]
        .spacing(20)
        .width(Length::Fill)
        .into()
}

fn view_empty_state<'a>(app: &BastionApp, p: Palette) -> Element<'a, Message> {
    container(
        column![
            theme::bastion_emblem(48.0, p, app.sidebar_eye_color()),
            text("No blocks configured").size(18).font(theme::FONT_SEMIBOLD).color(p.text_primary),
            text("Create a block to filter distracting websites, URLs, or desktop applications.")
                .size(13)
                .color(p.text_muted),
            button(text("+ Create First Block").size(13).font(theme::FONT_SEMIBOLD))
                .padding([9, 16])
                .style(theme::primary_button_style(p))
                .on_press(Message::NewBlockPressed),
        ]
        .spacing(12)
        .align_x(Alignment::Center),
    )
    .width(Length::Fill)
    .center_x(Length::Fill)
    .padding(36)
    .style(theme::card_style(p))
    .into()
}

fn view_block_row(
    p: Palette,
    block: &BlockInfo,
    expanded: bool,
    skipping_break: Option<BlockId>,
) -> Element<'_, Message> {
    let (state_label, state_color) = block_state_badge(p, block);
    let mode_label = match block.settings.mode {
        Mode::Blocklist => "Blocklist",
        Mode::Allowlist => "Allowlist",
    };

    let dot_color = if block.locked { p.accent } else { state_color };
    let (primary_tag, primary_tag_color) = if block.locked {
        ("Locked", p.accent)
    } else if block.allowance_status.as_ref().is_some_and(|a| a.exhausted) {
        ("Exhausted", p.danger)
    } else if block.allowance_status.is_some() {
        ("Allowance", p.ok)
    } else {
        (state_label, state_color)
    };

    let web_preview = format_rule_preview(&block.settings.web_rules, "site");
    let app_preview = format_rule_preview(&block.settings.app_rules, "app");
    let meta = format!("{mode_label} · {web_preview}, {app_preview} · {}", block.settings.schedule);

    let mut title_row = row![
        text(&block.settings.name).size(15).font(theme::FONT_SEMIBOLD).color(p.text_primary),
        pill_badge(primary_tag, primary_tag_color),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    if let Some(brk) = &block.break_status {
        let phase_label = match brk.phase {
            BreakPhase::Work => "Work",
            BreakPhase::Break => "Break",
        };
        let phase_color = match brk.phase {
            BreakPhase::Work => p.warn,
            BreakPhase::Break => p.ok,
        };
        title_row = title_row.push(pill_badge(
            format!("{phase_label} · {}", format_duration_hms(u64::from(brk.remaining_secs))),
            phase_color,
        ));
    }

    let identity = row![
        theme::status_dot(7.0, dot_color),
        column![title_row, text(meta).size(12).color(p.text_muted)].spacing(3),
    ]
    .spacing(12)
    .align_y(Alignment::Center)
    .width(Length::Fill);

    let actions = view_block_actions(p, block, expanded, skipping_break);
    let mut row_col = column![row![identity, actions].spacing(14).align_y(Alignment::Center)].spacing(10);

    if let Some(allowance) = &block.allowance_status {
        let ratio = progress_ratio(u64::from(allowance.used_secs), u64::from(allowance.daily_limit_secs));
        let bar_color = if allowance.exhausted { p.danger } else { p.accent };
        row_col = row_col.push(
            row![
                progress_bar(0.0..=1.0, ratio)
                    .girth(5.0)
                    .length(Length::Fill)
                    .style(theme::progress_bar_style(p, bar_color)),
                text(format!(
                    "{} / {} used",
                    format_duration_hms(u64::from(allowance.used_secs)),
                    format_duration_hms(u64::from(allowance.daily_limit_secs)),
                ))
                .size(11)
                .font(theme::FONT_MONO)
                .color(p.text_muted),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    }

    if expanded {
        row_col = row_col.push(view_expanded_details(p, block));
    }

    container(row_col).width(Length::Fill).padding([16, 20]).into()
}

fn view_block_actions(
    p: Palette,
    block: &BlockInfo,
    expanded: bool,
    skipping_break: Option<BlockId>,
) -> Element<'_, Message> {
    let mut actions = row![].spacing(4).align_y(Alignment::Center);

    if !block.settings.enabled {
        actions = actions.push(
            button(text("Enable").size(12).font(theme::FONT_MEDIUM))
                .padding([6, 12])
                .style(theme::secondary_button_style(p))
                .on_press(Message::ToggleBlockEnabled(block.id)),
        );
    } else if matches!(block.lock, LockInfo::None) {
        actions = actions.push(
            button(text("Lock").size(12).font(theme::FONT_MEDIUM))
                .padding([6, 12])
                .style(theme::secondary_button_style(p))
                .on_press(Message::OpenLockDialog(block.id)),
        );
    } else if matches!(block.lock, LockInfo::Until { .. } | LockInfo::RandomText { .. }) {
        actions = actions.push(
            button(text("Extend").size(12).font(theme::FONT_MEDIUM))
                .padding([6, 12])
                .style(theme::secondary_button_style(p))
                .on_press(Message::OpenLockDialog(block.id)),
        );
    }

    if !matches!(block.lock, LockInfo::None) {
        actions = actions.push(
            button(text("Unlock").size(12).font(theme::FONT_MEDIUM))
                .padding([6, 10])
                .style(theme::quiet_button_style(p))
                .on_press(Message::OpenUnlockDialog(block.id)),
        );
    }

    if block.break_status.is_some() || block.settings.breaks.is_some() {
        let skipping = skipping_break == Some(block.id);
        let skip_label = if skipping { "Skipping..." } else { "Skip Break" };
        actions = actions.push(
            button(text(skip_label).size(12).font(theme::FONT_MEDIUM))
                .padding([6, 10])
                .style(theme::quiet_button_style(p))
                .on_press_maybe((!skipping).then_some(Message::SkipBreak(block.id))),
        );
    }

    actions = actions
        .push(
            button(text("Edit").size(12).font(theme::FONT_MEDIUM))
                .padding([6, 10])
                .style(theme::quiet_button_style(p))
                .on_press(Message::EditBlockPressed(block.id)),
        )
        .push(
            button(text(if expanded { "Hide" } else { "Details" }).size(12).font(theme::FONT_MEDIUM))
                .padding([6, 10])
                .style(theme::quiet_button_style(p))
                .on_press(Message::ToggleBlockDetails(block.id)),
        );

    if block.settings.enabled {
        actions = actions.push(
            button(text("Disable").size(12).font(theme::FONT_MEDIUM))
                .padding([6, 10])
                .style(theme::quiet_button_style(p))
                .on_press(Message::ToggleBlockEnabled(block.id)),
        );
    }

    actions = actions.push(
        button(text("Delete").size(12).font(theme::FONT_MEDIUM))
            .padding([6, 10])
            .style(theme::quiet_button_style(p))
            .on_press(Message::OpenDeleteDialog(block.id)),
    );

    actions.wrap().vertical_spacing(4).into()
}

fn view_expanded_details(p: Palette, block: &BlockInfo) -> Element<'_, Message> {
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
            "{} / {} · {} ({} remaining{}{})",
            format_duration_hms(u64::from(st.used_secs)),
            format_duration_hms(u64::from(st.daily_limit_secs)),
            format_refill_period(st.refill_period),
            format_duration_hms(u64::from(st.remaining_secs)),
            if st.exhausted { ", exhausted" } else { "" },
            if st.count_background { ", counts background" } else { "" },
        ),
        (Some(cfg), None) => format!(
            "{} · {}{}",
            format_duration_hms(u64::from(cfg.daily_limit_secs)),
            format_refill_period(cfg.refill_period),
            if cfg.count_background { " (counts background)" } else { "" },
        ),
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
            rule::horizontal(1).style(theme::rule_style(p)),
            row![
                text("ID").size(13).color(p.text_muted).width(150),
                text(block.id.to_string()).size(12).font(theme::FONT_MONO).color(p.text_primary),
            ]
            .spacing(8),
            kv_row(p, "Enabled", block.settings.enabled.to_string()),
            kv_row(p, "Active Now", block.active.to_string()),
            kv_row(p, "Mode", format!("{:?}", block.settings.mode)),
            kv_row(p, "Schedule", block.settings.schedule.to_string()),
            kv_row(p, "Schedule Lock", block.settings.schedule_lock.to_string()),
            kv_row(p, "Lock", format_lock(&block.lock, block.locked)),
            kv_row(p, "Allowance", allowance_text),
            kv_row(p, "Pomodoro Breaks", breaks_text),
            kv_row(p, "Web Rules", web_list),
            kv_row(p, "App Rules", app_list),
        ]
        .spacing(6),
    )
    .width(Length::Fill)
    .padding([10, 0])
    .into()
}

fn format_rule_preview<T: ToString>(rules: &[T], kind: &str) -> String {
    match rules.len() {
        0 => format!("0 {kind}s"),
        1 => format!("1 {kind}"),
        n => format!("{n} {kind}s"),
    }
}
