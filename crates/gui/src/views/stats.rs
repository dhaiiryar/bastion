//! Daily usage stats, allowance progress, and Pomodoro break management view.

use bastion_core::{AllowanceStatus, BreakPhase, BreakStatus, DailyReport, UsageEntry};
use iced::widget::{button, column, container, progress_bar, row, rule, space, text};
use iced::{Alignment, Color, Element, Font, Length};

use super::{format_duration_hms, page_header, pill_badge, progress_ratio, view_disconnected_card};
use crate::app::{BastionApp, Message, local_today_date};
use crate::theme;

/// Renders the Stats & Breaks page.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let today = local_today_date();
    let can_go_next = app.stats_date < today;
    let refresh_label = if app.stats_loading { "Loading..." } else { "Refresh" };

    let controls = row![
        button(text("Prev").size(13))
            .padding([8, 12])
            .style(theme::secondary_button_style)
            .on_press(Message::StatsPrevDay),
        button(text("Today").size(13))
            .padding([8, 12])
            .style(theme::secondary_button_style)
            .on_press(Message::StatsToday),
        button(text("Next").size(13))
            .padding([8, 12])
            .style(theme::secondary_button_style)
            .on_press_maybe(can_go_next.then_some(Message::StatsNextDay)),
        container(text(&app.stats_date).size(13).font(Font::MONOSPACE).color(theme::TEXT_PRIMARY))
            .padding([8, 12])
            .style(theme::elevated_card_style),
        button(text(refresh_label).size(13))
            .padding([8, 14])
            .style(theme::secondary_button_style)
            .on_press_maybe((!app.stats_loading).then_some(Message::StatsRefresh)),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .wrap()
    .vertical_spacing(8);

    let header = column![
        page_header(
            "Stats & Breaks",
            Some("Daily site and application usage, allowances, and Pomodoro break cycles".to_owned()),
        ),
        controls,
    ]
    .spacing(12)
    .width(Length::Fill);

    if app.snapshot.is_none() {
        return column![header, view_disconnected_card(app)].spacing(16).width(Length::Fill).into();
    }

    let mut content = column![header].spacing(16).width(Length::Fill);

    if let Some(err) = &app.stats_error {
        content = content.push(
            container(text(err).size(13).color(theme::RED_LOCKED))
                .width(Length::Fill)
                .padding(12)
                .style(theme::elevated_card_style),
        );
    }

    content = content
        .push(view_summary_totals(app.daily_report.as_ref(), app.stats_loading))
        .push(view_allowances_section(&app.allowances))
        .push(view_breaks_section(&app.breaks, app.skipping_break));

    if let Some(report) = &app.daily_report {
        content = content.push(
            row![
                view_usage_list("Sites", &report.sites, theme::ACCENT_BLUE, "No site usage recorded for this date."),
                view_usage_list(
                    "Apps",
                    &report.apps,
                    theme::GREEN_ACTIVE,
                    "No application usage recorded for this date.",
                ),
            ]
            .spacing(16)
            .width(Length::Fill),
        );
    }

    content.into()
}

fn view_summary_totals(report: Option<&DailyReport>, loading: bool) -> Element<'_, Message> {
    let site_value = report.map_or_else(
        || if loading { "Loading...".to_owned() } else { "0s".to_owned() },
        |r| format_duration_hms(r.total_site_secs),
    );
    let app_value = report.map_or_else(
        || if loading { "Loading...".to_owned() } else { "0s".to_owned() },
        |r| format_duration_hms(r.total_app_secs),
    );

    row![
        total_metric_card("Site Time", site_value, theme::ACCENT_BLUE),
        total_metric_card("App Time", app_value, theme::GREEN_ACTIVE),
    ]
    .spacing(14)
    .width(Length::Fill)
    .into()
}

fn total_metric_card(label: &str, value: String, accent: Color) -> Element<'_, Message> {
    container(column![text(label).size(13).color(theme::TEXT_MUTED), text(value).size(26).color(accent)].spacing(6))
        .width(Length::Fill)
        .padding(18)
        .style(theme::elevated_card_style)
        .into()
}

fn view_allowances_section(allowances: &[AllowanceStatus]) -> Element<'_, Message> {
    let mut body = column![
        row![
            text("Daily Allowances").size(16).color(theme::TEXT_PRIMARY),
            space::horizontal(),
            text(format!("{} configured", allowances.len())).size(12).color(theme::TEXT_MUTED),
        ]
        .align_y(Alignment::Center),
        rule::horizontal(1),
    ]
    .spacing(10);

    if allowances.is_empty() {
        body = body.push(text("No daily allowances configured on any block.").size(13).color(theme::TEXT_MUTED));
    } else {
        for allowance in allowances {
            body = body.push(view_allowance_row(allowance));
        }
    }

    container(body).width(Length::Fill).padding(18).style(theme::card_style).into()
}

fn view_allowance_row(allowance: &AllowanceStatus) -> Element<'_, Message> {
    let used = format_duration_hms(u64::from(allowance.used_secs));
    let limit = format_duration_hms(u64::from(allowance.daily_limit_secs));
    let remaining = format_duration_hms(u64::from(allowance.remaining_secs));
    let ratio = progress_ratio(u64::from(allowance.used_secs), u64::from(allowance.daily_limit_secs));
    let bar_color = if allowance.exhausted { theme::RED_LOCKED } else { theme::ACCENT_BLUE };

    let badge = if allowance.exhausted {
        pill_badge("Exhausted", theme::RED_LOCKED)
    } else {
        pill_badge("Available", theme::GREEN_ACTIVE)
    };

    let header = row![
        text(&allowance.block_name).size(14).color(theme::TEXT_PRIMARY),
        text(format!("{used} / {limit}")).size(13).font(Font::MONOSPACE).color(theme::TEXT_PRIMARY),
        text(format!("({remaining} remaining)")).size(12).color(theme::TEXT_MUTED),
        badge,
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .wrap()
    .vertical_spacing(6);

    container(
        column![header, progress_bar(0.0..=1.0, ratio).girth(8.0).style(theme::progress_bar_style(bar_color)),]
            .spacing(8),
    )
    .width(Length::Fill)
    .padding(12)
    .style(theme::elevated_card_style)
    .into()
}

fn view_breaks_section(breaks: &[BreakStatus], skipping_break: Option<bastion_core::BlockId>) -> Element<'_, Message> {
    let mut body = column![
        row![
            text("Pomodoro Breaks").size(16).color(theme::TEXT_PRIMARY),
            space::horizontal(),
            text(format!("{} configured", breaks.len())).size(12).color(theme::TEXT_MUTED),
        ]
        .align_y(Alignment::Center),
        rule::horizontal(1),
    ]
    .spacing(10);

    if breaks.is_empty() {
        body = body.push(text("No Pomodoro break cycles configured on any block.").size(13).color(theme::TEXT_MUTED));
    } else {
        for brk in breaks {
            body = body.push(view_break_row(brk, skipping_break == Some(brk.block_id)));
        }
    }

    container(body).width(Length::Fill).padding(18).style(theme::card_style).into()
}

fn view_break_row(brk: &BreakStatus, skipping: bool) -> Element<'_, Message> {
    let (phase_label, phase_color) = match brk.phase {
        BreakPhase::Work => ("Work", theme::AMBER_SCHEDULED),
        BreakPhase::Break => ("Break", theme::GREEN_ACTIVE),
    };
    let countdown = format_duration_hms(u64::from(brk.remaining_secs));
    let cycle_info = format!(
        "Cycle: {} work / {} break",
        format_duration_hms(u64::from(brk.work_secs)),
        format_duration_hms(u64::from(brk.break_secs)),
    );
    let skip_label = if skipping { "Skipping..." } else { "Skip Break" };

    container(
        row![
            column![
                row![text(&brk.block_name).size(14).color(theme::TEXT_PRIMARY), pill_badge(phase_label, phase_color),]
                    .spacing(8)
                    .align_y(Alignment::Center),
                text(format!("{countdown} remaining in {phase_label} phase  •  {cycle_info}"))
                    .size(12)
                    .color(theme::TEXT_MUTED),
            ]
            .spacing(4)
            .width(Length::Fill),
            button(text(skip_label).size(12))
                .padding([6, 12])
                .style(theme::secondary_button_style)
                .on_press_maybe((!skipping).then_some(Message::SkipBreak(brk.block_id))),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding(12)
    .style(theme::elevated_card_style)
    .into()
}

fn view_usage_list<'a>(
    title: &'a str,
    entries: &'a [UsageEntry],
    bar_color: Color,
    empty_message: &'a str,
) -> Element<'a, Message> {
    let max_secs = entries.iter().map(|e| e.total_secs).max().unwrap_or(0);
    let mut body = column![
        row![
            text(title).size(16).color(theme::TEXT_PRIMARY),
            space::horizontal(),
            text(format!("{} item(s)", entries.len())).size(12).color(theme::TEXT_MUTED),
        ]
        .align_y(Alignment::Center),
        rule::horizontal(1),
    ]
    .spacing(10);

    if entries.is_empty() {
        body = body.push(text(empty_message).size(13).color(theme::TEXT_MUTED));
    } else {
        for entry in entries {
            let ratio = progress_ratio(entry.total_secs, max_secs);
            body = body.push(
                column![
                    row![
                        text(&entry.target)
                            .size(13)
                            .font(Font::MONOSPACE)
                            .color(theme::TEXT_PRIMARY)
                            .width(Length::Fill),
                        text(format_duration_hms(entry.total_secs))
                            .size(12)
                            .font(Font::MONOSPACE)
                            .color(theme::TEXT_MUTED),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    progress_bar(0.0..=1.0, ratio).girth(6.0).style(theme::progress_bar_style(bar_color)),
                ]
                .spacing(4),
            );
        }
    }

    container(body).width(Length::Fill).padding(18).style(theme::card_style).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_ratio_clamps_and_handles_zero_total() {
        assert!((progress_ratio(0, 0) - 0.0).abs() < f32::EPSILON);
        assert!((progress_ratio(50, 0) - 0.0).abs() < f32::EPSILON);
        assert!((progress_ratio(30, 60) - 0.5).abs() < 1e-5);
        assert!((progress_ratio(90, 60) - 1.0).abs() < 1e-5);
    }
}
