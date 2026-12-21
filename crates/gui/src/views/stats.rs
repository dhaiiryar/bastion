//! Daily usage stats, allowance progress, and Pomodoro break management view.

use bastion_core::{AllowanceStatus, BreakPhase, BreakStatus, DailyReport, UsageEntry};
use bastion_ipc::AppAllowanceTrackingMode;
use iced::widget::{button, column, container, progress_bar, row, rule, space, text};
use iced::{Alignment, Color, Element, Length};

use super::{
    format_duration_hms, format_refill_period, page_header, pill_badge, progress_ratio, view_disconnected_card,
};
use crate::app::{BastionApp, Message, local_today_date};
use crate::theme::{self, Palette};

/// Renders the Stats & Breaks page.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let p = app.palette();
    let today = local_today_date();
    let can_go_next = app.stats_date < today;
    let refresh_label = if app.stats_loading { "Loading..." } else { "Refresh" };

    let date_controls = container(
        row![
            button(text("←").size(12).font(theme::FONT_MEDIUM))
                .padding([6, 10])
                .style(theme::segmented_button_style(p, false))
                .on_press(Message::StatsPrevDay),
            button(text(&app.stats_date).size(12).font(theme::FONT_MONO))
                .padding([6, 12])
                .style(theme::segmented_button_style(p, true))
                .on_press(Message::StatsToday),
            button(text("→").size(12).font(theme::FONT_MEDIUM))
                .padding([6, 10])
                .style(theme::segmented_button_style(p, false))
                .on_press_maybe(can_go_next.then_some(Message::StatsNextDay)),
        ]
        .spacing(2)
        .align_y(Alignment::Center),
    )
    .padding(3)
    .style(theme::card_style(p));

    let header = row![
        page_header(
            p,
            "Stats & Breaks",
            Some("Daily usage telemetry across tracked websites and applications.".to_owned()),
        ),
        row![
            date_controls,
            button(text(refresh_label).size(12).font(theme::FONT_MEDIUM))
                .padding([7, 13])
                .style(theme::quiet_button_style(p))
                .on_press_maybe((!app.stats_loading).then_some(Message::StatsRefresh)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ]
    .spacing(16)
    .align_y(Alignment::Center);

    if app.snapshot.is_none() {
        return column![header, view_disconnected_card(app)].spacing(20).width(Length::Fill).into();
    }

    let mut content = column![header].spacing(20).width(Length::Fill);

    if let Some(err) = &app.stats_error {
        content = content.push(
            container(text(err).size(13).color(p.danger))
                .width(Length::Fill)
                .padding(12)
                .style(theme::elevated_card_style(p)),
        );
    }

    let tracking_mode = app.snapshot.as_ref().map(|s| s.status.app_allowance_tracking_mode);
    content = content
        .push(view_summary_totals(p, app.daily_report.as_ref(), app.stats_loading))
        .push(view_allowances_section(p, &app.allowances, tracking_mode))
        .push(view_breaks_section(p, &app.breaks, app.skipping_break));

    if let Some(report) = &app.daily_report {
        content = content.push(
            row![
                view_usage_list(p, "Top Sites", &report.sites, p.accent, "No site usage recorded for this date."),
                view_usage_list(
                    p,
                    "Top Applications",
                    &report.apps,
                    p.ok,
                    "No application usage recorded for this date.",
                ),
            ]
            .spacing(16)
            .width(Length::Fill),
        );
    }

    content.into()
}

fn view_summary_totals(p: Palette, report: Option<&DailyReport>, loading: bool) -> Element<'_, Message> {
    let site_value = report.map_or_else(
        || if loading { "Loading...".to_owned() } else { "0s".to_owned() },
        |r| format_duration_hms(r.total_site_secs),
    );
    let site_meta =
        report.map_or_else(|| "no domains tracked".to_owned(), |r| format!("{} domain(s) tracked", r.sites.len()));
    let app_value = report.map_or_else(
        || if loading { "Loading...".to_owned() } else { "0s".to_owned() },
        |r| format_duration_hms(r.total_app_secs),
    );
    let app_meta = report.map_or_else(|| "no apps tracked".to_owned(), |r| format!("{} app(s) tracked", r.apps.len()));

    container(
        row![
            total_metric_cell(p, "Website Time", site_value, site_meta, p.accent),
            rule::vertical(1).style(theme::rule_style(p)),
            total_metric_cell(p, "Application Time", app_value, app_meta, p.ok),
        ]
        .width(Length::Fill)
        .height(Length::Shrink),
    )
    .width(Length::Fill)
    .style(theme::kpi_strip_style(p))
    .into()
}

fn total_metric_cell(p: Palette, label: &str, value: String, meta: String, dot_color: Color) -> Element<'_, Message> {
    container(
        column![
            text(label).size(12).color(p.text_muted),
            text(value).size(28).font(theme::FONT_BOLD).color(p.text_primary),
            row![theme::status_dot(6.0, dot_color), text(meta).size(11).color(p.text_secondary)]
                .spacing(6)
                .align_y(Alignment::Center),
        ]
        .spacing(6),
    )
    .width(Length::Fill)
    .padding([16, 20])
    .style(theme::kpi_cell_style(p))
    .into()
}

fn view_allowances_section(
    p: Palette,
    allowances: &[AllowanceStatus],
    tracking_mode: Option<AppAllowanceTrackingMode>,
) -> Element<'_, Message> {
    let mut body = column![
        row![
            text("ALLOWANCES").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted),
            space::horizontal(),
            text(format!("{} configured", allowances.len())).size(12).color(p.text_muted),
        ]
        .align_y(Alignment::Center),
        rule::horizontal(1).style(theme::rule_style(p)),
    ]
    .spacing(12);

    if tracking_mode == Some(AppAllowanceTrackingMode::ProcFallback) {
        body = body.push(
            container(
                row![
                    pill_badge("Fallback", p.warn),
                    text(
                        "Active window tracking is unavailable (e.g. GNOME Wayland). App allowances are using /proc process fallback mode, which counts all running matching apps.",
                    )
                    .size(12)
                    .color(p.text_secondary),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding(10)
            .style(theme::elevated_card_style(p)),
        );
    }

    if allowances.is_empty() {
        body = body.push(text("No allowances configured on any block.").size(13).color(p.text_muted));
    } else {
        for allowance in allowances {
            body = body.push(view_allowance_row(p, allowance));
        }
    }

    container(body).width(Length::Fill).padding(18).style(theme::card_style(p)).into()
}

fn view_allowance_row(p: Palette, allowance: &AllowanceStatus) -> Element<'_, Message> {
    let used = format_duration_hms(u64::from(allowance.used_secs));
    let limit = format_duration_hms(u64::from(allowance.daily_limit_secs));
    let remaining = format_duration_hms(u64::from(allowance.remaining_secs));
    let ratio = progress_ratio(u64::from(allowance.used_secs), u64::from(allowance.daily_limit_secs));
    let bar_color = if allowance.exhausted { p.danger } else { p.accent };

    let badge = if allowance.exhausted { pill_badge("Exhausted", p.danger) } else { pill_badge("Available", p.ok) };

    let mut header = row![
        text(&allowance.block_name).size(14).font(theme::FONT_MEDIUM).color(p.text_primary),
        pill_badge(format_refill_period(allowance.refill_period), p.text_secondary),
        text(format!("{used} / {limit}")).size(12).font(theme::FONT_MONO).color(p.text_primary),
        text(format!("({remaining} remaining)")).size(12).color(p.text_muted),
        space::horizontal(),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    if allowance.count_background {
        header = header.push(pill_badge("Background", p.warn));
    }
    let header = header.push(badge).wrap().vertical_spacing(6);

    column![header, progress_bar(0.0..=1.0, ratio).girth(7.0).style(theme::progress_bar_style(p, bar_color))]
        .spacing(8)
        .width(Length::Fill)
        .into()
}

fn view_breaks_section(
    p: Palette,
    breaks: &[BreakStatus],
    skipping_break: Option<bastion_core::BlockId>,
) -> Element<'_, Message> {
    let mut body = column![
        row![
            text("POMODORO BREAKS").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted),
            space::horizontal(),
            text(format!("{} configured", breaks.len())).size(12).color(p.text_muted),
        ]
        .align_y(Alignment::Center),
        rule::horizontal(1).style(theme::rule_style(p)),
    ]
    .spacing(12);

    if breaks.is_empty() {
        body = body.push(text("No Pomodoro break cycles configured on any block.").size(13).color(p.text_muted));
    } else {
        for brk in breaks {
            body = body.push(view_break_row(p, brk, skipping_break == Some(brk.block_id)));
        }
    }

    container(body).width(Length::Fill).padding(18).style(theme::card_style(p)).into()
}

fn view_break_row(p: Palette, brk: &BreakStatus, skipping: bool) -> Element<'_, Message> {
    let (phase_label, phase_color) = match brk.phase {
        BreakPhase::Work => ("Work", p.warn),
        BreakPhase::Break => ("Break", p.ok),
    };
    let countdown = format_duration_hms(u64::from(brk.remaining_secs));
    let cycle_info = format!(
        "Cycle: {} work / {} break",
        format_duration_hms(u64::from(brk.work_secs)),
        format_duration_hms(u64::from(brk.break_secs)),
    );
    let skip_label = if skipping { "Skipping..." } else { "Skip Break" };

    row![
        column![
            row![
                text(&brk.block_name).size(14).font(theme::FONT_MEDIUM).color(p.text_primary),
                pill_badge(phase_label, phase_color),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            text(format!("{countdown} remaining in {phase_label} phase  ·  {cycle_info}")).size(12).color(p.text_muted),
        ]
        .spacing(4)
        .width(Length::Fill),
        button(text(skip_label).size(12).font(theme::FONT_MEDIUM))
            .padding([6, 12])
            .style(theme::secondary_button_style(p))
            .on_press_maybe((!skipping).then_some(Message::SkipBreak(brk.block_id))),
    ]
    .spacing(12)
    .align_y(Alignment::Center)
    .into()
}

fn view_usage_list<'a>(
    p: Palette,
    title: &'a str,
    entries: &'a [UsageEntry],
    bar_color: Color,
    empty_message: &'a str,
) -> Element<'a, Message> {
    let max_secs = entries.iter().map(|e| e.total_secs).max().unwrap_or(0);
    let mut body = column![
        row![
            text(title.to_uppercase()).size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted),
            space::horizontal(),
            text(format!("{} item(s)", entries.len())).size(12).color(p.text_muted),
        ]
        .align_y(Alignment::Center),
        rule::horizontal(1).style(theme::rule_style(p)),
    ]
    .spacing(12);

    if entries.is_empty() {
        body = body.push(text(empty_message).size(13).color(p.text_muted));
    } else {
        for entry in entries {
            let ratio = progress_ratio(entry.total_secs, max_secs);
            body = body.push(
                column![
                    row![
                        text(&entry.target).size(13).font(theme::FONT_MONO).color(p.text_primary).width(Length::Fill),
                        text(format_duration_hms(entry.total_secs)).size(12).font(theme::FONT_MONO).color(p.text_muted),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    progress_bar(0.0..=1.0, ratio).girth(6.0).style(theme::progress_bar_style(p, bar_color)),
                ]
                .spacing(5),
            );
        }
    }

    container(body).width(Length::Fill).padding(18).style(theme::card_style(p)).into()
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
