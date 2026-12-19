//! Daemon status dashboard view (`bastionctl status` parity).

use bastion_ipc::{
    AppEnforcerKind, AppEnforcerStatus, BrowserEnforcerStatus, ClockGuardStatus, DaemonStatus, FrozenStatus,
    SessionLockerStatus, TamperGuardStatus, WebEnforcerKind, WebEnforcerStatus, WindowTrackerStatus,
};
use iced::widget::{button, column, container, row, rule, space, text};
use iced::{Alignment, Color, Element, Font, Length};

use super::{
    format_frozen_mode, format_remaining_secs, format_session_locker_kind, kv_row, page_header, pill_badge,
    view_disconnected_card,
};
use crate::app::{BastionApp, Message, Page};
use crate::theme;

/// Renders the Dashboard page.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let header = row![
        page_header("Dashboard", Some("Live runtime telemetry and subsystem health from bastiond".to_owned())),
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

    let status = &snapshot.status;
    let session_tracker = app.window_tracker.status();
    let metadata_card = view_daemon_metadata(status);
    let summary_row = view_summary_cards(status);
    let subsystems = view_subsystems(status, session_tracker);

    column![header, metadata_card, summary_row, subsystems].spacing(16).width(Length::Fill).into()
}

fn view_daemon_metadata(status: &DaemonStatus) -> Element<'_, Message> {
    container(
        column![
            row![
                text(format!("bastiond v{}", status.daemon_version)).size(16).color(theme::TEXT_PRIMARY),
                space::horizontal(),
                pill_badge(format!("Protocol v{}", status.protocol_version), theme::ACCENT_BLUE),
            ]
            .align_y(Alignment::Center),
            rule::horizontal(1),
            row![
                text("Boot ID").size(13).color(theme::TEXT_MUTED).width(120),
                text(&status.boot_id).size(13).font(Font::MONOSPACE).color(theme::TEXT_PRIMARY),
            ]
            .spacing(8),
            row![
                text("Daemon Time").size(13).color(theme::TEXT_MUTED).width(120),
                text(status.now.to_string()).size(13).font(Font::MONOSPACE).color(theme::TEXT_PRIMARY),
            ]
            .spacing(8),
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(18)
    .style(theme::card_style)
    .into()
}

fn view_summary_cards(status: &DaemonStatus) -> Element<'_, Message> {
    let primary_row = row![
        metric_card("Total Blocks", status.block_count, theme::ACCENT_BLUE),
        metric_card(
            "Active",
            status.active_block_count,
            if status.active_block_count > 0 { theme::AMBER_SCHEDULED } else { theme::GREEN_ACTIVE },
        ),
        metric_card(
            "Locked",
            status.locked_block_count,
            if status.locked_block_count > 0 { theme::RED_LOCKED } else { theme::SLATE_DISABLED },
        ),
    ]
    .spacing(14)
    .width(Length::Fill);

    let secondary_row = row![
        metric_card(
            "Active Allowances",
            status.active_allowance_count,
            if status.active_allowance_count > 0 { theme::ACCENT_BLUE } else { theme::SLATE_DISABLED },
        ),
        metric_card(
            "Active Breaks",
            status.active_break_count,
            if status.active_break_count > 0 { theme::GREEN_ACTIVE } else { theme::SLATE_DISABLED },
        ),
    ]
    .spacing(14)
    .width(Length::Fill);

    column![primary_row, secondary_row].spacing(12).width(Length::Fill).into()
}

fn metric_card(label: &str, count: usize, accent: Color) -> Element<'_, Message> {
    container(
        column![text(label).size(13).color(theme::TEXT_MUTED), text(count.to_string()).size(28).color(accent),]
            .spacing(6),
    )
    .width(Length::Fill)
    .padding(18)
    .style(theme::elevated_card_style)
    .into()
}

fn view_subsystems(status: &DaemonStatus, session_tracker: WindowTrackerStatus) -> Element<'_, Message> {
    column![
        text("Subsystems").size(18).color(theme::TEXT_PRIMARY),
        view_frozen_and_session_locker(&status.frozen, &status.session_locker),
        view_web_enforcer(&status.web_enforcer),
        view_browser_enforcer(&status.browser_enforcer),
        view_app_enforcer(&status.app_enforcer),
        view_window_tracker(&status.window_tracker, session_tracker),
        view_clock_guard(&status.clock_guard),
        view_tamper_guard(&status.tamper_guard),
    ]
    .spacing(12)
    .width(Length::Fill)
    .into()
}

fn view_frozen_and_session_locker<'a>(
    frozen: &'a FrozenStatus,
    locker: &'a SessionLockerStatus,
) -> Element<'a, Message> {
    let frozen_badge = if frozen.active {
        pill_badge("Active", theme::RED_LOCKED)
    } else {
        pill_badge("Inactive", theme::SLATE_DISABLED)
    };
    let mode_text = frozen.mode.map_or_else(|| "—".to_owned(), |m| format_frozen_mode(m).to_owned());
    let remaining_text = if frozen.active { format_remaining_secs(frozen.remaining_secs) } else { "—".to_owned() };

    let locker_kind = format_session_locker_kind(locker.kind);
    let locker_state = if locker.active { "active" } else { "inactive" };

    let mut body = column![
        row![
            text("Frozen Turkey & Session Locker").size(16).color(theme::TEXT_PRIMARY),
            frozen_badge,
            button(text("Manage Frozen Turkey").size(12))
                .padding([5, 12])
                .style(theme::secondary_button_style)
                .on_press(Message::Navigate(Page::Frozen)),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .wrap()
        .vertical_spacing(6),
        kv_row("Frozen State", if frozen.active { "Active" } else { "Inactive" }),
        kv_row("Frozen Mode", mode_text),
        kv_row("Remaining", remaining_text),
        kv_row("Session Locker", format!("{locker_kind} ({locker_state})")),
        kv_row("Relocks", locker.relock_count.to_string()),
        kv_row("Terminated Sessions", locker.terminated_session_count.to_string()),
    ]
    .spacing(8);

    if let Some(detail) = &locker.detail {
        body = body.push(kv_row("Locker Detail", detail.as_str()));
    }

    container(body).width(Length::Fill).padding(16).style(theme::card_style).into()
}

fn view_web_enforcer(web: &WebEnforcerStatus) -> Element<'_, Message> {
    let kind = match web.kind {
        WebEnforcerKind::None => "none",
        WebEnforcerKind::DnsNftables => "dns_nftables",
        WebEnforcerKind::DnsPf => "dns_pf",
        WebEnforcerKind::DnsWfp => "dns_wfp",
        WebEnforcerKind::HostsFallback => "hosts_fallback",
    };
    let badge = active_badge(web.active);

    let mut body = column![
        subsystem_header("Web Enforcer", badge),
        kv_row("Kind", kind),
        kv_row("DNS Listen Addr", web.dns_listen_addr.as_deref().unwrap_or("—")),
    ]
    .spacing(8);

    if let Some(detail) = &web.detail {
        body = body.push(kv_row("Detail", detail.as_str()));
    }

    container(body).width(Length::Fill).padding(16).style(theme::card_style).into()
}

fn view_browser_enforcer(browser: &BrowserEnforcerStatus) -> Element<'_, Message> {
    let policy_badge = if browser.policy_active {
        pill_badge("Policy Active", theme::GREEN_ACTIVE)
    } else {
        pill_badge("Policy Inactive", theme::SLATE_DISABLED)
    };
    let hb_badge = if browser.heartbeat_enforcement_active {
        pill_badge("Heartbeat Enforced", theme::GREEN_ACTIVE)
    } else {
        pill_badge("Heartbeat Off", theme::SLATE_DISABLED)
    };

    let managed = if browser.managed_browsers.is_empty() {
        "—".to_owned()
    } else {
        let names: Vec<String> = browser.managed_browsers.iter().map(ToString::to_string).collect();
        names.join(", ")
    };

    let mut body = column![
        row![
            text("Browser Enforcer").size(16).color(theme::TEXT_PRIMARY),
            space::horizontal(),
            policy_badge,
            hb_badge,
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        kv_row("Managed Browsers", managed),
    ]
    .spacing(8);

    if browser.active_heartbeats.is_empty() {
        body = body.push(kv_row("Active Heartbeats", "None"));
    } else {
        let mut hb_col = column![text("Active Heartbeats").size(13).color(theme::TEXT_MUTED)].spacing(6);
        for hb in &browser.active_heartbeats {
            let (health_label, health_color) =
                if hb.healthy { ("healthy", theme::GREEN_ACTIVE) } else { ("stale", theme::RED_LOCKED) };
            hb_col = hb_col.push(
                row![
                    text(format!("{} v{}", hb.browser, hb.extension_version)).size(13).color(theme::TEXT_PRIMARY),
                    text(format!("age {}s", hb.age_secs)).size(12).color(theme::TEXT_MUTED),
                    space::horizontal(),
                    pill_badge(health_label, health_color),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            );
        }
        body = body.push(hb_col);
    }

    if let Some(detail) = &browser.detail {
        body = body.push(kv_row("Detail", detail.as_str()));
    }

    container(body).width(Length::Fill).padding(16).style(theme::card_style).into()
}

fn view_app_enforcer(app: &AppEnforcerStatus) -> Element<'_, Message> {
    let kind = match app.kind {
        AppEnforcerKind::None => "none",
        AppEnforcerKind::Fanotify => "fanotify",
        AppEnforcerKind::ProcConnector => "proc_connector",
        AppEnforcerKind::MacosProcessMonitor => "macos_process_monitor",
        AppEnforcerKind::WindowsProcessMonitor => "windows_process_monitor",
    };

    let mut body = column![
        subsystem_header("App Enforcer", active_badge(app.active)),
        kv_row("Kind", kind),
        kv_row("Blocked Executions", app.blocked_exec_count.to_string()),
    ]
    .spacing(8);

    if let Some(detail) = &app.detail {
        body = body.push(kv_row("Detail", detail.as_str()));
    }

    container(body).width(Length::Fill).padding(16).style(theme::card_style).into()
}

fn view_clock_guard(clock: &ClockGuardStatus) -> Element<'_, Message> {
    let mut header_row = row![text("Clock Guard").size(16).color(theme::TEXT_PRIMARY), space::horizontal()].spacing(8);
    if clock.tamper_detected {
        header_row = header_row.push(pill_badge("TAMPER DETECTED", theme::RED_LOCKED));
    }
    header_row = header_row.push(active_badge(clock.active)).align_y(Alignment::Center);

    let mut body = column![
        header_row,
        kv_row("Clock Jumps", clock.clock_jump_count.to_string()),
        kv_row("Clock Skew", format!("{}s", clock.clock_skew_secs)),
    ]
    .spacing(8);

    if let Some(detail) = &clock.detail {
        body = body.push(kv_row("Detail", detail.as_str()));
    }

    container(body).width(Length::Fill).padding(16).style(theme::card_style).into()
}

fn view_tamper_guard(tamper: &TamperGuardStatus) -> Element<'_, Message> {
    let mut body = column![
        subsystem_header("Tamper Guard", active_badge(tamper.active)),
        kv_row("Watched Paths", tamper.watched_paths.to_string()),
        kv_row("Immutable Paths", tamper.immutable_paths.to_string()),
        kv_row("Repairs Performed", tamper.repair_count.to_string()),
    ]
    .spacing(8);

    if let Some(detail) = &tamper.detail {
        body = body.push(kv_row("Detail", detail.as_str()));
    }

    container(body).width(Length::Fill).padding(16).style(theme::card_style).into()
}

fn view_window_tracker(daemon_wt: &WindowTrackerStatus, session_wt: WindowTrackerStatus) -> Element<'_, Message> {
    let session_summary = if session_wt.active {
        format!("{} (active)", session_wt.kind)
    } else {
        format!("{} (inactive)", session_wt.kind)
    };

    let mut body = column![
        subsystem_header("Window Tracker", active_badge(daemon_wt.active)),
        kv_row("Daemon Kind", daemon_wt.kind.to_string()),
        kv_row("GUI Session Tracker", session_summary),
    ]
    .spacing(8);

    if let Some(detail) = &daemon_wt.detail {
        body = body.push(kv_row("Daemon Detail", detail.as_str()));
    }
    if let Some(detail) = session_wt.detail {
        body = body.push(kv_row("Session Detail", detail));
    }

    container(body).width(Length::Fill).padding(16).style(theme::card_style).into()
}

fn subsystem_header<'a>(title: &'a str, badge: Element<'a, Message>) -> Element<'a, Message> {
    row![text(title).size(16).color(theme::TEXT_PRIMARY), space::horizontal(), badge].align_y(Alignment::Center).into()
}

fn active_badge<'a>(active: bool) -> Element<'a, Message> {
    if active { pill_badge("Active", theme::GREEN_ACTIVE) } else { pill_badge("Inactive", theme::SLATE_DISABLED) }
}
