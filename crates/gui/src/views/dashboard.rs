//! Overview dashboard view with hero enforcement banner, hairline KPI strip, and subsystem matrix.

use bastion_ipc::{AppAllowanceTrackingMode, AppEnforcerKind, DaemonStatus, WebEnforcerKind, WindowTrackerStatus};
use iced::widget::{button, column, container, row, rule, space, text};
use iced::{Alignment, Color, Element, Length};

use super::{
    format_frozen_mode, format_remaining_secs, format_session_locker_kind, page_header, view_disconnected_card,
};
use crate::app::{BastionApp, Message, Page};
use crate::extension_prompt;
use crate::theme::{self, Palette};

/// Renders the Overview dashboard page.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let p = app.palette();
    let header = row![
        page_header(p, "Overview", Some("Live enforcement status, active locks, and system guardrails.".to_owned())),
        button(text("Manage Blocks →").size(12).font(theme::FONT_MEDIUM))
            .padding([7, 13])
            .style(theme::secondary_button_style(p))
            .on_press(Message::Navigate(Page::Blocks)),
    ]
    .spacing(16)
    .align_y(Alignment::Center);

    let Some(snapshot) = &app.snapshot else {
        return column![header, view_disconnected_card(app)].spacing(20).width(Length::Fill).into();
    };

    let status = &snapshot.status;
    let session_tracker = app.window_tracker.status();

    column![
        header,
        view_hero_banner(app, p, status),
        view_kpi_strip(p, status),
        view_subsystem_matrix(p, status, &session_tracker),
    ]
    .spacing(22)
    .width(Length::Fill)
    .into()
}

fn view_hero_banner<'a>(app: &BastionApp, p: Palette, status: &'a DaemonStatus) -> Element<'a, Message> {
    let (eyebrow, heading, sub, timer_val, timer_label, dot_color) = if status.frozen.active {
        let mode = status.frozen.mode.map_or_else(|| "Unknown", format_frozen_mode);
        (
            "Lockdown Active".to_owned(),
            format!("Full session lockdown ({mode})"),
            "Non-cancellable session enforcement is active until the timer expires.".to_owned(),
            format_remaining_secs(status.frozen.remaining_secs),
            "until lockdown expires".to_owned(),
            p.danger,
        )
    } else if status.locked_block_count > 0 {
        (
            "Enforcement Locked".to_owned(),
            format!("{} locked · {} active", status.locked_block_count, status.active_block_count),
            "Active locks prevent weakening changes until proof or timer expiry.".to_owned(),
            format!("{}/{}", status.active_block_count, status.block_count),
            "blocks active".to_owned(),
            p.accent,
        )
    } else if status.active_block_count > 0 {
        (
            "Guarding".to_owned(),
            format!("{} active block(s) enforcing", status.active_block_count),
            "Web, browser, and application rules are holding steady.".to_owned(),
            format!("{}/{}", status.active_block_count, status.block_count),
            "blocks active".to_owned(),
            p.ok,
        )
    } else {
        (
            "Standby".to_owned(),
            "All quiet · no blocks enforcing".to_owned(),
            "Configure a block or start Lockdown to begin an enforcement session.".to_owned(),
            format!("{}", status.block_count),
            "configured blocks".to_owned(),
            p.idle,
        )
    };

    let left = row![
        theme::bastion_emblem(52.0, p, app.sidebar_eye_color()),
        column![
            row![
                theme::status_dot(6.0, dot_color),
                text(eyebrow.to_uppercase()).size(11).font(theme::FONT_SEMIBOLD).color(dot_color),
            ]
            .spacing(7)
            .align_y(Alignment::Center),
            text(heading).size(19).font(theme::FONT_SEMIBOLD).color(p.text_primary),
            text(sub).size(13).color(p.text_secondary),
        ]
        .spacing(4),
    ]
    .spacing(16)
    .align_y(Alignment::Center)
    .width(Length::Fill);

    let right = column![
        text(timer_val).size(26).font(theme::FONT_MONO).color(p.text_primary),
        text(timer_label).size(11).color(p.text_muted),
    ]
    .spacing(2)
    .align_x(Alignment::End);

    container(row![left, right].spacing(20).align_y(Alignment::Center))
        .width(Length::Fill)
        .padding([20, 22])
        .style(theme::hero_card_style(p))
        .into()
}

fn view_kpi_strip(p: Palette, status: &DaemonStatus) -> Element<'_, Message> {
    container(
        row![
            kpi_cell(
                p,
                "Active Blocks",
                status.active_block_count.to_string(),
                format!("of {} configured", status.block_count),
                if status.active_block_count > 0 { p.ok } else { p.idle },
            ),
            rule::vertical(1).style(theme::rule_style(p)),
            kpi_cell(
                p,
                "Locked Rules",
                status.locked_block_count.to_string(),
                if status.locked_block_count > 0 { "protected by lock" } else { "none locked" }.to_owned(),
                if status.locked_block_count > 0 { p.accent } else { p.idle },
            ),
            rule::vertical(1).style(theme::rule_style(p)),
            kpi_cell(
                p,
                "Allowances",
                status.active_allowance_count.to_string(),
                "daily budgets active".to_owned(),
                if status.active_allowance_count > 0 { p.warn } else { p.idle },
            ),
            rule::vertical(1).style(theme::rule_style(p)),
            kpi_cell(
                p,
                "Active Breaks",
                status.active_break_count.to_string(),
                "Pomodoro cycles running".to_owned(),
                if status.active_break_count > 0 { p.ok } else { p.idle },
            ),
        ]
        .width(Length::Fill)
        .height(Length::Shrink),
    )
    .width(Length::Fill)
    .style(theme::kpi_strip_style(p))
    .into()
}

fn kpi_cell(p: Palette, label: &str, value: String, meta: String, dot_color: Color) -> Element<'_, Message> {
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
    .padding([16, 18])
    .style(theme::kpi_cell_style(p))
    .into()
}

fn view_subsystem_matrix(
    p: Palette,
    status: &DaemonStatus,
    session_tracker: &WindowTrackerStatus,
) -> Element<'static, Message> {
    let web_detail = match status.web_enforcer.kind {
        WebEnforcerKind::None => "Disabled".to_owned(),
        WebEnforcerKind::DnsNftables => status
            .web_enforcer
            .dns_listen_addr
            .as_deref()
            .map_or_else(|| "DNS forwarder + nftables".to_owned(), |addr| format!("DNS {addr} + nftables")),
        WebEnforcerKind::DnsPf => "DNS forwarder + pf".to_owned(),
        WebEnforcerKind::DnsWfp => "DNS forwarder + WFP".to_owned(),
        WebEnforcerKind::HostsFallback => "Hosts file fallback".to_owned(),
    };
    let (browser_detail, browser_state) = browser_summary(status, p);
    let app_detail = app_enforcer_detail(status);
    let (tracker_detail, tracker_state) =
        if status.app_allowance_tracking_mode == AppAllowanceTrackingMode::ProcFallback {
            ("Using /proc fallback (counts running apps)".to_owned(), ("Fallback", p.warn))
        } else if status.window_tracker.active {
            (format!("Daemon: {}", status.window_tracker.kind), ("Tracking", p.ok))
        } else if session_tracker.active {
            (format!("GUI session: {}", session_tracker.kind), ("Tracking", p.ok))
        } else {
            ("No active window tracker".to_owned(), ("Standby", p.idle))
        };
    let tamper_detail = format!(
        "{} watched · {} immutable · {} repairs",
        status.tamper_guard.watched_paths, status.tamper_guard.immutable_paths, status.tamper_guard.repair_count
    );
    let clock_state = if status.clock_guard.tamper_detected {
        ("Tamper", p.danger)
    } else if status.clock_guard.active {
        ("Verified", p.ok)
    } else {
        ("Standby", p.idle)
    };
    let clock_detail =
        format!("{} jump(s) · {}s skew", status.clock_guard.clock_jump_count, status.clock_guard.clock_skew_secs);
    let frozen_state = if status.frozen.active { ("Active", p.danger) } else { ("Standby", p.idle) };
    let frozen_detail = if status.frozen.active {
        status.frozen.mode.map_or_else(|| "Session locked".to_owned(), |m| format!("Mode: {}", format_frozen_mode(m)))
    } else {
        format!("Locker: {}", format_session_locker_kind(status.session_locker.kind))
    };
    let daemon_detail = format!("bastiond v{} · protocol v{}", status.daemon_version, status.protocol_version);

    let head = row![
        text("SYSTEM ENFORCEMENT").size(11).font(theme::FONT_SEMIBOLD).color(p.text_muted),
        space::horizontal(),
        text("8 / 8 subsystems reported").size(12).color(p.text_muted),
    ]
    .align_y(Alignment::Center);

    let grid = column![
        row![
            subsystem_cell(p, "Web Enforcer", web_detail, active_state(p, status.web_enforcer.active)),
            subsystem_cell(p, "Browser Extension", browser_detail, browser_state),
        ]
        .spacing(1),
        rule::horizontal(1).style(theme::rule_style(p)),
        row![
            subsystem_cell(p, "App Enforcer", app_detail, active_state(p, status.app_enforcer.active)),
            subsystem_cell(p, "Window Tracker", tracker_detail, tracker_state),
        ]
        .spacing(1),
        rule::horizontal(1).style(theme::rule_style(p)),
        row![
            subsystem_cell(
                p,
                "Tamper Guard",
                tamper_detail,
                if status.tamper_guard.active { ("Protected", p.ok) } else { ("Standby", p.idle) },
            ),
            subsystem_cell(p, "Clock Guard", clock_detail, clock_state),
        ]
        .spacing(1),
        rule::horizontal(1).style(theme::rule_style(p)),
        row![
            subsystem_cell(p, "Lockdown", frozen_detail, frozen_state),
            subsystem_cell(p, "Daemon", daemon_detail, ("Healthy", p.ok)),
        ]
        .spacing(1),
    ];

    column![head, container(grid).width(Length::Fill).style(theme::list_container_style(p))]
        .spacing(10)
        .width(Length::Fill)
        .into()
}

fn browser_summary(status: &DaemonStatus, p: Palette) -> (String, (&'static str, Color)) {
    let prompts = &status.browser_enforcer.extension_prompts;
    if !prompts.is_empty() {
        let detail = prompts
            .iter()
            .map(|prompt| {
                let browser = prompt.browser.display_name();
                match prompt.state {
                    bastion_ipc::ExtensionPromptState::Missing => format!(
                        "{browser}: install extension · {} left",
                        extension_prompt::format_countdown(prompt.grace_remaining_secs)
                    ),
                    bastion_ipc::ExtensionPromptState::Disabled => format!(
                        "{browser}: enable extension · {} left",
                        extension_prompt::format_countdown(prompt.grace_remaining_secs)
                    ),
                    bastion_ipc::ExtensionPromptState::Expired => {
                        format!("{browser}: closed without extension")
                    }
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        let state = if prompts.iter().any(|prompt| prompt.state == bastion_ipc::ExtensionPromptState::Expired) {
            ("Closed", p.danger)
        } else {
            ("Warning", p.warn)
        };
        return (detail, state);
    }

    let hb_count = status.browser_enforcer.active_heartbeats.len();
    let healthy_count = status.browser_enforcer.active_heartbeats.iter().filter(|h| h.healthy).count();
    let detail = if hb_count == 0 {
        format!("{} managed browser(s) · no heartbeat", status.browser_enforcer.managed_browsers.len())
    } else {
        format!("{healthy_count}/{hb_count} extension heartbeat(s) healthy")
    };
    let state =
        if status.browser_enforcer.policy_active || healthy_count > 0 { ("Synced", p.ok) } else { ("Standby", p.idle) };
    (detail, state)
}

fn app_enforcer_detail(status: &DaemonStatus) -> String {
    match status.app_enforcer.kind {
        AppEnforcerKind::None => "Disabled".to_owned(),
        AppEnforcerKind::Fanotify => format!("fanotify · {} blocked execs", status.app_enforcer.blocked_exec_count),
        AppEnforcerKind::ProcConnector => {
            format!("proc_connector · {} blocked execs", status.app_enforcer.blocked_exec_count)
        }
        AppEnforcerKind::MacosProcessMonitor | AppEnforcerKind::WindowsProcessMonitor => {
            format!("Process monitor · {} blocked", status.app_enforcer.blocked_exec_count)
        }
    }
}

fn active_state(p: Palette, active: bool) -> (&'static str, Color) {
    if active { ("Active", p.ok) } else { ("Standby", p.idle) }
}

fn subsystem_cell<'a>(p: Palette, name: &'a str, detail: String, state: (&'static str, Color)) -> Element<'a, Message> {
    row![
        theme::status_dot(7.0, state.1),
        column![
            text(name).size(13).font(theme::FONT_MEDIUM).color(p.text_primary),
            text(detail).size(11).color(p.text_muted),
        ]
        .spacing(2)
        .width(Length::Fill),
        text(state.0).size(12).font(theme::FONT_MEDIUM).color(state.1),
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .width(Length::Fill)
    .padding([13, 16])
    .into()
}

#[cfg(test)]
mod tests {
    use bastion_ipc::{
        AppAllowanceTrackingMode, AppEnforcerStatus, BrowserEnforcerStatus, BrowserExtensionPrompt, ClockGuardStatus,
        DaemonStatus, ExtensionPromptState, FrozenStatus, PROTOCOL_VERSION, SessionLockerStatus, TamperGuardStatus,
        WebEnforcerStatus, WindowTrackerStatus,
    };

    use super::browser_summary;
    use crate::settings::ThemePreset;
    use crate::theme;

    fn status_with_prompt(prompt: BrowserExtensionPrompt) -> DaemonStatus {
        DaemonStatus {
            daemon_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "boot-test".to_owned(),
            now: jiff::Timestamp::UNIX_EPOCH,
            block_count: 1,
            active_block_count: 1,
            locked_block_count: 0,
            web_enforcer: WebEnforcerStatus::default(),
            browser_enforcer: BrowserEnforcerStatus {
                policy_active: true,
                extension_prompts: vec![prompt],
                ..BrowserEnforcerStatus::default()
            },
            app_enforcer: AppEnforcerStatus::default(),
            clock_guard: ClockGuardStatus::default(),
            tamper_guard: TamperGuardStatus::default(),
            frozen: FrozenStatus::default(),
            session_locker: SessionLockerStatus::default(),
            window_tracker: WindowTrackerStatus::default(),
            app_allowance_tracking_mode: AppAllowanceTrackingMode::ForegroundOnly,
            active_allowance_count: 0,
            active_break_count: 0,
        }
    }

    fn prompt(state: ExtensionPromptState, remaining: u64) -> BrowserExtensionPrompt {
        BrowserExtensionPrompt {
            browser: bastion_platform::BrowserKind::Chrome,
            state,
            ever_connected: state != ExtensionPromptState::Missing,
            grace_total_secs: 300,
            grace_remaining_secs: remaining,
            deadline_at_secs: Some(1_800_000_000),
            locked_block_active: false,
            heartbeat_age_secs: None,
            profiles: Vec::new(),
        }
    }

    #[test]
    fn dashboard_browser_cell_warns_with_browser_name_and_countdown() {
        let p = theme::palette(ThemePreset::ObsidianEmber);
        let (missing_detail, missing_state) =
            browser_summary(&status_with_prompt(prompt(ExtensionPromptState::Missing, 298)), p);
        assert_eq!(missing_state, ("Warning", p.warn));
        assert_eq!(missing_detail, "Chrome: install extension · 4:58 left");

        let (disabled_detail, disabled_state) =
            browser_summary(&status_with_prompt(prompt(ExtensionPromptState::Disabled, 59)), p);
        assert_eq!(disabled_state, ("Warning", p.warn));
        assert_eq!(disabled_detail, "Chrome: enable extension · 0:59 left");

        let (expired_detail, expired_state) =
            browser_summary(&status_with_prompt(prompt(ExtensionPromptState::Expired, 0)), p);
        assert_eq!(expired_state, ("Closed", p.danger));
        assert_eq!(expired_detail, "Chrome: closed without extension");
    }
}
