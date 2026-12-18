//! Rule tester view (`bastionctl check`, `check-url`, `check-app` parity).

use iced::widget::{button, column, container, row, rule, space, text, text_input};
use iced::{Alignment, Element, Font, Length};

use super::{page_header, pill_badge};
use crate::app::{BastionApp, CheckResult, Message, TesterState, TesterTab};
use crate::theme;

/// Renders the Rule Tester page.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let tester = &app.tester;
    let header = page_header(
        "Rule Tester",
        Some("Query bastiond directly to test whether a domain, URL, or application is blocked".to_owned()),
    );

    let tabs = row![
        tab_button("Domain", tester.tab == TesterTab::Domain, Message::TesterTabChanged(TesterTab::Domain)),
        tab_button("URL", tester.tab == TesterTab::Url, Message::TesterTabChanged(TesterTab::Url)),
        tab_button("Application", tester.tab == TesterTab::App, Message::TesterTabChanged(TesterTab::App)),
    ]
    .spacing(8);

    let form_card = match tester.tab {
        TesterTab::Domain => view_domain_form(tester),
        TesterTab::Url => view_url_form(tester),
        TesterTab::App => view_app_form(tester),
    };

    let mut content = column![header, tabs, form_card].spacing(16).width(Length::Fill);

    if let Some(err) = &tester.error {
        content = content.push(
            container(text(err).size(13).color(theme::RED_LOCKED))
                .width(Length::Fill)
                .padding(14)
                .style(theme::elevated_card_style),
        );
    }

    if let Some(result) = &tester.result {
        content = content.push(view_result_card(result));
    }

    content.into()
}

fn tab_button(label: &str, active: bool, message: Message) -> Element<'_, Message> {
    button(text(label).size(13)).padding([8, 16]).style(theme::nav_button_style(active)).on_press(message).into()
}

fn view_domain_form(tester: &TesterState) -> Element<'_, Message> {
    let btn_label = if tester.running { "Checking..." } else { "Check Domain" };
    container(
        column![
            text("Domain Host").size(14).color(theme::TEXT_PRIMARY),
            row![
                text_input("e.g. www.reddit.com", &tester.domain_input)
                    .on_input(Message::TesterDomainInputChanged)
                    .on_submit(Message::TesterRunPressed)
                    .padding(10)
                    .style(theme::input_style)
                    .width(Length::Fill),
                button(text(btn_label).size(13))
                    .padding([10, 18])
                    .style(theme::primary_button_style)
                    .on_press_maybe((!tester.running).then_some(Message::TesterRunPressed)),
            ]
            .spacing(10),
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(18)
    .style(theme::card_style)
    .into()
}

fn view_url_form(tester: &TesterState) -> Element<'_, Message> {
    let btn_label = if tester.running { "Checking..." } else { "Check URL" };
    container(
        column![
            text("Full URL").size(14).color(theme::TEXT_PRIMARY),
            row![
                text_input("e.g. https://youtube.com/shorts/123", &tester.url_input)
                    .on_input(Message::TesterUrlInputChanged)
                    .on_submit(Message::TesterRunPressed)
                    .padding(10)
                    .style(theme::input_style)
                    .width(Length::Fill),
                button(text(btn_label).size(13))
                    .padding([10, 18])
                    .style(theme::primary_button_style)
                    .on_press_maybe((!tester.running).then_some(Message::TesterRunPressed)),
            ]
            .spacing(10),
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(18)
    .style(theme::card_style)
    .into()
}

fn view_app_form(tester: &TesterState) -> Element<'_, Message> {
    let btn_label = if tester.running { "Checking..." } else { "Check App" };
    container(
        column![
            text("Application Identifiers (provide at least one)").size(14).color(theme::TEXT_PRIMARY),
            app_field("Executable path", "/usr/bin/steam", &tester.app_exe, Message::TesterAppExeChanged),
            app_field("Process name (comm)", "steam", &tester.app_name, Message::TesterAppNameChanged),
            app_field("SHA-256 hex", "64-char sha256 digest", &tester.app_sha256, Message::TesterAppSha256Changed),
            app_field(
                "Flatpak ID",
                "com.valvesoftware.Steam",
                &tester.app_flatpak_id,
                Message::TesterAppFlatpakChanged
            ),
            app_field("Snap name", "steam", &tester.app_snap_name, Message::TesterAppSnapChanged),
            app_field(
                "AppImage path/name",
                "Obsidian.AppImage",
                &tester.app_appimage,
                Message::TesterAppAppImageChanged
            ),
            app_field("Desktop ID", "steam.desktop", &tester.app_desktop_id, Message::TesterAppDesktopChanged),
            row![
                space::horizontal(),
                button(text(btn_label).size(13))
                    .padding([10, 18])
                    .style(theme::primary_button_style)
                    .on_press_maybe((!tester.running).then_some(Message::TesterRunPressed)),
            ],
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(18)
    .style(theme::card_style)
    .into()
}

fn app_field<'a>(
    label: &'a str,
    placeholder: &'a str,
    value: &'a str,
    on_input: impl Fn(String) -> Message + 'a,
) -> Element<'a, Message> {
    row![
        text(label).size(13).color(theme::TEXT_MUTED).width(170),
        text_input(placeholder, value)
            .on_input(on_input)
            .on_submit(Message::TesterRunPressed)
            .padding(8)
            .style(theme::input_style)
            .width(Length::Fill),
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .into()
}

fn view_result_card(result: &CheckResult) -> Element<'_, Message> {
    let (badge_label, badge_color) =
        if result.blocked { ("BLOCKED", theme::RED_LOCKED) } else { ("ALLOWED", theme::GREEN_ACTIVE) };

    let mut col = column![
        row![
            text(&result.query_label).size(15).color(theme::TEXT_PRIMARY),
            space::horizontal(),
            pill_badge(badge_label, badge_color),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(10);

    if !result.matched_block_names.is_empty() || !result.matched_blocks.is_empty() {
        col = col.push(rule::horizontal(1));
        if !result.matched_block_names.is_empty() {
            col = col.push(
                text(format!("Matched Blocks: {}", result.matched_block_names.join(", ")))
                    .size(13)
                    .color(theme::TEXT_PRIMARY),
            );
        }
        if !result.matched_blocks.is_empty() {
            let ids: Vec<String> = result.matched_blocks.iter().map(ToString::to_string).collect();
            col = col.push(
                text(format!("Matched IDs: {}", ids.join(", ")))
                    .size(12)
                    .font(Font::MONOSPACE)
                    .color(theme::TEXT_MUTED),
            );
        }
    }

    container(col).width(Length::Fill).padding(18).style(theme::elevated_card_style).into()
}
