//! Rule tester view (`bastionctl check`, `check-url`, `check-app` parity).

use iced::widget::{button, column, container, row, rule, space, text, text_input};
use iced::{Alignment, Element, Length};

use super::{page_header, pill_badge};
use crate::app::{BastionApp, CheckResult, Message, TesterState, TesterTab};
use crate::theme::{self, Palette};

/// Renders the Rule Tester page.
pub fn view(app: &BastionApp) -> Element<'_, Message> {
    let p = app.palette();
    let tester = &app.tester;
    let header = page_header(
        p,
        "Rule Tester",
        Some("Check whether a domain, URL, or application matches an active block.".to_owned()),
    );

    let tabs = container(
        row![
            tab_button(p, "Domain", tester.tab == TesterTab::Domain, Message::TesterTabChanged(TesterTab::Domain)),
            tab_button(p, "URL", tester.tab == TesterTab::Url, Message::TesterTabChanged(TesterTab::Url)),
            tab_button(p, "Application", tester.tab == TesterTab::App, Message::TesterTabChanged(TesterTab::App)),
        ]
        .spacing(4),
    )
    .padding(3)
    .style(theme::card_style(p));

    let form_card = match tester.tab {
        TesterTab::Domain => view_domain_form(p, tester),
        TesterTab::Url => view_url_form(p, tester),
        TesterTab::App => view_app_form(p, tester),
    };

    let mut content = column![header, tabs, form_card].spacing(18).width(Length::Fill);

    if let Some(err) = &tester.error {
        content = content.push(
            container(text(err).size(13).color(p.danger))
                .width(Length::Fill)
                .padding(14)
                .style(theme::elevated_card_style(p)),
        );
    }

    if let Some(result) = &tester.result {
        content = content.push(view_result_card(p, result));
    }

    content.into()
}

fn tab_button(p: Palette, label: &str, active: bool, message: Message) -> Element<'_, Message> {
    button(text(label).size(12).font(if active { theme::FONT_SEMIBOLD } else { theme::FONT_MEDIUM }))
        .padding([7, 14])
        .style(theme::segmented_button_style(p, active))
        .on_press(message)
        .into()
}

fn view_domain_form(p: Palette, tester: &TesterState) -> Element<'_, Message> {
    let btn_label = if tester.running { "Checking..." } else { "Test" };
    container(
        column![
            text("Domain Host").size(13).font(theme::FONT_MEDIUM).color(p.text_muted),
            row![
                text_input("e.g. old.reddit.com", &tester.domain_input)
                    .on_input(Message::TesterDomainInputChanged)
                    .on_submit(Message::TesterRunPressed)
                    .padding(10)
                    .style(theme::input_style(p))
                    .width(Length::Fill),
                button(text(btn_label).size(13).font(theme::FONT_SEMIBOLD))
                    .padding([10, 22])
                    .style(theme::primary_button_style(p))
                    .on_press_maybe((!tester.running).then_some(Message::TesterRunPressed)),
            ]
            .spacing(10),
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(20)
    .style(theme::card_style(p))
    .into()
}

fn view_url_form(p: Palette, tester: &TesterState) -> Element<'_, Message> {
    let btn_label = if tester.running { "Checking..." } else { "Test" };
    container(
        column![
            text("Full URL").size(13).font(theme::FONT_MEDIUM).color(p.text_muted),
            row![
                text_input("e.g. https://youtube.com/shorts/123", &tester.url_input)
                    .on_input(Message::TesterUrlInputChanged)
                    .on_submit(Message::TesterRunPressed)
                    .padding(10)
                    .style(theme::input_style(p))
                    .width(Length::Fill),
                button(text(btn_label).size(13).font(theme::FONT_SEMIBOLD))
                    .padding([10, 22])
                    .style(theme::primary_button_style(p))
                    .on_press_maybe((!tester.running).then_some(Message::TesterRunPressed)),
            ]
            .spacing(10),
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(20)
    .style(theme::card_style(p))
    .into()
}

fn view_app_form(p: Palette, tester: &TesterState) -> Element<'_, Message> {
    let btn_label = if tester.running { "Checking..." } else { "Check App" };
    container(
        column![
            text("Application Identifiers (provide at least one)")
                .size(14)
                .font(theme::FONT_MEDIUM)
                .color(p.text_primary),
            app_field(p, "Executable path", "/usr/bin/steam", &tester.app_exe, Message::TesterAppExeChanged),
            app_field(p, "Process name (comm)", "steam", &tester.app_name, Message::TesterAppNameChanged),
            app_field(p, "SHA-256 hex", "64-char sha256 digest", &tester.app_sha256, Message::TesterAppSha256Changed),
            app_field(
                p,
                "Flatpak ID",
                "com.valvesoftware.Steam",
                &tester.app_flatpak_id,
                Message::TesterAppFlatpakChanged
            ),
            app_field(p, "Snap name", "steam", &tester.app_snap_name, Message::TesterAppSnapChanged),
            app_field(
                p,
                "AppImage path/name",
                "Obsidian.AppImage",
                &tester.app_appimage,
                Message::TesterAppAppImageChanged
            ),
            app_field(p, "Desktop ID", "steam.desktop", &tester.app_desktop_id, Message::TesterAppDesktopChanged),
            row![
                space::horizontal(),
                button(text(btn_label).size(13).font(theme::FONT_SEMIBOLD))
                    .padding([10, 20])
                    .style(theme::primary_button_style(p))
                    .on_press_maybe((!tester.running).then_some(Message::TesterRunPressed)),
            ],
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(20)
    .style(theme::card_style(p))
    .into()
}

fn app_field<'a>(
    p: Palette,
    label: &'a str,
    placeholder: &'a str,
    value: &'a str,
    on_input: impl Fn(String) -> Message + 'a,
) -> Element<'a, Message> {
    row![
        text(label).size(13).color(p.text_muted).width(170),
        text_input(placeholder, value)
            .on_input(on_input)
            .on_submit(Message::TesterRunPressed)
            .padding(8)
            .style(theme::input_style(p))
            .width(Length::Fill),
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .into()
}

fn view_result_card(p: Palette, result: &CheckResult) -> Element<'_, Message> {
    let (badge_label, badge_color) = if result.blocked { ("BLOCKED", p.danger) } else { ("ALLOWED", p.ok) };

    let mut col = column![
        row![
            column![
                text(badge_label).size(11).font(theme::FONT_BOLD).color(badge_color),
                text(&result.query_label).size(15).font(theme::FONT_SEMIBOLD).color(p.text_primary),
            ]
            .spacing(3),
            space::horizontal(),
            pill_badge(if result.blocked { "Enforced" } else { "Clear" }, badge_color),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(10);

    if !result.matched_block_names.is_empty() || !result.matched_blocks.is_empty() {
        col = col.push(rule::horizontal(1).style(theme::rule_style(p)));
        if !result.matched_block_names.is_empty() {
            col = col.push(
                text(format!("Matched Blocks: {}", result.matched_block_names.join(", ")))
                    .size(13)
                    .color(p.text_primary),
            );
        }
        if !result.matched_blocks.is_empty() {
            let ids: Vec<String> = result.matched_blocks.iter().map(ToString::to_string).collect();
            col = col.push(
                text(format!("Matched IDs: {}", ids.join(", "))).size(12).font(theme::FONT_MONO).color(p.text_muted),
            );
        }
    }

    container(col).width(Length::Fill).padding(18).style(theme::elevated_card_style(p)).into()
}
