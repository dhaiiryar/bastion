//! Lock configuration and unlock/proof modal dialogs (`bastionctl lock ...` parity).

use bastion_core::lock::{MAX_RANDOM_TEXT_LEN, MIN_RANDOM_TEXT_LEN};
use bastion_ipc::{BrowserExtensionPrompt, ExtensionPromptState, LockInfo};
use iced::widget::{button, checkbox, column, container, radio, row, rule, scrollable, space, text, text_input};
use iced::{Alignment, Color, Element, Length};

use super::pill_badge;
use crate::app::{ExtensionEpisodeKey, LockDialogState, LockKind, Message, ProofAction, ProofDialogState};
use crate::extension_prompt;
use crate::theme::{self, Palette};

/// Renders the modal dialog for locking a block.
pub fn view_lock_dialog(dialog: &LockDialogState, p: Palette) -> Element<'_, Message> {
    let mut kinds_row = row![].spacing(12);
    for kind in LockKind::ALL {
        kinds_row = kinds_row
            .push(radio(kind.label(), kind, Some(dialog.kind), Message::LockKindChanged).style(theme::radio_style(p)));
    }

    let params = view_lock_params(dialog, p);
    let live_hint = dialog.validation_hint();
    let can_submit = !dialog.submitting && live_hint.is_none();

    let mut card = column![
        row![
            text(format!("Lock `{}`", dialog.block_name)).size(18).font(theme::FONT_SEMIBOLD).color(p.text_primary),
            space::horizontal(),
            pill_badge(dialog.kind.label(), p.danger),
        ]
        .align_y(Alignment::Center),
        rule::horizontal(1).style(theme::rule_style(p)),
        kinds_row.wrap().vertical_spacing(8),
        params,
    ]
    .spacing(14);

    if let Some(err) = &dialog.error {
        card = card.push(text(err.as_str()).size(12).color(p.danger));
    } else if let Some(hint) = live_hint {
        card = card.push(text(hint).size(12).color(p.danger));
    }

    let submit_label = if dialog.submitting { "Locking..." } else { "Apply Lock" };
    card = card.push(
        row![
            space::horizontal(),
            button(text("Cancel").size(13).font(theme::FONT_MEDIUM))
                .padding([8, 14])
                .style(theme::secondary_button_style(p))
                .on_press_maybe((!dialog.submitting).then_some(Message::LockCancelPressed)),
            button(text(submit_label).size(13).font(theme::FONT_SEMIBOLD))
                .padding([8, 16])
                .style(theme::danger_button_style(p))
                .on_press_maybe(can_submit.then_some(Message::LockSubmitPressed)),
        ]
        .spacing(10),
    );

    container(scrollable(card).height(Length::Shrink))
        .width(Length::Fill)
        .max_width(540)
        .padding(22)
        .style(theme::modal_card_style(p))
        .into()
}

fn view_lock_params(dialog: &LockDialogState, p: Palette) -> Element<'_, Message> {
    match dialog.kind {
        LockKind::Timer => {
            let presets = row![
                timer_preset(p, &dialog.duration_input, "15m"),
                timer_preset(p, &dialog.duration_input, "30m"),
                timer_preset(p, &dialog.duration_input, "1h"),
                timer_preset(p, &dialog.duration_input, "2h"),
                timer_preset(p, &dialog.duration_input, "4h"),
                timer_preset(p, &dialog.duration_input, "24h"),
            ]
            .spacing(8);

            column![
                text("Duration (e.g. 30m, 2h, 1h30m, 3600):").size(13).color(p.text_muted),
                text_input("30m", &dialog.duration_input)
                    .on_input(Message::LockDurationChanged)
                    .on_submit(Message::LockSubmitPressed)
                    .padding(9)
                    .style(theme::input_style(p)),
                presets,
            ]
            .spacing(8)
            .into()
        }
        LockKind::Until => column![
            text("End timestamp (RFC 3339 UTC, e.g. 2027-01-01T00:00:00Z):").size(13).color(p.text_muted),
            text_input("2027-01-01T00:00:00Z", &dialog.until_input)
                .on_input(Message::LockUntilChanged)
                .on_submit(Message::LockSubmitPressed)
                .padding(9)
                .style(theme::input_style(p)),
        ]
        .spacing(8)
        .into(),
        LockKind::RandomText => column![
            text(format!("Challenge length ({MIN_RANDOM_TEXT_LEN}..={MAX_RANDOM_TEXT_LEN}):"))
                .size(13)
                .color(p.text_muted),
            text_input("64", &dialog.random_len_input)
                .on_input(Message::LockRandomLenChanged)
                .on_submit(Message::LockSubmitPressed)
                .padding(9)
                .style(theme::input_style(p)),
            text("To unlock early, you will have to type back a freshly generated random string of this length.")
                .size(12)
                .color(p.text_muted),
        ]
        .spacing(8)
        .into(),
        LockKind::Restart => container(
            text("Locks this block until the machine reboots (tracked against the kernel boot ID). No password or challenge can unlock it early.")
                .size(13)
                .color(p.text_muted),
        )
        .width(Length::Fill)
        .padding(12)
        .style(theme::elevated_card_style(p))
        .into(),
        LockKind::Password => column![
            text("Password:").size(13).color(p.text_muted),
            text_input("Enter password", &dialog.password_input)
                .secure(!dialog.show_password)
                .on_input(Message::LockPasswordChanged)
                .padding(9)
                .style(theme::input_style(p)),
            text("Confirm Password:").size(13).color(p.text_muted),
            text_input("Confirm password", &dialog.password_confirm)
                .secure(!dialog.show_password)
                .on_input(Message::LockPasswordConfirmChanged)
                .on_submit(Message::LockSubmitPressed)
                .padding(9)
                .style(theme::input_style(p)),
            checkbox(dialog.show_password)
                .label("Show password")
                .on_toggle(Message::LockToggleShowPassword)
                .style(theme::checkbox_style(p)),
        ]
        .spacing(8)
        .into(),
    }
}

fn timer_preset<'a>(p: Palette, current: &str, value: &'a str) -> Element<'a, Message> {
    button(text(value).size(12).font(theme::FONT_MEDIUM))
        .padding([5, 10])
        .style(theme::preset_button_style(p, current.trim() == value))
        .on_press(Message::LockDurationPreset(value.to_owned()))
        .into()
}

/// Renders the modal dialog for unlocking, disabling, deleting, or saving a weakening edit.
pub fn view_proof_dialog(dialog: &ProofDialogState, p: Palette) -> Element<'_, Message> {
    let mut card = column![
        row![
            text(dialog.action.title()).size(18).font(theme::FONT_SEMIBOLD).color(p.text_primary),
            space::horizontal(),
            pill_badge(dialog.block_name.as_str(), p.accent),
        ]
        .align_y(Alignment::Center),
        rule::horizontal(1).style(theme::rule_style(p)),
    ]
    .spacing(12);

    if dialog.schedule_lock {
        card = card.push(
            container(
                text("Note: Schedule Lock is enabled on this block. While a scheduled slot is active, weakening changes are blocked even with proof.")
                    .size(12)
                    .color(p.warn),
            )
            .width(Length::Fill)
            .padding(10)
            .style(theme::elevated_card_style(p)),
        );
    }

    card = card.push(view_proof_body(dialog, p));

    if let Some(err) = &dialog.error {
        card = card.push(text(err).size(12).color(p.danger));
    }

    let proof_ready = dialog.build_proof().is_ok();
    let can_submit = !dialog.submitting && !dialog.challenge_loading && proof_ready;
    let submit_label = if dialog.submitting { "Working..." } else { dialog.action.submit_label() };

    let submit_btn = if matches!(dialog.action, ProofAction::Delete) {
        button(text(submit_label).size(13).font(theme::FONT_SEMIBOLD))
            .padding([8, 16])
            .style(theme::danger_button_style(p))
            .on_press_maybe(can_submit.then_some(Message::ProofSubmitPressed))
    } else {
        button(text(submit_label).size(13).font(theme::FONT_SEMIBOLD))
            .padding([8, 16])
            .style(theme::primary_button_style(p))
            .on_press_maybe(can_submit.then_some(Message::ProofSubmitPressed))
    };

    card = card.push(
        row![
            space::horizontal(),
            button(text("Cancel").size(13).font(theme::FONT_MEDIUM))
                .padding([8, 14])
                .style(theme::secondary_button_style(p))
                .on_press_maybe((!dialog.submitting).then_some(Message::ProofCancelPressed)),
            submit_btn,
        ]
        .spacing(10),
    );

    container(scrollable(card).height(Length::Shrink))
        .width(Length::Fill)
        .max_width(560)
        .padding(22)
        .style(theme::modal_card_style(p))
        .into()
}

fn view_proof_body(dialog: &ProofDialogState, p: Palette) -> Element<'_, Message> {
    match &dialog.lock {
        LockInfo::RandomText { length } => view_random_text_proof(dialog, p, *length),
        LockInfo::Password => column![
            text("Enter the lock password to authorize this action:").size(13).color(p.text_muted),
            text_input("Password", &dialog.password_input)
                .secure(!dialog.show_password)
                .on_input(Message::ProofPasswordChanged)
                .on_submit(Message::ProofSubmitPressed)
                .padding(9)
                .style(theme::input_style(p)),
            checkbox(dialog.show_password)
                .label("Show password")
                .on_toggle(Message::ProofToggleShowPassword)
                .style(theme::checkbox_style(p)),
        ]
        .spacing(8)
        .into(),
        LockInfo::Until { end } => container(
            text(format!("This block is timer-locked until {end}. You can submit to check whether the lock has expired."))
                .size(13)
                .color(p.text_muted),
        )
        .width(Length::Fill)
        .padding(12)
        .style(theme::elevated_card_style(p))
        .into(),
        LockInfo::Restart { boot_id } => container(
            text(format!("This block is restart-locked to boot ID `{boot_id}`. You can submit to check whether the system has rebooted."))
                .size(13)
                .color(p.text_muted),
        )
        .width(Length::Fill)
        .padding(12)
        .style(theme::elevated_card_style(p))
        .into(),
        LockInfo::None => view_unlocked_proof_prompt(dialog, p),
    }
}

fn view_random_text_proof(dialog: &ProofDialogState, p: Palette, length: u16) -> Element<'_, Message> {
    let mut col = column![
        row![
            text(format!("Type the {length}-character challenge below exactly:")).size(13).color(p.text_muted),
            space::horizontal(),
            button(text("New Challenge").size(12).font(theme::FONT_MEDIUM))
                .padding([4, 10])
                .style(theme::secondary_button_style(p))
                .on_press_maybe((!dialog.challenge_loading).then_some(Message::ProofRefreshChallenge)),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(8);

    if dialog.challenge_loading {
        col = col.push(
            container(text("Requesting challenge from bastiond...").size(13).color(p.text_muted))
                .width(Length::Fill)
                .padding(12)
                .style(theme::elevated_card_style(p)),
        );
    } else if let Some((_, challenge_text)) = &dialog.challenge {
        let typed_chars = dialog.typed_input.chars().count();
        let expected_chars = challenge_text.chars().count();
        let matches = dialog.typed_input == *challenge_text;
        let progress_color = if matches { p.ok } else { p.text_muted };

        col = col
            .push(
                container(
                    scrollable(
                        text(challenge_text)
                            .size(13)
                            .font(theme::FONT_MONO)
                            .color(p.text_primary)
                            .wrapping(text::Wrapping::Glyph)
                            .width(Length::Fill),
                    )
                    .width(Length::Fill)
                    .height(Length::Shrink),
                )
                .width(Length::Fill)
                .max_height(180)
                .padding(12)
                .style(theme::elevated_card_style(p)),
            )
            .push(
                text_input("Type challenge text here...", &dialog.typed_input)
                    .on_input(Message::ProofTypedChanged)
                    .on_submit(Message::ProofSubmitPressed)
                    .padding(9)
                    .style(theme::input_style(p)),
            )
            .push(
                text(format!("Progress: {typed_chars} / {expected_chars} characters")).size(12).color(progress_color),
            );
    }
    col.into()
}

fn view_unlocked_proof_prompt(dialog: &ProofDialogState, p: Palette) -> Element<'_, Message> {
    let prompt = match (dialog.schedule_lock, &dialog.action) {
        (true, ProofAction::Delete) => format!(
            "No separate lock is set, but `{}` is protected by Schedule Lock while its schedule is active. Deleting it is only allowed outside active schedule slots. Permanently delete `{}`?",
            dialog.block_name, dialog.block_name
        ),
        (true, ProofAction::Disable) => format!(
            "No separate lock is set, but `{}` is protected by Schedule Lock while its schedule is active. Disabling it is only allowed outside active schedule slots. Attempt to disable `{}`?",
            dialog.block_name, dialog.block_name
        ),
        (true, ProofAction::SaveWeakeningEdit(_)) => format!(
            "No separate lock is set, but `{}` is protected by Schedule Lock while its schedule is active. Attempt to apply changes to `{}`?",
            dialog.block_name, dialog.block_name
        ),
        (false, ProofAction::Delete) => {
            format!("Are you sure you want to permanently delete `{}`?", dialog.block_name)
        }
        (false, ProofAction::Disable) => format!("Disable block `{}`?", dialog.block_name),
        (false, ProofAction::SaveWeakeningEdit(_)) => format!("Apply changes to `{}`?", dialog.block_name),
        (_, ProofAction::Unlock) => format!("No lock is currently configured on `{}`.", dialog.block_name),
    };
    container(text(prompt).size(13).color(p.text_primary))
        .width(Length::Fill)
        .padding(12)
        .style(theme::elevated_card_style(p))
        .into()
}

/// Renders the browser-specific missing/disabled/expired extension prompt dialog.
pub fn view_extension_prompt_dialog(prompt: &BrowserExtensionPrompt, p: Palette) -> Element<'_, Message> {
    let instructions = extension_prompt::prompt_instructions(prompt);
    let key = ExtensionEpisodeKey::of(prompt);
    let accent = if prompt.state == ExtensionPromptState::Expired { p.danger } else { p.warn };
    let badge_label = match prompt.state {
        ExtensionPromptState::Missing => "Extension missing",
        ExtensionPromptState::Disabled => "Extension disabled",
        ExtensionPromptState::Expired => "Browser closed",
    };
    let browser = extension_prompt::browser_label(prompt.browser);

    let mut card = column![
        row![
            text("BROWSER EXTENSION").size(10).font(theme::FONT_SEMIBOLD).color(p.text_muted),
            space::horizontal(),
            pill_badge(badge_label, accent),
        ]
        .align_y(Alignment::Center),
        text(instructions.title.clone()).size(20).font(theme::FONT_BOLD).color(p.text_primary),
        text(instructions.body.clone()).size(13).color(p.text_secondary),
    ]
    .spacing(10);

    card = card.push(view_extension_prompt_tile(prompt, &instructions, browser, accent, p));

    if !instructions.enable_steps.is_empty() {
        card = card.push(text("ENABLE THE EXTENSION").size(10).font(theme::FONT_SEMIBOLD).color(p.text_muted));
        card = card.push(view_numbered_steps(&instructions.enable_steps, p));
    }
    if !instructions.install_steps.is_empty() {
        let label = if instructions.enable_steps.is_empty() {
            "INSTALL THE EXTENSION"
        } else {
            "IF IT IS STILL MISSING, REINSTALL"
        };
        card = card.push(text(label).size(10).font(theme::FONT_SEMIBOLD).color(p.text_muted));
        card = card.push(view_numbered_steps(&instructions.install_steps, p));
        card = card.push(
            container(
                column![
                    text("SELECT THIS INSTALLED PATH").size(10).font(theme::FONT_SEMIBOLD).color(p.text_muted),
                    text(instructions.install_path.clone()).size(12).font(theme::FONT_MONO).color(p.text_primary),
                ]
                .spacing(4),
            )
            .width(Length::Fill)
            .padding([9, 11])
            .style(theme::list_container_style(p)),
        );
    }
    if let Some(note) = &instructions.note {
        card = card.push(text(note.clone()).size(12).color(p.warn));
    }
    if prompt.locked_block_active {
        let locked = format!(
            "This block is locked until its lock expires. The countdown keeps running and {browser} closes when it ends."
        );
        card = card.push(
            container(text(locked).size(12).color(accent))
                .width(Length::Fill)
                .padding([10, 12])
                .style(theme::warning_tile_style(accent)),
        );
    }

    let dismiss = Message::DismissExtensionPrompt { browser: key.browser, deadline_at_secs: key.deadline_at_secs };
    let copy = Message::CopyExtensionSteps(extension_prompt::prompt_copy_text(prompt));
    card = card.push(
        row![
            text("Timer keeps running if dismissed.").size(12).color(p.text_muted).width(Length::Fill),
            button(text("Dismiss").size(13).font(theme::FONT_MEDIUM))
                .padding([8, 14])
                .style(theme::secondary_button_style(p))
                .on_press(dismiss),
            button(text("Copy steps").size(13).font(theme::FONT_SEMIBOLD))
                .padding([8, 16])
                .style(theme::primary_button_style(p))
                .on_press(copy),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    );

    container(scrollable(card).height(Length::Shrink))
        .width(Length::Fill)
        .max_width(580)
        .padding(22)
        .style(theme::modal_card_style(p))
        .into()
}

fn view_extension_prompt_tile(
    prompt: &BrowserExtensionPrompt,
    instructions: &extension_prompt::PromptInstructions,
    browser: &str,
    accent: Color,
    p: Palette,
) -> Element<'static, Message> {
    if prompt.state == ExtensionPromptState::Expired {
        return container(
            text(format!(
                "Install the extension, then reopen {browser}. {browser} reconnects only after the extension loads."
            ))
            .size(13)
            .color(p.text_primary),
        )
        .width(Length::Fill)
        .padding([14, 16])
        .style(theme::warning_tile_style(accent))
        .into();
    }
    container(
        row![
            text(instructions.countdown.clone()).size(32).font(theme::FONT_BOLD).color(accent),
            column![
                text("TIME REMAINING").size(10).font(theme::FONT_SEMIBOLD).color(p.text_muted),
                text(format!("{browser} closes when this reaches 0:00.")).size(12).color(p.text_secondary),
            ]
            .spacing(3),
        ]
        .spacing(14)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([14, 16])
    .style(theme::warning_tile_style(accent))
    .into()
}

fn view_numbered_steps(steps: &[String], p: Palette) -> Element<'static, Message> {
    let mut col = column![].spacing(4);
    for (index, step) in steps.iter().enumerate() {
        col = col.push(text(format!("{}. {step}", index + 1)).size(13).color(p.text_primary));
    }
    col.into()
}
