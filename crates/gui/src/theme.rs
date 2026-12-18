//! Dark-slate color palette and `iced` widget style functions for `bastion-gui`.

use iced::border::Radius;
use iced::widget::{button, container, progress_bar, text_input};
use iced::{Background, Border, Color, Shadow, Theme, Vector};

pub const BG_BASE: Color = Color::from_rgb8(0x0B, 0x11, 0x1E);
pub const BG_SURFACE: Color = Color::from_rgb8(0x11, 0x18, 0x27);
pub const BG_CARD: Color = Color::from_rgb8(0x16, 0x20, 0x33);
pub const BG_ELEVATED: Color = Color::from_rgb8(0x1E, 0x29, 0x3B);
pub const BORDER_SUBTLE: Color = Color::from_rgb8(0x2A, 0x36, 0x4B);
pub const TEXT_PRIMARY: Color = Color::from_rgb8(0xF1, 0xF5, 0xF9);
pub const TEXT_MUTED: Color = Color::from_rgb8(0x94, 0xA3, 0xB8);
pub const ACCENT_BLUE: Color = Color::from_rgb8(0x3B, 0x82, 0xF6);
pub const GREEN_ACTIVE: Color = Color::from_rgb8(0x10, 0xB9, 0x81);
pub const AMBER_SCHEDULED: Color = Color::from_rgb8(0xF5, 0x9E, 0x0B);
pub const RED_LOCKED: Color = Color::from_rgb8(0xEF, 0x44, 0x44);
pub const SLATE_DISABLED: Color = Color::from_rgb8(0x64, 0x74, 0x8B);

const fn with_alpha(color: Color, a: f32) -> Color {
    Color { a, ..color }
}

fn shift_brightness(color: Color, delta: f32) -> Color {
    Color {
        r: (color.r + delta).clamp(0.0, 1.0),
        g: (color.g + delta).clamp(0.0, 1.0),
        b: (color.b + delta).clamp(0.0, 1.0),
        a: color.a,
    }
}

fn solid_button(base: Color, text_color: Color, border_color: Color, status: button::Status) -> button::Style {
    let (bg, fg, border) = match status {
        button::Status::Active => (base, text_color, border_color),
        button::Status::Hovered => (shift_brightness(base, 0.06), text_color, shift_brightness(border_color, 0.08)),
        button::Status::Pressed => (shift_brightness(base, -0.05), text_color, border_color),
        button::Status::Disabled => {
            (with_alpha(base, 0.45), with_alpha(text_color, 0.5), with_alpha(border_color, 0.4))
        }
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border { color: border, width: 1.0, radius: Radius::from(8.0) },
        ..button::Style::default()
    }
}

/// Container style for the left navigation sidebar.
pub fn sidebar_style(_theme: &Theme) -> container::Style {
    container::Style {
        text_color: Some(TEXT_PRIMARY),
        background: Some(Background::Color(BG_SURFACE)),
        border: Border { color: BORDER_SUBTLE, width: 1.0, radius: Radius::from(0.0) },
        ..container::Style::default()
    }
}

/// Standard card container style.
pub fn card_style(_theme: &Theme) -> container::Style {
    container::Style {
        text_color: Some(TEXT_PRIMARY),
        background: Some(Background::Color(BG_CARD)),
        border: Border { color: BORDER_SUBTLE, width: 1.0, radius: Radius::from(10.0) },
        ..container::Style::default()
    }
}

/// Elevated card container style for highlighted panels and active items.
pub fn elevated_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        text_color: Some(TEXT_PRIMARY),
        background: Some(Background::Color(BG_ELEVATED)),
        border: Border { color: BORDER_SUBTLE, width: 1.0, radius: Radius::from(10.0) },
        shadow: Shadow { color: with_alpha(Color::BLACK, 0.25), offset: Vector::new(0.0, 4.0), blur_radius: 12.0 },
        ..container::Style::default()
    }
}

/// Full-screen translucent dark backdrop behind modal dialogs.
pub fn modal_backdrop_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(with_alpha(Color::BLACK, 0.65))),
        ..container::Style::default()
    }
}

/// Modal dialog card style with elevated surface and stronger shadow.
pub fn modal_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        text_color: Some(TEXT_PRIMARY),
        background: Some(Background::Color(BG_SURFACE)),
        border: Border { color: BORDER_SUBTLE, width: 1.0, radius: Radius::from(12.0) },
        shadow: Shadow { color: with_alpha(Color::BLACK, 0.45), offset: Vector::new(0.0, 12.0), blur_radius: 28.0 },
        ..container::Style::default()
    }
}

/// Status pill badge style tinted with `color`.
pub fn badge_style(color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        text_color: Some(color),
        background: Some(Background::Color(with_alpha(color, 0.16))),
        border: Border { color: with_alpha(color, 0.45), width: 1.0, radius: Radius::from(999.0) },
        ..container::Style::default()
    }
}

/// Sidebar navigation button style reflecting active selection.
pub fn nav_button_style(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        if active {
            return solid_button(with_alpha(ACCENT_BLUE, 0.20), TEXT_PRIMARY, with_alpha(ACCENT_BLUE, 0.55), status);
        }
        let bg = match status {
            button::Status::Hovered => Some(Background::Color(BG_ELEVATED)),
            button::Status::Pressed => Some(Background::Color(BG_CARD)),
            button::Status::Active | button::Status::Disabled => None,
        };
        let text_color = match status {
            button::Status::Hovered | button::Status::Pressed => TEXT_PRIMARY,
            button::Status::Active => TEXT_MUTED,
            button::Status::Disabled => with_alpha(TEXT_MUTED, 0.5),
        };
        button::Style {
            background: bg,
            text_color,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: Radius::from(8.0) },
            ..button::Style::default()
        }
    }
}

/// Primary accent action button style.
pub fn primary_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    solid_button(ACCENT_BLUE, TEXT_PRIMARY, shift_brightness(ACCENT_BLUE, 0.1), status)
}

/// Secondary muted surface button style.
pub fn secondary_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    solid_button(BG_ELEVATED, TEXT_PRIMARY, BORDER_SUBTLE, status)
}

/// Destructive / lock-related action button style.
pub fn danger_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    solid_button(RED_LOCKED, TEXT_PRIMARY, shift_brightness(RED_LOCKED, 0.08), status)
}

/// 7x24 schedule grid cell button style.
pub fn grid_cell_style(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        let base = if active { ACCENT_BLUE } else { BG_CARD };
        let bg = match status {
            button::Status::Active => base,
            button::Status::Hovered => shift_brightness(base, 0.08),
            button::Status::Pressed => shift_brightness(base, -0.05),
            button::Status::Disabled => with_alpha(base, 0.4),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active { TEXT_PRIMARY } else { TEXT_MUTED },
            border: Border {
                color: if active { with_alpha(ACCENT_BLUE, 0.7) } else { BORDER_SUBTLE },
                width: 1.0,
                radius: Radius::from(4.0),
            },
            ..button::Style::default()
        }
    }
}

/// Text input style matching the dark-slate surface palette.
pub fn input_style(_theme: &Theme, status: text_input::Status) -> text_input::Style {
    let border_color = match status {
        text_input::Status::Active => BORDER_SUBTLE,
        text_input::Status::Hovered => shift_brightness(BORDER_SUBTLE, 0.12),
        text_input::Status::Focused { .. } => ACCENT_BLUE,
        text_input::Status::Disabled => with_alpha(BORDER_SUBTLE, 0.4),
    };
    let background = match status {
        text_input::Status::Disabled => Background::Color(with_alpha(BG_BASE, 0.6)),
        text_input::Status::Active | text_input::Status::Hovered | text_input::Status::Focused { .. } => {
            Background::Color(BG_BASE)
        }
    };
    text_input::Style {
        background,
        border: Border { color: border_color, width: 1.0, radius: Radius::from(8.0) },
        icon: TEXT_MUTED,
        placeholder: TEXT_MUTED,
        value: TEXT_PRIMARY,
        selection: with_alpha(ACCENT_BLUE, 0.35),
    }
}

/// Horizontal progress bar style with a dark track and `bar_color` fill.
pub fn progress_bar_style(bar_color: Color) -> impl Fn(&Theme) -> progress_bar::Style {
    move |_theme: &Theme| progress_bar::Style {
        background: Background::Color(BG_BASE),
        bar: Background::Color(bar_color),
        border: Border { color: BORDER_SUBTLE, width: 1.0, radius: Radius::from(999.0) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn style_functions_produce_expected_contrast() {
        let theme = Theme::Dark;
        let card = card_style(&theme);
        assert_eq!(card.background, Some(Background::Color(BG_CARD)));
        assert_eq!(card.text_color, Some(TEXT_PRIMARY));

        let badge = badge_style(GREEN_ACTIVE)(&theme);
        assert_eq!(badge.text_color, Some(GREEN_ACTIVE));

        let nav_active = nav_button_style(true)(&theme, button::Status::Active);
        let nav_inactive = nav_button_style(false)(&theme, button::Status::Active);
        assert!(nav_active.background.is_some());
        assert!(nav_inactive.background.is_none());

        let cell_on = grid_cell_style(true)(&theme, button::Status::Active);
        let cell_off = grid_cell_style(false)(&theme, button::Status::Active);
        assert_ne!(cell_on.background, cell_off.background);

        let focused_input = input_style(&theme, text_input::Status::Focused { is_hovered: false });
        assert_eq!(focused_input.border.color, ACCENT_BLUE);
    }
}
