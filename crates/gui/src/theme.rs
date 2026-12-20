//! Runtime theme engine, typography constants, and `iced` widget style builders for `bastion-gui`.

use iced::border::Radius;
use iced::font::{Family, Weight};
use iced::widget::{button, checkbox, column, container, progress_bar, radio, row, rule, space, text_input};
use iced::{Alignment, Background, Border, Color, Element, Font, Shadow, Theme, Vector};

use crate::settings::ThemePreset;

/// Bold UI display font.
pub const FONT_BOLD: Font = Font { weight: Weight::Bold, ..Font::DEFAULT };
/// Semibold UI heading font.
pub const FONT_SEMIBOLD: Font = Font { weight: Weight::Semibold, ..Font::DEFAULT };
/// Medium UI body/button font.
pub const FONT_MEDIUM: Font = Font { weight: Weight::Medium, ..Font::DEFAULT };
/// Monospace font for IDs, paths, timers, and rule patterns.
pub const FONT_MONO: Font = Font { family: Family::Monospace, ..Font::MONOSPACE };

/// Runtime color tokens for a [`ThemePreset`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Palette {
    pub bg_base: Color,
    pub bg_sidebar: Color,
    pub bg_surface: Color,
    pub bg_elevated: Color,
    pub bg_hover: Color,
    pub border: Color,
    pub border_strong: Color,
    pub text_primary: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub accent: Color,
    pub accent_fg: Color,
    pub ok: Color,
    pub warn: Color,
    pub danger: Color,
    pub idle: Color,
    pub icon_armor: Color,
    pub icon_armor_hi: Color,
    pub icon_stripe: Color,
}

/// Returns the color palette for `preset`.
pub const fn palette(preset: ThemePreset) -> Palette {
    match preset {
        ThemePreset::ObsidianEmber => Palette {
            bg_base: Color::from_rgb8(0x0C, 0x0D, 0x0F),
            bg_sidebar: Color::from_rgb8(0x10, 0x12, 0x15),
            bg_surface: Color::from_rgb8(0x14, 0x16, 0x1A),
            bg_elevated: Color::from_rgb8(0x1A, 0x1D, 0x22),
            bg_hover: Color::from_rgb8(0x21, 0x25, 0x2C),
            border: Color::from_rgba(1.0, 1.0, 1.0, 0.075),
            border_strong: Color::from_rgba(1.0, 1.0, 1.0, 0.13),
            text_primary: Color::from_rgb8(0xEC, 0xEE, 0xF2),
            text_secondary: Color::from_rgb8(0x9A, 0xA0, 0xAB),
            text_muted: Color::from_rgb8(0x66, 0x6C, 0x78),
            accent: Color::from_rgb8(0xE8, 0x50, 0x3A),
            accent_fg: Color::from_rgb8(0xFF, 0xFF, 0xFF),
            ok: Color::from_rgb8(0x2D, 0xA6, 0x75),
            warn: Color::from_rgb8(0xD9, 0x91, 0x26),
            danger: Color::from_rgb8(0xE8, 0x50, 0x3A),
            idle: Color::from_rgb8(0x5D, 0x64, 0x70),
            icon_armor: Color::from_rgb8(0x1C, 0x1F, 0x25),
            icon_armor_hi: Color::from_rgb8(0x2B, 0x30, 0x3A),
            icon_stripe: Color::from_rgb8(0xEA, 0xED, 0xF2),
        },
        ThemePreset::ColdSteel => Palette {
            bg_base: Color::from_rgb8(0x0D, 0x10, 0x14),
            bg_sidebar: Color::from_rgb8(0x11, 0x15, 0x1B),
            bg_surface: Color::from_rgb8(0x15, 0x1A, 0x22),
            bg_elevated: Color::from_rgb8(0x1B, 0x22, 0x2C),
            bg_hover: Color::from_rgb8(0x23, 0x2C, 0x39),
            border: Color::from_rgba(0.886, 0.925, 0.98, 0.08),
            border_strong: Color::from_rgba(0.886, 0.925, 0.98, 0.14),
            text_primary: Color::from_rgb8(0xEE, 0xF2, 0xF7),
            text_secondary: Color::from_rgb8(0x94, 0xA0, 0xB2),
            text_muted: Color::from_rgb8(0x5F, 0x6C, 0x80),
            accent: Color::from_rgb8(0x67, 0xB7, 0xDC),
            accent_fg: Color::from_rgb8(0x0B, 0x0C, 0x0E),
            ok: Color::from_rgb8(0x34, 0xA8, 0x89),
            warn: Color::from_rgb8(0xD8, 0x9B, 0x3C),
            danger: Color::from_rgb8(0xDF, 0x5B, 0x5B),
            idle: Color::from_rgb8(0x5D, 0x69, 0x7A),
            icon_armor: Color::from_rgb8(0x1B, 0x22, 0x2D),
            icon_armor_hi: Color::from_rgb8(0x2C, 0x37, 0x47),
            icon_stripe: Color::from_rgb8(0xEE, 0xF2, 0xF7),
        },
        ThemePreset::BasaltBrass => Palette {
            bg_base: Color::from_rgb8(0x11, 0x10, 0x0E),
            bg_sidebar: Color::from_rgb8(0x15, 0x13, 0x11),
            bg_surface: Color::from_rgb8(0x1A, 0x18, 0x15),
            bg_elevated: Color::from_rgb8(0x22, 0x1F, 0x1B),
            bg_hover: Color::from_rgb8(0x2A, 0x26, 0x21),
            border: Color::from_rgba(0.957, 0.922, 0.863, 0.08),
            border_strong: Color::from_rgba(0.957, 0.922, 0.863, 0.14),
            text_primary: Color::from_rgb8(0xF2, 0xEF, 0xE9),
            text_secondary: Color::from_rgb8(0xA6, 0x9F, 0x93),
            text_muted: Color::from_rgb8(0x6F, 0x68, 0x5E),
            accent: Color::from_rgb8(0xD4, 0xA1, 0x4A),
            accent_fg: Color::from_rgb8(0x0B, 0x0C, 0x0E),
            ok: Color::from_rgb8(0x4D, 0x9E, 0x77),
            warn: Color::from_rgb8(0xD4, 0xA1, 0x4A),
            danger: Color::from_rgb8(0xD4, 0x5D, 0x4A),
            idle: Color::from_rgb8(0x6E, 0x68, 0x5F),
            icon_armor: Color::from_rgb8(0x21, 0x1E, 0x1A),
            icon_armor_hi: Color::from_rgb8(0x34, 0x2F, 0x28),
            icon_stripe: Color::from_rgb8(0xF2, 0xEF, 0xE9),
        },
    }
}

/// Returns `color` with its alpha channel replaced by `a`.
pub const fn with_alpha(color: Color, a: f32) -> Color {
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

fn solid_button(
    base: Color,
    text_color: Color,
    border_color: Color,
    radius: f32,
    status: button::Status,
) -> button::Style {
    let (bg, fg, border) = match status {
        button::Status::Active => (base, text_color, border_color),
        button::Status::Hovered => (shift_brightness(base, 0.05), text_color, shift_brightness(border_color, 0.06)),
        button::Status::Pressed => (shift_brightness(base, -0.04), text_color, border_color),
        button::Status::Disabled => {
            (with_alpha(base, 0.45), with_alpha(text_color, 0.5), with_alpha(border_color, 0.35))
        }
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border { color: border, width: 1.0, radius: Radius::from(radius) },
        ..button::Style::default()
    }
}

/// Small circular status dot tinted with `color`.
pub fn status_dot<'a, M: 'a>(size: f32, color: Color) -> Element<'a, M> {
    container(space::horizontal().width(size).height(size))
        .width(size)
        .height(size)
        .style(move |_theme: &Theme| container::Style {
            background: Some(Background::Color(color)),
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: Radius::from(size / 2.0) },
            ..container::Style::default()
        })
        .into()
}

struct EmblemMetrics {
    head_w: f32,
    head_h: f32,
    stripe_w: f32,
    cheek_w: f32,
    eye_w: f32,
    eye_h: f32,
    nose_w: f32,
    nose_h: f32,
    spacing: f32,
    eye_top_pad: f32,
}

fn emblem_metrics(size: f32) -> EmblemMetrics {
    let s = size.max(16.0);
    EmblemMetrics {
        head_w: (s * 0.86).round(),
        head_h: (s * 0.72).round(),
        stripe_w: (s * 0.16).max(2.0).floor(),
        cheek_w: (s * 0.09).max(2.0).floor(),
        eye_w: (s * 0.14).max(2.0).floor(),
        eye_h: (s * 0.10).max(2.0).round(),
        nose_w: (s * 0.15).max(2.0).floor(),
        nose_h: (s * 0.11).max(2.0).round(),
        spacing: if s < 24.0 { 0.0 } else { 1.0 },
        eye_top_pad: (s * 0.18).round(),
    }
}

/// Renders a crisp geometric Bastion fortress-badger crest using pure `iced` containers.
pub fn bastion_emblem<'a, M: 'a>(size: f32, p: Palette, eye_color: Color) -> Element<'a, M> {
    let s = size.max(16.0);
    let m = emblem_metrics(s);
    let merlon_w = (s * 0.17).round();
    let merlon_gap = (s * 0.09).round();
    let merlon_h = (s * 0.16).round();
    let crown_w = merlon_w * 3.0 + merlon_gap * 2.0;

    let armor_hi = p.icon_armor_hi;
    let armor = p.icon_armor;
    let stripe = p.icon_stripe;
    let stroke = Color::from_rgb8(0x09, 0x0A, 0x0C);

    let merlon = move || {
        container(space::horizontal().width(merlon_w).height(merlon_h)).width(merlon_w).height(merlon_h).style(
            move |_t: &Theme| container::Style {
                background: Some(Background::Color(armor_hi)),
                border: Border { color: stroke, width: 1.0, radius: Radius::from((s * 0.03).max(1.0)) },
                ..container::Style::default()
            },
        )
    };

    let crown = row![merlon(), merlon(), merlon()].spacing(merlon_gap).align_y(Alignment::End);

    let eye = move || {
        container(space::horizontal().width(m.eye_w).height(m.eye_h)).width(m.eye_w).height(m.eye_h).style(
            move |_t: &Theme| container::Style {
                background: Some(Background::Color(eye_color)),
                border: Border { color: stroke, width: 0.5, radius: Radius::from(1.0) },
                shadow: Shadow { color: with_alpha(eye_color, 0.55), offset: Vector::ZERO, blur_radius: 4.0 },
                ..container::Style::default()
            },
        )
    };

    let side_stripe = move || {
        container(space::horizontal().width(m.cheek_w).height(m.head_h * 0.58))
            .width(m.cheek_w)
            .height(m.head_h * 0.58)
            .style(move |_t: &Theme| container::Style {
                background: Some(Background::Color(stripe)),
                border: Border { color: Color::TRANSPARENT, width: 0.0, radius: Radius::from(1.5) },
                ..container::Style::default()
            })
    };

    let center_stripe = container(
        column![
            space::vertical().height((m.head_h - m.nose_h - (s * 0.14)).max(0.0)),
            container(space::horizontal().width(m.nose_w).height(m.nose_h)).width(m.nose_w).height(m.nose_h).style(
                move |_t: &Theme| container::Style {
                    background: Some(Background::Color(stroke)),
                    border: Border { color: Color::TRANSPARENT, width: 0.0, radius: Radius::from(1.5) },
                    ..container::Style::default()
                }
            ),
        ]
        .align_x(Alignment::Center),
    )
    .width(m.stripe_w)
    .height(m.head_h - 4.0)
    .align_x(Alignment::Center)
    .style(move |_t: &Theme| container::Style {
        background: Some(Background::Color(stripe)),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: Radius::from(1.5) },
        ..container::Style::default()
    });

    let left_col = column![space::vertical().height(m.eye_top_pad), eye()].align_x(Alignment::End);
    let right_col = column![space::vertical().height(m.eye_top_pad), eye()].align_x(Alignment::Start);

    let face_row = row![side_stripe(), left_col, center_stripe, right_col, side_stripe()]
        .spacing(m.spacing)
        .align_y(Alignment::Center);

    let head = container(face_row).width(m.head_w).height(m.head_h).center_x(m.head_w).center_y(m.head_h).style(
        move |_t: &Theme| container::Style {
            background: Some(Background::Color(armor)),
            border: Border {
                color: armor_hi,
                width: 1.5,
                radius: Radius {
                    top_left: (s * 0.10),
                    top_right: (s * 0.10),
                    bottom_right: (s * 0.34),
                    bottom_left: (s * 0.34),
                },
            },
            shadow: Shadow { color: with_alpha(stroke, 0.55), offset: Vector::new(0.0, 2.0), blur_radius: 6.0 },
            ..container::Style::default()
        },
    );

    container(column![container(crown).width(crown_w).center_x(crown_w), head,].spacing(1.0).align_x(Alignment::Center))
        .width(s)
        .height(s)
        .center_x(s)
        .center_y(s)
        .into()
}

/// Container style for the left navigation sidebar.
pub fn sidebar_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        text_color: Some(p.text_primary),
        background: Some(Background::Color(p.bg_sidebar)),
        border: Border { color: p.border, width: 1.0, radius: Radius::from(0.0) },
        ..container::Style::default()
    }
}

/// Standard surface card container style.
pub fn card_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        text_color: Some(p.text_primary),
        background: Some(Background::Color(p.bg_surface)),
        border: Border { color: p.border, width: 1.0, radius: Radius::from(10.0) },
        ..container::Style::default()
    }
}

/// Elevated card container style for highlighted panels and callouts.
pub fn elevated_card_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        text_color: Some(p.text_primary),
        background: Some(Background::Color(p.bg_elevated)),
        border: Border { color: p.border_strong, width: 1.0, radius: Radius::from(10.0) },
        shadow: Shadow { color: with_alpha(Color::BLACK, 0.25), offset: Vector::new(0.0, 4.0), blur_radius: 12.0 },
        ..container::Style::default()
    }
}

/// Hero focus/lock banner style tinted subtly with the active accent color.
pub fn hero_card_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        text_color: Some(p.text_primary),
        background: Some(Background::Color(Color {
            r: p.bg_surface.r * 0.90 + p.accent.r * 0.10,
            g: p.bg_surface.g * 0.90 + p.accent.g * 0.10,
            b: p.bg_surface.b * 0.90 + p.accent.b * 0.10,
            a: 1.0,
        })),
        border: Border { color: with_alpha(p.accent, 0.28), width: 1.0, radius: Radius::from(12.0) },
        ..container::Style::default()
    }
}

/// Hairline KPI strip container style (single outer border; cells separated by vertical rules).
pub fn kpi_strip_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        text_color: Some(p.text_primary),
        background: Some(Background::Color(p.bg_base)),
        border: Border { color: p.border, width: 1.0, radius: Radius::from(10.0) },
        ..container::Style::default()
    }
}

/// Hairline KPI strip cell container style.
pub fn kpi_cell_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        text_color: Some(p.text_primary),
        background: Some(Background::Color(p.bg_base)),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: Radius::from(0.0) },
        ..container::Style::default()
    }
}

/// Theme-aware divider rule style matching `p.border`.
pub fn rule_style(p: Palette) -> impl Fn(&Theme) -> rule::Style {
    move |_theme: &Theme| rule::Style {
        color: p.border,
        radius: Radius::from(0.0),
        fill_mode: rule::FillMode::Full,
        snap: true,
    }
}

/// Grouped hairline list container style (blocks list, settings group, subsystem matrix).
pub fn list_container_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        text_color: Some(p.text_primary),
        background: Some(Background::Color(p.bg_surface)),
        border: Border { color: p.border, width: 1.0, radius: Radius::from(10.0) },
        ..container::Style::default()
    }
}

/// Full-screen translucent dark backdrop behind modal dialogs.
pub fn modal_backdrop_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(with_alpha(Color::BLACK, 0.68))),
        ..container::Style::default()
    }
}

/// Modal dialog card style with elevated surface and stronger shadow.
pub fn modal_card_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        text_color: Some(p.text_primary),
        background: Some(Background::Color(p.bg_surface)),
        border: Border { color: p.border_strong, width: 1.0, radius: Radius::from(12.0) },
        shadow: Shadow { color: with_alpha(Color::BLACK, 0.5), offset: Vector::new(0.0, 14.0), blur_radius: 32.0 },
        ..container::Style::default()
    }
}

/// Status pill badge style tinted with `color`.
pub fn badge_style(color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        text_color: Some(color),
        background: Some(Background::Color(with_alpha(color, 0.14))),
        border: Border { color: with_alpha(color, 0.34), width: 1.0, radius: Radius::from(999.0) },
        ..container::Style::default()
    }
}

/// Sidebar navigation button style reflecting active selection.
pub fn nav_button_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        if active {
            return solid_button(p.bg_elevated, p.text_primary, with_alpha(p.accent, 0.42), 7.0, status);
        }
        let bg = match status {
            button::Status::Hovered => Some(Background::Color(p.bg_surface)),
            button::Status::Pressed => Some(Background::Color(p.bg_elevated)),
            button::Status::Active | button::Status::Disabled => None,
        };
        let text_color = match status {
            button::Status::Hovered | button::Status::Pressed => p.text_primary,
            button::Status::Active => p.text_secondary,
            button::Status::Disabled => with_alpha(p.text_muted, 0.5),
        };
        button::Style {
            background: bg,
            text_color,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: Radius::from(7.0) },
            ..button::Style::default()
        }
    }
}

/// Primary accent action button style.
pub fn primary_button_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        solid_button(p.accent, p.accent_fg, with_alpha(p.accent, 0.65), 8.0, status)
    }
}

/// Secondary subtle surface button style.
pub fn secondary_button_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        solid_button(p.bg_elevated, p.text_primary, p.border_strong, 7.0, status)
    }
}

/// Quiet ghost button style for tertiary actions.
pub fn quiet_button_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        let (bg, fg) = match status {
            button::Status::Active => (None, p.text_secondary),
            button::Status::Hovered => (Some(Background::Color(p.bg_elevated)), p.text_primary),
            button::Status::Pressed => (Some(Background::Color(p.bg_hover)), p.text_primary),
            button::Status::Disabled => (None, with_alpha(p.text_muted, 0.5)),
        };
        button::Style {
            background: bg,
            text_color: fg,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: Radius::from(6.0) },
            ..button::Style::default()
        }
    }
}

/// Solid destructive / lock action button style.
pub fn danger_button_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        solid_button(p.danger, Color::WHITE, shift_brightness(p.danger, 0.08), 7.0, status)
    }
}

/// Tinted ghost danger button style for lock/delete triggers.
pub fn danger_ghost_button_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        solid_button(with_alpha(p.danger, 0.14), p.danger, with_alpha(p.danger, 0.42), 7.0, status)
    }
}

/// Duration/schedule preset pill button style.
pub fn preset_button_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        if active {
            solid_button(with_alpha(p.accent, 0.16), p.accent, with_alpha(p.accent, 0.45), 7.0, status)
        } else {
            solid_button(p.bg_elevated, p.text_secondary, p.border_strong, 7.0, status)
        }
    }
}

/// Segmented tab/selector button style.
pub fn segmented_button_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        if active {
            solid_button(p.bg_elevated, p.text_primary, p.border_strong, 6.0, status)
        } else {
            let bg = match status {
                button::Status::Hovered => Some(Background::Color(p.bg_surface)),
                button::Status::Pressed => Some(Background::Color(p.bg_elevated)),
                button::Status::Active | button::Status::Disabled => None,
            };
            let fg = match status {
                button::Status::Hovered | button::Status::Pressed => p.text_primary,
                button::Status::Active => p.text_secondary,
                button::Status::Disabled => with_alpha(p.text_muted, 0.5),
            };
            button::Style {
                background: bg,
                text_color: fg,
                border: Border { color: Color::TRANSPARENT, width: 0.0, radius: Radius::from(6.0) },
                ..button::Style::default()
            }
        }
    }
}

/// Interactive theme selector card style.
pub fn theme_card_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        let border = if active {
            p.accent
        } else if matches!(status, button::Status::Hovered) {
            p.border_strong
        } else {
            p.border
        };
        let bg = if active || matches!(status, button::Status::Hovered) { p.bg_elevated } else { p.bg_surface };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.text_primary,
            border: Border { color: border, width: if active { 1.5 } else { 1.0 }, radius: Radius::from(10.0) },
            ..button::Style::default()
        }
    }
}

/// 7x24 schedule grid cell button style.
pub fn grid_cell_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        let base = if active { p.accent } else { p.bg_elevated };
        let bg = match status {
            button::Status::Active => base,
            button::Status::Hovered => shift_brightness(base, 0.07),
            button::Status::Pressed => shift_brightness(base, -0.04),
            button::Status::Disabled => with_alpha(base, 0.4),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active { p.accent_fg } else { p.text_muted },
            border: Border {
                color: if active { with_alpha(p.accent, 0.7) } else { p.border },
                width: 1.0,
                radius: Radius::from(4.0),
            },
            ..button::Style::default()
        }
    }
}

/// Text input style matching the active palette.
pub fn input_style(p: Palette) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_theme: &Theme, status: text_input::Status| {
        let border_color = match status {
            text_input::Status::Active => p.border_strong,
            text_input::Status::Hovered => shift_brightness(p.border_strong, 0.1),
            text_input::Status::Focused { .. } => p.accent,
            text_input::Status::Disabled => with_alpha(p.border, 0.4),
        };
        let background = match status {
            text_input::Status::Disabled => Background::Color(with_alpha(p.bg_base, 0.6)),
            text_input::Status::Active | text_input::Status::Hovered | text_input::Status::Focused { .. } => {
                Background::Color(p.bg_base)
            }
        };
        text_input::Style {
            background,
            border: Border { color: border_color, width: 1.0, radius: Radius::from(8.0) },
            icon: p.text_muted,
            placeholder: p.text_muted,
            value: p.text_primary,
            selection: with_alpha(p.accent, 0.35),
        }
    }
}

/// Custom checkbox style matching the active palette.
pub fn checkbox_style(p: Palette) -> impl Fn(&Theme, checkbox::Status) -> checkbox::Style {
    move |_theme: &Theme, status: checkbox::Status| {
        let (is_checked, hovered) = match status {
            checkbox::Status::Active { is_checked } | checkbox::Status::Disabled { is_checked } => (is_checked, false),
            checkbox::Status::Hovered { is_checked } => (is_checked, true),
        };
        let bg = if is_checked {
            if hovered { shift_brightness(p.accent, 0.06) } else { p.accent }
        } else if hovered {
            p.bg_hover
        } else {
            p.bg_base
        };
        let border_color = if is_checked { p.accent } else { p.border_strong };
        checkbox::Style {
            background: Background::Color(bg),
            icon_color: p.accent_fg,
            border: Border { color: border_color, width: 1.0, radius: Radius::from(4.0) },
            text_color: Some(p.text_primary),
        }
    }
}

/// Custom radio button style matching the active palette.
pub fn radio_style(p: Palette) -> impl Fn(&Theme, radio::Status) -> radio::Style {
    move |_theme: &Theme, status: radio::Status| {
        let (is_selected, hovered) = match status {
            radio::Status::Active { is_selected } => (is_selected, false),
            radio::Status::Hovered { is_selected } => (is_selected, true),
        };
        radio::Style {
            background: Background::Color(if hovered { p.bg_hover } else { p.bg_base }),
            dot_color: p.accent,
            border_width: 1.5,
            border_color: if is_selected { p.accent } else { p.border_strong },
            text_color: Some(p.text_primary),
        }
    }
}

/// Horizontal progress bar style with a dark track and `bar_color` fill.
pub fn progress_bar_style(p: Palette, bar_color: Color) -> impl Fn(&Theme) -> progress_bar::Style {
    move |_theme: &Theme| progress_bar::Style {
        background: Background::Color(p.bg_hover),
        bar: Background::Color(bar_color),
        border: Border { color: p.border, width: 0.0, radius: Radius::from(999.0) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_presets_and_styles_produce_expected_contrast() {
        let theme = Theme::Dark;
        let obsidian = palette(ThemePreset::ObsidianEmber);
        let steel = palette(ThemePreset::ColdSteel);
        let brass = palette(ThemePreset::BasaltBrass);

        assert_ne!(obsidian.accent, steel.accent);
        assert_ne!(obsidian.accent, brass.accent);
        assert_ne!(steel.accent, brass.accent);

        let card = card_style(obsidian)(&theme);
        assert_eq!(card.background, Some(Background::Color(obsidian.bg_surface)));
        assert_eq!(card.text_color, Some(obsidian.text_primary));

        let badge = badge_style(obsidian.ok)(&theme);
        assert_eq!(badge.text_color, Some(obsidian.ok));

        let nav_active = nav_button_style(obsidian, true)(&theme, button::Status::Active);
        let nav_inactive = nav_button_style(obsidian, false)(&theme, button::Status::Active);
        assert!(nav_active.background.is_some());
        assert!(nav_inactive.background.is_none());

        let cell_on = grid_cell_style(steel, true)(&theme, button::Status::Active);
        let cell_off = grid_cell_style(steel, false)(&theme, button::Status::Active);
        assert_ne!(cell_on.background, cell_off.background);

        let focused_input = input_style(brass)(&theme, text_input::Status::Focused { is_hovered: false });
        assert_eq!(focused_input.border.color, brass.accent);
    }

    #[test]
    fn emblem_face_row_fits_inside_head_border() {
        for size in [16.0_f32, 28.0, 32.0, 34.0, 42.0, 44.0, 46.0, 48.0, 52.0, 64.0] {
            let m = emblem_metrics(size);
            let face_width = 2.0 * m.cheek_w + 2.0 * m.eye_w + m.stripe_w + 4.0 * m.spacing;
            assert!(
                face_width + 3.0 <= m.head_w,
                "emblem size {size}: face width {face_width} + 3.0 border overflows head_w {}",
                m.head_w
            );
        }
    }
}
