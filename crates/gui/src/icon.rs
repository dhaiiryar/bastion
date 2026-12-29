//! Embedded raster Bastion fortress-badger icon loader and dynamic eye-tinting.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};

#[cfg(target_os = "linux")]
use crate::tray::TrayVisualState;

const ICON_256_PNG: &[u8] = include_bytes!("../assets/bastion-icon.png");
const ICON_64_PNG: &[u8] = include_bytes!("../assets/bastion-icon-64.png");
#[cfg(any(target_os = "linux", test))]
const ICON_32_PNG: &[u8] = include_bytes!("../assets/bastion-icon-32.png");

/// Default vermilion sentinel eye color for Obsidian & Ember.
pub const DEFAULT_EYE_COLOR: [u8; 3] = [0xE8, 0x50, 0x3A];

struct DecodedIcon {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

fn decode_png(bytes: &[u8]) -> DecodedIcon {
    let img = image::load_from_memory_with_format(bytes, image::ImageFormat::Png)
        .expect("embedded PNG asset is valid")
        .into_rgba8();
    let (width, height) = img.dimensions();
    DecodedIcon { width, height, rgba: img.into_raw() }
}

fn icon_256() -> &'static DecodedIcon {
    static ICON: OnceLock<DecodedIcon> = OnceLock::new();
    ICON.get_or_init(|| decode_png(ICON_256_PNG))
}

fn icon_64() -> &'static DecodedIcon {
    static ICON: OnceLock<DecodedIcon> = OnceLock::new();
    ICON.get_or_init(|| decode_png(ICON_64_PNG))
}

#[cfg(any(target_os = "linux", test))]
fn icon_32() -> &'static DecodedIcon {
    static ICON: OnceLock<DecodedIcon> = OnceLock::new();
    ICON.get_or_init(|| decode_png(ICON_32_PNG))
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "channel values are clamped to 0.0..=255.0 before rounding to u8"
)]
fn to_u8(val: f32) -> u8 {
    val.clamp(0.0, 255.0).round() as u8
}

fn is_red_eye_pixel(r: u8, g: u8, b: u8) -> bool {
    r >= 100 && u16::from(r) * 2 > u16::from(g) * 3 && u16::from(r) * 2 > u16::from(b) * 3
}

/// Recolors the red sentinel eye pixels in an RGBA8 buffer and optionally dims RGB channels.
pub fn tint_rgba(base: &[u8], eye_color: [u8; 3], dimmed: bool) -> Vec<u8> {
    if eye_color == DEFAULT_EYE_COLOR && !dimmed {
        return base.to_vec();
    }

    let dim = if dimmed { 0.55_f32 } else { 1.0_f32 };
    let mut out = base.to_vec();

    for px in out.as_chunks_mut::<4>().0 {
        if px[3] == 0 {
            continue;
        }
        let (mut r, mut g, mut b) = (f32::from(px[0]), f32::from(px[1]), f32::from(px[2]));
        if is_red_eye_pixel(px[0], px[1], px[2]) {
            let scale = r / 232.0;
            r = f32::from(eye_color[0]) * scale;
            g = f32::from(eye_color[1]) * scale;
            b = f32::from(eye_color[2]) * scale;
        }
        px[0] = to_u8(r * dim);
        px[1] = to_u8(g * dim);
        px[2] = to_u8(b * dim);
    }

    out
}

fn color_to_rgb8(c: iced::Color) -> [u8; 3] {
    [to_u8(c.r.clamp(0.0, 1.0) * 255.0), to_u8(c.g.clamp(0.0, 1.0) * 255.0), to_u8(c.b.clamp(0.0, 1.0) * 255.0)]
}

/// Returns a cached 256x256 RGBA image handle with sentinel eyes tinted to `eye_color`.
pub fn emblem_handle(eye_color: iced::Color) -> iced::widget::image::Handle {
    static CACHE: OnceLock<Mutex<HashMap<[u8; 3], iced::widget::image::Handle>>> = OnceLock::new();

    let key = color_to_rgb8(eye_color);
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    guard
        .entry(key)
        .or_insert_with(|| {
            let base = icon_256();
            let rgba = tint_rgba(&base.rgba, key, false);
            iced::widget::image::Handle::from_rgba(base.width, base.height, rgba)
        })
        .clone()
}

/// Returns the 64x64 Obsidian & Ember window icon for `iced::window::Settings`.
pub fn window_icon() -> Option<iced::window::Icon> {
    let base = icon_64();
    iced::window::icon::from_rgba(base.rgba.clone(), base.width, base.height).ok()
}

/// Renders a 32x32 ARGB32 `ksni::Icon` for the Linux system tray.
#[cfg(target_os = "linux")]
pub fn render_tray_icon(state: TrayVisualState, live_eye_status: bool) -> ksni::Icon {
    let dimmed = matches!(state, TrayVisualState::Disconnected);
    let eye_color = if live_eye_status {
        match state {
            TrayVisualState::Disconnected => [0x66, 0x6C, 0x78],
            TrayVisualState::Idle => [0x8B, 0x92, 0x9E],
            TrayVisualState::Active => [0x2D, 0xA6, 0x75],
            TrayVisualState::Locked => DEFAULT_EYE_COLOR,
        }
    } else {
        DEFAULT_EYE_COLOR
    };

    let base = icon_32();
    let rgba = tint_rgba(&base.rgba, eye_color, dimmed);
    let mut argb = Vec::with_capacity(rgba.len());
    for px in rgba.as_chunks::<4>().0 {
        argb.extend_from_slice(&[px[3], px[0], px[1], px[2]]);
    }

    ksni::Icon { width: 32, height: 32, data: argb }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_icons_dimensions_and_opacity() {
        let i32 = icon_32();
        assert_eq!((i32.width, i32.height), (32, 32));
        assert_eq!(i32.rgba.len(), 32 * 32 * 4);
        assert_eq!(&i32.rgba[0..4], &[0, 0, 0, 0]);
        let center_32 = (16 * 32 + 16) * 4;
        assert_eq!(i32.rgba[center_32 + 3], 0xFF);

        let i64 = icon_64();
        assert_eq!((i64.width, i64.height), (64, 64));
        assert_eq!(i64.rgba.len(), 64 * 64 * 4);
        assert_eq!(&i64.rgba[0..4], &[0, 0, 0, 0]);
        let center_64 = (32 * 64 + 32) * 4;
        assert_eq!(i64.rgba[center_64 + 3], 0xFF);
    }

    #[test]
    fn window_icon_and_emblem_handles_build() {
        assert!(window_icon().is_some());
        let _default =
            emblem_handle(iced::Color::from_rgb8(DEFAULT_EYE_COLOR[0], DEFAULT_EYE_COLOR[1], DEFAULT_EYE_COLOR[2]));
        let _custom = emblem_handle(iced::Color::from_rgb8(0x2D, 0xA6, 0x75));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tray_icon_distinct_states_and_live_eye_toggle() {
        let states =
            [TrayVisualState::Disconnected, TrayVisualState::Idle, TrayVisualState::Active, TrayVisualState::Locked];
        let live_icons: Vec<ksni::Icon> = states.into_iter().map(|s| render_tray_icon(s, true)).collect();
        for icon in &live_icons {
            assert_eq!(icon.width, 32);
            assert_eq!(icon.height, 32);
            assert_eq!(icon.data.len(), 32 * 32 * 4);
            assert_eq!(&icon.data[0..4], &[0, 0, 0, 0]);
            let center_offset = (16 * 32 + 16) * 4;
            assert_eq!(icon.data[center_offset], 0xFF);
        }

        for i in 0..live_icons.len() {
            for j in (i + 1)..live_icons.len() {
                assert_ne!(live_icons[i].data, live_icons[j].data, "live tray icons {i} and {j} must differ");
            }
        }

        let idle_live = render_tray_icon(TrayVisualState::Idle, true);
        let idle_static = render_tray_icon(TrayVisualState::Idle, false);
        assert_ne!(idle_live.data, idle_static.data);

        let locked_live = render_tray_icon(TrayVisualState::Locked, true);
        let locked_static = render_tray_icon(TrayVisualState::Locked, false);
        assert_eq!(locked_live.data, locked_static.data);
    }
}
