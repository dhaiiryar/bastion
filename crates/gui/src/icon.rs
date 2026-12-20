//! Pure-Rust geometric Bastion fortress-badger icon rasterizer.

#[cfg(target_os = "linux")]
use crate::tray::TrayVisualState;

const SILHOUETTE: [u8; 3] = [0x09, 0x0A, 0x0C];
const ARMOR: [u8; 3] = [0x1C, 0x1F, 0x25];
const ARMOR_HI: [u8; 3] = [0x2B, 0x30, 0x3A];
const ARMOR_LO: [u8; 3] = [0x12, 0x14, 0x18];
const STRIPE: [u8; 3] = [0xEA, 0xED, 0xF2];

/// Default vermilion sentinel eye color for Obsidian & Ember.
pub const DEFAULT_EYE_COLOR: [u8; 3] = [0xE8, 0x50, 0x3A];

const SUPERSAMPLE: usize = 4;
const VIEWBOX: f32 = 128.0;

struct Layer<'a> {
    points: &'a [(f32, f32)],
    color: [u8; 3],
    alpha: f32,
}

// Geometry mirrors `#bastion-mark` in `0..128` normalized coordinates.
const SILHOUETTE_PTS: &[(f32, f32)] = &[
    (40.0, 16.0),
    (52.0, 16.0),
    (52.0, 25.0),
    (58.0, 25.0),
    (58.0, 16.0),
    (70.0, 16.0),
    (70.0, 25.0),
    (76.0, 25.0),
    (76.0, 16.0),
    (88.0, 16.0),
    (88.0, 35.0),
    (99.0, 31.0),
    (112.0, 42.0),
    (107.0, 62.0),
    (115.0, 80.0),
    (104.0, 99.0),
    (64.0, 118.0),
    (24.0, 99.0),
    (13.0, 80.0),
    (21.0, 62.0),
    (16.0, 42.0),
    (29.0, 31.0),
    (40.0, 35.0),
];

const CROWN_PTS: &[(f32, f32)] = &[
    (43.0, 19.0),
    (50.0, 19.0),
    (50.0, 29.0),
    (61.0, 29.0),
    (61.0, 19.0),
    (67.0, 19.0),
    (67.0, 29.0),
    (78.0, 29.0),
    (78.0, 19.0),
    (85.0, 19.0),
    (85.0, 40.0),
    (64.0, 49.0),
    (43.0, 40.0),
];

const CROWN_SHADE_PTS: &[(f32, f32)] =
    &[(64.0, 19.0), (67.0, 19.0), (67.0, 29.0), (78.0, 29.0), (78.0, 19.0), (85.0, 19.0), (85.0, 40.0), (64.0, 49.0)];

const EAR_L_OUTER: &[(f32, f32)] =
    &[(26.0, 35.0), (31.0, 33.8), (36.5, 35.5), (39.5, 39.5), (40.0, 44.0), (30.0, 53.0), (24.5, 48.0), (22.5, 41.5)];

const EAR_L_INNER: &[(f32, f32)] =
    &[(29.0, 40.0), (32.2, 39.6), (34.8, 41.2), (36.0, 43.8), (36.0, 46.0), (30.0, 51.0), (27.3, 47.6), (26.8, 43.5)];

const EAR_R_OUTER: &[(f32, f32)] = &[
    (102.0, 35.0),
    (97.0, 33.8),
    (91.5, 35.5),
    (88.5, 39.5),
    (88.0, 44.0),
    (98.0, 53.0),
    (103.5, 48.0),
    (105.5, 41.5),
];

const EAR_R_INNER: &[(f32, f32)] =
    &[(99.0, 40.0), (95.8, 39.6), (93.2, 41.2), (92.0, 43.8), (92.0, 46.0), (98.0, 51.0), (100.7, 47.6), (101.2, 43.5)];

const HEAD_ARMOR_PTS: &[(f32, f32)] =
    &[(40.0, 41.0), (64.0, 51.0), (88.0, 41.0), (101.0, 58.0), (96.0, 81.0), (64.0, 99.0), (32.0, 81.0), (27.0, 58.0)];

const STRIPE_CENTER_PTS: &[(f32, f32)] =
    &[(51.0, 45.0), (64.0, 50.0), (77.0, 45.0), (72.0, 86.0), (64.0, 91.0), (56.0, 86.0)];
const STRIPE_LEFT_PTS: &[(f32, f32)] = &[(27.0, 58.0), (41.0, 54.0), (48.0, 78.0), (35.0, 81.0)];
const STRIPE_RIGHT_PTS: &[(f32, f32)] = &[(101.0, 58.0), (87.0, 54.0), (80.0, 78.0), (93.0, 81.0)];

const EYE_MASK_LEFT_PTS: &[(f32, f32)] = &[(40.0, 53.0), (55.0, 62.0), (52.0, 75.0), (39.0, 68.0)];
const EYE_MASK_RIGHT_PTS: &[(f32, f32)] = &[(88.0, 53.0), (73.0, 62.0), (76.0, 75.0), (89.0, 68.0)];

const GORGET_OUTER_PTS: &[(f32, f32)] =
    &[(24.0, 85.0), (64.0, 106.0), (104.0, 85.0), (99.0, 97.0), (64.0, 114.0), (29.0, 97.0)];
const GORGET_INNER_PTS: &[(f32, f32)] =
    &[(36.0, 90.0), (64.0, 105.0), (92.0, 90.0), (88.0, 98.0), (64.0, 110.0), (40.0, 98.0)];

const NOSE_PTS: &[(f32, f32)] = &[(57.0, 77.0), (71.0, 77.0), (68.0, 85.0), (60.0, 85.0)];
const CHIN_PTS: &[(f32, f32)] = &[(59.0, 89.0), (69.0, 89.0), (64.0, 93.0)];

const EYE_LEFT_PTS: &[(f32, f32)] = &[(42.0, 60.0), (53.0, 65.0), (51.0, 69.0), (43.0, 66.0)];
const EYE_RIGHT_PTS: &[(f32, f32)] = &[(86.0, 60.0), (75.0, 65.0), (77.0, 69.0), (85.0, 66.0)];

fn point_in_polygon(px: f32, py: f32, pts: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let n = pts.len();
    let mut j = n - 1;
    for i in 0..n {
        let (xi, yi) = pts[i];
        let (xj, yj) = pts[j];
        let crosses = (yi > py) != (yj > py);
        if crosses {
            let x_intersect = (xj - xi) * (py - yi) / (yj - yi) + xi;
            if px < x_intersect {
                inside = !inside;
            }
        }
        j = i;
    }
    inside
}

fn composite_over(dst: &mut [f32; 4], src: [u8; 3], src_alpha: f32) {
    let sr = f32::from(src[0]) / 255.0;
    let sg = f32::from(src[1]) / 255.0;
    let sb = f32::from(src[2]) / 255.0;
    let inv = 1.0 - src_alpha;
    dst[0] = sr * src_alpha + dst[0] * inv;
    dst[1] = sg * src_alpha + dst[1] * inv;
    dst[2] = sb * src_alpha + dst[2] * inv;
    dst[3] = src_alpha + dst[3] * inv;
}

#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn to_u8(val: f32) -> u8 {
    (val.clamp(0.0, 1.0) * 255.0).round() as u8
}

/// Renders the geometric Bastion fortress-badger icon into tightly packed RGBA8 bytes (`size * size * 4`).
#[allow(clippy::cast_precision_loss)]
pub fn render_badger_rgba(size: u32, eye_color: [u8; 3], dimmed: bool) -> Vec<u8> {
    let layers = [
        Layer { points: SILHOUETTE_PTS, color: SILHOUETTE, alpha: 1.0 },
        Layer { points: CROWN_PTS, color: ARMOR_HI, alpha: 1.0 },
        Layer { points: CROWN_SHADE_PTS, color: ARMOR, alpha: 0.55 },
        Layer { points: EAR_L_OUTER, color: STRIPE, alpha: 1.0 },
        Layer { points: EAR_L_INNER, color: ARMOR_LO, alpha: 1.0 },
        Layer { points: EAR_R_OUTER, color: STRIPE, alpha: 1.0 },
        Layer { points: EAR_R_INNER, color: ARMOR_LO, alpha: 1.0 },
        Layer { points: HEAD_ARMOR_PTS, color: ARMOR, alpha: 1.0 },
        Layer { points: STRIPE_CENTER_PTS, color: STRIPE, alpha: 1.0 },
        Layer { points: STRIPE_LEFT_PTS, color: STRIPE, alpha: 1.0 },
        Layer { points: STRIPE_RIGHT_PTS, color: STRIPE, alpha: 1.0 },
        Layer { points: EYE_MASK_LEFT_PTS, color: SILHOUETTE, alpha: 1.0 },
        Layer { points: EYE_MASK_RIGHT_PTS, color: SILHOUETTE, alpha: 1.0 },
        Layer { points: GORGET_OUTER_PTS, color: ARMOR_HI, alpha: 1.0 },
        Layer { points: GORGET_INNER_PTS, color: ARMOR_LO, alpha: 1.0 },
        Layer { points: NOSE_PTS, color: SILHOUETTE, alpha: 1.0 },
        Layer { points: CHIN_PTS, color: ARMOR_HI, alpha: 0.6 },
        Layer { points: EYE_LEFT_PTS, color: eye_color, alpha: 1.0 },
        Layer { points: EYE_RIGHT_PTS, color: eye_color, alpha: 1.0 },
    ];

    let pixel_count = (size as usize) * (size as usize);
    let mut out = Vec::with_capacity(pixel_count * 4);
    let scale = VIEWBOX / (size as f32);
    let sub_inv = 1.0 / (SUPERSAMPLE as f32);
    let sample_weight = 1.0 / ((SUPERSAMPLE * SUPERSAMPLE) as f32);
    let dim_factor = if dimmed { 0.65 } else { 1.0 };

    for y in 0..size {
        for x in 0..size {
            let mut acc = [0.0_f32; 4];
            for sy in 0..SUPERSAMPLE {
                let py = (y as f32 + (sy as f32 + 0.5) * sub_inv) * scale;
                for sx in 0..SUPERSAMPLE {
                    let px = (x as f32 + (sx as f32 + 0.5) * sub_inv) * scale;
                    let mut sample = [0.0_f32; 4];
                    for layer in &layers {
                        if point_in_polygon(px, py, layer.points) {
                            composite_over(&mut sample, layer.color, layer.alpha);
                        }
                    }
                    acc[0] += sample[0] * sample_weight;
                    acc[1] += sample[1] * sample_weight;
                    acc[2] += sample[2] * sample_weight;
                    acc[3] += sample[3] * sample_weight;
                }
            }

            if acc[3] <= f32::EPSILON {
                out.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                // Convert premultiplied RGB back to straight RGBA8; dim RGB only so center stays opaque.
                let r = (acc[0] / acc[3]) * dim_factor;
                let g = (acc[1] / acc[3]) * dim_factor;
                let b = (acc[2] / acc[3]) * dim_factor;
                out.extend_from_slice(&[to_u8(r), to_u8(g), to_u8(b), to_u8(acc[3])]);
            }
        }
    }

    out
}

/// Renders the 64x64 Obsidian & Ember window icon for `iced::window::Settings`.
pub fn window_icon() -> Option<iced::window::Icon> {
    let rgba = render_badger_rgba(64, DEFAULT_EYE_COLOR, false);
    iced::window::icon::from_rgba(rgba, 64, 64).ok()
}

/// Renders a 32x32 ARGB32 `ksni::Icon` for the Linux system tray.
#[cfg(target_os = "linux")]
pub fn render_tray_icon(state: TrayVisualState, live_eye_status: bool) -> ksni::Icon {
    const SIZE: u32 = 32;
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

    let rgba = render_badger_rgba(SIZE, eye_color, dimmed);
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
    fn render_badger_rgba_dimensions_and_opacity() {
        let size = 32_u32;
        let rgba = render_badger_rgba(size, DEFAULT_EYE_COLOR, false);
        assert_eq!(rgba.len(), (size * size * 4) as usize);
        assert_eq!(&rgba[0..4], &[0, 0, 0, 0]);
        let center_offset = (((size * 14 / 32) * size) + (size / 2)) as usize * 4;
        assert_eq!(rgba[center_offset + 3], 0xFF);
    }

    #[test]
    fn window_icon_builds_successfully() {
        assert!(window_icon().is_some());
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
            let center_offset = (14 * 32 + 16) * 4;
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
