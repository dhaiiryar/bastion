//! Persistent local GUI preferences stored under `$XDG_CONFIG_HOME/bastion/gui.json`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Selectable runtime visual theme preset for `bastion-gui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreset {
    #[default]
    ObsidianEmber,
    ColdSteel,
    BasaltBrass,
}

impl ThemePreset {
    /// All selectable theme presets in display order.
    pub const ALL: [Self; 3] = [Self::ObsidianEmber, Self::ColdSteel, Self::BasaltBrass];

    /// Display name for the preset.
    pub const fn label(self) -> &'static str {
        match self {
            Self::ObsidianEmber => "Obsidian & Ember",
            Self::ColdSteel => "Cold Steel",
            Self::BasaltBrass => "Basalt & Brass",
        }
    }

    /// Short description shown in Settings.
    pub const fn description(self) -> &'static str {
        match self {
            Self::ObsidianEmber => "Graphite neutrals + vermilion accent. Default brand theme.",
            Self::ColdSteel => "Cool gunmetal neutrals + calm steel-cyan accent.",
            Self::BasaltBrass => "Warm basalt neutrals + burnished brass accent.",
        }
    }

    /// Representative `[base, elevated, accent]` RGB preview swatches.
    pub const fn swatches(self) -> [[u8; 3]; 3] {
        match self {
            Self::ObsidianEmber => [[0x0C, 0x0D, 0x0F], [0x1A, 0x1D, 0x22], [0xE8, 0x50, 0x3A]],
            Self::ColdSteel => [[0x0D, 0x10, 0x14], [0x1B, 0x22, 0x2C], [0x67, 0xB7, 0xDC]],
            Self::BasaltBrass => [[0x11, 0x10, 0x0E], [0x22, 0x1F, 0x1B], [0xD4, 0xA1, 0x4A]],
        }
    }
}

/// Selectable runtime UI display scale factor for `bastion-gui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiScale {
    Compact,
    #[default]
    Default,
    Large,
    ExtraLarge,
}

impl UiScale {
    /// All selectable UI scale presets in ascending order.
    pub const ALL: [Self; 4] = [Self::Compact, Self::Default, Self::Large, Self::ExtraLarge];

    /// Multiplier passed to `iced::Daemon::scale_factor`.
    pub const fn factor(self) -> f32 {
        match self {
            Self::Compact => 0.9,
            Self::Default => 1.0,
            Self::Large => 1.15,
            Self::ExtraLarge => 1.25,
        }
    }

    /// Short percentage label shown in Settings.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Compact => "90%",
            Self::Default => "100%",
            Self::Large => "115%",
            Self::ExtraLarge => "125%",
        }
    }
}

/// Bounds and default for the block-start reminder lead time in whole minutes.
pub const MIN_BLOCK_START_REMINDER_LEAD_MINUTES: u32 = 1;
pub const MAX_BLOCK_START_REMINDER_LEAD_MINUTES: u32 = 1440;
pub const DEFAULT_BLOCK_START_REMINDER_LEAD_MINUTES: u32 = 5;

/// Validation message shown when a custom reminder lead time cannot be parsed.
pub const BLOCK_START_REMINDER_LEAD_ERROR: &str = "Enter a whole number of minutes from 1 to 1440.";

/// Whether `minutes` is a valid block-start reminder lead time.
pub fn is_valid_block_start_reminder_lead(minutes: u32) -> bool {
    (MIN_BLOCK_START_REMINDER_LEAD_MINUTES..=MAX_BLOCK_START_REMINDER_LEAD_MINUTES).contains(&minutes)
}

/// Parses a custom reminder lead time entered in Settings; only whole digits in range are accepted.
pub fn parse_block_start_reminder_lead(input: &str) -> Result<u32, String> {
    let trimmed = input.trim();
    let invalid = || BLOCK_START_REMINDER_LEAD_ERROR.to_owned();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let minutes: u32 = trimmed.parse().map_err(|_| invalid())?;
    if is_valid_block_start_reminder_lead(minutes) { Ok(minutes) } else { Err(invalid()) }
}

/// Persisted user preferences for `bastion-gui`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[expect(clippy::struct_excessive_bools, reason = "independent user-facing boolean preferences")]
pub struct GuiSettings {
    pub theme: ThemePreset,
    pub ui_scale: UiScale,
    pub match_sidebar_mark: bool,
    pub live_tray_eye_status: bool,
    pub allowance_notifications_enabled: bool,
    pub allowance_warning_thresholds_secs: Vec<u32>,
    pub block_start_reminders_enabled: bool,
    pub block_start_reminder_lead_minutes: u32,
    pub show_extension_install_dialog: bool,
}

impl Default for GuiSettings {
    fn default() -> Self {
        Self {
            theme: ThemePreset::default(),
            ui_scale: UiScale::Default,
            match_sidebar_mark: true,
            live_tray_eye_status: true,
            allowance_notifications_enabled: true,
            allowance_warning_thresholds_secs: vec![300, 60],
            block_start_reminders_enabled: true,
            block_start_reminder_lead_minutes: DEFAULT_BLOCK_START_REMINDER_LEAD_MINUTES,
            show_extension_install_dialog: true,
        }
    }
}

/// Resolves `$XDG_CONFIG_HOME/bastion/gui.json`, falling back to `$HOME/.config/bastion/gui.json`.
pub fn settings_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("bastion").join("gui.json"));
    }
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    Some(PathBuf::from(home).join(".config").join("bastion").join("gui.json"))
}

/// Loads [`GuiSettings`] from the default config path, returning defaults if missing or invalid.
pub fn load_settings() -> GuiSettings {
    let Some(path) = settings_path() else {
        return GuiSettings::default();
    };
    load_settings_from(&path)
}

/// Loads [`GuiSettings`] from `path`, falling back to defaults on read or parse errors.
pub fn load_settings_from(path: &Path) -> GuiSettings {
    let Ok(raw) = fs::read_to_string(path) else {
        return GuiSettings::default();
    };
    let mut settings: GuiSettings = serde_json::from_str(&raw).unwrap_or_default();
    if !is_valid_block_start_reminder_lead(settings.block_start_reminder_lead_minutes) {
        settings.block_start_reminder_lead_minutes = DEFAULT_BLOCK_START_REMINDER_LEAD_MINUTES;
    }
    settings
}

/// Persists [`GuiSettings`] to the default config path, creating parent directories if needed.
pub fn save_settings(settings: &GuiSettings) -> io::Result<()> {
    let Some(path) = settings_path() else {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no config directory resolved from XDG_CONFIG_HOME/HOME"));
    };
    save_settings_to(&path, settings)
}

/// Persists [`GuiSettings`] to `path` as formatted JSON atomically via a sibling temp file.
pub fn save_settings_to(path: &Path, settings: &GuiSettings) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(settings).map_err(io::Error::other)?;
    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, json)?;
    fs::rename(&tmp_path, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip_and_corrupt_fallback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bastion").join("gui.json");

        assert_eq!(load_settings_from(&path), GuiSettings::default());

        let custom = GuiSettings {
            theme: ThemePreset::BasaltBrass,
            ui_scale: UiScale::Large,
            match_sidebar_mark: false,
            live_tray_eye_status: false,
            allowance_notifications_enabled: false,
            allowance_warning_thresholds_secs: vec![600, 120, 30],
            block_start_reminders_enabled: false,
            block_start_reminder_lead_minutes: 7,
            show_extension_install_dialog: false,
        };
        save_settings_to(&path, &custom).expect("save settings");
        assert_eq!(load_settings_from(&path), custom);

        fs::write(&path, "{not valid json").expect("write corrupt json");
        assert_eq!(load_settings_from(&path), GuiSettings::default());
    }

    #[test]
    fn legacy_settings_json_defaults_allowance_notification_fields() {
        let legacy = r#"{"theme":"cold_steel","match_sidebar_mark":false,"live_tray_eye_status":true}"#;
        let parsed: GuiSettings = serde_json::from_str(legacy).expect("parse legacy gui.json");
        assert_eq!(parsed.theme, ThemePreset::ColdSteel);
        assert_eq!(parsed.ui_scale, UiScale::Default);
        assert!(!parsed.match_sidebar_mark);
        assert!(parsed.live_tray_eye_status);
        assert!(parsed.allowance_notifications_enabled);
        assert_eq!(parsed.allowance_warning_thresholds_secs, vec![300, 60]);
        assert!(parsed.block_start_reminders_enabled);
        assert_eq!(parsed.block_start_reminder_lead_minutes, 5);
        assert!(parsed.show_extension_install_dialog);

        let custom = GuiSettings {
            allowance_notifications_enabled: false,
            allowance_warning_thresholds_secs: vec![180, 30],
            ..parsed
        };
        let encoded = serde_json::to_string(&custom).expect("serialize custom gui.json");
        let round_tripped: GuiSettings = serde_json::from_str(&encoded).expect("deserialize custom gui.json");
        assert_eq!(round_tripped, custom);
    }

    #[test]
    fn block_reminder_lead_accepts_custom_values_and_rejects_invalid_input() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bastion").join("gui.json");

        for minutes in [7_u32, 1440, 1] {
            let custom = GuiSettings { block_start_reminder_lead_minutes: minutes, ..GuiSettings::default() };
            save_settings_to(&path, &custom).expect("save settings");
            let loaded = load_settings_from(&path);
            assert_eq!(loaded.block_start_reminder_lead_minutes, minutes);
        }

        let custom = GuiSettings { block_start_reminder_lead_minutes: 7, ..GuiSettings::default() };
        save_settings_to(&path, &custom).expect("save settings");
        for (input, expected) in [
            ("", false),
            ("   ", false),
            ("abc", false),
            ("7.5", false),
            ("-5", false),
            ("+5", false),
            ("0", false),
            ("1441", false),
            ("99999999999999999999", false),
            (" 7 ", true),
            ("1440", true),
            ("1", true),
        ] {
            let parsed = parse_block_start_reminder_lead(input);
            assert_eq!(parsed.is_ok(), expected, "input {input:?}");
        }
        assert_eq!(parse_block_start_reminder_lead(" 7 "), Ok(7));
        assert_eq!(parse_block_start_reminder_lead("1440"), Ok(1440));
        assert_eq!(parse_block_start_reminder_lead("0"), Err(BLOCK_START_REMINDER_LEAD_ERROR.to_owned()));
        assert_eq!(parse_block_start_reminder_lead("1441"), Err(BLOCK_START_REMINDER_LEAD_ERROR.to_owned()));
        assert_eq!(load_settings_from(&path).block_start_reminder_lead_minutes, 7);

        // Out-of-range values in a hand-edited file fall back to the default lead.
        for raw in [r#"{"block_start_reminder_lead_minutes":0}"#, r#"{"block_start_reminder_lead_minutes":1441}"#] {
            fs::write(&path, raw).expect("write raw gui.json");
            assert_eq!(load_settings_from(&path).block_start_reminder_lead_minutes, 5);
        }
    }

    #[test]
    fn theme_preset_metadata_is_populated() {
        for preset in ThemePreset::ALL {
            assert_ne!(preset.label(), "");
            assert_ne!(preset.description(), "");
        }
    }

    #[test]
    fn ui_scale_metadata_is_ordered_and_valid() {
        let mut prev = 0.0_f32;
        for preset in UiScale::ALL {
            assert_ne!(preset.label(), "");
            let factor = preset.factor();
            assert!(factor > prev, "expected {preset:?} factor ({factor}) > {prev}");
            prev = factor;
        }
        assert!((UiScale::Default.factor() - 1.0).abs() < f32::EPSILON);

        let expected_json = [
            (UiScale::Compact, r#""compact""#),
            (UiScale::Default, r#""default""#),
            (UiScale::Large, r#""large""#),
            (UiScale::ExtraLarge, r#""extra_large""#),
        ];
        for (variant, expected) in expected_json {
            let encoded = serde_json::to_string(&variant).expect("serialize UiScale");
            assert_eq!(encoded, expected);
            let decoded: UiScale = serde_json::from_str(&encoded).expect("deserialize UiScale");
            assert_eq!(decoded, variant);
        }
    }
}
