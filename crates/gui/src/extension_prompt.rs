//! Browser-specific extension prompt copy, steps, paths and notification text.

use bastion_ipc::{BrowserExtensionPrompt, BrowserKind, ExtensionPromptState};
use bastion_platform::browser_extension_dir;

/// Startup/reconnect wait before a browser without the extension is closed again.
pub const EXTENSION_STARTUP_WAIT_SECS: u64 = 15;

/// Prompt copy and step lists for one browser episode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptInstructions {
    pub title: String,
    pub body: String,
    pub countdown: String,
    pub enable_steps: Vec<String>,
    pub install_steps: Vec<String>,
    pub install_path: String,
    pub note: Option<String>,
}

/// Formats `seconds` as `M:SS` for countdowns.
pub fn format_countdown(seconds: u64) -> String {
    format!("{}:{:02}", seconds / 60, seconds % 60)
}

/// Capitalized browser family name used in prompt copy.
pub fn browser_label(browser: BrowserKind) -> &'static str {
    browser.display_name()
}

/// Browser page URL where the unpacked extension is enabled or loaded.
pub fn extension_page_url(browser: BrowserKind) -> &'static str {
    match browser {
        BrowserKind::Chrome | BrowserKind::Chromium => "chrome://extensions",
        BrowserKind::Brave => "brave://extensions",
        BrowserKind::Edge => "edge://extensions",
        BrowserKind::Vivaldi => "vivaldi://extensions",
        BrowserKind::Firefox => "about:debugging#/runtime/this-firefox",
    }
}

/// Path the user selects for Chromium-family Load unpacked.
pub fn chromium_install_path() -> String {
    browser_extension_dir(BrowserKind::Chrome).display().to_string()
}

/// Path the user selects for Firefox Load Temporary Add-on.
pub fn firefox_manifest_path() -> String {
    browser_extension_dir(BrowserKind::Firefox).join("manifest.json").display().to_string()
}

/// Installed path referenced by `browser`'s install steps.
pub fn browser_install_path(browser: BrowserKind) -> String {
    if browser == BrowserKind::Firefox { firefox_manifest_path() } else { chromium_install_path() }
}

/// Title for `prompt`'s state.
pub fn prompt_title(prompt: &BrowserExtensionPrompt) -> String {
    match prompt.state {
        ExtensionPromptState::Missing => "Install the Bastion browser extension".to_owned(),
        ExtensionPromptState::Disabled => "Enable the Bastion browser extension".to_owned(),
        ExtensionPromptState::Expired => "Browser closed because the Bastion extension is missing".to_owned(),
    }
}

/// Body for `prompt`'s state, including browser name and live countdown.
pub fn prompt_body(prompt: &BrowserExtensionPrompt) -> String {
    let browser = browser_label(prompt.browser);
    let countdown = format_countdown(prompt.grace_remaining_secs);
    match prompt.state {
        ExtensionPromptState::Missing => {
            format!("Full website blocking needs the extension. {browser} will close in {countdown}.")
        }
        ExtensionPromptState::Disabled => format!(
            "The Bastion heartbeat in {browser} stopped. Re-enable or reinstall it within {countdown} before {browser} closes."
        ),
        ExtensionPromptState::Expired => format!(
            "Install the Bastion extension and reopen {browser}. {browser} will close again after {EXTENSION_STARTUP_WAIT_SECS} seconds until it connects."
        ),
    }
}

fn install_steps(browser: BrowserKind) -> Vec<String> {
    if browser == BrowserKind::Firefox {
        vec![
            format!("Open {}", extension_page_url(browser)),
            "Click Load Temporary Add-on".to_owned(),
            "Select the manifest file below".to_owned(),
        ]
    } else {
        vec![
            format!("Open {}", extension_page_url(browser)),
            "Turn on Developer mode".to_owned(),
            "Click Load unpacked".to_owned(),
            "Select the installed extension folder below".to_owned(),
        ]
    }
}

fn enable_steps(browser: BrowserKind) -> Vec<String> {
    if browser == BrowserKind::Firefox {
        vec!["Open about:addons".to_owned(), "Enable the Bastion extension".to_owned()]
    } else {
        vec![format!("Open {}", extension_page_url(browser)), "Turn on the Bastion extension".to_owned()]
    }
}

/// Builds all copy and steps for `prompt`.
pub fn prompt_instructions(prompt: &BrowserExtensionPrompt) -> PromptInstructions {
    let browser = prompt.browser;
    let (enable_steps, install_steps) = match prompt.state {
        ExtensionPromptState::Missing | ExtensionPromptState::Expired => (Vec::new(), install_steps(browser)),
        ExtensionPromptState::Disabled => (enable_steps(browser), install_steps(browser)),
    };
    let note = (browser == BrowserKind::Firefox)
        .then(|| "Firefox local builds are unsigned; restarting Firefox clears this temporary add-on.".to_owned());
    PromptInstructions {
        title: prompt_title(prompt),
        body: prompt_body(prompt),
        countdown: format_countdown(prompt.grace_remaining_secs),
        enable_steps,
        install_steps,
        install_path: browser_install_path(browser),
        note,
    }
}

/// Plain text copied by the prompt's Copy steps button, including all steps and the installed path.
pub fn prompt_copy_text(prompt: &BrowserExtensionPrompt) -> String {
    let instructions = prompt_instructions(prompt);
    let mut lines = vec![instructions.title, String::new(), instructions.body, String::new()];
    if !instructions.enable_steps.is_empty() {
        lines.push("Enable the extension:".to_owned());
        for (index, step) in instructions.enable_steps.iter().enumerate() {
            lines.push(format!("{}. {step}", index + 1));
        }
        lines.push(String::new());
        lines.push("Reinstall the extension:".to_owned());
    }
    for (index, step) in instructions.install_steps.iter().enumerate() {
        lines.push(format!("{}. {step}", index + 1));
    }
    lines.push(format!("Path: {}", instructions.install_path));
    if let Some(note) = &instructions.note {
        lines.push(String::new());
        lines.push(note.clone());
    }
    lines.join("\n")
}

/// Desktop notification title and body for one browser episode.
pub fn prompt_notification(prompt: &BrowserExtensionPrompt) -> (String, String) {
    let browser = browser_label(prompt.browser);
    let countdown = format_countdown(prompt.grace_remaining_secs);
    match prompt.state {
        ExtensionPromptState::Missing => (
            format!("Bastion: install the extension for {browser}"),
            format!("{browser} will close in {countdown} unless the Bastion extension is installed."),
        ),
        ExtensionPromptState::Disabled => (
            format!("Bastion: re-enable the extension in {browser}"),
            format!("{browser} will close in {countdown} unless the Bastion extension reconnects."),
        ),
        ExtensionPromptState::Expired => (
            format!("Bastion: {browser} closed without the extension"),
            format!("Install the Bastion extension and reopen {browser}."),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prompt(browser: BrowserKind, state: ExtensionPromptState, remaining: u64) -> BrowserExtensionPrompt {
        BrowserExtensionPrompt {
            browser,
            state,
            ever_connected: state != ExtensionPromptState::Missing,
            grace_total_secs: if state == ExtensionPromptState::Disabled { 60 } else { 300 },
            grace_remaining_secs: remaining,
            deadline_at_secs: Some(1_800_000_300),
            locked_block_active: false,
            heartbeat_age_secs: (state != ExtensionPromptState::Missing).then_some(16),
            profiles: Vec::new(),
        }
    }

    #[test]
    fn countdown_formats_minutes_and_seconds() {
        assert_eq!(format_countdown(300), "5:00");
        assert_eq!(format_countdown(298), "4:58");
        assert_eq!(format_countdown(59), "0:59");
        assert_eq!(format_countdown(0), "0:00");
    }

    #[test]
    fn missing_prompt_copy_and_chromium_steps_match_spec() {
        let chrome = prompt(BrowserKind::Chrome, ExtensionPromptState::Missing, 298);
        let instructions = prompt_instructions(&chrome);
        assert_eq!(instructions.title, "Install the Bastion browser extension");
        assert_eq!(instructions.body, "Full website blocking needs the extension. Chrome will close in 4:58.");
        assert_eq!(instructions.countdown, "4:58");
        assert_eq!(instructions.enable_steps, Vec::<String>::new());
        assert_eq!(
            instructions.install_steps,
            vec![
                "Open chrome://extensions".to_owned(),
                "Turn on Developer mode".to_owned(),
                "Click Load unpacked".to_owned(),
                "Select the installed extension folder below".to_owned(),
            ]
        );
        assert!(instructions.note.is_none());
        assert_eq!(instructions.install_path, chromium_install_path());
        #[cfg(target_os = "linux")]
        assert_eq!(chromium_install_path(), "/usr/share/bastion/extension/chrome");

        let copy = prompt_copy_text(&chrome);
        assert!(copy.contains("Install the Bastion browser extension"));
        assert!(copy.contains("chrome://extensions"));
        assert!(copy.contains("Load unpacked"));
        assert!(copy.contains(&chromium_install_path()));
    }

    #[test]
    fn browser_specific_extension_urls_are_used() {
        for (browser, expected) in [
            (BrowserKind::Chrome, "chrome://extensions"),
            (BrowserKind::Chromium, "chrome://extensions"),
            (BrowserKind::Brave, "brave://extensions"),
            (BrowserKind::Edge, "edge://extensions"),
            (BrowserKind::Vivaldi, "vivaldi://extensions"),
            (BrowserKind::Firefox, "about:debugging#/runtime/this-firefox"),
        ] {
            assert_eq!(extension_page_url(browser), expected);
        }

        let firefox = prompt(BrowserKind::Firefox, ExtensionPromptState::Missing, 200);
        let instructions = prompt_instructions(&firefox);
        assert!(instructions.install_steps.contains(&"Open about:debugging#/runtime/this-firefox".to_owned()));
        assert!(instructions.install_steps.contains(&"Click Load Temporary Add-on".to_owned()));
        assert!(instructions.install_steps.contains(&"Select the manifest file below".to_owned()));
        assert!(instructions.note.as_deref().expect("firefox note").contains("unsigned"));
        assert!(instructions.note.as_deref().expect("firefox note").contains("restarting Firefox clears"));
        assert_eq!(instructions.body, "Full website blocking needs the extension. Firefox will close in 3:20.");
        assert!(prompt_copy_text(&firefox).contains(&firefox_manifest_path()));
    }

    #[test]
    fn disabled_prompt_shows_enable_toggle_and_reinstall_steps() {
        let chrome = prompt(BrowserKind::Chrome, ExtensionPromptState::Disabled, 59);
        let instructions = prompt_instructions(&chrome);
        assert_eq!(instructions.title, "Enable the Bastion browser extension");
        assert_eq!(
            instructions.body,
            "The Bastion heartbeat in Chrome stopped. Re-enable or reinstall it within 0:59 before Chrome closes."
        );
        assert_eq!(
            instructions.enable_steps,
            vec!["Open chrome://extensions".to_owned(), "Turn on the Bastion extension".to_owned()]
        );
        assert_eq!(
            instructions.install_steps,
            vec![
                "Open chrome://extensions".to_owned(),
                "Turn on Developer mode".to_owned(),
                "Click Load unpacked".to_owned(),
                "Select the installed extension folder below".to_owned(),
            ]
        );
        let copy = prompt_copy_text(&chrome);
        assert!(copy.contains("Enable the extension:"));
        assert!(copy.contains("Reinstall the extension:"));
        assert!(copy.contains("Turn on the Bastion extension"));

        let firefox = prompt(BrowserKind::Firefox, ExtensionPromptState::Disabled, 42);
        let instructions = prompt_instructions(&firefox);
        assert_eq!(
            instructions.enable_steps,
            vec!["Open about:addons".to_owned(), "Enable the Bastion extension".to_owned()]
        );
    }

    #[test]
    fn expired_prompt_tells_user_to_install_and_explains_15_second_reconnect() {
        let chrome = prompt(BrowserKind::Chrome, ExtensionPromptState::Expired, 0);
        let instructions = prompt_instructions(&chrome);
        assert_eq!(instructions.title, "Browser closed because the Bastion extension is missing");
        assert_eq!(
            instructions.body,
            "Install the Bastion extension and reopen Chrome. Chrome will close again after 15 seconds until it connects."
        );
        assert_eq!(instructions.countdown, "0:00");
        assert_eq!(instructions.install_steps.len(), 4);
        assert!(prompt_copy_text(&chrome).contains("Load unpacked"));
    }

    #[test]
    fn notification_copy_names_browser_and_state() {
        let missing = prompt(BrowserKind::Chrome, ExtensionPromptState::Missing, 298);
        let (title, body) = prompt_notification(&missing);
        assert_eq!(title, "Bastion: install the extension for Chrome");
        assert_eq!(body, "Chrome will close in 4:58 unless the Bastion extension is installed.");

        let disabled = prompt(BrowserKind::Firefox, ExtensionPromptState::Disabled, 59);
        let (title, body) = prompt_notification(&disabled);
        assert_eq!(title, "Bastion: re-enable the extension in Firefox");
        assert_eq!(body, "Firefox will close in 0:59 unless the Bastion extension reconnects.");

        let expired = prompt(BrowserKind::Edge, ExtensionPromptState::Expired, 0);
        let (title, body) = prompt_notification(&expired);
        assert_eq!(title, "Bastion: Edge closed without the extension");
        assert_eq!(body, "Install the Bastion extension and reopen Edge.");
    }
}
