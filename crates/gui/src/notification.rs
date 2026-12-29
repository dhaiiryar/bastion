//! Desktop notification command construction and dispatch for allowance warnings and reminders.

use bastion_core::BlockId;

/// Icon used by allowance pre-exhaustion warnings (unchanged from the original implementation).
pub const ALLOWANCE_ICON: &str = "dialog-warning";
/// Icon used by block-start reminders.
pub const REMINDER_ICON: &str = "dialog-information";
/// Icon used by missing/disabled browser extension prompts.
pub const EXTENSION_ICON: &str = "dialog-warning";

/// Notification urgency passed to `notify-send`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Urgency {
    Normal,
    Critical,
}

impl Urgency {
    /// `notify-send --urgency=...` value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Critical => "critical",
        }
    }
}

/// Builds `notify-send` arguments (program name excluded) for a desktop notification.
pub fn linux_notify_args(title: &str, body: &str, urgency: Urgency, icon: &str) -> Vec<String> {
    vec![
        "--app-name=Bastion".to_owned(),
        format!("--urgency={}", urgency.as_str()),
        format!("--icon={icon}"),
        "--".to_owned(),
        title.to_owned(),
        body.to_owned(),
    ]
}

/// Escapes text for an `AppleScript` string literal, collapsing newlines to spaces.
#[cfg(any(target_os = "macos", test))]
pub fn escape_applescript_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace("\r\n", " ").replace(['\r', '\n'], " ")
}

/// Builds the `AppleScript` passed to `osascript -e` for a desktop notification.
#[cfg(any(target_os = "macos", test))]
pub fn macos_notification_script(title: &str, body: &str) -> String {
    format!(
        "display notification \"{}\" with title \"{}\"",
        escape_applescript_string(body),
        escape_applescript_string(title),
    )
}

/// Sends one desktop notification. Windows and other platforms keep the no-op behavior.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos")),
    allow(clippy::unused_async, reason = "no-op fallback keeps the shared async notification signature")
)]
pub async fn send_desktop_notification(block_id: BlockId, title: &str, body: &str, urgency: Urgency, icon: &str) {
    #[cfg(target_os = "linux")]
    {
        let args = linux_notify_args(title, body, urgency, icon);
        let status = tokio::process::Command::new("notify-send").args(&args).status().await;
        match status {
            Ok(s) if s.success() => {}
            Ok(s) => tracing::warn!(status = %s, block_id = %block_id, "notify-send exited with non-zero status"),
            Err(err) => tracing::warn!(error = %err, block_id = %block_id, "failed to spawn notify-send"),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (urgency, icon);
        let script = macos_notification_script(title, body);
        let status = tokio::process::Command::new("osascript").arg("-e").arg(script).status().await;
        match status {
            Ok(s) if s.success() => {}
            Ok(s) => tracing::warn!(status = %s, block_id = %block_id, "osascript exited with non-zero status"),
            Err(err) => tracing::warn!(error = %err, block_id = %block_id, "failed to spawn osascript"),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (title, body, urgency, icon);
        tracing::debug!(block_id = %block_id, "desktop notifications are not supported on this platform");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_args_carry_title_body_urgency_and_icon() {
        let args = linux_notify_args(
            "Bastion: Focus starts in 5 min",
            "Scheduled to start at 09:00.",
            Urgency::Normal,
            REMINDER_ICON,
        );
        assert_eq!(
            args,
            vec![
                "--app-name=Bastion",
                "--urgency=normal",
                "--icon=dialog-information",
                "--",
                "Bastion: Focus starts in 5 min",
                "Scheduled to start at 09:00.",
            ]
        );

        let args = linux_notify_args(
            "Bastion: Social (5 min left)",
            "Social has 5 min of allowance remaining before blocking starts.",
            Urgency::Critical,
            ALLOWANCE_ICON,
        );
        assert_eq!(
            args,
            vec![
                "--app-name=Bastion",
                "--urgency=critical",
                "--icon=dialog-warning",
                "--",
                "Bastion: Social (5 min left)",
                "Social has 5 min of allowance remaining before blocking starts.",
            ]
        );
    }

    #[test]
    fn macos_script_escapes_and_orders_title_and_body() {
        let script = macos_notification_script("Bastion: A \"quoted\" name", "Line1\nLine2\\end");
        assert_eq!(script, "display notification \"Line1 Line2\\\\end\" with title \"Bastion: A \\\"quoted\\\" name\"");
    }
}
