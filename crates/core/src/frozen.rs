//! Frozen Turkey mode: temporary whole-system lockdown, session logout, or app allowlisting.

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::block::dedup_in_order;
use crate::rules::AppRule;

/// Error returned when parsing a [`FrozenMode`] from a string fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown frozen mode `{0}` (expected one of: lock, logout, allowlist)")]
pub struct ParseFrozenModeError(String);

/// Enforcement mode for a Frozen Turkey session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrozenMode {
    /// Lock user sessions and block new logins until the timer expires.
    Lock,
    /// Terminate user sessions and block new logins until the timer expires.
    Logout,
    /// Allow only explicitly listed applications to run until the timer expires.
    Allowlist,
}

impl FrozenMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Lock => "lock",
            Self::Logout => "logout",
            Self::Allowlist => "allowlist",
        }
    }
}

impl fmt::Display for FrozenMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FrozenMode {
    type Err = ParseFrozenModeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "lock" => Ok(Self::Lock),
            "logout" => Ok(Self::Logout),
            "allowlist" => Ok(Self::Allowlist),
            _ => Err(ParseFrozenModeError(s.to_owned())),
        }
    }
}

/// Errors returned when validating, updating, or cancelling a [`FrozenSession`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FrozenError {
    #[error("frozen duration must be positive")]
    InvalidDuration,
    #[error("frozen end time must be after start time")]
    EndInPast,
    #[error("allowed apps may only be set in allowlist mode")]
    AllowedAppsOnlyForAllowlist,
    #[error("cannot shorten active frozen session (current end: {current_end}, proposed: {proposed_end})")]
    CannotShorten { current_end: Timestamp, proposed_end: Timestamp },
    #[error("cannot change frozen mode from `{current}` to `{proposed}` while active")]
    CannotChangeModeWhileActive { current: FrozenMode, proposed: FrozenMode },
    #[error("cannot weaken active frozen allowlist by adding allowed apps")]
    CannotWeakenAllowlist,
    #[error("frozen session is active until {end}")]
    ActiveUntil { end: Timestamp },
}

/// Active or expired Frozen Turkey session state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenSession {
    pub mode: FrozenMode,
    pub started_at: Timestamp,
    pub end: Timestamp,
    #[serde(default)]
    pub allowed_apps: Vec<AppRule>,
}

impl FrozenSession {
    /// Removes duplicate entries in `allowed_apps`, preserving first occurrences.
    pub fn normalize(&mut self) {
        dedup_in_order(&mut self.allowed_apps);
    }

    /// Validates session invariants.
    ///
    /// `end` must be strictly after `started_at` (otherwise [`FrozenError::EndInPast`]),
    /// and `allowed_apps` must be empty when `mode != FrozenMode::Allowlist`
    /// (otherwise [`FrozenError::AllowedAppsOnlyForAllowlist`]).
    pub fn validate(&self) -> Result<(), FrozenError> {
        if self.end <= self.started_at {
            return Err(FrozenError::EndInPast);
        }
        if self.mode != FrozenMode::Allowlist && !self.allowed_apps.is_empty() {
            return Err(FrozenError::AllowedAppsOnlyForAllowlist);
        }
        Ok(())
    }

    /// Whether this session is still in effect at `now`.
    pub fn is_active(&self, now: Timestamp) -> bool {
        now < self.end
    }

    /// Remaining seconds until `end` at `now`, clamped to zero once expired.
    pub fn remaining_secs(&self, now: Timestamp) -> i64 {
        (self.end.as_second() - now.as_second()).max(0)
    }

    /// Checks whether `self` may be replaced by `proposed` at `now`.
    ///
    /// While `self` is active, mode changes, shortening `end`, and adding new rules to
    /// an allowlist are rejected.
    pub fn check_replace(&self, proposed: &FrozenSession, now: Timestamp) -> Result<(), FrozenError> {
        proposed.validate()?;
        if !self.is_active(now) {
            return Ok(());
        }
        if proposed.mode != self.mode {
            return Err(FrozenError::CannotChangeModeWhileActive { current: self.mode, proposed: proposed.mode });
        }
        if proposed.end < self.end {
            return Err(FrozenError::CannotShorten { current_end: self.end, proposed_end: proposed.end });
        }
        if self.mode == FrozenMode::Allowlist
            && proposed.allowed_apps.iter().any(|rule| !self.allowed_apps.contains(rule))
        {
            return Err(FrozenError::CannotWeakenAllowlist);
        }
        Ok(())
    }

    /// Checks whether `self` may be cancelled at `now`.
    pub fn check_cancel(&self, now: Timestamp) -> Result<(), FrozenError> {
        if self.is_active(now) {
            return Err(FrozenError::ActiveUntil { end: self.end });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_second(secs).unwrap()
    }

    fn session(mode: FrozenMode, started_at: i64, end: i64, apps: &[&str]) -> FrozenSession {
        FrozenSession {
            mode,
            started_at: ts(started_at),
            end: ts(end),
            allowed_apps: apps.iter().map(|s| s.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn frozen_mode_display_from_str_and_serde() {
        let cases = [
            (FrozenMode::Lock, "lock", "\"lock\""),
            (FrozenMode::Logout, "logout", "\"logout\""),
            (FrozenMode::Allowlist, "allowlist", "\"allowlist\""),
        ];

        for (mode, text, json_str) in cases {
            assert_eq!(mode.to_string(), text);
            assert_eq!(text.parse::<FrozenMode>(), Ok(mode));
            let json = serde_json::to_string(&mode).unwrap();
            assert_eq!(json, json_str);
            let decoded: FrozenMode = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, mode);
        }

        for invalid in ["", "Lock", "allow_list", "reboot"] {
            let err = invalid.parse::<FrozenMode>().unwrap_err();
            assert!(err.to_string().contains(invalid));
            let _: &(dyn std::error::Error + Send + Sync) = &err;
        }
    }

    #[test]
    fn validate_checks_end_and_allowed_apps() {
        assert_eq!(session(FrozenMode::Lock, 100, 100, &[]).validate(), Err(FrozenError::EndInPast));
        assert_eq!(session(FrozenMode::Logout, 100, 50, &[]).validate(), Err(FrozenError::EndInPast));
        assert_eq!(
            session(FrozenMode::Lock, 100, 200, &["firefox"]).validate(),
            Err(FrozenError::AllowedAppsOnlyForAllowlist)
        );
        assert_eq!(
            session(FrozenMode::Logout, 100, 200, &["firefox"]).validate(),
            Err(FrozenError::AllowedAppsOnlyForAllowlist)
        );

        assert_eq!(session(FrozenMode::Lock, 100, 200, &[]).validate(), Ok(()));
        assert_eq!(session(FrozenMode::Allowlist, 100, 200, &[]).validate(), Ok(()));
        assert_eq!(session(FrozenMode::Allowlist, 100, 200, &["firefox"]).validate(), Ok(()));
    }

    #[test]
    fn normalize_deduplicates_allowed_apps_preserving_order() {
        let mut s = session(
            FrozenMode::Allowlist,
            100,
            200,
            &["firefox", "desktop:org.mozilla.firefox", "firefox", "alacritty", "desktop:org.mozilla.firefox.desktop"],
        );
        s.normalize();
        let rendered: Vec<String> = s.allowed_apps.iter().map(ToString::to_string).collect();
        assert_eq!(rendered, ["firefox", "desktop:org.mozilla.firefox.desktop", "alacritty"]);
    }

    #[test]
    fn active_and_remaining_secs_behave_around_end() {
        let s = session(FrozenMode::Lock, 100, 200, &[]);
        assert!(s.is_active(ts(100)));
        assert_eq!(s.remaining_secs(ts(100)), 100);
        assert!(s.is_active(ts(199)));
        assert_eq!(s.remaining_secs(ts(199)), 1);

        assert!(!s.is_active(ts(200)));
        assert_eq!(s.remaining_secs(ts(200)), 0);
        assert!(!s.is_active(ts(250)));
        assert_eq!(s.remaining_secs(ts(250)), 0);
    }

    #[test]
    fn check_replace_enforces_non_weakening_while_active() {
        let current = session(FrozenMode::Allowlist, 100, 300, &["firefox", "alacritty"]);
        let now = ts(150);

        // Mode change rejected.
        let mode_change = session(FrozenMode::Lock, 150, 400, &[]);
        assert_eq!(
            current.check_replace(&mode_change, now),
            Err(FrozenError::CannotChangeModeWhileActive {
                current: FrozenMode::Allowlist,
                proposed: FrozenMode::Lock,
            })
        );

        // Shortening end rejected.
        let shortened = session(FrozenMode::Allowlist, 150, 250, &["firefox", "alacritty"]);
        assert_eq!(
            current.check_replace(&shortened, now),
            Err(FrozenError::CannotShorten { current_end: ts(300), proposed_end: ts(250) })
        );

        // Adding a new allowed app weakens the allowlist and is rejected.
        let weakened = session(FrozenMode::Allowlist, 150, 400, &["firefox", "alacritty", "steam"]);
        assert_eq!(current.check_replace(&weakened, now), Err(FrozenError::CannotWeakenAllowlist));

        // Extending with the same or stricter allowlist is allowed.
        let extended_same = session(FrozenMode::Allowlist, 150, 400, &["firefox", "alacritty"]);
        assert_eq!(current.check_replace(&extended_same, now), Ok(()));

        let extended_stricter = session(FrozenMode::Allowlist, 150, 400, &["alacritty"]);
        assert_eq!(current.check_replace(&extended_stricter, now), Ok(()));

        // Once expired, any valid replacement (even different mode / earlier end relative to old end) is allowed.
        assert_eq!(current.check_replace(&mode_change, ts(300)), Ok(()));
    }

    #[test]
    fn check_cancel_rejects_while_active_and_allows_when_expired() {
        let s = session(FrozenMode::Logout, 100, 200, &[]);
        assert_eq!(s.check_cancel(ts(100)), Err(FrozenError::ActiveUntil { end: ts(200) }));
        assert_eq!(s.check_cancel(ts(199)), Err(FrozenError::ActiveUntil { end: ts(200) }));
        assert_eq!(s.check_cancel(ts(200)), Ok(()));
        assert_eq!(s.check_cancel(ts(250)), Ok(()));
    }

    #[test]
    fn frozen_error_and_session_serde_round_trip() {
        let s = session(FrozenMode::Allowlist, 100, 200, &["firefox"]);
        let json = serde_json::to_string(&s).unwrap();
        let decoded: FrozenSession = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, s);

        let minimal: FrozenSession =
            serde_json::from_str(r#"{"mode":"lock","started_at":"1970-01-01T00:01:40Z","end":"1970-01-01T00:03:20Z"}"#)
                .unwrap();
        assert_eq!(minimal, session(FrozenMode::Lock, 100, 200, &[]));

        let err = FrozenError::CannotChangeModeWhileActive { current: FrozenMode::Lock, proposed: FrozenMode::Logout };
        let err_val = serde_json::to_value(&err).unwrap();
        assert_eq!(err_val["kind"], "cannot_change_mode_while_active");
        let err_decoded: FrozenError = serde_json::from_value(err_val).unwrap();
        assert_eq!(err_decoded, err);
    }
}
