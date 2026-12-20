//! Usage tracking, daily allowances, and periodic work/break cycles.

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use jiff::civil::{Date, DateTime};
use serde::{Deserialize, Serialize};

use crate::block::BlockId;
use crate::rules::extract_url_host;

/// Maximum duration in seconds for a daily allowance or break phase (24 hours).
pub const MAX_DAILY_SECS: u32 = 86_400;
/// Maximum duration in seconds for a weekly or rolling allowance window (7 days).
pub const MAX_WEEKLY_SECS: u32 = 7 * MAX_DAILY_SECS;
/// Maximum duration in seconds accepted for a single usage report chunk (1 hour).
pub const MAX_USAGE_CHUNK_SECS: u32 = 3_600;
/// Maximum length of a normalized site target (DNS host limit).
pub const MAX_SITE_TARGET_LEN: usize = 253;
/// Maximum length in characters of a normalized application target.
pub const MAX_APP_TARGET_LEN: usize = 128;

/// Errors returned when validating usage statistics, allowances, or break configurations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum StatsError {
    #[error("invalid date `{0}`: expected YYYY-MM-DD")]
    InvalidDate(String),
    #[error("target must not be empty")]
    EmptyTarget,
    #[error("target exceeds maximum length")]
    TargetTooLong,
    #[error("invalid duration `{0}` seconds")]
    InvalidDuration(u32),
}

/// Error returned when parsing a [`UsageKind`] from a string fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown usage kind `{0}` (expected one of: site, app)")]
pub struct ParseUsageKindError(String);

/// Category of tracked foreground activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageKind {
    Site,
    App,
}

impl UsageKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Site => "site",
            Self::App => "app",
        }
    }
}

impl fmt::Display for UsageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UsageKind {
    type Err = ParseUsageKindError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "site" => Ok(Self::Site),
            "app" => Ok(Self::App),
            _ => Err(ParseUsageKindError(s.to_owned())),
        }
    }
}

/// Aggregated usage entry for a single site or application on a given date.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageEntry {
    pub kind: UsageKind,
    pub target: String,
    pub total_secs: u64,
}

/// Usage summary for a single local calendar date.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyReport {
    pub date: String,
    pub total_site_secs: u64,
    pub total_app_secs: u64,
    pub sites: Vec<UsageEntry>,
    pub apps: Vec<UsageEntry>,
}

/// Window over which a block's time allowance refills.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RefillPeriod {
    /// Resets at local midnight each day.
    #[default]
    Daily,
    /// Resets at local midnight each Monday.
    Weekly,
    /// Slides continuously over the trailing `window_secs` seconds.
    RollingWindow { window_secs: u32 },
    /// Resets when a new block session begins.
    PerBlockSession,
}

impl RefillPeriod {
    /// Maximum allowed budget limit in seconds for this refill period.
    pub const fn max_limit_secs(self) -> u32 {
        match self {
            Self::Daily => MAX_DAILY_SECS,
            Self::Weekly | Self::PerBlockSession => MAX_WEEKLY_SECS,
            Self::RollingWindow { window_secs } => window_secs,
        }
    }

    /// Validates that the refill period's parameters are within supported bounds.
    pub fn validate(self) -> Result<(), StatsError> {
        match self {
            Self::RollingWindow { window_secs } if !(1..=MAX_WEEKLY_SECS).contains(&window_secs) => {
                Err(StatsError::InvalidDuration(window_secs))
            }
            _ => Ok(()),
        }
    }

    /// Returns `true` if replacing `other` (old) with `self` (new) does not weaken enforcement.
    ///
    /// Rolling-to-calendar transitions are always rejected because calendar windows wipe usage
    /// at fixed wall-clock boundaries regardless of how recently it was recorded, allowing early
    /// resets on locked blocks near those boundaries.
    pub fn is_at_least_as_strict_as(self, other: Self) -> bool {
        match (other, self) {
            (Self::Daily, Self::Daily | Self::Weekly)
            | (Self::Weekly, Self::Weekly)
            | (Self::PerBlockSession, Self::PerBlockSession) => true,
            (Self::Daily, Self::RollingWindow { window_secs }) => window_secs >= MAX_DAILY_SECS,
            (Self::Weekly, Self::RollingWindow { window_secs }) => window_secs >= MAX_WEEKLY_SECS,
            (Self::RollingWindow { window_secs: old_w }, Self::RollingWindow { window_secs: new_w }) => new_w >= old_w,
            _ => false,
        }
    }
}

impl fmt::Display for RefillPeriod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Daily => f.write_str("daily"),
            Self::Weekly => f.write_str("weekly"),
            Self::RollingWindow { window_secs } => write!(f, "rolling:{window_secs}s"),
            Self::PerBlockSession => f.write_str("per_block_session"),
        }
    }
}

/// Time allowance permitting a block's targets before enforcement engages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyAllowance {
    pub daily_limit_secs: u32,
    #[serde(default)]
    pub count_background: bool,
    #[serde(default)]
    pub refill_period: RefillPeriod,
}

impl DailyAllowance {
    /// Validates the refill period and ensures `daily_limit_secs` is within `1..=refill_period.max_limit_secs()`.
    pub fn validate(&self) -> Result<(), StatsError> {
        self.refill_period.validate()?;
        if (1..=self.refill_period.max_limit_secs()).contains(&self.daily_limit_secs) {
            Ok(())
        } else {
            Err(StatsError::InvalidDuration(self.daily_limit_secs))
        }
    }
}

/// Current allowance consumption snapshot for a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowanceStatus {
    pub block_id: BlockId,
    pub block_name: String,
    pub date: String,
    pub daily_limit_secs: u32,
    pub used_secs: u32,
    pub remaining_secs: u32,
    pub exhausted: bool,
    #[serde(default)]
    pub count_background: bool,
    #[serde(default)]
    pub refill_period: RefillPeriod,
}

/// Configuration for recurring work/break intervals on a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakConfig {
    pub work_secs: u32,
    pub break_secs: u32,
}

impl BreakConfig {
    /// Validates that both `work_secs` and `break_secs` are within `1..=86_400`.
    pub fn validate(&self) -> Result<(), StatsError> {
        if !(1..=MAX_DAILY_SECS).contains(&self.work_secs) {
            return Err(StatsError::InvalidDuration(self.work_secs));
        }
        if !(1..=MAX_DAILY_SECS).contains(&self.break_secs) {
            return Err(StatsError::InvalidDuration(self.break_secs));
        }
        Ok(())
    }
}

/// Current phase in a recurring work/break cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakPhase {
    Work,
    Break,
}

impl fmt::Display for BreakPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Work => f.write_str("work"),
            Self::Break => f.write_str("break"),
        }
    }
}

/// Runtime status of a block's periodic work/break cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakStatus {
    pub block_id: BlockId,
    pub block_name: String,
    pub work_secs: u32,
    pub break_secs: u32,
    pub phase: BreakPhase,
    pub remaining_secs: u32,
    pub anchor: Timestamp,
}

/// Validates a strict `YYYY-MM-DD` calendar date string.
pub fn validate_date(date: &str) -> Result<Date, StatsError> {
    let bytes = date.as_bytes();
    if bytes.len() != 10
        || !bytes.iter().enumerate().all(|(i, b)| if i == 4 || i == 7 { *b == b'-' } else { b.is_ascii_digit() })
    {
        return Err(StatsError::InvalidDate(date.to_owned()));
    }
    Date::strptime("%Y-%m-%d", date).map_err(|_| StatsError::InvalidDate(date.to_owned()))
}

/// Formats a local civil [`DateTime`] as `YYYY-MM-DD`.
pub fn format_local_date(dt: DateTime) -> String {
    format!("{:04}-{:02}-{:02}", dt.year(), dt.month(), dt.day())
}

/// Formats the local Monday-anchored week key for `dt` as `week:YYYY-MM-DD`.
pub fn format_local_week_key(dt: DateTime) -> String {
    let offset = i64::from(dt.weekday().to_monday_zero_offset());
    let monday = dt.date().checked_sub(jiff::Span::new().days(offset)).unwrap_or(dt.date());
    format!("week:{:04}-{:02}-{:02}", monday.year(), monday.month(), monday.day())
}

/// Formats a per-block session key from its start timestamp as `session:<unix_secs>`.
pub fn format_session_key(started_at: Timestamp) -> String {
    format!("session:{}", started_at.as_second())
}

/// Extracts and normalizes a site host from a domain or URL, rejecting empty or over-long targets.
pub fn normalize_site_target(input: &str) -> Result<String, StatsError> {
    let Some(host) = extract_url_host(input) else {
        return Err(StatsError::EmptyTarget);
    };
    if host.chars().count() > MAX_SITE_TARGET_LEN {
        return Err(StatsError::TargetTooLong);
    }
    Ok(host)
}

/// Trims an application target and rejects empty or over-long values.
pub fn normalize_app_target(input: &str) -> Result<String, StatsError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(StatsError::EmptyTarget);
    }
    if trimmed.chars().count() > MAX_APP_TARGET_LEN {
        return Err(StatsError::TargetTooLong);
    }
    Ok(trimmed.to_owned())
}

/// Validates a single reported usage chunk duration in seconds (`1..=3600`).
pub fn validate_usage_duration(secs: u32) -> Result<u32, StatsError> {
    if (1..=MAX_USAGE_CHUNK_SECS).contains(&secs) { Ok(secs) } else { Err(StatsError::InvalidDuration(secs)) }
}

/// Evaluates the current [`BreakPhase`] and remaining seconds in that phase at `now`.
pub fn evaluate_break(config: &BreakConfig, anchor: Timestamp, now: Timestamp) -> (BreakPhase, u32) {
    let work = u64::from(config.work_secs);
    let brk = u64::from(config.break_secs);
    let cycle = work + brk;
    if cycle == 0 {
        return (BreakPhase::Work, 0);
    }
    let elapsed = (now - anchor).as_secs().max(0).cast_unsigned();
    let pos = elapsed % cycle;
    if pos < work {
        (BreakPhase::Work, u32::try_from(work - pos).unwrap_or(config.work_secs))
    } else {
        (BreakPhase::Break, u32::try_from(cycle - pos).unwrap_or(config.break_secs))
    }
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;

    use super::*;

    #[test]
    fn usage_kind_display_from_str_and_serde() {
        for (kind, s, json) in [(UsageKind::Site, "site", "\"site\""), (UsageKind::App, "app", "\"app\"")] {
            assert_eq!(kind.to_string(), s);
            assert_eq!(s.parse::<UsageKind>(), Ok(kind));
            let serialized = serde_json::to_string(&kind).unwrap();
            assert_eq!(serialized, json);
            let deserialized: UsageKind = serde_json::from_str(&serialized).unwrap();
            assert_eq!(deserialized, kind);
        }

        for invalid in ["", "Site", "site ", "url", "unknown"] {
            let err = invalid.parse::<UsageKind>().unwrap_err();
            assert!(err.to_string().contains(invalid));
        }
    }

    #[test]
    fn daily_allowance_and_break_config_validation() {
        let daily = |secs| DailyAllowance {
            daily_limit_secs: secs,
            count_background: false,
            refill_period: RefillPeriod::Daily,
        };
        let weekly = |secs| DailyAllowance {
            daily_limit_secs: secs,
            count_background: false,
            refill_period: RefillPeriod::Weekly,
        };
        let rolling = |secs, window_secs| DailyAllowance {
            daily_limit_secs: secs,
            count_background: false,
            refill_period: RefillPeriod::RollingWindow { window_secs },
        };
        let session = |secs| DailyAllowance {
            daily_limit_secs: secs,
            count_background: false,
            refill_period: RefillPeriod::PerBlockSession,
        };

        assert_eq!(daily(0).validate(), Err(StatsError::InvalidDuration(0)));
        assert_eq!(daily(86_401).validate(), Err(StatsError::InvalidDuration(86_401)));
        assert_eq!(daily(1).validate(), Ok(()));
        assert_eq!(daily(86_400).validate(), Ok(()));

        assert_eq!(weekly(0).validate(), Err(StatsError::InvalidDuration(0)));
        assert_eq!(weekly(1).validate(), Ok(()));
        assert_eq!(weekly(MAX_WEEKLY_SECS).validate(), Ok(()));
        assert_eq!(weekly(MAX_WEEKLY_SECS + 1).validate(), Err(StatsError::InvalidDuration(MAX_WEEKLY_SECS + 1)));

        assert_eq!(rolling(1, 0).validate(), Err(StatsError::InvalidDuration(0)));
        assert_eq!(rolling(1, MAX_WEEKLY_SECS + 1).validate(), Err(StatsError::InvalidDuration(MAX_WEEKLY_SECS + 1)));
        assert_eq!(rolling(0, 3_600).validate(), Err(StatsError::InvalidDuration(0)));
        assert_eq!(rolling(3_601, 3_600).validate(), Err(StatsError::InvalidDuration(3_601)));
        assert_eq!(rolling(1, 3_600).validate(), Ok(()));
        assert_eq!(rolling(3_600, 3_600).validate(), Ok(()));
        assert_eq!(rolling(MAX_WEEKLY_SECS, MAX_WEEKLY_SECS).validate(), Ok(()));

        assert_eq!(session(0).validate(), Err(StatsError::InvalidDuration(0)));
        assert_eq!(session(1).validate(), Ok(()));
        assert_eq!(session(MAX_WEEKLY_SECS).validate(), Ok(()));
        assert_eq!(session(MAX_WEEKLY_SECS + 1).validate(), Err(StatsError::InvalidDuration(MAX_WEEKLY_SECS + 1)));

        assert_eq!(BreakConfig { work_secs: 0, break_secs: 300 }.validate(), Err(StatsError::InvalidDuration(0)));
        assert_eq!(BreakConfig { work_secs: 1500, break_secs: 0 }.validate(), Err(StatsError::InvalidDuration(0)));
        assert_eq!(
            BreakConfig { work_secs: 86_401, break_secs: 300 }.validate(),
            Err(StatsError::InvalidDuration(86_401))
        );
        assert_eq!(
            BreakConfig { work_secs: 1500, break_secs: 86_401 }.validate(),
            Err(StatsError::InvalidDuration(86_401))
        );
        assert_eq!(BreakConfig { work_secs: 1, break_secs: 86_400 }.validate(), Ok(()));
    }

    #[test]
    fn date_validation_and_formatting() {
        assert_eq!(validate_date("2026-12-18").unwrap(), date(2026, 12, 18));
        assert_eq!(validate_date("2024-02-29").unwrap(), date(2024, 2, 29));
        assert_eq!(format_local_date(date(2026, 1, 5).at(9, 8, 7, 0)), "2026-01-05");

        for bad in ["", "2026-1-5", "2026-12-18 ", "2026/12/18", "2026-02-29", "2026-13-01", "2026-00-10", "abcd-ef-gh"]
        {
            assert_eq!(validate_date(bad), Err(StatsError::InvalidDate(bad.to_owned())), "for {bad}");
        }
    }

    #[test]
    fn target_normalization_and_duration_validation() {
        assert_eq!(normalize_site_target("  Example.COM.  "), Ok("example.com".to_owned()));
        assert_eq!(normalize_site_target("https://www.YouTube.com/shorts/abc?x=1"), Ok("www.youtube.com".to_owned()));
        assert_eq!(normalize_site_target("reddit.com:8443/r/rust"), Ok("reddit.com".to_owned()));
        assert_eq!(normalize_site_target(""), Err(StatsError::EmptyTarget));
        assert_eq!(normalize_site_target("   "), Err(StatsError::EmptyTarget));
        assert_eq!(normalize_site_target("https://"), Err(StatsError::EmptyTarget));
        assert_eq!(normalize_site_target(&"a".repeat(253)), Ok("a".repeat(253)));
        assert_eq!(normalize_site_target(&"a".repeat(254)), Err(StatsError::TargetTooLong));

        assert_eq!(normalize_app_target("  steam  "), Ok("steam".to_owned()));
        assert_eq!(normalize_app_target(""), Err(StatsError::EmptyTarget));
        assert_eq!(normalize_app_target("   "), Err(StatsError::EmptyTarget));
        assert_eq!(normalize_app_target(&"a".repeat(128)), Ok("a".repeat(128)));
        assert_eq!(normalize_app_target(&"a".repeat(129)), Err(StatsError::TargetTooLong));

        assert_eq!(validate_usage_duration(0), Err(StatsError::InvalidDuration(0)));
        assert_eq!(validate_usage_duration(1), Ok(1));
        assert_eq!(validate_usage_duration(3600), Ok(3600));
        assert_eq!(validate_usage_duration(3601), Err(StatsError::InvalidDuration(3601)));
    }

    #[test]
    fn evaluate_break_boundaries_and_cycles() {
        let cfg = BreakConfig { work_secs: 1500, break_secs: 300 };
        let anchor = Timestamp::from_second(1_000).unwrap();
        let ts = |offset: i64| Timestamp::from_second(1_000 + offset).unwrap();

        assert_eq!(evaluate_break(&cfg, anchor, ts(-10)), (BreakPhase::Work, 1500));
        assert_eq!(evaluate_break(&cfg, anchor, anchor), (BreakPhase::Work, 1500));
        assert_eq!(evaluate_break(&cfg, anchor, ts(1)), (BreakPhase::Work, 1499));
        assert_eq!(evaluate_break(&cfg, anchor, ts(1499)), (BreakPhase::Work, 1));
        assert_eq!(evaluate_break(&cfg, anchor, ts(1500)), (BreakPhase::Break, 300));
        assert_eq!(evaluate_break(&cfg, anchor, ts(1501)), (BreakPhase::Break, 299));
        assert_eq!(evaluate_break(&cfg, anchor, ts(1799)), (BreakPhase::Break, 1));
        assert_eq!(evaluate_break(&cfg, anchor, ts(1800)), (BreakPhase::Work, 1500));
        assert_eq!(evaluate_break(&cfg, anchor, ts(3300)), (BreakPhase::Break, 300));

        assert_eq!(evaluate_break(&BreakConfig { work_secs: 0, break_secs: 0 }, anchor, ts(10)), (BreakPhase::Work, 0));
    }

    #[test]
    fn break_phase_display_and_serde() {
        assert_eq!(BreakPhase::Work.to_string(), "work");
        assert_eq!(BreakPhase::Break.to_string(), "break");
        assert_eq!(serde_json::to_string(&BreakPhase::Work).unwrap(), "\"work\"");
        assert_eq!(serde_json::to_string(&BreakPhase::Break).unwrap(), "\"break\"");
        assert_eq!(serde_json::from_str::<BreakPhase>("\"work\"").unwrap(), BreakPhase::Work);
        assert_eq!(serde_json::from_str::<BreakPhase>("\"break\"").unwrap(), BreakPhase::Break);
    }

    #[test]
    fn allowance_count_background_serde_defaults_and_round_trip() {
        let legacy: DailyAllowance = serde_json::from_str(r#"{"daily_limit_secs": 1800}"#).unwrap();
        assert_eq!(
            legacy,
            DailyAllowance { daily_limit_secs: 1800, count_background: false, refill_period: RefillPeriod::Daily }
        );

        let with_bg: DailyAllowance =
            serde_json::from_str(r#"{"daily_limit_secs": 1800, "count_background": true}"#).unwrap();
        assert_eq!(
            with_bg,
            DailyAllowance { daily_limit_secs: 1800, count_background: true, refill_period: RefillPeriod::Daily }
        );
        let serialized = serde_json::to_string(&with_bg).unwrap();
        assert_eq!(serde_json::from_str::<DailyAllowance>(&serialized).unwrap(), with_bg);

        let block_id = uuid::Uuid::from_u128(1);
        let legacy_status: AllowanceStatus = serde_json::from_value(serde_json::json!({
            "block_id": block_id,
            "block_name": "Social",
            "date": "2026-12-20",
            "daily_limit_secs": 1800,
            "used_secs": 60,
            "remaining_secs": 1740,
            "exhausted": false
        }))
        .unwrap();
        assert!(!legacy_status.count_background);
        assert_eq!(legacy_status.refill_period, RefillPeriod::Daily);

        for (period, expected_display) in [
            (RefillPeriod::Daily, "daily"),
            (RefillPeriod::Weekly, "weekly"),
            (RefillPeriod::RollingWindow { window_secs: 7_200 }, "rolling:7200s"),
            (RefillPeriod::PerBlockSession, "per_block_session"),
        ] {
            assert_eq!(period.to_string(), expected_display);

            let allowance = DailyAllowance { daily_limit_secs: 1800, count_background: true, refill_period: period };
            let allowance_json = serde_json::to_string(&allowance).unwrap();
            assert_eq!(serde_json::from_str::<DailyAllowance>(&allowance_json).unwrap(), allowance);

            let status = AllowanceStatus { count_background: true, refill_period: period, ..legacy_status.clone() };
            let status_json = serde_json::to_string(&status).unwrap();
            assert_eq!(serde_json::from_str::<AllowanceStatus>(&status_json).unwrap(), status);
        }
    }

    #[test]
    fn format_week_and_session_keys() {
        // 2026-12-14 is Monday; 2026-12-20 is Sunday.
        assert_eq!(format_local_week_key(date(2026, 12, 14).at(0, 0, 0, 0)), "week:2026-12-14");
        assert_eq!(format_local_week_key(date(2026, 12, 20).at(23, 59, 59, 0)), "week:2026-12-14");
        // Year boundary: 2027-01-01 (Friday) belongs to the week starting Monday 2026-12-28.
        assert_eq!(format_local_week_key(date(2027, 1, 1).at(12, 0, 0, 0)), "week:2026-12-28");
        // Leap year: 2024-02-29 (Thursday) belongs to the week starting Monday 2024-02-26.
        assert_eq!(format_local_week_key(date(2024, 2, 29).at(9, 0, 0, 0)), "week:2024-02-26");
        assert_eq!(format_local_week_key(date(2024, 3, 3).at(23, 0, 0, 0)), "week:2024-02-26");

        let ts = Timestamp::from_second(1_800_000_000).unwrap();
        assert_eq!(format_session_key(ts), "session:1800000000");
    }
}
