//! `UniFFI` bridge exposing `bastion-core` domain logic and DNS TUN packet helpers to Android.
// UniFFI `#[uniffi::export]` requires owned values across the FFI boundary.
#![allow(clippy::needless_pass_by_value)]

use std::str::FromStr;
use std::time::Duration;

use bastion_core::stats::{BreakConfig, BreakPhase};
use bastion_core::{
    AppIdentity, AppRule, Block, BlockSettings, Context, DuplicateStrategy, ExportSource, ImportMode, Lock,
    PolicyError, Proof, Protection, Schedule, WebRule, check_change, evaluate, evaluate_break, export_blocks,
    format_local_date, format_local_week_key, normalize_app_target, normalize_site_target, parse_and_migrate_export,
    plan_import,
};
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};

#[path = "../../platform-common/src/doh.rs"]
mod doh;
mod sync_ffi;
mod tun_dns;
mod tun_relay;

pub use sync_ffi::{
    FfiSyncPairingOffer, FfiSyncResult, sync_create_pairing_offer, sync_default_port, sync_merge_blocks_json,
    sync_pair_with_peer, sync_parse_pairing_offer, sync_validate_endpoint, sync_with_paired_peer,
};

pub use tun_dns::{
    TunDnsEngine, TunPacketAction, TunPacketResult, build_tcp_rst_reply, build_tun_dns_reply, process_tun_packet,
};
pub use tun_relay::{DnsForwardRequest, RelayCounters, RelayOutput, SocketProtector, TunRelayEngine};

uniffi::setup_scaffolding!();

/// Structured error returned across the `UniFFI` boundary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum MobileFfiError {
    #[error("invalid rule: {detail}")]
    Rule { detail: String },
    #[error("invalid schedule: {detail}")]
    Schedule { detail: String },
    #[error("invalid lock: {detail}")]
    Lock { detail: String },
    #[error("validation failed: {detail}")]
    Validation { detail: String },
    #[error("invalid stats input: {detail}")]
    Stats { detail: String },
    #[error("invalid timezone or timestamp: {detail}")]
    TimeZone { detail: String },
    #[error("serialization error: {detail}")]
    Serialization { detail: String },
    #[error("packet error: {detail}")]
    Packet { detail: String },
    #[error("block id mismatch")]
    PolicyIdMismatch,
    #[error("{detail}")]
    PolicyRejected { weakening: String, protection: String, detail: String },
    #[error("{detail}")]
    PolicyInvalidProof { weakening: String, protection: String, detail: String },
}

/// Proof supplied across `UniFFI` to unlock or weaken a protected block.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiProof {
    None,
    RandomText { expected: String, typed: String },
    Password { password: String },
}

impl From<FfiProof> for Proof {
    fn from(value: FfiProof) -> Self {
        match value {
            FfiProof::None => Self::None,
            FfiProof::RandomText { expected, typed } => Self::RandomText { expected, typed },
            FfiProof::Password { password } => Self::Password(password),
        }
    }
}

/// Current phase in a recurring work/break cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBreakPhase {
    Work,
    Break,
}

impl From<BreakPhase> for FfiBreakPhase {
    fn from(value: BreakPhase) -> Self {
        match value {
            BreakPhase::Work => Self::Work,
            BreakPhase::Break => Self::Break,
        }
    }
}

/// Result of evaluating a Pomodoro work/break cycle at an instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiBreakStatus {
    pub phase: FfiBreakPhase,
    pub remaining_secs: u32,
}

/// Diagnostic snapshot of Android `jiff` timezone detection vs explicit IANA fallback.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TimezoneProbe {
    pub system_iana_name: Option<String>,
    pub system_is_unknown: bool,
    pub resolved_iana_name: Option<String>,
    pub used_fallback: bool,
    pub offset_secs: i32,
    pub local_iso: String,
}

fn parse_timestamp(epoch_secs: i64) -> Result<Timestamp, MobileFfiError> {
    Timestamp::from_second(epoch_secs).map_err(|e| MobileFfiError::TimeZone { detail: e.to_string() })
}

fn resolve_timezone(tz_id: Option<&str>) -> Result<TimeZone, MobileFfiError> {
    if let Some(id) = tz_id {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(MobileFfiError::TimeZone { detail: "timezone id must not be empty".to_owned() });
        }
        return TimeZone::get(trimmed).map_err(|e| MobileFfiError::TimeZone { detail: e.to_string() });
    }
    let system = TimeZone::system();
    if system.is_unknown() {
        return Err(MobileFfiError::TimeZone {
            detail: "jiff TimeZone::system() returned unknown timezone".to_owned(),
        });
    }
    Ok(system)
}

/// Detailed match result returned for the Rule Tester and enforcement engine.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicyMatchResult {
    pub blocked: bool,
    pub matched_block_ids: Vec<String>,
    pub matched_block_names: Vec<String>,
}

fn parse_json<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T, MobileFfiError> {
    serde_json::from_str(raw).map_err(|e| MobileFfiError::Serialization { detail: e.to_string() })
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<String, MobileFfiError> {
    serde_json::to_string(value).map_err(|e| MobileFfiError::Serialization { detail: e.to_string() })
}

fn format_mobile_protection(protection: &Protection) -> String {
    match protection {
        Protection::Restart => "the block is locked until the device restarts".to_owned(),
        other => other.to_string(),
    }
}

fn map_policy_error(err: PolicyError) -> MobileFfiError {
    match err {
        PolicyError::IdMismatch => MobileFfiError::PolicyIdMismatch,
        PolicyError::Invalid { source } => MobileFfiError::Validation { detail: source.to_string() },
        PolicyError::Rejected { weakening, protection } => {
            let weakening = weakening.to_string();
            let protection = format_mobile_protection(&protection);
            let detail = format!("{weakening} is not allowed: {protection}");
            MobileFfiError::PolicyRejected { weakening, protection, detail }
        }
        PolicyError::InvalidProof { weakening, protection } => {
            let weakening = weakening.to_string();
            let protection = format_mobile_protection(&protection);
            let detail = format!("{weakening} is not allowed: the supplied proof is wrong ({protection})");
            MobileFfiError::PolicyInvalidProof { weakening, protection, detail }
        }
    }
}

/// Validates and normalizes a website rule string.
#[uniffi::export]
pub fn validate_web_rule(input: String) -> Result<String, MobileFfiError> {
    WebRule::from_str(&input).map(|rule| rule.to_string()).map_err(|e| MobileFfiError::Rule { detail: e.to_string() })
}

/// Validates and normalizes an app rule string (including `android:<pkg>`).
#[uniffi::export]
pub fn validate_app_rule(input: String) -> Result<String, MobileFfiError> {
    AppRule::from_str(&input).map(|rule| rule.to_string()).map_err(|e| MobileFfiError::Rule { detail: e.to_string() })
}

/// Validates and normalizes a serialized [`BlockSettings`] JSON document.
#[uniffi::export]
pub fn validate_block_settings_json(settings_json: String) -> Result<String, MobileFfiError> {
    let mut settings: BlockSettings = parse_json(&settings_json)?;
    settings.normalize();
    settings.validate().map_err(|e| MobileFfiError::Validation { detail: e.to_string() })?;
    to_json(&settings)
}

/// Normalizes a site usage target into a canonical host string.
#[uniffi::export]
pub fn ffi_normalize_site_target(input: String) -> Result<String, MobileFfiError> {
    normalize_site_target(&input).map_err(|e| MobileFfiError::Stats { detail: e.to_string() })
}

/// Normalizes an application usage target string.
#[uniffi::export]
pub fn ffi_normalize_app_target(input: String) -> Result<String, MobileFfiError> {
    normalize_app_target(&input).map_err(|e| MobileFfiError::Stats { detail: e.to_string() })
}

/// Checks whether a website rule blocks `host` at the DNS level.
#[uniffi::export]
pub fn web_rule_matches_domain(rule: String, host: String) -> Result<bool, MobileFfiError> {
    let parsed = WebRule::from_str(&rule).map_err(|e| MobileFfiError::Rule { detail: e.to_string() })?;
    Ok(parsed.matches_domain(&host))
}

/// Checks whether a website rule matches `url`.
#[uniffi::export]
pub fn web_rule_matches_url(rule: String, url: String) -> Result<bool, MobileFfiError> {
    let parsed = WebRule::from_str(&rule).map_err(|e| MobileFfiError::Rule { detail: e.to_string() })?;
    Ok(parsed.matches_url(&url))
}

/// Checks whether any URL on `host` could match a website rule (used in allowlist mode).
#[uniffi::export]
pub fn web_rule_touches_domain(rule: String, host: String) -> Result<bool, MobileFfiError> {
    let parsed = WebRule::from_str(&rule).map_err(|e| MobileFfiError::Rule { detail: e.to_string() })?;
    Ok(parsed.touches_domain(&host))
}

/// Checks whether an app rule matches an Android package name (case-sensitive).
#[uniffi::export]
pub fn app_rule_matches_android_package(rule: String, package_name: String) -> Result<bool, MobileFfiError> {
    let parsed = AppRule::from_str(&rule).map_err(|e| MobileFfiError::Rule { detail: e.to_string() })?;
    Ok(parsed.matches_identity(&AppIdentity { android_package: Some(&package_name), ..AppIdentity::default() }))
}

/// Checks whether a serialized [`BlockSettings`] blocks `host` at DNS level (ignoring schedule/enabled).
#[uniffi::export]
pub fn block_blocks_domain(settings_json: String, host: String) -> Result<bool, MobileFfiError> {
    let settings: BlockSettings = parse_json(&settings_json)?;
    Ok(settings.blocks_domain(&host))
}

/// Checks whether a serialized [`BlockSettings`] blocks `url` (ignoring schedule/enabled).
#[uniffi::export]
pub fn block_blocks_url(settings_json: String, url: String) -> Result<bool, MobileFfiError> {
    let settings: BlockSettings = parse_json(&settings_json)?;
    Ok(settings.blocks_url(&url))
}

/// Checks whether a serialized [`BlockSettings`] blocks an Android package (ignoring schedule/enabled).
#[uniffi::export]
pub fn block_blocks_android_app(settings_json: String, package_name: String) -> Result<bool, MobileFfiError> {
    let settings: BlockSettings = parse_json(&settings_json)?;
    Ok(settings.blocks_app_identity(&AppIdentity { android_package: Some(&package_name), ..AppIdentity::default() }))
}

/// Evaluates whether any active block in a JSON array of [`Block`]s blocks `host`.
#[uniffi::export]
pub fn evaluate_policy_blocks_domain(
    blocks_json: String,
    host: String,
    now_epoch_secs: i64,
    tz_id: Option<String>,
) -> Result<bool, MobileFfiError> {
    let blocks: Vec<Block> = parse_json(&blocks_json)?;
    let now = parse_timestamp(now_epoch_secs)?;
    let tz = resolve_timezone(tz_id.as_deref())?;
    let local = now.to_zoned_datetime(tz).datetime();
    let policy = evaluate(&blocks, local);
    Ok(policy.is_domain_blocked(&host))
}

/// Evaluates whether any active block in a JSON array of [`Block`]s blocks `package_name`.
#[uniffi::export]
pub fn evaluate_policy_blocks_android_app(
    blocks_json: String,
    package_name: String,
    now_epoch_secs: i64,
    tz_id: Option<String>,
) -> Result<bool, MobileFfiError> {
    let blocks: Vec<Block> = parse_json(&blocks_json)?;
    let now = parse_timestamp(now_epoch_secs)?;
    let tz = resolve_timezone(tz_id.as_deref())?;
    let local = now.to_zoned_datetime(tz).datetime();
    let policy = evaluate(&blocks, local);
    Ok(policy.is_app_identity_blocked(&AppIdentity { android_package: Some(&package_name), ..AppIdentity::default() }))
}

/// Returns IDs of blocks currently active after applying schedules, allowance exemptions, and Pomodoro breaks.
#[uniffi::export]
pub fn evaluate_policy_active_block_ids(
    blocks_json: String,
    allowance_remaining_ids: Vec<String>,
    on_break_ids: Vec<String>,
    now_epoch_secs: i64,
    tz_id: Option<String>,
) -> Result<Vec<String>, MobileFfiError> {
    let snapshot = tun_dns::build_policy_snapshot(
        &blocks_json,
        &allowance_remaining_ids,
        &on_break_ids,
        now_epoch_secs,
        tz_id.as_deref(),
    )?;
    Ok(snapshot.active_blocks().iter().map(|b| b.id.to_string()).collect())
}

/// Evaluates a domain against active blocks with runtime allowance/break exemptions.
#[uniffi::export]
pub fn inspect_domain_policy(
    blocks_json: String,
    host: String,
    allowance_remaining_ids: Vec<String>,
    on_break_ids: Vec<String>,
    now_epoch_secs: i64,
    tz_id: Option<String>,
) -> Result<PolicyMatchResult, MobileFfiError> {
    let snapshot = tun_dns::build_policy_snapshot(
        &blocks_json,
        &allowance_remaining_ids,
        &on_break_ids,
        now_epoch_secs,
        tz_id.as_deref(),
    )?;
    let matched: Vec<_> = snapshot.active_blocks().iter().filter(|b| b.settings.blocks_domain(&host)).collect();
    Ok(PolicyMatchResult {
        blocked: !matched.is_empty(),
        matched_block_ids: matched.iter().map(|b| b.id.to_string()).collect(),
        matched_block_names: matched.iter().map(|b| b.settings.name.clone()).collect(),
    })
}

/// Evaluates a URL against active blocks with runtime allowance/break exemptions.
#[uniffi::export]
pub fn inspect_url_policy(
    blocks_json: String,
    url: String,
    allowance_remaining_ids: Vec<String>,
    on_break_ids: Vec<String>,
    now_epoch_secs: i64,
    tz_id: Option<String>,
) -> Result<PolicyMatchResult, MobileFfiError> {
    let snapshot = tun_dns::build_policy_snapshot(
        &blocks_json,
        &allowance_remaining_ids,
        &on_break_ids,
        now_epoch_secs,
        tz_id.as_deref(),
    )?;
    let matched = snapshot.blocking_blocks_for_url(&url);
    Ok(PolicyMatchResult {
        blocked: !matched.is_empty(),
        matched_block_ids: matched.iter().map(|b| b.id.to_string()).collect(),
        matched_block_names: matched.iter().map(|b| b.settings.name.clone()).collect(),
    })
}

/// Evaluates an Android package name against active blocks with runtime allowance/break exemptions.
#[uniffi::export]
pub fn inspect_android_app_policy(
    blocks_json: String,
    package_name: String,
    allowance_remaining_ids: Vec<String>,
    on_break_ids: Vec<String>,
    now_epoch_secs: i64,
    tz_id: Option<String>,
) -> Result<PolicyMatchResult, MobileFfiError> {
    let snapshot = tun_dns::build_policy_snapshot(
        &blocks_json,
        &allowance_remaining_ids,
        &on_break_ids,
        now_epoch_secs,
        tz_id.as_deref(),
    )?;
    let id = AppIdentity { android_package: Some(&package_name), ..AppIdentity::default() };
    let matched = snapshot.blocking_blocks_for_app(&id);
    Ok(PolicyMatchResult {
        blocked: !matched.is_empty(),
        matched_block_ids: matched.iter().map(|b| b.id.to_string()).collect(),
        matched_block_names: matched.iter().map(|b| b.settings.name.clone()).collect(),
    })
}

/// Parses a human weekly schedule spec (e.g. `mon-fri 09:00-17:00`) into canonical [`Schedule`] JSON.
#[uniffi::export]
pub fn parse_schedule_json(spec: String) -> Result<String, MobileFfiError> {
    let trimmed = spec.trim();
    let schedule = if trimmed.eq_ignore_ascii_case("always") {
        Schedule::Always
    } else {
        let slots = bastion_core::schedule::parse_slots(trimmed)
            .map_err(|e| MobileFfiError::Schedule { detail: e.to_string() })?;
        Schedule::Weekly(slots)
    };
    to_json(&schedule)
}

/// Returns whether a serialized [`Schedule`] is active at `at_epoch_secs`.
#[uniffi::export]
pub fn schedule_is_active(
    schedule_json: String,
    at_epoch_secs: i64,
    tz_id: Option<String>,
) -> Result<bool, MobileFfiError> {
    let schedule: Schedule = parse_json(&schedule_json)?;
    let at = parse_timestamp(at_epoch_secs)?;
    let tz = resolve_timezone(tz_id.as_deref())?;
    Ok(schedule.is_active(at.to_zoned_datetime(tz).datetime()))
}

/// Returns the next epoch second in `(now, now + lead_secs]` when `schedule_json` becomes active.
#[uniffi::export]
pub fn schedule_next_start_within(
    schedule_json: String,
    now_epoch_secs: i64,
    tz_id: Option<String>,
    lead_secs: u64,
) -> Result<Option<i64>, MobileFfiError> {
    let schedule: Schedule = parse_json(&schedule_json)?;
    let now = parse_timestamp(now_epoch_secs)?;
    let tz = resolve_timezone(tz_id.as_deref())?;
    Ok(schedule.next_start_within(now, &tz, Duration::from_secs(lead_secs)).map(Timestamp::as_second))
}

/// Reports what `jiff::tz::TimeZone::system()` detects without hiding failure, falling back to `fallback_iana_id` when supplied.
#[uniffi::export]
pub fn probe_timezone(now_epoch_secs: i64, fallback_iana_id: Option<String>) -> Result<TimezoneProbe, MobileFfiError> {
    let now = parse_timestamp(now_epoch_secs)?;
    let system = TimeZone::system();
    let system_iana_name = system.iana_name().map(str::to_owned);
    let system_is_unknown = system.is_unknown();

    let (resolved, used_fallback) = if !system_is_unknown && fallback_iana_id.is_none() {
        (system, false)
    } else if let Some(id) = fallback_iana_id.as_deref() {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(MobileFfiError::TimeZone { detail: "fallback timezone id must not be empty".to_owned() });
        }
        let tz = TimeZone::get(trimmed).map_err(|e| MobileFfiError::TimeZone { detail: e.to_string() })?;
        let fallback_used = system_is_unknown || system_iana_name.as_deref() != tz.iana_name();
        (tz, fallback_used)
    } else {
        return Err(MobileFfiError::TimeZone {
            detail: "jiff TimeZone::system() returned unknown timezone and no fallback was supplied".to_owned(),
        });
    };

    let zoned = now.to_zoned_datetime(resolved.clone());
    Ok(TimezoneProbe {
        system_iana_name,
        system_is_unknown,
        resolved_iana_name: resolved.iana_name().map(str::to_owned),
        used_fallback,
        offset_secs: zoned.offset().seconds(),
        local_iso: zoned.datetime().to_string(),
    })
}

/// Formats the local calendar date (`YYYY-MM-DD`) at `epoch_secs`.
#[uniffi::export]
pub fn local_date_key(epoch_secs: i64, tz_id: Option<String>) -> Result<String, MobileFfiError> {
    let ts = parse_timestamp(epoch_secs)?;
    let tz = resolve_timezone(tz_id.as_deref())?;
    Ok(format_local_date(ts.to_zoned_datetime(tz).datetime()))
}

/// Formats the local Monday-anchored week key (`week:YYYY-MM-DD`) at `epoch_secs`.
#[uniffi::export]
pub fn local_week_key(epoch_secs: i64, tz_id: Option<String>) -> Result<String, MobileFfiError> {
    let ts = parse_timestamp(epoch_secs)?;
    let tz = resolve_timezone(tz_id.as_deref())?;
    Ok(format_local_week_key(ts.to_zoned_datetime(tz).datetime()))
}

/// Builds a serialized timer [`Lock`].
#[uniffi::export]
pub fn create_timer_lock_json(now_epoch_secs: i64, duration_secs: i64) -> Result<String, MobileFfiError> {
    let now = parse_timestamp(now_epoch_secs)?;
    let lock = Lock::timer(now, SignedDuration::from_secs(duration_secs))
        .map_err(|e| MobileFfiError::Lock { detail: e.to_string() })?;
    to_json(&lock)
}

/// Builds a serialized random-text [`Lock`].
#[uniffi::export]
pub fn create_random_text_lock_json(length: u16) -> Result<String, MobileFfiError> {
    let lock = Lock::random_text(length).map_err(|e| MobileFfiError::Lock { detail: e.to_string() })?;
    to_json(&lock)
}

/// Builds a serialized restart [`Lock`] bound to `boot_id` (Android `Settings.Global.BOOT_COUNT`).
#[uniffi::export]
pub fn create_restart_lock_json(boot_id: String) -> Result<String, MobileFfiError> {
    let lock = Lock::Restart { boot_id };
    lock.validate().map_err(|e| MobileFfiError::Lock { detail: e.to_string() })?;
    to_json(&lock)
}

/// Hashes `password` with Argon2id and returns a serialized [`Lock::Password`] JSON string.
#[uniffi::export]
pub fn create_password_lock_json(password: String, salt: Vec<u8>) -> Result<String, MobileFfiError> {
    let lock = Lock::password(&password, &salt).map_err(|e| MobileFfiError::Lock { detail: e.to_string() })?;
    to_json(&lock)
}

/// Validates a serialized [`Lock`].
#[uniffi::export]
pub fn validate_lock_json(lock_json: String) -> Result<(), MobileFfiError> {
    let lock: Lock = parse_json(&lock_json)?;
    lock.validate().map_err(|e| MobileFfiError::Lock { detail: e.to_string() })
}

/// Returns whether a serialized [`Lock`] is engaged in the supplied context.
#[uniffi::export]
pub fn is_lock_engaged(
    lock_json: String,
    now_epoch_secs: i64,
    tz_id: Option<String>,
    boot_id: String,
) -> Result<bool, MobileFfiError> {
    let lock: Lock = parse_json(&lock_json)?;
    lock.validate().map_err(|e| MobileFfiError::Lock { detail: e.to_string() })?;
    let now = parse_timestamp(now_epoch_secs)?;
    let tz = resolve_timezone(tz_id.as_deref())?;
    let local = now.to_zoned_datetime(tz).datetime();
    let ctx = Context { now, local, boot_id: &boot_id };
    Ok(lock.is_engaged(&ctx))
}

/// Verifies whether `proof` satisfies the serialized [`Lock`].
#[uniffi::export]
pub fn verify_lock_proof(lock_json: String, proof: FfiProof) -> Result<bool, MobileFfiError> {
    let lock: Lock = parse_json(&lock_json)?;
    lock.validate().map_err(|e| MobileFfiError::Lock { detail: e.to_string() })?;
    Ok(lock.is_satisfied_by(&proof.into()))
}

/// Verifies an Argon2id password directly against a PHC hash string.
#[uniffi::export]
pub fn verify_argon2_password(phc_hash: String, password: String) -> Result<bool, MobileFfiError> {
    let lock = Lock::Password { hash: phc_hash };
    lock.validate().map_err(|e| MobileFfiError::Lock { detail: e.to_string() })?;
    Ok(lock.is_satisfied_by(&Proof::Password(password)))
}

/// Evaluates the current phase and remaining seconds of a recurring work/break cycle.
#[uniffi::export]
pub fn evaluate_break_cycle(
    work_secs: u32,
    break_secs: u32,
    anchor_epoch_secs: i64,
    now_epoch_secs: i64,
) -> Result<FfiBreakStatus, MobileFfiError> {
    let cfg = BreakConfig { work_secs, break_secs };
    cfg.validate().map_err(|e| MobileFfiError::Stats { detail: e.to_string() })?;
    let anchor = parse_timestamp(anchor_epoch_secs)?;
    let now = parse_timestamp(now_epoch_secs)?;
    let (phase, remaining_secs) = evaluate_break(&cfg, anchor, now);
    Ok(FfiBreakStatus { phase: phase.into(), remaining_secs })
}

/// Evaluates Bastion's change policy for replacing `current_block_json` with `proposed_block_json` (`None` = delete).
#[uniffi::export]
pub fn check_block_change(
    current_block_json: String,
    proposed_block_json: Option<String>,
    now_epoch_secs: i64,
    tz_id: Option<String>,
    boot_id: String,
    proof: FfiProof,
) -> Result<(), MobileFfiError> {
    let current: Block = parse_json(&current_block_json)?;
    let proposed: Option<Block> = proposed_block_json.as_deref().map(parse_json).transpose()?;
    let now = parse_timestamp(now_epoch_secs)?;
    let tz = resolve_timezone(tz_id.as_deref())?;
    let local = now.to_zoned_datetime(tz).datetime();
    let ctx = Context { now, local, boot_id: &boot_id };
    check_change(&current, proposed.as_ref(), &ctx, &proof.into()).map_err(map_policy_error)
}

/// Returns the canonical list of `DoH` resolver IPv4 addresses from `crates/platform-common/src/doh.rs`.
#[uniffi::export]
pub fn doh_blocked_ipv4() -> Vec<String> {
    doh::DOH_IPV4.iter().map(|ip| (*ip).to_owned()).collect()
}

/// Returns the canonical list of `DoH` resolver IPv6 addresses from `crates/platform-common/src/doh.rs`.
#[uniffi::export]
pub fn doh_blocked_ipv6() -> Vec<String> {
    doh::DOH_IPV6.iter().map(|ip| (*ip).to_owned()).collect()
}

fn parse_import_mode(raw: &str) -> Result<ImportMode, MobileFfiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "merge" => Ok(ImportMode::Merge),
        "replace" => Ok(ImportMode::Replace),
        other => Err(MobileFfiError::Validation {
            detail: format!("invalid import mode `{other}` (expected `merge` or `replace`)"),
        }),
    }
}

fn parse_duplicate_strategy(raw: &str) -> Result<DuplicateStrategy, MobileFfiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "skip" => Ok(DuplicateStrategy::Skip),
        "update" => Ok(DuplicateStrategy::Update),
        "rename" => Ok(DuplicateStrategy::Rename),
        other => Err(MobileFfiError::Validation {
            detail: format!("invalid duplicate strategy `{other}` (expected `skip`, `update`, or `rename`)"),
        }),
    }
}

/// Serializes a JSON array of [`Block`]s into a versioned `bastion.blocks` export envelope,
/// stripping raw password hashes and device-specific boot IDs.
#[uniffi::export]
pub fn export_blocks_json(blocks_json: String, now_epoch_secs: i64) -> Result<String, MobileFfiError> {
    let blocks: Vec<Block> = parse_json(&blocks_json)?;
    let now = parse_timestamp(now_epoch_secs)?;
    let envelope = export_blocks(&blocks, Some(now), Some(ExportSource::Android));
    serde_json::to_string_pretty(&envelope).map_err(|e| MobileFfiError::Serialization { detail: e.to_string() })
}

/// Parses, migrates, and validates a `bastion.blocks` export JSON document.
#[uniffi::export]
pub fn validate_and_migrate_export_json(raw_json: String) -> Result<String, MobileFfiError> {
    let envelope =
        parse_and_migrate_export(&raw_json).map_err(|e| MobileFfiError::Validation { detail: e.to_string() })?;
    to_json(&envelope)
}

/// Computes a lock-safe import preview JSON without mutating any blocks.
#[uniffi::export]
pub fn preview_import_blocks_json(
    existing_blocks_json: String,
    import_json: String,
    mode: String,
    duplicate_strategy: String,
    now_epoch_secs: i64,
    tz_id: Option<String>,
    boot_id: String,
) -> Result<String, MobileFfiError> {
    let existing: Vec<Block> = parse_json(&existing_blocks_json)?;
    let envelope =
        parse_and_migrate_export(&import_json).map_err(|e| MobileFfiError::Validation { detail: e.to_string() })?;
    let import_mode = parse_import_mode(&mode)?;
    let dup = parse_duplicate_strategy(&duplicate_strategy)?;
    let now = parse_timestamp(now_epoch_secs)?;
    let tz = resolve_timezone(tz_id.as_deref())?;
    let local = now.to_zoned_datetime(tz).datetime();
    let ctx = Context { now, local, boot_id: &boot_id };
    let plan = plan_import(&existing, &envelope, import_mode, dup, &ctx, uuid::Uuid::new_v4);
    to_json(&plan.preview)
}

/// Computes both the import preview and concrete validated mutations to apply atomically.
#[uniffi::export]
pub fn plan_import_blocks_json(
    existing_blocks_json: String,
    import_json: String,
    mode: String,
    duplicate_strategy: String,
    now_epoch_secs: i64,
    tz_id: Option<String>,
    boot_id: String,
) -> Result<String, MobileFfiError> {
    let existing: Vec<Block> = parse_json(&existing_blocks_json)?;
    let envelope =
        parse_and_migrate_export(&import_json).map_err(|e| MobileFfiError::Validation { detail: e.to_string() })?;
    let import_mode = parse_import_mode(&mode)?;
    let dup = parse_duplicate_strategy(&duplicate_strategy)?;
    let now = parse_timestamp(now_epoch_secs)?;
    let tz = resolve_timezone(tz_id.as_deref())?;
    let local = now.to_zoned_datetime(tz).datetime();
    let ctx = Context { now, local, boot_id: &boot_id };
    let plan = plan_import(&existing, &envelope, import_mode, dup, &ctx, uuid::Uuid::new_v4);
    to_json(&plan)
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;

    use super::*;

    const TEST_SALT: &[u8] = b"0123456789abcdef";

    #[test]
    fn validates_and_matches_web_and_android_rules() {
        assert_eq!(validate_web_rule("WWW.Example.COM.".into()).unwrap(), "example.com");
        assert!(matches!(validate_web_rule("bad host!".into()), Err(MobileFfiError::Rule { .. })));

        assert_eq!(validate_app_rule("android: com.Example.App ".into()).unwrap(), "android:com.Example.App");
        assert!(matches!(validate_app_rule("android:bad-pkg".into()), Err(MobileFfiError::Rule { .. })));

        assert!(web_rule_matches_domain("example.com".into(), "www.example.com".into()).unwrap());
        assert!(!web_rule_matches_domain("youtube.com/shorts".into(), "youtube.com".into()).unwrap());
        assert!(web_rule_matches_url("youtube.com/shorts".into(), "https://youtube.com/shorts/1".into()).unwrap());
        assert!(web_rule_touches_domain("youtube.com/shorts".into(), "www.youtube.com".into()).unwrap());

        assert!(
            app_rule_matches_android_package("android:com.android.Chrome".into(), "com.android.Chrome".into()).unwrap()
        );
        assert!(
            !app_rule_matches_android_package("android:com.android.Chrome".into(), "com.android.chrome".into())
                .unwrap()
        );
    }

    #[test]
    fn schedule_and_dst_next_start_within_use_iana_timezone() {
        let sched = parse_schedule_json("sun 02:30-03:30".into()).unwrap();
        let tz = TimeZone::get("America/New_York").unwrap();
        let before = date(2026, 3, 8).at(1, 55, 0, 0).to_zoned_datetime(tz.clone()).unwrap().timestamp();
        let expected = date(2026, 3, 8).at(3, 0, 0, 0).to_zoned_datetime(tz).unwrap().timestamp();

        let next =
            schedule_next_start_within(sched.clone(), before.as_second(), Some("America/New_York".into()), 35 * 60)
                .unwrap();
        assert_eq!(next, Some(expected.as_second()));
        assert!(!schedule_is_active(sched.clone(), before.as_second(), Some("America/New_York".into())).unwrap());
        assert!(schedule_is_active(sched, expected.as_second(), Some("America/New_York".into())).unwrap());

        let probe = probe_timezone(expected.as_second(), Some("America/New_York".into())).unwrap();
        assert_eq!(probe.resolved_iana_name.as_deref(), Some("America/New_York"));
        assert_eq!(probe.offset_secs, -4 * 3600);
        assert_eq!(
            probe.used_fallback,
            probe.system_is_unknown || probe.system_iana_name.as_deref() != Some("America/New_York")
        );
        if let Some(sys_name) = probe.system_iana_name.clone() {
            let same = probe_timezone(expected.as_second(), Some(sys_name)).unwrap();
            assert!(!same.used_fallback);
            let other_id = if probe.system_iana_name.as_deref() == Some("Pacific/Honolulu") {
                "America/New_York"
            } else {
                "Pacific/Honolulu"
            };
            let diff = probe_timezone(expected.as_second(), Some(other_id.into())).unwrap();
            assert!(diff.used_fallback);
        }
        assert_eq!(local_date_key(expected.as_second(), Some("America/New_York".into())).unwrap(), "2026-03-08");
        assert_eq!(local_week_key(expected.as_second(), Some("America/New_York".into())).unwrap(), "week:2026-03-02");
    }

    #[test]
    fn locks_argon2_breaks_and_change_policy_work() {
        let now = 1_800_000_000;
        let timer = create_timer_lock_json(now, 600).unwrap();
        assert!(is_lock_engaged(timer.clone(), now + 599, Some("UTC".into()), "1".into()).unwrap());
        assert!(!is_lock_engaged(timer, now + 600, Some("UTC".into()), "1".into()).unwrap());

        let rt = create_random_text_lock_json(8).unwrap();
        assert!(
            verify_lock_proof(
                rt.clone(),
                FfiProof::RandomText { expected: "12345678".into(), typed: "12345678".into() }
            )
            .unwrap()
        );
        assert!(
            !verify_lock_proof(rt, FfiProof::RandomText { expected: "12345678".into(), typed: "12345679".into() })
                .unwrap()
        );

        let restart = create_restart_lock_json("42".into()).unwrap();
        assert!(is_lock_engaged(restart.clone(), now, Some("UTC".into()), "42".into()).unwrap());
        assert!(!is_lock_engaged(restart.clone(), now, Some("UTC".into()), "43".into()).unwrap());

        let mut restart_settings = BlockSettings::new("restart-block");
        restart_settings.web_rules = vec!["restart.example".parse().unwrap()];
        let mut restart_block = Block::new(uuid::Uuid::from_u128(8), restart_settings);
        restart_block.lock = serde_json::from_str(&restart).unwrap();
        let restart_err = check_block_change(
            serde_json::to_string(&restart_block).unwrap(),
            None,
            now,
            Some("UTC".into()),
            "42".into(),
            FfiProof::None,
        )
        .unwrap_err();
        assert_eq!(
            restart_err,
            MobileFfiError::PolicyRejected {
                weakening: "deleting the block".to_owned(),
                protection: "the block is locked until the device restarts".to_owned(),
                detail: "deleting the block is not allowed: the block is locked until the device restarts".to_owned(),
            }
        );

        assert!(matches!(create_password_lock_json("pw".into(), b"short".to_vec()), Err(MobileFfiError::Lock { .. })));
        let pw_lock_json = create_password_lock_json("correct horse".into(), TEST_SALT.to_vec()).unwrap();
        assert!(
            verify_lock_proof(pw_lock_json.clone(), FfiProof::Password { password: "correct horse".into() }).unwrap()
        );
        assert!(!verify_lock_proof(pw_lock_json.clone(), FfiProof::Password { password: "wrong".into() }).unwrap());
        let Lock::Password { hash } = serde_json::from_str::<Lock>(&pw_lock_json).unwrap() else {
            panic!("expected password lock");
        };
        assert!(verify_argon2_password(hash, "correct horse".into()).unwrap());

        let brk = evaluate_break_cycle(1500, 300, now, now + 1500).unwrap();
        assert_eq!(brk, FfiBreakStatus { phase: FfiBreakPhase::Break, remaining_secs: 300 });
        assert!(matches!(evaluate_break_cycle(0, 300, now, now), Err(MobileFfiError::Stats { .. })));

        let mut settings = BlockSettings::new("social");
        settings.web_rules = vec!["blocked.example".parse().unwrap()];
        settings.app_rules = vec!["android:com.example.distract".parse().unwrap()];
        let settings_json = validate_block_settings_json(serde_json::to_string(&settings).unwrap()).unwrap();
        assert!(block_blocks_domain(settings_json.clone(), "www.blocked.example".into()).unwrap());
        assert!(block_blocks_android_app(settings_json, "com.example.distract".into()).unwrap());

        let mut block = Block::new(uuid::Uuid::from_u128(7), settings);
        block.lock = serde_json::from_str(&pw_lock_json).unwrap();
        let block_json = serde_json::to_string(&block).unwrap();

        assert!(matches!(
            check_block_change(block_json.clone(), None, now, Some("UTC".into()), "1".into(), FfiProof::None),
            Err(MobileFfiError::PolicyRejected { .. })
        ));
        assert!(matches!(
            check_block_change(
                block_json.clone(),
                None,
                now,
                Some("UTC".into()),
                "1".into(),
                FfiProof::Password { password: "wrong".into() }
            ),
            Err(MobileFfiError::PolicyInvalidProof { .. })
        ));
        assert_eq!(
            check_block_change(
                block_json,
                None,
                now,
                Some("UTC".into()),
                "1".into(),
                FfiProof::Password { password: "correct horse".into() }
            ),
            Ok(())
        );
    }

    #[test]
    fn doh_lists_expose_canonical_entries() {
        assert!(doh_blocked_ipv4().iter().any(|ip| ip == "1.1.1.1"));
        assert!(doh_blocked_ipv6().iter().any(|ip| ip == "2606:4700:4700::1111"));
    }

    #[test]
    fn export_and_import_helpers_round_trip_and_enforce_locks() {
        let now = 1_800_000_000;
        let mut s = BlockSettings::new("Social");
        s.web_rules = vec!["reddit.com".parse().unwrap()];
        s.app_rules = vec!["android:com.twitter.android".parse().unwrap()];
        s.breaks = Some(BreakConfig { work_secs: 1500, break_secs: 300 });
        let mut locked = Block::new(uuid::Uuid::from_u128(11), s);
        locked.lock = Lock::timer(Timestamp::from_second(now).unwrap(), SignedDuration::from_hours(2)).unwrap();

        let mut pw_block = Block::new(uuid::Uuid::from_u128(12), BlockSettings::new("PW"));
        pw_block.lock = Lock::password("my-secret", TEST_SALT).unwrap();

        let mut restart_block = Block::new(uuid::Uuid::from_u128(13), BlockSettings::new("Restart"));
        restart_block.lock = Lock::Restart { boot_id: "boot-orig-99".to_owned() };

        let existing_json = serde_json::to_string(&vec![locked.clone(), pw_block, restart_block]).unwrap();
        let exported = export_blocks_json(existing_json.clone(), now).unwrap();
        assert!(!exported.contains("my-secret"));
        assert!(!exported.contains("$argon2"));
        assert!(!exported.contains("boot-orig-99"));
        assert!(!exported.contains("\"boot_id\""));

        let migrated = validate_and_migrate_export_json(exported.clone()).unwrap();
        let preview_raw = preview_import_blocks_json(
            "[]".into(),
            migrated,
            "merge".into(),
            "skip".into(),
            now,
            Some("UTC".into()),
            "boot-dest-1".into(),
        )
        .unwrap();
        let preview: bastion_core::ImportPreview = serde_json::from_str(&preview_raw).unwrap();
        assert!(preview.can_apply);
        assert_eq!(preview.create_count, 3);

        // Attempting to replace all blocks with an empty export must reject all 3 locked blocks.
        let empty = export_blocks_json("[]".into(), now).unwrap();
        let blocked_raw = plan_import_blocks_json(
            existing_json,
            empty,
            "replace".into(),
            "skip".into(),
            now,
            Some("UTC".into()),
            "boot-orig-99".into(),
        )
        .unwrap();
        let blocked: bastion_core::ImportPlan = serde_json::from_str(&blocked_raw).unwrap();
        assert!(!blocked.preview.can_apply);
        assert_eq!(blocked.preview.rejected_count, 3);

        assert!(matches!(validate_and_migrate_export_json("not-json".into()), Err(MobileFfiError::Validation { .. })));
        assert!(matches!(
            preview_import_blocks_json(
                "[]".into(),
                exported,
                "invalid".into(),
                "skip".into(),
                now,
                Some("UTC".into()),
                "1".into()
            ),
            Err(MobileFfiError::Validation { .. })
        ));
    }
}
