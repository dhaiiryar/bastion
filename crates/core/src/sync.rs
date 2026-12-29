//! Pure deterministic strictest-lock-wins sync merge built on [`ExportEnvelope`].
//!
//! Syncing reuses the versioned `bastion.blocks` v1 envelope so raw password hashes
//! and device-specific boot IDs never leave a device. Every merged block passes
//! [`check_change`] against its local predecessor so syncing can never weaken,
//! disable, unlock, or delete a protected block on either device.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::block::{Block, BlockId, BlockSettings, Mode};
use crate::export::{ExportEnvelope, ExportSource, ExportedBlock, ExportedLock, export_blocks};
use crate::lock::{Context, Lock, Proof};
use crate::policy::check_change;
use crate::rules::{AppRule, WebRule};
use crate::schedule::{Schedule, TimeSlot};
use crate::stats::{BreakConfig, DailyAllowance};

/// Result of merging a remote [`ExportEnvelope`] into local blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncMergeOutcome {
    pub merged_blocks: Vec<Block>,
    pub upserts: Vec<Block>,
    pub created_count: usize,
    pub updated_count: usize,
    pub unchanged_count: usize,
    pub preserved_lock_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Builds a secret-stripped [`ExportEnvelope`] suitable for encrypted LAN sync.
pub fn build_sync_envelope(blocks: &[Block], now: Timestamp, source: ExportSource) -> ExportEnvelope {
    export_blocks(blocks, Some(now), Some(source))
}

/// Deterministically merges `remote_envelope` into `local` using strictest-lock-wins semantics.
///
/// Local blocks absent from `remote_envelope` are always preserved (sync never deletes blocks).
/// Conflicting blocks are combined so rules, schedules, allowances, breaks, and locks can only
/// stay the same or become stricter relative to `local`.
pub fn merge_blocks_strictest_lock_wins(
    local: &[Block],
    remote_envelope: &ExportEnvelope,
    ctx: &Context<'_>,
) -> SyncMergeOutcome {
    let mut merged_by_id: BTreeMap<BlockId, Block> = local.iter().map(|b| (b.id, normalized_block(b))).collect();
    let mut by_name: BTreeMap<String, Vec<BlockId>> = BTreeMap::new();
    for block in merged_by_id.values() {
        by_name.entry(normalized_name_key(&block.settings.name)).or_default().push(block.id);
    }

    let mut upserts_by_id: BTreeMap<BlockId, Block> = BTreeMap::new();
    let mut created_count = 0usize;
    let mut updated_count = 0usize;
    let mut unchanged_count = 0usize;
    let mut preserved_lock_count = 0usize;
    let mut warnings = Vec::new();

    // Sort remote blocks by ID so warning order and conflict resolution stay deterministic.
    let mut remote_blocks: Vec<&ExportedBlock> = remote_envelope.blocks.iter().collect();
    remote_blocks.sort_by_key(|b| b.id);

    for remote in remote_blocks {
        let matched_id = if merged_by_id.contains_key(&remote.id) {
            Some(remote.id)
        } else {
            let name_key = normalized_name_key(&remote.settings.name);
            match by_name.get(&name_key).map(Vec::as_slice) {
                Some([only_id]) => Some(*only_id),
                _ => None,
            }
        };

        if let Some(existing_id) = matched_id {
            let current = merged_by_id[&existing_id].clone();
            let (candidate, lock_preserved, mut item_warnings) = merge_pair(&current, remote, ctx);
            warnings.append(&mut item_warnings);
            if lock_preserved {
                preserved_lock_count += 1;
            }
            if candidate == current {
                unchanged_count += 1;
                continue;
            }
            // Final invariant gate: never allow a sync merge to weaken a local block.
            match check_change(&current, Some(&candidate), ctx, &Proof::None) {
                Ok(()) => {
                    merged_by_id.insert(existing_id, candidate.clone());
                    upserts_by_id.insert(existing_id, candidate);
                    updated_count += 1;
                }
                Err(err) => {
                    preserved_lock_count += usize::from(!lock_preserved);
                    unchanged_count += 1;
                    warnings.push(format!("{}: kept local block ({err})", current.settings.name));
                }
            }
        } else {
            let (created, mut item_warnings) = materialize_remote_block(remote, ctx);
            warnings.append(&mut item_warnings);
            let name_key = normalized_name_key(&created.settings.name);
            by_name.entry(name_key).or_default().push(created.id);
            merged_by_id.insert(created.id, created.clone());
            upserts_by_id.insert(created.id, created);
            created_count += 1;
        }
    }

    let mut merged_blocks: Vec<Block> = merged_by_id.into_values().collect();
    merged_blocks.sort_by(|a, b| a.settings.name.cmp(&b.settings.name).then_with(|| a.id.cmp(&b.id)));
    let upserts: Vec<Block> = upserts_by_id.into_values().collect();

    SyncMergeOutcome {
        merged_blocks,
        upserts,
        created_count,
        updated_count,
        unchanged_count,
        preserved_lock_count,
        warnings,
    }
}

fn normalized_block(block: &Block) -> Block {
    let mut out = block.clone();
    out.settings.normalize();
    out
}

fn normalized_name_key(name: &str) -> String {
    name.trim().to_lowercase()
}

fn materialize_remote_block(remote: &ExportedBlock, ctx: &Context<'_>) -> (Block, Vec<String>) {
    let mut warnings = Vec::new();
    let mut settings = remote.settings.clone();
    settings.normalize();
    sort_rules(&mut settings);
    if let Schedule::Weekly(ref mut slots) = settings.schedule {
        sort_and_dedup_slots(slots);
    }

    let lock = match &remote.lock {
        ExportedLock::None => Lock::None,
        ExportedLock::Until { end } if *end > ctx.now => Lock::Until { end: *end },
        ExportedLock::Until { .. } => {
            warnings.push(format!("{}: remote timer lock already expired; synced unlocked", settings.name));
            Lock::None
        }
        ExportedLock::RandomText { length } => Lock::RandomText { length: *length },
        ExportedLock::Restart => {
            warnings.push(format!("{}: restart lock anchored to this device's boot session", settings.name));
            Lock::Restart { boot_id: ctx.boot_id.to_owned() }
        }
        ExportedLock::Password => {
            warnings.push(format!(
                "{}: remote password lock secret is not synced; set a local password lock if needed",
                settings.name
            ));
            Lock::None
        }
    };

    (Block { id: remote.id, settings, lock }, warnings)
}

fn merge_pair(current: &Block, remote: &ExportedBlock, ctx: &Context<'_>) -> (Block, bool, Vec<String>) {
    let mut warnings = Vec::new();
    let local = &current.settings;
    let mut rem = remote.settings.clone();
    rem.normalize();

    let name = local.name.clone();
    let enabled = local.enabled || rem.enabled;

    let (mode, web_rules) = if local.mode == rem.mode {
        let rules = match local.mode {
            Mode::Blocklist => union_web_rules(&local.web_rules, &rem.web_rules),
            Mode::Allowlist => intersect_web_rules(&local.web_rules, &rem.web_rules),
        };
        (local.mode, rules)
    } else {
        warnings.push(format!(
            "{name}: kept local {} mode because switching modes can weaken a protected block",
            mode_label(local.mode)
        ));
        let mut rules = local.web_rules.clone();
        sort_and_dedup_web_rules(&mut rules);
        (local.mode, rules)
    };

    let app_rules = union_app_rules(&local.app_rules, &rem.app_rules);
    let (schedule, schedule_lock) =
        merge_schedule(&name, &local.schedule, local.schedule_lock, &rem.schedule, rem.schedule_lock, &mut warnings);

    let allowance = merge_allowance(&name, local.allowance, rem.allowance, &mut warnings);
    let breaks = merge_breaks(local.breaks, rem.breaks);

    let mut settings =
        BlockSettings { name, mode, web_rules, app_rules, enabled, schedule, schedule_lock, allowance, breaks };
    settings.normalize();

    let (lock, lock_preserved) = merge_lock(&settings.name, &current.lock, &remote.lock, ctx, &mut warnings);
    let candidate = Block { id: current.id, settings, lock };
    (candidate, lock_preserved, warnings)
}

fn merge_schedule(
    name: &str,
    local_schedule: &Schedule,
    local_locked: bool,
    remote_schedule: &Schedule,
    remote_locked: bool,
    warnings: &mut Vec<String>,
) -> (Schedule, bool) {
    match (local_schedule, remote_schedule) {
        (Schedule::Always, Schedule::Always) => (Schedule::Always, false),
        (Schedule::Always, Schedule::Weekly(_)) => {
            if remote_locked {
                warnings.push(format!(
                    "{name}: kept Always schedule (stricter than remote weekly schedule with schedule lock)"
                ));
            }
            (Schedule::Always, false)
        }
        (Schedule::Weekly(local_slots), Schedule::Always) => {
            if local_locked {
                // `BlockSettings::validate` forbids `schedule_lock` on `Schedule::Always`, and
                // removing `schedule_lock` violates `check_change` while active.
                let mut slots = local_slots.clone();
                sort_and_dedup_slots(&mut slots);
                warnings.push(format!(
                    "{name}: kept local weekly schedule to preserve its schedule lock (remote is Always)"
                ));
                (Schedule::Weekly(slots), true)
            } else {
                (Schedule::Always, false)
            }
        }
        (Schedule::Weekly(local_slots), Schedule::Weekly(remote_slots)) => {
            let mut combined = local_slots.clone();
            combined.extend(remote_slots.iter().copied());
            sort_and_dedup_slots(&mut combined);
            (Schedule::Weekly(combined), local_locked || remote_locked)
        }
    }
}

fn merge_allowance(
    name: &str,
    local: Option<DailyAllowance>,
    remote: Option<DailyAllowance>,
    warnings: &mut Vec<String>,
) -> Option<DailyAllowance> {
    match (local, remote) {
        (None, _) | (_, None) => None,
        (Some(a), Some(b)) => {
            let refill_period = if b.refill_period.is_at_least_as_strict_as(a.refill_period) {
                b.refill_period
            } else {
                if !a.refill_period.is_at_least_as_strict_as(b.refill_period) {
                    warnings.push(format!(
                        "{name}: kept local `{}` allowance refill period over incompatible remote `{}`",
                        a.refill_period, b.refill_period
                    ));
                }
                a.refill_period
            };
            Some(DailyAllowance {
                daily_limit_secs: a.daily_limit_secs.min(b.daily_limit_secs),
                count_background: a.count_background || b.count_background,
                refill_period,
            })
        }
    }
}

fn merge_breaks(local: Option<BreakConfig>, remote: Option<BreakConfig>) -> Option<BreakConfig> {
    match (local, remote) {
        (None, _) | (_, None) => None,
        (Some(a), Some(b)) => {
            Some(BreakConfig { work_secs: a.work_secs.max(b.work_secs), break_secs: a.break_secs.min(b.break_secs) })
        }
    }
}

fn merge_lock(
    name: &str,
    local: &Lock,
    remote: &ExportedLock,
    ctx: &Context<'_>,
    warnings: &mut Vec<String>,
) -> (Lock, bool) {
    let local_engaged = local.is_engaged(ctx);
    if !local_engaged {
        return match remote {
            ExportedLock::None => (Lock::None, false),
            ExportedLock::Until { end } if *end > ctx.now => (Lock::Until { end: *end }, false),
            ExportedLock::Until { .. } => {
                warnings.push(format!("{name}: remote timer lock already expired; kept unlocked"));
                (Lock::None, false)
            }
            ExportedLock::RandomText { length } => (Lock::RandomText { length: *length }, false),
            ExportedLock::Restart => {
                warnings.push(format!("{name}: restart lock anchored to this device's boot session"));
                (Lock::Restart { boot_id: ctx.boot_id.to_owned() }, false)
            }
            ExportedLock::Password => {
                warnings.push(format!("{name}: remote password lock secret is not synced; local block stays unlocked"));
                (Lock::None, false)
            }
        };
    }

    match (local, remote) {
        (Lock::Until { end: local_end }, ExportedLock::Until { end: remote_end }) => {
            if remote_end > local_end {
                (Lock::Until { end: *remote_end }, false)
            } else {
                (local.clone(), remote_end < local_end)
            }
        }
        (Lock::RandomText { length: local_len }, ExportedLock::RandomText { length: remote_len }) => {
            if remote_len > local_len {
                (Lock::RandomText { length: *remote_len }, false)
            } else {
                (local.clone(), remote_len < local_len)
            }
        }
        (Lock::Restart { .. }, ExportedLock::Restart) | (Lock::Password { .. }, ExportedLock::Password) => {
            (local.clone(), false)
        }
        (_, ExportedLock::None) => {
            warnings.push(format!("{name}: preserved local lock because remote copy is unlocked"));
            (local.clone(), true)
        }
        _ => {
            warnings.push(format!(
                "{name}: preserved local lock because remote uses a different lock type ({})",
                remote.label()
            ));
            (local.clone(), true)
        }
    }
}

fn mode_label(mode: Mode) -> &'static str {
    match mode {
        Mode::Blocklist => "blocklist",
        Mode::Allowlist => "allowlist",
    }
}

fn sort_rules(settings: &mut BlockSettings) {
    sort_and_dedup_web_rules(&mut settings.web_rules);
    sort_and_dedup_app_rules(&mut settings.app_rules);
}

fn sort_and_dedup_web_rules(rules: &mut Vec<WebRule>) {
    let keyed: BTreeMap<String, WebRule> = rules.drain(..).map(|r| (r.to_string(), r)).collect();
    rules.extend(keyed.into_values());
}

fn sort_and_dedup_app_rules(rules: &mut Vec<AppRule>) {
    let keyed: BTreeMap<String, AppRule> = rules.drain(..).map(|r| (r.to_string(), r)).collect();
    rules.extend(keyed.into_values());
}

fn union_web_rules(a: &[WebRule], b: &[WebRule]) -> Vec<WebRule> {
    let mut map: BTreeMap<String, WebRule> = BTreeMap::new();
    for rule in a.iter().chain(b.iter()) {
        map.entry(rule.to_string()).or_insert_with(|| rule.clone());
    }
    map.into_values().collect()
}

fn intersect_web_rules(a: &[WebRule], b: &[WebRule]) -> Vec<WebRule> {
    let b_keys: BTreeSet<String> = b.iter().map(ToString::to_string).collect();
    let mut map: BTreeMap<String, WebRule> = BTreeMap::new();
    for rule in a {
        let key = rule.to_string();
        if b_keys.contains(&key) {
            map.entry(key).or_insert_with(|| rule.clone());
        }
    }
    map.into_values().collect()
}

fn union_app_rules(a: &[AppRule], b: &[AppRule]) -> Vec<AppRule> {
    let mut map: BTreeMap<String, AppRule> = BTreeMap::new();
    for rule in a.iter().chain(b.iter()) {
        map.entry(rule.to_string()).or_insert_with(|| rule.clone());
    }
    map.into_values().collect()
}

fn sort_and_dedup_slots(slots: &mut Vec<TimeSlot>) {
    slots.sort_by_key(|s| (s.day() as u8, s.start(), s.end()));
    slots.dedup();
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;
    use jiff::civil::date;
    use uuid::Uuid;

    use super::*;
    use crate::export::ExportSource;
    use crate::schedule::Weekday;
    use crate::stats::RefillPeriod;

    const SALT: &[u8] = b"0123456789abcdef";

    fn now() -> Timestamp {
        Timestamp::from_second(1_800_000_000).unwrap()
    }

    fn ctx() -> Context<'static> {
        Context { now: now(), local: date(2026, 12, 14).at(12, 0, 0, 0), boot_id: "boot-local" }
    }

    fn sample_block(id: u128, name: &str, web: &[&str], apps: &[&str]) -> Block {
        let mut s = BlockSettings::new(name);
        s.web_rules = web.iter().map(|r| r.parse().unwrap()).collect();
        s.app_rules = apps.iter().map(|r| r.parse().unwrap()).collect();
        Block::new(Uuid::from_u128(id), s)
    }

    #[test]
    fn strictest_lock_wins_across_all_lock_conflicts() {
        let c = ctx();
        let short_end = now().checked_add(SignedDuration::from_mins(30)).unwrap();
        let long_end = now().checked_add(SignedDuration::from_hours(4)).unwrap();

        let mut local_short = sample_block(1, "Timer", &["x.com"], &[]);
        local_short.lock = Lock::Until { end: short_end };

        let mut remote_long = sample_block(1, "Timer", &["reddit.com"], &["android:com.reddit.frontpage"]);
        remote_long.lock = Lock::Until { end: long_end };
        let env = build_sync_envelope(&[remote_long], now(), ExportSource::Android);

        let res = merge_blocks_strictest_lock_wins(&[local_short.clone()], &env, &c);
        assert_eq!(res.merged_blocks.len(), 1);
        assert_eq!(res.merged_blocks[0].lock, Lock::Until { end: long_end });
        assert_eq!(res.merged_blocks[0].settings.web_rules.len(), 2);
        assert_eq!(res.merged_blocks[0].settings.app_rules.len(), 1);
        assert_eq!(check_change(&local_short, Some(&res.merged_blocks[0]), &c, &Proof::None), Ok(()));

        // Reverse direction: longer local timer must beat shorter or unlocked remote.
        let mut local_long = local_short.clone();
        local_long.lock = Lock::Until { end: long_end };
        let mut remote_short = sample_block(1, "Timer", &[], &[]);
        remote_short.settings.enabled = false;
        remote_short.lock = Lock::Until { end: short_end };
        let env_rev = build_sync_envelope(&[remote_short], now(), ExportSource::Android);
        let res_rev = merge_blocks_strictest_lock_wins(&[local_long.clone()], &env_rev, &c);
        assert_eq!(res_rev.merged_blocks[0].lock, Lock::Until { end: long_end });
        assert!(res_rev.merged_blocks[0].settings.enabled);
        assert_eq!(res_rev.merged_blocks[0].settings.web_rules.len(), 1);
        assert_eq!(res_rev.preserved_lock_count, 1);
        assert_eq!(check_change(&local_long, Some(&res_rev.merged_blocks[0]), &c, &Proof::None), Ok(()));

        // Password lock must retain its exact Argon2 hash even when remote sends unlocked or stripped Password.
        let mut pw_local = sample_block(2, "Focus PW", &["youtube.com"], &[]);
        pw_local.lock = Lock::password("secret-pw", SALT).unwrap();
        let original_hash = pw_local.lock.clone();
        let remote_pw_unlocked = sample_block(2, "Focus PW", &["news.ycombinator.com"], &[]);
        let env_pw = build_sync_envelope(&[remote_pw_unlocked], now(), ExportSource::Android);
        let serialized = serde_json::to_string(&env_pw).unwrap();
        assert!(!serialized.contains("$argon2"));
        let res_pw = merge_blocks_strictest_lock_wins(&[pw_local.clone()], &env_pw, &c);
        assert_eq!(res_pw.merged_blocks[0].lock, original_hash);
        assert_eq!(res_pw.merged_blocks[0].settings.web_rules.len(), 2);
        assert_eq!(res_pw.preserved_lock_count, 1);
        assert_eq!(check_change(&pw_local, Some(&res_pw.merged_blocks[0]), &c, &Proof::None), Ok(()));

        // Different lock kind never weakens an engaged local lock.
        let mut restart_local = sample_block(3, "Restart", &["tiktok.com"], &[]);
        restart_local.lock = Lock::Restart { boot_id: "boot-local".to_owned() };
        let mut remote_rt = sample_block(3, "Restart", &[], &[]);
        remote_rt.lock = Lock::RandomText { length: 32 };
        let env_rt = build_sync_envelope(&[remote_rt], now(), ExportSource::Desktop);
        let res_rt = merge_blocks_strictest_lock_wins(&[restart_local.clone()], &env_rt, &c);
        assert_eq!(res_rt.merged_blocks[0].lock, Lock::Restart { boot_id: "boot-local".to_owned() });
        assert_eq!(res_rt.preserved_lock_count, 1);
        assert_eq!(check_change(&restart_local, Some(&res_rt.merged_blocks[0]), &c, &Proof::None), Ok(()));
    }

    #[test]
    fn random_text_allowance_breaks_and_schedule_take_strictest_values() {
        let c = ctx();
        let morning = TimeSlot::new(Weekday::Mon, 9 * 60, 12 * 60).unwrap();
        let afternoon = TimeSlot::new(Weekday::Mon, 13 * 60, 17 * 60).unwrap();

        let mut local = sample_block(10, "Work", &["a.com"], &["steam"]);
        local.settings.schedule = Schedule::Weekly(vec![morning]);
        local.settings.schedule_lock = true;
        local.settings.allowance = Some(DailyAllowance {
            daily_limit_secs: 1800,
            count_background: false,
            refill_period: RefillPeriod::Daily,
        });
        local.settings.breaks = Some(BreakConfig { work_secs: 1500, break_secs: 300 });
        local.lock = Lock::RandomText { length: 12 };

        let mut remote = sample_block(10, "Work", &["b.com"], &["android:com.discord"]);
        remote.settings.schedule = Schedule::Weekly(vec![afternoon]);
        remote.settings.schedule_lock = false;
        remote.settings.allowance =
            Some(DailyAllowance { daily_limit_secs: 900, count_background: true, refill_period: RefillPeriod::Weekly });
        remote.settings.breaks = Some(BreakConfig { work_secs: 2400, break_secs: 180 });
        remote.lock = Lock::RandomText { length: 24 };

        let env = build_sync_envelope(&[remote], now(), ExportSource::Android);
        let res = merge_blocks_strictest_lock_wins(&[local.clone()], &env, &c);
        let merged = &res.merged_blocks[0];

        assert_eq!(merged.lock, Lock::RandomText { length: 24 });
        assert!(merged.settings.schedule_lock);
        assert_eq!(merged.settings.schedule, Schedule::Weekly(vec![morning, afternoon]));
        assert_eq!(
            merged.settings.allowance,
            Some(DailyAllowance { daily_limit_secs: 900, count_background: true, refill_period: RefillPeriod::Weekly })
        );
        assert_eq!(merged.settings.breaks, Some(BreakConfig { work_secs: 2400, break_secs: 180 }));
        assert_eq!(check_change(&local, Some(merged), &c, &Proof::None), Ok(()));

        // Remote with no allowance/breaks strips them (strictest: instant continuous block).
        let mut strict_remote = sample_block(10, "Work", &[], &[]);
        strict_remote.settings.schedule = Schedule::Always;
        let env2 = build_sync_envelope(&[strict_remote], now(), ExportSource::Desktop);
        let res2 = merge_blocks_strictest_lock_wins(std::slice::from_ref(merged), &env2, &c);
        let merged2 = &res2.merged_blocks[0];
        assert_eq!(merged2.settings.allowance, None);
        assert_eq!(merged2.settings.breaks, None);
        // Active schedule_lock keeps weekly schedule so lock invariant stays valid.
        assert!(merged2.settings.schedule_lock);
        assert_eq!(merged2.settings.schedule, Schedule::Weekly(vec![morning, afternoon]));
        assert_eq!(check_change(merged, Some(merged2), &c, &Proof::None), Ok(()));
    }

    #[test]
    fn allowlist_intersects_and_sync_never_deletes_missing_local_blocks() {
        let c = ctx();
        let mut local = sample_block(20, "Allow", &["docs.rs", "rust-lang.org"], &[]);
        local.settings.mode = Mode::Allowlist;
        local.lock = Lock::Until { end: now().checked_add(SignedDuration::from_hours(1)).unwrap() };
        let keep_only_local = sample_block(21, "Local Only", &["news.com"], &[]);

        let mut remote = sample_block(20, "Allow", &["docs.rs", "evil.com"], &[]);
        remote.settings.mode = Mode::Allowlist;
        let env = build_sync_envelope(&[remote], now(), ExportSource::Android);

        let res = merge_blocks_strictest_lock_wins(&[local.clone(), keep_only_local.clone()], &env, &c);
        assert_eq!(res.merged_blocks.len(), 2);
        let allow = res.merged_blocks.iter().find(|b| b.id == local.id).unwrap();
        assert_eq!(allow.settings.web_rules.len(), 1);
        assert_eq!(allow.settings.web_rules[0].to_string(), "docs.rs");
        assert!(res.merged_blocks.iter().any(|b| b.id == keep_only_local.id));
        assert_eq!(check_change(&local, Some(allow), &c, &Proof::None), Ok(()));
    }

    #[test]
    fn secret_and_boot_id_are_stripped_from_sync_envelope() {
        let mut pw = sample_block(30, "Secret", &["example.com"], &[]);
        pw.lock = Lock::password("ultra-secret", SALT).unwrap();
        let mut rst = sample_block(31, "Boot", &["example.org"], &[]);
        rst.lock = Lock::Restart { boot_id: "boot-sensitive-xyz".to_owned() };

        let env = build_sync_envelope(&[pw, rst], now(), ExportSource::Desktop);
        let json = serde_json::to_string(&env).unwrap();
        assert!(!json.contains("ultra-secret"));
        assert!(!json.contains("$argon2"));
        assert!(!json.contains("boot-sensitive-xyz"));
        assert!(!json.contains("\"boot_id\""));
    }
}
