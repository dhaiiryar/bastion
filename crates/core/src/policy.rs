//! The single decision point for changes to blocks.
//!
//! A change is either *neutral or strengthening*, which is always allowed, or *weakening*,
//! which is allowed only when nothing protects the block.
//! A block is protected when:
//!
//! 1. it is schedule-locked and its schedule is active right now (no proof can override this), or
//! 2. its lock is engaged and the caller's [`Proof`] does not satisfy it.
//!
//! Weakening means any of: deleting, disabling, changing the website mode, removing a rule
//! (or, in allowlist mode, adding an allowed site), shrinking the schedule, clearing the
//! schedule-lock flag, or replacing the lock with one that restricts less.
//! Renaming is neutral.
//! Rule and schedule comparisons ignore whether the block is currently enabled, so a
//! locked block cannot be gutted while disabled and then re-enabled.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::block::{Block, Mode, ValidationError};
use crate::lock::{Context, Proof, Protection};

/// What makes a proposed change weaker than the current block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Weakening {
    Delete,
    Disable,
    ModeChange,
    /// Blocklist rule removed; value is the rule pattern.
    WebRuleRemoved(String),
    /// Allowlist entry added; value is the rule pattern.
    AllowedSiteAdded(String),
    AppRuleRemoved(String),
    ScheduleReduced,
    ScheduleLockRemoved,
    LockWeakened,
    AllowanceWeakened,
    BreaksWeakened,
}

impl fmt::Display for Weakening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Delete => f.write_str("deleting the block"),
            Self::Disable => f.write_str("disabling the block"),
            Self::ModeChange => f.write_str("changing the website mode"),
            Self::WebRuleRemoved(rule) => write!(f, "removing website rule `{rule}`"),
            Self::AllowedSiteAdded(rule) => write!(f, "allowing `{rule}`"),
            Self::AppRuleRemoved(rule) => write!(f, "removing app rule `{rule}`"),
            Self::ScheduleReduced => f.write_str("reducing the schedule"),
            Self::ScheduleLockRemoved => f.write_str("removing the schedule lock"),
            Self::LockWeakened => f.write_str("weakening or removing the lock"),
            Self::AllowanceWeakened => f.write_str("adding or loosening the allowance"),
            Self::BreaksWeakened => f.write_str("adding or loosening scheduled breaks"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PolicyError {
    #[error("a block's id cannot change")]
    IdMismatch,
    #[error("invalid block: {source}")]
    Invalid { source: ValidationError },
    #[error("{weakening} is not allowed: {protection}")]
    Rejected { weakening: Weakening, protection: Protection },
    #[error("{weakening} is not allowed: the supplied proof is wrong ({protection})")]
    InvalidProof { weakening: Weakening, protection: Protection },
}

/// Decides whether replacing `current` by `proposed` (`None` = delete) is permitted.
pub fn check_change(
    current: &Block,
    proposed: Option<&Block>,
    ctx: &Context<'_>,
    proof: &Proof,
) -> Result<(), PolicyError> {
    if let Some(new) = proposed {
        if new.id != current.id {
            return Err(PolicyError::IdMismatch);
        }
        new.validate().map_err(|source| PolicyError::Invalid { source })?;
    }
    let Some(weakening) = find_weakening(current, proposed, ctx) else {
        return Ok(());
    };
    if current.settings.schedule_lock && current.is_active(ctx.local) {
        return Err(PolicyError::Rejected { weakening, protection: Protection::ScheduleLock });
    }
    let Some(protection) = current.lock.protection(ctx) else {
        return Ok(());
    };
    if current.lock.is_satisfied_by(proof) {
        return Ok(());
    }
    Err(match proof {
        Proof::None => PolicyError::Rejected { weakening, protection },
        _ => PolicyError::InvalidProof { weakening, protection },
    })
}

/// Returns the first way in which `new` is weaker than `old`, if any.
pub fn find_weakening(old: &Block, new: Option<&Block>, ctx: &Context<'_>) -> Option<Weakening> {
    let Some(new) = new else {
        return Some(Weakening::Delete);
    };
    let (o, n) = (&old.settings, &new.settings);
    if o.enabled && !n.enabled {
        return Some(Weakening::Disable);
    }
    if o.mode != n.mode {
        return Some(Weakening::ModeChange);
    }
    match o.mode {
        Mode::Blocklist => {
            if let Some(rule) = o.web_rules.iter().find(|r| !n.web_rules.contains(r)) {
                return Some(Weakening::WebRuleRemoved(rule.to_string()));
            }
        }
        Mode::Allowlist => {
            if let Some(rule) = n.web_rules.iter().find(|r| !o.web_rules.contains(r)) {
                return Some(Weakening::AllowedSiteAdded(rule.to_string()));
            }
        }
    }
    if let Some(rule) = o.app_rules.iter().find(|r| !n.app_rules.contains(r)) {
        return Some(Weakening::AppRuleRemoved(rule.to_string()));
    }
    if !n.schedule.covers(&o.schedule) {
        return Some(Weakening::ScheduleReduced);
    }
    if o.schedule_lock && !n.schedule_lock {
        return Some(Weakening::ScheduleLockRemoved);
    }
    match (o.allowance, n.allowance) {
        (None, Some(_)) => return Some(Weakening::AllowanceWeakened),
        (Some(old_a), Some(new_a))
            if new_a.daily_limit_secs > old_a.daily_limit_secs
                || (old_a.count_background && !new_a.count_background)
                || !new_a.refill_period.is_at_least_as_strict_as(old_a.refill_period) =>
        {
            return Some(Weakening::AllowanceWeakened);
        }
        _ => {}
    }
    match (o.breaks, n.breaks) {
        (None, Some(_)) => return Some(Weakening::BreaksWeakened),
        (Some(old_b), Some(new_b)) if new_b.work_secs < old_b.work_secs || new_b.break_secs > old_b.break_secs => {
            return Some(Weakening::BreaksWeakened);
        }
        _ => {}
    }
    if !new.lock.is_at_least(&old.lock, ctx) {
        return Some(Weakening::LockWeakened);
    }
    None
}

#[cfg(test)]
mod tests {
    use jiff::civil::{DateTime, date};
    use jiff::{SignedDuration, Timestamp};
    use uuid::Uuid;

    use super::*;
    use crate::block::BlockSettings;
    use crate::lock::Lock;
    use crate::schedule::{Schedule, parse_slots};

    const BOOT: &str = "boot-1";

    fn now() -> Timestamp {
        Timestamp::from_second(1_800_000_000).unwrap()
    }

    // Monday 12:00.
    fn local() -> DateTime {
        date(2026, 12, 14).at(12, 0, 0, 0)
    }

    fn ctx() -> Context<'static> {
        Context { now: now(), local: local(), boot_id: BOOT }
    }

    fn block(rules: &[&str]) -> Block {
        let mut settings = BlockSettings::new("social");
        settings.web_rules = rules.iter().map(|r| r.parse().unwrap()).collect();
        settings.app_rules = vec!["steam".parse().unwrap()];
        Block::new(Uuid::from_u128(1), settings)
    }

    fn timer_locked(rules: &[&str]) -> Block {
        let mut b = block(rules);
        b.lock = Lock::timer(now(), SignedDuration::from_hours(1)).unwrap();
        b
    }

    fn check(current: &Block, proposed: &Block) -> Result<(), PolicyError> {
        check_change(current, Some(proposed), &ctx(), &Proof::None)
    }

    fn rejected_with(result: Result<(), PolicyError>) -> Weakening {
        match result {
            Err(PolicyError::Rejected { weakening, .. }) => weakening,
            other => panic!("expected rejection, got {other:?}"),
        }
    }

    #[test]
    fn unlocked_block_allows_anything() {
        let current = block(&["a.com", "b.com"]);
        let mut gutted = current.clone();
        gutted.settings.web_rules.clear();
        gutted.settings.enabled = false;
        assert_eq!(check(&current, &gutted), Ok(()));
        assert_eq!(check_change(&current, None, &ctx(), &Proof::None), Ok(()));
    }

    #[test]
    fn locked_block_rejects_each_weakening() {
        let current = timer_locked(&["a.com", "b.com"]);
        let protection = Protection::Until { end: now() + SignedDuration::from_hours(1) };

        let mut p = current.clone();
        p.settings.web_rules.pop();
        assert_eq!(
            check(&current, &p),
            Err(PolicyError::Rejected { weakening: Weakening::WebRuleRemoved("b.com".into()), protection })
        );

        let mut p = current.clone();
        p.settings.enabled = false;
        assert_eq!(rejected_with(check(&current, &p)), Weakening::Disable);

        let mut p = current.clone();
        p.settings.mode = Mode::Allowlist;
        assert_eq!(rejected_with(check(&current, &p)), Weakening::ModeChange);

        let mut p = current.clone();
        p.settings.app_rules.clear();
        assert_eq!(rejected_with(check(&current, &p)), Weakening::AppRuleRemoved("steam".into()));

        let mut p = current.clone();
        p.settings.schedule = Schedule::Weekly(parse_slots("daily 09:00-17:00").unwrap());
        assert_eq!(rejected_with(check(&current, &p)), Weakening::ScheduleReduced);

        let mut p = current.clone();
        p.lock = Lock::None;
        assert_eq!(rejected_with(check(&current, &p)), Weakening::LockWeakened);

        let mut p = current.clone();
        p.lock = Lock::timer(now(), SignedDuration::from_mins(10)).unwrap();
        assert_eq!(rejected_with(check(&current, &p)), Weakening::LockWeakened);

        assert_eq!(rejected_with(check_change(&current, None, &ctx(), &Proof::None)), Weakening::Delete);
    }

    #[test]
    fn locked_block_accepts_strengthening_and_neutral_changes() {
        let current = timer_locked(&["a.com"]);

        let mut p = current.clone();
        p.settings.web_rules.push("c.com".parse().unwrap());
        p.settings.app_rules.push("/usr/bin/discord".parse().unwrap());
        p.settings.name = "renamed".into();
        assert_eq!(check(&current, &p), Ok(()));

        let mut p = current.clone();
        p.lock = Lock::timer(now(), SignedDuration::from_hours(5)).unwrap();
        assert_eq!(check(&current, &p), Ok(()), "extending the timer");

        let mut p = current.clone();
        p.settings.web_rules.reverse();
        assert_eq!(check(&current, &p), Ok(()), "reordering is neutral");
    }

    #[test]
    fn disabled_locked_block_may_be_enabled_but_not_gutted() {
        let mut current = timer_locked(&["a.com"]);
        current.settings.enabled = false;
        let mut p = current.clone();
        p.settings.enabled = true;
        assert_eq!(check(&current, &p), Ok(()));
        let mut p = current.clone();
        p.settings.web_rules.clear();
        assert!(check(&current, &p).is_err());
    }

    #[test]
    fn expired_timer_allows_weakening() {
        let current = timer_locked(&["a.com"]);
        let later = Context { now: now() + SignedDuration::from_hours(2), ..ctx() };
        assert_eq!(check_change(&current, None, &later, &Proof::None), Ok(()));
    }

    #[test]
    fn allowlist_adding_site_is_weakening() {
        let mut current = timer_locked(&["docs.rs"]);
        current.settings.mode = Mode::Allowlist;
        let mut p = current.clone();
        p.settings.web_rules.push("reddit.com".parse().unwrap());
        assert_eq!(rejected_with(check(&current, &p)), Weakening::AllowedSiteAdded("reddit.com".into()));
        let mut p = current.clone();
        p.settings.web_rules.clear();
        assert_eq!(check(&current, &p), Ok(()), "removing an allowed site is stronger");
    }

    #[test]
    fn random_text_unlock_needs_matching_proof() {
        let mut current = block(&["a.com"]);
        current.lock = Lock::random_text(8).unwrap();
        let mut unlocked = current.clone();
        unlocked.lock = Lock::None;
        let good = Proof::RandomText { expected: "Xy7#kq2!".into(), typed: "Xy7#kq2!".into() };
        let bad = Proof::RandomText { expected: "Xy7#kq2!".into(), typed: "xy7#kq2!".into() };
        assert_eq!(check_change(&current, Some(&unlocked), &ctx(), &good), Ok(()));
        assert!(matches!(
            check_change(&current, Some(&unlocked), &ctx(), &bad),
            Err(PolicyError::InvalidProof { weakening: Weakening::LockWeakened, .. })
        ));
        assert_eq!(rejected_with(check(&current, &unlocked)), Weakening::LockWeakened);
    }

    #[test]
    fn password_lock() {
        let mut current = block(&["a.com"]);
        current.lock = Lock::password("hunter2", b"saltsaltsaltsalt").unwrap();
        let ok = check_change(&current, None, &ctx(), &Proof::Password("hunter2".into()));
        assert_eq!(ok, Ok(()));
        let wrong = check_change(&current, None, &ctx(), &Proof::Password("nope".into()));
        assert!(matches!(wrong, Err(PolicyError::InvalidProof { protection: Protection::Password, .. })));
        let mut new_pw = current.clone();
        new_pw.lock = Lock::password("mine", b"saltsaltsaltsalt").unwrap();
        assert_eq!(rejected_with(check(&current, &new_pw)), Weakening::LockWeakened);
    }

    #[test]
    fn restart_lock_lifts_after_reboot() {
        let mut current = block(&["a.com"]);
        current.lock = Lock::restart(&ctx());
        assert_eq!(rejected_with(check_change(&current, None, &ctx(), &Proof::None)), Weakening::Delete);
        let rebooted = Context { boot_id: "boot-2", ..ctx() };
        assert_eq!(check_change(&current, None, &rebooted, &Proof::None), Ok(()));
    }

    #[test]
    fn schedule_lock_blocks_weakening_only_while_active() {
        let mut current = block(&["a.com"]);
        current.settings.schedule = Schedule::Weekly(parse_slots("mon 11:00-13:00").unwrap());
        current.settings.schedule_lock = true;
        let mut p = current.clone();
        p.settings.schedule = Schedule::Weekly(parse_slots("mon 11:00-12:00").unwrap());

        assert_eq!(
            check(&current, &p),
            Err(PolicyError::Rejected { weakening: Weakening::ScheduleReduced, protection: Protection::ScheduleLock })
        );
        let mut grown = current.clone();
        grown.settings.schedule = Schedule::Weekly(parse_slots("mon 10:00-14:00").unwrap());
        assert_eq!(check(&current, &grown), Ok(()), "strengthening allowed while active");

        let mut cleared = current.clone();
        cleared.settings.schedule_lock = false;
        assert_eq!(rejected_with(check(&current, &cleared)), Weakening::ScheduleLockRemoved);

        let evening = Context { local: date(2026, 12, 14).at(20, 0, 0, 0), ..ctx() };
        assert_eq!(check_change(&current, Some(&p), &evening, &Proof::None), Ok(()));
    }

    #[test]
    fn schedule_lock_is_not_overridden_by_proof() {
        let mut current = block(&["a.com"]);
        current.settings.schedule = Schedule::Weekly(parse_slots("mon 11:00-13:00").unwrap());
        current.settings.schedule_lock = true;
        current.lock = Lock::password("pw", b"saltsaltsaltsalt").unwrap();
        let result = check_change(&current, None, &ctx(), &Proof::Password("pw".into()));
        assert!(matches!(result, Err(PolicyError::Rejected { protection: Protection::ScheduleLock, .. })));
    }

    #[test]
    fn id_and_validation_checked_first() {
        let current = block(&["a.com"]);
        let mut other = current.clone();
        other.id = Uuid::from_u128(2);
        assert_eq!(check(&current, &other), Err(PolicyError::IdMismatch));
        let mut invalid = current.clone();
        invalid.settings.name = String::new();
        assert_eq!(check(&current, &invalid), Err(PolicyError::Invalid { source: ValidationError::EmptyName }));
    }

    #[test]
    fn error_messages_explain() {
        let current = timer_locked(&["a.com"]);
        let err = check_change(&current, None, &ctx(), &Proof::None).unwrap_err();
        assert_eq!(
            err.to_string(),
            "deleting the block is not allowed: the block is locked until 2027-01-15T09:00:00Z"
        );
        let json = serde_json::to_value(&err).unwrap();
        assert_eq!(json["kind"], "rejected");
        assert_eq!(json["weakening"]["kind"], "delete");
    }

    #[test]
    fn allowance_and_break_weakening_rules() {
        use crate::stats::{BreakConfig, DailyAllowance, RefillPeriod};

        let base = timer_locked(&["a.com"]);
        let daily = |secs, count_background| {
            Some(DailyAllowance { daily_limit_secs: secs, count_background, refill_period: RefillPeriod::Daily })
        };

        // Adding an allowance to an always-blocking block is weakening.
        let mut add_allowance = base.clone();
        add_allowance.settings.allowance = daily(1800, false);
        assert_eq!(rejected_with(check(&base, &add_allowance)), Weakening::AllowanceWeakened);

        // Raising an existing allowance is weakening; lowering or removing is strengthening.
        let mut with_allowance = base.clone();
        with_allowance.settings.allowance = daily(1800, false);

        let mut raised = with_allowance.clone();
        raised.settings.allowance = daily(1801, false);
        assert_eq!(rejected_with(check(&with_allowance, &raised)), Weakening::AllowanceWeakened);

        let mut lowered = with_allowance.clone();
        lowered.settings.allowance = daily(900, false);
        assert_eq!(check(&with_allowance, &lowered), Ok(()));

        let mut removed_allowance = with_allowance.clone();
        removed_allowance.settings.allowance = None;
        assert_eq!(check(&with_allowance, &removed_allowance), Ok(()));

        // Enabling count_background is strengthening; disabling it is weakening (even when lowering the limit).
        let mut enable_bg = with_allowance.clone();
        enable_bg.settings.allowance = daily(1800, true);
        assert_eq!(check(&with_allowance, &enable_bg), Ok(()));

        let mut enable_bg_and_lower = with_allowance.clone();
        enable_bg_and_lower.settings.allowance = daily(900, true);
        assert_eq!(check(&with_allowance, &enable_bg_and_lower), Ok(()));

        let mut disable_bg = enable_bg.clone();
        disable_bg.settings.allowance = daily(1800, false);
        assert_eq!(rejected_with(check(&enable_bg, &disable_bg)), Weakening::AllowanceWeakened);

        let mut disable_bg_and_lower = enable_bg.clone();
        disable_bg_and_lower.settings.allowance = daily(900, false);
        assert_eq!(rejected_with(check(&enable_bg, &disable_bg_and_lower)), Weakening::AllowanceWeakened);

        // Adding breaks is weakening.
        let mut add_breaks = base.clone();
        add_breaks.settings.breaks = Some(BreakConfig { work_secs: 1500, break_secs: 300 });
        assert_eq!(rejected_with(check(&base, &add_breaks)), Weakening::BreaksWeakened);

        // Shorter work or longer break is weakening; longer work + shorter/equal break or removing is strengthening.
        let mut with_breaks = base;
        with_breaks.settings.breaks = Some(BreakConfig { work_secs: 1500, break_secs: 300 });

        let mut shorter_work = with_breaks.clone();
        shorter_work.settings.breaks = Some(BreakConfig { work_secs: 1499, break_secs: 300 });
        assert_eq!(rejected_with(check(&with_breaks, &shorter_work)), Weakening::BreaksWeakened);

        let mut longer_break = with_breaks.clone();
        longer_break.settings.breaks = Some(BreakConfig { work_secs: 1500, break_secs: 301 });
        assert_eq!(rejected_with(check(&with_breaks, &longer_break)), Weakening::BreaksWeakened);

        let mut stricter_breaks = with_breaks.clone();
        stricter_breaks.settings.breaks = Some(BreakConfig { work_secs: 1800, break_secs: 180 });
        assert_eq!(check(&with_breaks, &stricter_breaks), Ok(()));

        let mut removed_breaks = with_breaks.clone();
        removed_breaks.settings.breaks = None;
        assert_eq!(check(&with_breaks, &removed_breaks), Ok(()));
    }

    #[test]
    fn refill_period_weakening_matrix() {
        use crate::stats::{DailyAllowance, MAX_DAILY_SECS, MAX_WEEKLY_SECS, RefillPeriod};

        let d = RefillPeriod::Daily;
        let w = RefillPeriod::Weekly;
        let r_short = RefillPeriod::RollingWindow { window_secs: MAX_DAILY_SECS - 1 };
        let r_day = RefillPeriod::RollingWindow { window_secs: MAX_DAILY_SECS };
        let r_mid = RefillPeriod::RollingWindow { window_secs: MAX_DAILY_SECS + 1 };
        let r_week = RefillPeriod::RollingWindow { window_secs: MAX_WEEKLY_SECS };
        let s = RefillPeriod::PerBlockSession;

        let check_transition = |old_p: RefillPeriod,
                                new_p: RefillPeriod,
                                old_limit: u32,
                                new_limit: u32,
                                old_bg: bool,
                                new_bg: bool| {
            let mut cur = timer_locked(&["a.com"]);
            cur.settings.allowance =
                Some(DailyAllowance { daily_limit_secs: old_limit, count_background: old_bg, refill_period: old_p });
            let mut prop = cur.clone();
            prop.settings.allowance =
                Some(DailyAllowance { daily_limit_secs: new_limit, count_background: new_bg, refill_period: new_p });
            check(&cur, &prop)
        };

        // All 16 canonical transition pairs (using a 24h rolling window).
        let matrix = [
            (d, d, true),
            (d, w, true),
            (d, r_day, true),
            (d, s, false),
            (w, d, false),
            (w, w, true),
            (w, r_day, false),
            (w, s, false),
            (r_day, d, false),
            (r_day, w, false),
            (r_day, r_day, true),
            (r_day, s, false),
            (s, d, false),
            (s, w, false),
            (s, r_day, false),
            (s, s, true),
        ];
        for (old_p, new_p, allowed) in matrix {
            let res = check_transition(old_p, new_p, 1800, 1800, false, false);
            assert_eq!(new_p.is_at_least_as_strict_as(old_p), allowed, "strictness mismatch for {old_p} -> {new_p}");
            if allowed {
                assert_eq!(res, Ok(()), "expected allowed for {old_p} -> {new_p}");
            } else {
                assert_eq!(
                    rejected_with(res),
                    Weakening::AllowanceWeakened,
                    "expected rejected for {old_p} -> {new_p}"
                );
            }
        }

        // Rolling window boundary cases.
        assert_eq!(rejected_with(check_transition(d, r_short, 1800, 1800, false, false)), Weakening::AllowanceWeakened);
        assert_eq!(check_transition(d, r_day, 1800, 1800, false, false), Ok(()));
        assert_eq!(check_transition(d, r_mid, 1800, 1800, false, false), Ok(()));

        assert_eq!(rejected_with(check_transition(w, r_mid, 1800, 1800, false, false)), Weakening::AllowanceWeakened);
        assert_eq!(check_transition(w, r_week, 1800, 1800, false, false), Ok(()));

        // Rolling -> calendar transitions are always rejected to prevent boundary resets.
        assert_eq!(rejected_with(check_transition(r_short, d, 1800, 1800, false, false)), Weakening::AllowanceWeakened);
        assert_eq!(rejected_with(check_transition(r_day, d, 1800, 1800, false, false)), Weakening::AllowanceWeakened);
        assert_eq!(rejected_with(check_transition(r_short, w, 1800, 1800, false, false)), Weakening::AllowanceWeakened);
        assert_eq!(rejected_with(check_transition(r_mid, w, 1800, 1800, false, false)), Weakening::AllowanceWeakened);
        assert_eq!(rejected_with(check_transition(r_week, w, 1800, 1800, false, false)), Weakening::AllowanceWeakened);

        assert_eq!(check_transition(r_day, r_mid, 1800, 1800, false, false), Ok(()));
        assert_eq!(
            rejected_with(check_transition(r_mid, r_day, 1800, 1800, false, false)),
            Weakening::AllowanceWeakened
        );

        // Stricter period cannot hide a raised budget or disabled count_background.
        assert_eq!(rejected_with(check_transition(d, w, 1800, 1801, false, false)), Weakening::AllowanceWeakened);
        assert_eq!(rejected_with(check_transition(d, w, 1800, 1800, true, false)), Weakening::AllowanceWeakened);
        assert_eq!(check_transition(d, w, 1800, 900, false, true), Ok(()));
    }
}
