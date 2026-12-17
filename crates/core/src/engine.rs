//! Aggregate evaluation: which blocks are active at a moment, and what they block together.

use std::path::Path;

use jiff::civil::DateTime;

use crate::block::{Block, BlockId};

/// The union of all blocks active at one moment.
/// A host, URL or app is blocked if any active block blocks it.
#[derive(Debug, Clone)]
pub struct EffectivePolicy<'a> {
    active: Vec<&'a Block>,
}

/// Selects the blocks that are enabled and inside their schedule at local time `at`.
pub fn evaluate(blocks: &[Block], at: DateTime) -> EffectivePolicy<'_> {
    EffectivePolicy { active: blocks.iter().filter(|b| b.is_active(at)).collect() }
}

impl<'a> EffectivePolicy<'a> {
    pub fn active_blocks(&self) -> &[&'a Block] {
        &self.active
    }

    pub fn active_ids(&self) -> impl Iterator<Item = BlockId> + '_ {
        self.active.iter().map(|b| b.id)
    }

    pub fn is_empty(&self) -> bool {
        self.active.is_empty()
    }

    pub fn is_domain_blocked(&self, host: &str) -> bool {
        self.active.iter().any(|b| b.settings.blocks_domain(host))
    }

    pub fn is_url_blocked(&self, url: &str) -> bool {
        self.active.iter().any(|b| b.settings.blocks_url(url))
    }

    pub fn is_app_blocked(&self, exe: Option<&Path>, name: &str) -> bool {
        self.active.iter().any(|b| b.settings.blocks_app(exe, name))
    }
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;
    use uuid::Uuid;

    use super::*;
    use crate::block::{BlockSettings, Mode};
    use crate::schedule::{Schedule, parse_slots};

    fn block(id: u128, rules: &[&str], schedule: &str) -> Block {
        let mut s = BlockSettings::new(format!("b{id}"));
        s.web_rules = rules.iter().map(|r| r.parse().unwrap()).collect();
        if !schedule.is_empty() {
            s.schedule = Schedule::Weekly(parse_slots(schedule).unwrap());
        }
        Block::new(Uuid::from_u128(id), s)
    }

    #[test]
    fn only_enabled_scheduled_blocks_count() {
        let mut disabled = block(3, &["news.com"], "");
        disabled.settings.enabled = false;
        let mut app = block(4, &[], "");
        app.settings.app_rules = vec!["/usr/bin/steam".parse().unwrap()];
        let blocks = vec![
            block(1, &["reddit.com"], ""),
            block(2, &["*.youtube.com", "keyword:poker"], "mon-fri 09:00-17:00"),
            disabled,
            app,
        ];
        let monday_noon = date(2026, 12, 14).at(12, 0, 0, 0);
        let policy = evaluate(&blocks, monday_noon);
        let ids: Vec<u128> = policy.active_ids().map(|id| id.as_u128()).collect();
        assert_eq!(ids, [1, 2, 4]);
        assert!(policy.is_domain_blocked("reddit.com"));
        assert!(policy.is_domain_blocked("m.youtube.com"));
        assert!(policy.is_url_blocked("https://x.com/poker-night"));
        assert!(!policy.is_domain_blocked("news.com"));
        assert!(policy.is_app_blocked(Some(Path::new("/usr/bin/steam")), "steam"));

        let saturday = date(2026, 12, 19).at(12, 0, 0, 0);
        let policy = evaluate(&blocks, saturday);
        assert!(!policy.is_domain_blocked("m.youtube.com"));
        assert!(policy.is_domain_blocked("reddit.com"));
    }

    #[test]
    fn allowlist_block_blocks_everything_else() {
        let mut allow = block(1, &["docs.rs"], "");
        allow.settings.mode = Mode::Allowlist;
        let blocks = [allow];
        let policy = evaluate(&blocks, date(2026, 12, 14).at(0, 0, 0, 0));
        assert!(policy.is_domain_blocked("reddit.com"));
        assert!(!policy.is_domain_blocked("docs.rs"));
    }

    #[test]
    fn empty_policy_blocks_nothing() {
        let policy = evaluate(&[], date(2026, 12, 14).at(0, 0, 0, 0));
        assert!(policy.is_empty());
        assert!(!policy.is_domain_blocked("reddit.com"));
        assert!(!policy.is_app_blocked(None, "steam"));
    }
}
