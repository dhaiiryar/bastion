//! Aggregate evaluation: which blocks are active at a moment, and what they block together.

use std::path::Path;

use jiff::civil::DateTime;

use crate::block::{Block, BlockId, Mode};
use crate::rules::{AppIdentity, AppRule, HostPattern, WebRule};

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
        self.is_app_identity_blocked(&AppIdentity { exe, comm: name, ..AppIdentity::default() })
    }

    pub fn is_app_identity_blocked(&self, id: &AppIdentity<'_>) -> bool {
        self.active.iter().any(|b| b.settings.blocks_app_identity(id))
    }

    /// Returns references to active blocks blocking `id`.
    pub fn blocking_blocks_for_app(&self, id: &AppIdentity<'_>) -> Vec<&'a Block> {
        self.active.iter().copied().filter(|b| b.settings.blocks_app_identity(id)).collect()
    }

    /// Returns IDs of active blocks blocking `id`.
    pub fn blocking_block_ids_for_app(&self, id: &AppIdentity<'_>) -> Vec<BlockId> {
        self.blocking_blocks_for_app(id).into_iter().map(|b| b.id).collect()
    }

    /// Whether any active block enforces at least one application rule.
    pub fn has_active_app_blocks(&self) -> bool {
        has_active_app_blocks_in(self.active.iter().copied())
    }

    /// Whether any active block includes a `sha256:` application rule.
    pub fn has_sha256_app_rules(&self) -> bool {
        has_sha256_app_rules_in(self.active.iter().copied())
    }

    /// Sorted, deduplicated `.desktop` application IDs from active blocks.
    pub fn active_desktop_app_ids(&self) -> Vec<String> {
        active_desktop_app_ids_in(self.active.iter().copied())
    }
}

/// Owned, sorted snapshot of the blocks active at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicySnapshot {
    active: Vec<Block>,
}

impl PolicySnapshot {
    /// Selects the blocks that are enabled and inside their schedule at local time `at`,
    /// sorted deterministically by block ID.
    pub fn from_blocks(blocks: &[Block], at: DateTime) -> Self {
        let mut active: Vec<Block> = blocks.iter().filter(|b| b.is_active(at)).cloned().collect();
        active.sort_by_key(|b| b.id);
        Self { active }
    }

    pub fn is_empty(&self) -> bool {
        self.active.is_empty()
    }

    pub fn active_blocks(&self) -> &[Block] {
        &self.active
    }

    pub fn is_domain_blocked(&self, host: &str) -> bool {
        self.active.iter().any(|b| b.settings.blocks_domain(host))
    }

    /// Returns IDs of active blocks blocking `host`, in the snapshot's sorted order.
    pub fn blocking_block_ids_for_domain(&self, host: &str) -> Vec<BlockId> {
        self.active.iter().filter(|b| b.settings.blocks_domain(host)).map(|b| b.id).collect()
    }

    pub fn is_url_blocked(&self, url: &str) -> bool {
        self.active.iter().any(|b| b.settings.blocks_url(url))
    }

    /// Returns references to active blocks blocking `url`, in the snapshot's sorted order.
    pub fn blocking_blocks_for_url(&self, url: &str) -> Vec<&Block> {
        self.active.iter().filter(|b| b.settings.blocks_url(url)).collect()
    }

    /// Returns IDs of active blocks blocking `url`, in the snapshot's sorted order.
    pub fn blocking_block_ids_for_url(&self, url: &str) -> Vec<BlockId> {
        self.blocking_blocks_for_url(url).into_iter().map(|b| b.id).collect()
    }

    /// Whether any active block enforces website rules (either via rules or allowlist mode).
    pub fn has_active_web_blocks(&self) -> bool {
        self.active.iter().any(|block| block.settings.mode == Mode::Allowlist || !block.settings.web_rules.is_empty())
    }

    pub fn is_app_blocked(&self, exe: Option<&Path>, name: &str) -> bool {
        self.is_app_identity_blocked(&AppIdentity { exe, comm: name, ..AppIdentity::default() })
    }

    pub fn is_app_identity_blocked(&self, id: &AppIdentity<'_>) -> bool {
        self.active.iter().any(|b| b.settings.blocks_app_identity(id))
    }

    /// Returns references to active blocks blocking `id`, in the snapshot's sorted order.
    pub fn blocking_blocks_for_app(&self, id: &AppIdentity<'_>) -> Vec<&Block> {
        self.active.iter().filter(|b| b.settings.blocks_app_identity(id)).collect()
    }

    /// Returns IDs of active blocks blocking `id`, in the snapshot's sorted order.
    pub fn blocking_block_ids_for_app(&self, id: &AppIdentity<'_>) -> Vec<BlockId> {
        self.blocking_blocks_for_app(id).into_iter().map(|b| b.id).collect()
    }

    /// Whether any active block enforces at least one application rule.
    pub fn has_active_app_blocks(&self) -> bool {
        has_active_app_blocks_in(self.active.iter())
    }

    /// Whether any active block includes a `sha256:` application rule.
    pub fn has_sha256_app_rules(&self) -> bool {
        has_sha256_app_rules_in(self.active.iter())
    }

    /// Sorted, deduplicated `.desktop` application IDs from active blocks.
    pub fn active_desktop_app_ids(&self) -> Vec<String> {
        active_desktop_app_ids_in(self.active.iter())
    }

    /// Exact domains (plus `www.` variants) from active blocklist blocks for hosts-file fallback.
    pub fn hosts_fallback_domains(&self) -> Vec<String> {
        let mut domains = Vec::new();
        for block in &self.active {
            if block.settings.mode != Mode::Blocklist {
                continue;
            }
            for rule in &block.settings.web_rules {
                if let WebRule::Host(HostPattern::Exact(domain)) = rule {
                    domains.push(domain.clone());
                    if !domain.starts_with("www.") {
                        domains.push(format!("www.{domain}"));
                    }
                }
            }
        }
        domains.sort();
        domains.dedup();
        domains
    }

    /// Whether any active block uses rules that cannot be represented in a hosts file.
    pub fn has_dns_only_web_rules(&self) -> bool {
        self.active.iter().any(|block| {
            block.settings.mode == Mode::Allowlist
                || block
                    .settings
                    .web_rules
                    .iter()
                    .any(|rule| matches!(rule, WebRule::Host(HostPattern::Wildcard(_)) | WebRule::Keyword(_)))
        })
    }
}

fn has_active_app_blocks_in<'a>(blocks: impl Iterator<Item = &'a Block>) -> bool {
    let mut iter = blocks;
    iter.any(|b| !b.settings.app_rules.is_empty())
}

fn has_sha256_app_rules_in<'a>(blocks: impl Iterator<Item = &'a Block>) -> bool {
    let mut iter = blocks;
    iter.any(|b| b.settings.app_rules.iter().any(|r| matches!(r, AppRule::Sha256(_))))
}

fn active_desktop_app_ids_in<'a>(blocks: impl Iterator<Item = &'a Block>) -> Vec<String> {
    let mut ids: Vec<String> = blocks
        .flat_map(|b| &b.settings.app_rules)
        .filter_map(|r| match r {
            AppRule::Desktop(id) => Some(id.clone()),
            _ => None,
        })
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;
    use uuid::Uuid;

    use super::*;
    use crate::block::BlockSettings;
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

    #[test]
    fn snapshot_from_blocks_sorts_by_id_and_compares_equal() {
        let at = date(2026, 12, 14).at(12, 0, 0, 0);
        let mut disabled = block(5, &["disabled.com"], "");
        disabled.settings.enabled = false;
        let out_of_schedule = block(4, &["weekend.com"], "sat-sun 09:00-17:00");
        let b3 = block(3, &["c.com"], "");
        let b1 = block(1, &["a.com"], "");
        let b2 = block(2, &["b.com"], "mon-fri 09:00-17:00");

        let mut app = block(6, &[], "");
        app.settings.app_rules = vec!["/usr/bin/steam".parse().unwrap()];
        let snap = PolicySnapshot::from_blocks(
            &[b3.clone(), disabled.clone(), b1.clone(), out_of_schedule.clone(), b2.clone(), app.clone()],
            at,
        );
        let snap_b = PolicySnapshot::from_blocks(&[b2, b1, app, b3], at);

        assert_eq!(snap, snap_b);
        let ids: Vec<u128> = snap.active_blocks().iter().map(|b| b.id.as_u128()).collect();
        assert_eq!(ids, [1, 2, 3, 6]);
        assert!(!snap.is_empty());
        assert!(snap.is_domain_blocked("b.com"));
        assert!(!snap.is_domain_blocked("disabled.com"));
        assert!(!snap.is_domain_blocked("weekend.com"));
        assert!(snap.is_url_blocked("https://a.com/anything"));
        assert!(snap.is_app_blocked(Some(Path::new("/usr/bin/steam")), "steam"));
        assert!(!snap.is_app_blocked(None, "firefox"));
    }

    #[test]
    fn snapshot_blocking_block_ids_for_domain() {
        let at = date(2026, 12, 14).at(12, 0, 0, 0);
        let mut disabled = block(1, &["reddit.com"], "");
        disabled.settings.enabled = false;
        let out_of_schedule = block(2, &["reddit.com"], "sat-sun 09:00-17:00");
        let b4 = block(4, &["reddit.com"], "");
        let b3 = block(3, &["*.reddit.com", "keyword:red"], "");
        let mut allow = block(5, &["docs.rs"], "");
        allow.settings.mode = Mode::Allowlist;

        let snap = PolicySnapshot::from_blocks(&[allow, b4, b3, disabled, out_of_schedule], at);

        let reddit_ids: Vec<u128> =
            snap.blocking_block_ids_for_domain("old.reddit.com").into_iter().map(|id| id.as_u128()).collect();
        // b3 matches via wildcard/keyword; b4 is Exact("reddit.com") so does not match old.reddit.com;
        // allow (id 5) blocks everything not in its rules.
        assert_eq!(reddit_ids, [3, 5]);

        let www_reddit_ids: Vec<u128> =
            snap.blocking_block_ids_for_domain("www.reddit.com").into_iter().map(|id| id.as_u128()).collect();
        assert_eq!(www_reddit_ids, [3, 4, 5]);

        let unknown_ids: Vec<u128> =
            snap.blocking_block_ids_for_domain("example.org").into_iter().map(|id| id.as_u128()).collect();
        assert_eq!(unknown_ids, [5]);

        let allowed_ids: Vec<u128> =
            snap.blocking_block_ids_for_domain("docs.rs").into_iter().map(|id| id.as_u128()).collect();
        assert_eq!(allowed_ids, [] as [u128; 0]);
    }

    #[test]
    fn snapshot_hosts_fallback_domains() {
        let at = date(2026, 12, 14).at(12, 0, 0, 0);
        let mut b1 =
            block(1, &["reddit.com", "www.news.com", "youtube.com/shorts", "*.twitter.com", "keyword:poker"], "");
        b1.settings.web_rules.push(WebRule::Host(HostPattern::Exact("www.com".to_owned())));
        let b2 = block(2, &["reddit.com", "alpha.org"], "");
        let mut allow = block(3, &["docs.rs"], "");
        allow.settings.mode = Mode::Allowlist;

        let snap = PolicySnapshot::from_blocks(&[b1, b2, allow], at);
        assert_eq!(
            snap.hosts_fallback_domains(),
            vec!["alpha.org", "news.com", "reddit.com", "www.alpha.org", "www.com", "www.news.com", "www.reddit.com",]
        );
    }

    #[test]
    fn snapshot_has_dns_only_web_rules() {
        let at = date(2026, 12, 14).at(12, 0, 0, 0);

        let exact_and_path = PolicySnapshot::from_blocks(&[block(1, &["reddit.com", "youtube.com/shorts"], "")], at);
        assert!(!exact_and_path.has_dns_only_web_rules());

        let with_wildcard =
            PolicySnapshot::from_blocks(&[block(1, &["reddit.com"], ""), block(2, &["*.youtube.com"], "")], at);
        assert!(with_wildcard.has_dns_only_web_rules());

        let with_keyword = PolicySnapshot::from_blocks(&[block(1, &["keyword:poker"], "")], at);
        assert!(with_keyword.has_dns_only_web_rules());

        let mut allow = block(1, &["docs.rs"], "");
        allow.settings.mode = Mode::Allowlist;
        let with_allowlist = PolicySnapshot::from_blocks(&[allow], at);
        assert!(with_allowlist.has_dns_only_web_rules());

        let empty = PolicySnapshot::default();
        assert!(empty.is_empty());
        assert!(!empty.has_dns_only_web_rules());
    }

    #[test]
    fn snapshot_blocking_blocks_for_url_and_ids() {
        let at = date(2026, 12, 14).at(12, 0, 0, 0);

        let mut disabled = block(1, &["reddit.com"], "");
        disabled.settings.enabled = false;
        let out_of_schedule = block(2, &["reddit.com"], "sat-sun 09:00-17:00");

        let exact = block(5, &["reddit.com"], "");
        let wildcard = block(3, &["*.youtube.com"], "");
        let path_prefix = block(4, &["youtube.com/shorts"], "");
        let keyword = block(6, &["keyword:poker"], "");
        let mut allow = block(7, &["docs.rs/tokio"], "");
        allow.settings.mode = Mode::Allowlist;
        let mut app_only = block(8, &[], "");
        app_only.settings.app_rules = vec!["/usr/bin/steam".parse().unwrap()];

        let snap = PolicySnapshot::from_blocks(
            &[allow, keyword, exact, path_prefix, wildcard, app_only, disabled, out_of_schedule],
            at,
        );

        let cases = [
            // Exact host + allowlist (docs.rs/tokio allowlist blocks reddit.com)
            ("https://www.reddit.com/r/rust", vec![5, 7]),
            // Wildcard + allowlist
            ("https://m.youtube.com/watch?v=1", vec![3, 7]),
            // Path prefix + allowlist
            ("https://youtube.com/shorts/abc", vec![4, 7]),
            // Non-matching path on youtube.com apex -> only allowlist blocks
            ("https://youtube.com/watch?v=1", vec![7]),
            // Keyword + allowlist
            ("https://example.org/games/poker-night", vec![6, 7]),
            // Allowed URL in allowlist (matches docs.rs/tokio, no blocklist rules match)
            ("https://docs.rs/tokio/latest", vec![]),
        ];

        for (url, expected_ids) in cases {
            let ids: Vec<u128> = snap.blocking_block_ids_for_url(url).into_iter().map(|id| id.as_u128()).collect();
            assert_eq!(ids, expected_ids, "for url {url}");

            let block_ids_from_refs: Vec<u128> =
                snap.blocking_blocks_for_url(url).into_iter().map(|b| b.id.as_u128()).collect();
            assert_eq!(block_ids_from_refs, expected_ids, "refs for url {url}");
        }
    }

    #[test]
    fn snapshot_has_active_web_blocks() {
        let at = date(2026, 12, 14).at(12, 0, 0, 0);

        let empty = PolicySnapshot::default();
        assert!(!empty.has_active_web_blocks());

        let mut app_only = block(1, &[], "");
        app_only.settings.app_rules = vec!["/usr/bin/steam".parse().unwrap()];
        let mut disabled_web = block(2, &["reddit.com"], "");
        disabled_web.settings.enabled = false;
        let out_of_schedule_web = block(3, &["news.com"], "sat-sun 09:00-17:00");

        let app_snap = PolicySnapshot::from_blocks(&[app_only.clone(), disabled_web, out_of_schedule_web], at);
        assert!(!app_snap.has_active_web_blocks());

        let web_rule_snap = PolicySnapshot::from_blocks(&[app_only.clone(), block(4, &["youtube.com/shorts"], "")], at);
        assert!(web_rule_snap.has_active_web_blocks());

        let mut empty_allowlist = block(5, &[], "");
        empty_allowlist.settings.mode = Mode::Allowlist;
        let allowlist_snap = PolicySnapshot::from_blocks(&[app_only, empty_allowlist], at);
        assert!(allowlist_snap.has_active_web_blocks());
    }

    #[test]
    fn policy_and_snapshot_app_identity_helpers() {
        let at = date(2026, 12, 14).at(12, 0, 0, 0);
        let digest = "ab".repeat(32);

        let mut b3 = block(3, &[], "");
        b3.settings.app_rules = vec![
            format!("sha256:{digest}").parse().unwrap(),
            "desktop:org.mozilla.firefox".parse().unwrap(),
            "desktop:steam".parse().unwrap(),
        ];

        let mut b1 = block(1, &[], "");
        b1.settings.app_rules =
            vec!["flatpak:com.valvesoftware.Steam".parse().unwrap(), "desktop:steam.desktop".parse().unwrap()];

        let mut disabled = block(2, &[], "");
        disabled.settings.enabled = false;
        disabled.settings.app_rules =
            vec![format!("sha256:{}", "cd".repeat(32)).parse().unwrap(), "desktop:disabled.desktop".parse().unwrap()];

        let mut out_of_sched = block(4, &[], "sat-sun 09:00-17:00");
        out_of_sched.settings.app_rules = vec!["desktop:weekend.desktop".parse().unwrap()];

        let web_only = block(5, &["reddit.com"], "");
        let blocks = vec![b3.clone(), web_only.clone(), disabled.clone(), out_of_sched.clone(), b1.clone()];

        let policy = evaluate(&blocks, at);
        let snap = PolicySnapshot::from_blocks(&blocks, at);

        // Empty / web-only checks
        let web_snap = PolicySnapshot::from_blocks(std::slice::from_ref(&web_only), at);
        let web_policy = evaluate(std::slice::from_ref(&web_only), at);
        assert!(!web_snap.has_active_app_blocks());
        assert!(!web_policy.has_active_app_blocks());
        assert!(!web_snap.has_sha256_app_rules());
        assert!(!web_policy.has_sha256_app_rules());
        assert_eq!(web_snap.active_desktop_app_ids(), Vec::<String>::new());
        assert_eq!(web_policy.active_desktop_app_ids(), Vec::<String>::new());

        // Active app + sha256 + desktop IDs
        assert!(policy.has_active_app_blocks());
        assert!(snap.has_active_app_blocks());
        assert!(policy.has_sha256_app_rules());
        assert!(snap.has_sha256_app_rules());

        let expected_desktop_ids = vec!["org.mozilla.firefox.desktop".to_owned(), "steam.desktop".to_owned()];
        assert_eq!(policy.active_desktop_app_ids(), expected_desktop_ids);
        assert_eq!(snap.active_desktop_app_ids(), expected_desktop_ids);

        // Disabled sha256 does not trigger has_sha256_app_rules
        let disabled_snap = PolicySnapshot::from_blocks(&[disabled, out_of_sched], at);
        assert!(!disabled_snap.has_active_app_blocks());
        assert!(!disabled_snap.has_sha256_app_rules());
        assert_eq!(disabled_snap.active_desktop_app_ids(), Vec::<String>::new());

        // Identity matching across both blocks
        let id = AppIdentity {
            sha256: Some(&digest),
            flatpak_id: Some("com.valvesoftware.Steam"),
            desktop_id: Some("steam.desktop"),
            ..Default::default()
        };
        assert!(policy.is_app_identity_blocked(&id));
        assert!(snap.is_app_identity_blocked(&id));

        let snap_ids: Vec<u128> = snap.blocking_block_ids_for_app(&id).into_iter().map(|i| i.as_u128()).collect();
        assert_eq!(snap_ids, [1, 3]);
        let snap_refs: Vec<u128> = snap.blocking_blocks_for_app(&id).into_iter().map(|b| b.id.as_u128()).collect();
        assert_eq!(snap_refs, [1, 3]);

        // EffectivePolicy preserves input order ([b3, b1])
        let policy_ids: Vec<u128> = policy.blocking_block_ids_for_app(&id).into_iter().map(|i| i.as_u128()).collect();
        assert_eq!(policy_ids, [3, 1]);
        let policy_refs: Vec<u128> = policy.blocking_blocks_for_app(&id).into_iter().map(|b| b.id.as_u128()).collect();
        assert_eq!(policy_refs, [3, 1]);

        let unblocked = AppIdentity { comm: "bash", ..Default::default() };
        assert!(!policy.is_app_identity_blocked(&unblocked));
        assert!(!snap.is_app_identity_blocked(&unblocked));
        assert_eq!(snap.blocking_block_ids_for_app(&unblocked), [] as [BlockId; 0]);
    }
}
