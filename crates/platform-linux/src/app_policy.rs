//! Compiled application blocking policy combining snapshot rules with resolved `.desktop` entries.

use bastion_core::{AppIdentity, AppRule, PolicySnapshot};

use crate::desktop::DesktopResolver;

/// Compiled application policy ready for fast per-exec and process-sweep evaluation.
#[derive(Debug, Clone, Default)]
pub struct CompiledAppPolicy {
    snapshot: PolicySnapshot,
    resolved_desktop_rules: Vec<AppRule>,
    active: bool,
    needs_sha256: bool,
}

impl CompiledAppPolicy {
    /// Compiles a [`PolicySnapshot`] by resolving any active `desktop:` rules via `resolver`.
    pub fn compile(snapshot: PolicySnapshot, resolver: &DesktopResolver) -> Self {
        let active = snapshot.has_active_app_blocks();
        let needs_sha256 = snapshot.has_sha256_app_rules();
        let resolved_desktop_rules =
            if active { resolver.resolve_many(&snapshot.active_desktop_app_ids()) } else { Vec::new() };

        Self { snapshot, resolved_desktop_rules, active, needs_sha256 }
    }

    /// Returns `true` when at least one active block enforces application rules.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Returns `true` when at least one active block uses a `sha256:` rule.
    pub fn needs_sha256(&self) -> bool {
        self.needs_sha256
    }

    /// Returns the underlying [`PolicySnapshot`].
    pub fn snapshot(&self) -> &PolicySnapshot {
        &self.snapshot
    }

    /// Returns the [`AppRule`]s resolved from active `desktop:` entries.
    pub fn resolved_desktop_rules(&self) -> &[AppRule] {
        &self.resolved_desktop_rules
    }

    /// Returns `true` if `identity` is blocked by either direct rules or resolved `.desktop` rules.
    pub fn is_blocked(&self, identity: &AppIdentity<'_>) -> bool {
        if !self.active {
            return false;
        }
        self.snapshot.is_app_identity_blocked(identity)
            || self.resolved_desktop_rules.iter().any(|rule| rule.matches_identity(identity))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use bastion_core::{Block, BlockSettings, Mode};
    use jiff::civil::date;
    use tempfile::TempDir;
    use uuid::Uuid;

    use super::*;

    fn snapshot_with_rules(rules: &[&str], enabled: bool) -> PolicySnapshot {
        let mut settings = BlockSettings::new("apps");
        settings.mode = Mode::Blocklist;
        settings.enabled = enabled;
        settings.app_rules = rules.iter().map(|r| r.parse().expect("valid app rule")).collect();
        let block = Block::new(Uuid::from_u128(1), settings);
        let at = date(2026, 12, 18).at(12, 0, 0, 0);
        PolicySnapshot::from_blocks(&[block], at)
    }

    #[test]
    fn compile_tracks_activity_sha256_and_desktop_resolution() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(dir.path().join("org.gnome.Calculator.desktop"), "[Desktop Entry]\nExec=/usr/bin/gnome-calculator\n")
            .expect("write desktop");
        let resolver = DesktopResolver::with_dirs(vec![dir.path().to_path_buf()]);

        let empty = CompiledAppPolicy::compile(PolicySnapshot::default(), &resolver);
        assert!(!empty.is_active());
        assert!(!empty.needs_sha256());
        assert_eq!(empty.resolved_desktop_rules(), []);

        let disabled = CompiledAppPolicy::compile(
            snapshot_with_rules(&["desktop:org.gnome.Calculator", &format!("sha256:{}", "aa".repeat(32))], false),
            &resolver,
        );
        assert!(!disabled.is_active());
        assert!(!disabled.needs_sha256());
        assert_eq!(disabled.resolved_desktop_rules(), []);

        let digest = "ab".repeat(32);
        let active = CompiledAppPolicy::compile(
            snapshot_with_rules(&["desktop:org.gnome.Calculator", &format!("sha256:{digest}"), "steam"], true),
            &resolver,
        );
        assert!(active.is_active());
        assert!(active.needs_sha256());
        assert_eq!(active.resolved_desktop_rules(), &[AppRule::ExePath("/usr/bin/gnome-calculator".to_owned())]);

        // Matches directly via ProcessName.
        assert!(active.is_blocked(&AppIdentity { comm: "steam", ..Default::default() }));
        // Matches via resolved .desktop ExePath even without desktop_id on identity.
        assert!(active.is_blocked(&AppIdentity {
            exe: Some(Path::new("/usr/bin/gnome-calculator")),
            comm: "gnome-calculato",
            ..Default::default()
        }));
        // Matches directly via Desktop ID even if launched from another path.
        assert!(active.is_blocked(&AppIdentity {
            desktop_id: Some("org.gnome.Calculator.desktop"),
            comm: "python3",
            ..Default::default()
        }));
        // Matches via SHA-256.
        assert!(active.is_blocked(&AppIdentity { sha256: Some(&digest), comm: "renamed", ..Default::default() }));
        // Unrelated binary is not blocked.
        assert!(!active.is_blocked(&AppIdentity { comm: "bash", ..Default::default() }));
    }
}
