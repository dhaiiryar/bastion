//! Compiled application blocking policy combining snapshot rules with resolved `.desktop` entries.

use bastion_core::{AppIdentity, AppRule, PolicySnapshot};

use crate::desktop::DesktopResolver;

const ESSENTIAL_PATH_PREFIXES: &[&str] =
    &["/usr/lib/systemd/", "/lib/systemd/", "/usr/libexec/", "/sbin/", "/usr/sbin/", "/lib/", "/lib64/", "/usr/lib64/"];

const ESSENTIAL_BINARY_NAMES: &[&str] = &[
    "bastiond",
    "bastionctl",
    "bastion-gui",
    "bastion-nmh",
    "loginctl",
    "systemctl",
    "dbus-daemon",
    "dbus-broker",
    "busctl",
    "dbus-monitor",
    "nft",
    "chattr",
    "lsattr",
    "systemd",
    "systemd-logind",
    "polkitd",
    "unix_chkpwd",
    "login",
    "gdm",
    "sddm",
    "lightdm",
    "gnome-shell",
    "kwin_wayland",
    "kwin_x11",
    "plasmashell",
    "sway",
    "Hyprland",
    "Xorg",
    "Xwayland",
    "pipewire",
    "wireplumber",
    "xdg-desktop-portal",
    "swaylock",
    "hyprlock",
    "kscreenlocker_greet",
];

/// Linux truncates `/proc/<pid>/comm` to `TASK_COMM_LEN - 1` (15 bytes).
const TASK_COMM_LEN: usize = 15;

/// Returns `true` when `identity` matches an essential system binary, daemon, display manager,
/// compositor, screen locker, or Bastion executable that must remain exempt in allowlist mode.
pub fn is_essential_system_binary(identity: &AppIdentity<'_>) -> bool {
    if let Some(exe) = identity.exe {
        if ESSENTIAL_PATH_PREFIXES.iter().any(|prefix| exe.starts_with(prefix)) {
            return true;
        }
        if let Some(file_name) = exe.file_name().and_then(|s| s.to_str())
            && ESSENTIAL_BINARY_NAMES.contains(&file_name)
        {
            return true;
        }
    }

    if !identity.comm.is_empty() {
        if ESSENTIAL_BINARY_NAMES.contains(&identity.comm) {
            return true;
        }
        if identity.comm.len() == TASK_COMM_LEN
            && ESSENTIAL_BINARY_NAMES.iter().any(|name| name.starts_with(identity.comm))
        {
            return true;
        }
    }

    false
}

/// Compiled application policy ready for fast per-exec and process-sweep evaluation.
#[derive(Debug, Clone, Default)]
pub struct CompiledAppPolicy {
    snapshot: PolicySnapshot,
    resolved_desktop_rules: Vec<AppRule>,
    resolved_allowlist_desktop_rules: Vec<AppRule>,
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
        let resolved_allowlist_desktop_rules = if snapshot.has_frozen_allowlist() {
            resolver.resolve_many(&snapshot.frozen_allowlist_desktop_app_ids())
        } else {
            Vec::new()
        };

        Self { snapshot, resolved_desktop_rules, resolved_allowlist_desktop_rules, active, needs_sha256 }
    }

    /// Returns `true` when at least one active block or frozen allowlist enforces application rules.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Returns `true` when at least one active block or frozen allowlist uses a `sha256:` rule.
    pub fn needs_sha256(&self) -> bool {
        self.needs_sha256
    }

    /// Returns the underlying [`PolicySnapshot`].
    pub fn snapshot(&self) -> &PolicySnapshot {
        &self.snapshot
    }

    /// Returns the [`AppRule`]s resolved from active blocklist `desktop:` entries.
    pub fn resolved_desktop_rules(&self) -> &[AppRule] {
        &self.resolved_desktop_rules
    }

    /// Returns the [`AppRule`]s resolved from active frozen allowlist `desktop:` entries.
    pub fn resolved_allowlist_desktop_rules(&self) -> &[AppRule] {
        &self.resolved_allowlist_desktop_rules
    }

    /// Returns `true` if `identity` is blocked by explicit blocklist rules or excluded from an active frozen allowlist.
    pub fn is_blocked(&self, identity: &AppIdentity<'_>) -> bool {
        if !self.active {
            return false;
        }

        if self.snapshot.active_blocks().iter().any(|b| b.settings.blocks_app_identity(identity))
            || self.resolved_desktop_rules.iter().any(|rule| rule.matches_identity(identity))
        {
            return true;
        }

        if let Some(allowed) = self.snapshot.frozen_allowlist() {
            if is_essential_system_binary(identity)
                || allowed.iter().any(|rule| rule.matches_identity(identity))
                || self.resolved_allowlist_desktop_rules.iter().any(|rule| rule.matches_identity(identity))
            {
                return false;
            }
            return true;
        }

        false
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use bastion_core::{Block, BlockSettings, FrozenMode, FrozenSession, Mode};
    use jiff::Timestamp;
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

    fn frozen_allowlist_session(rules: &[&str]) -> FrozenSession {
        FrozenSession {
            mode: FrozenMode::Allowlist,
            started_at: Timestamp::from_second(100).expect("ts"),
            end: Timestamp::from_second(1000).expect("ts"),
            allowed_apps: rules.iter().map(|r| r.parse().expect("valid app rule")).collect(),
        }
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

    #[test]
    fn essential_system_binaries_cover_paths_names_and_truncated_comm() {
        assert!(is_essential_system_binary(&AppIdentity {
            exe: Some(Path::new("/usr/lib/systemd/systemd-journald")),
            comm: "systemd-journal",
            ..Default::default()
        }));
        assert!(is_essential_system_binary(&AppIdentity {
            exe: Some(Path::new("/usr/libexec/polkit-agent-helper-1")),
            comm: "polkit-agent-he",
            ..Default::default()
        }));
        assert!(is_essential_system_binary(&AppIdentity {
            exe: Some(Path::new("/sbin/init")),
            comm: "init",
            ..Default::default()
        }));
        assert!(is_essential_system_binary(&AppIdentity {
            exe: Some(Path::new("/usr/bin/gnome-shell")),
            comm: "gnome-shell",
            ..Default::default()
        }));
        assert!(is_essential_system_binary(&AppIdentity {
            exe: Some(Path::new("/usr/bin/bastiond")),
            comm: "bastiond",
            ..Default::default()
        }));
        // Truncated 15-byte comms for longer essential binaries must match even without exe.
        assert!(is_essential_system_binary(&AppIdentity { comm: "xdg-desktop-por", ..Default::default() }));
        assert!(is_essential_system_binary(&AppIdentity { comm: "kscreenlocker_g", ..Default::default() }));

        // Regular user binaries in /usr/bin/ must NOT be exempted.
        assert!(!is_essential_system_binary(&AppIdentity {
            exe: Some(Path::new("/usr/bin/firefox")),
            comm: "firefox",
            ..Default::default()
        }));
        assert!(!is_essential_system_binary(&AppIdentity {
            exe: Some(Path::new("/usr/bin/steam")),
            comm: "steam",
            ..Default::default()
        }));
        assert!(!is_essential_system_binary(&AppIdentity { comm: "", ..Default::default() }));
    }

    #[test]
    fn frozen_allowlist_resolves_desktop_exempts_essentials_and_blocks_others() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(dir.path().join("org.mozilla.firefox.desktop"), "[Desktop Entry]\nExec=/usr/bin/firefox %u\n")
            .expect("write desktop");
        let resolver = DesktopResolver::with_dirs(vec![dir.path().to_path_buf()]);

        let digest = "cd".repeat(32);
        let frozen =
            frozen_allowlist_session(&["desktop:org.mozilla.firefox", "alacritty", &format!("sha256:{digest}")]);
        let snap = PolicySnapshot::from_blocks_and_frozen(
            &[],
            date(2026, 12, 18).at(12, 0, 0, 0),
            Some(&frozen),
            Timestamp::from_second(500).expect("now"),
        );

        let policy = CompiledAppPolicy::compile(snap, &resolver);
        assert!(policy.is_active());
        assert!(policy.needs_sha256());
        assert_eq!(policy.resolved_desktop_rules(), &[]);
        assert_eq!(policy.resolved_allowlist_desktop_rules(), &[AppRule::ExePath("/usr/bin/firefox".to_owned())]);

        // Allowed directly by name or resolved desktop exe or sha256.
        assert!(!policy.is_blocked(&AppIdentity {
            exe: Some(Path::new("/usr/bin/alacritty")),
            comm: "alacritty",
            ..Default::default()
        }));
        assert!(!policy.is_blocked(&AppIdentity {
            exe: Some(Path::new("/usr/bin/firefox")),
            comm: "firefox",
            ..Default::default()
        }));
        assert!(!policy.is_blocked(&AppIdentity { sha256: Some(&digest), comm: "custom", ..Default::default() }));

        // Essential system binary allowed even though not in allowlist.
        assert!(!policy.is_blocked(&AppIdentity {
            exe: Some(Path::new("/usr/bin/dbus-daemon")),
            comm: "dbus-daemon",
            ..Default::default()
        }));

        // Unlisted user application is blocked.
        assert!(policy.is_blocked(&AppIdentity {
            exe: Some(Path::new("/usr/bin/steam")),
            comm: "steam",
            ..Default::default()
        }));
    }

    #[test]
    fn explicit_blocklist_overrides_frozen_allowlist() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(dir.path().join("org.mozilla.firefox.desktop"), "[Desktop Entry]\nExec=/usr/bin/firefox %u\n")
            .expect("write desktop");
        let resolver = DesktopResolver::with_dirs(vec![dir.path().to_path_buf()]);

        let mut settings = BlockSettings::new("blocked-apps");
        settings.mode = Mode::Blocklist;
        settings.enabled = true;
        settings.app_rules = vec!["steam".parse().expect("rule"), "desktop:org.mozilla.firefox".parse().expect("rule")];
        let block = Block::new(Uuid::from_u128(1), settings);

        // Frozen allowlist tries to allow both steam and firefox, plus alacritty.
        let frozen = frozen_allowlist_session(&["steam", "desktop:org.mozilla.firefox", "alacritty"]);
        let snap = PolicySnapshot::from_blocks_and_frozen(
            &[block],
            date(2026, 12, 18).at(12, 0, 0, 0),
            Some(&frozen),
            Timestamp::from_second(500).expect("now"),
        );

        let policy = CompiledAppPolicy::compile(snap, &resolver);
        assert!(policy.is_active());

        // Blocklist overrides allowlist for both direct rule and resolved desktop rule.
        assert!(policy.is_blocked(&AppIdentity {
            exe: Some(Path::new("/usr/bin/steam")),
            comm: "steam",
            ..Default::default()
        }));
        assert!(policy.is_blocked(&AppIdentity {
            exe: Some(Path::new("/usr/bin/firefox")),
            comm: "firefox",
            ..Default::default()
        }));

        // Non-blocklisted allowlist app remains allowed.
        assert!(!policy.is_blocked(&AppIdentity {
            exe: Some(Path::new("/usr/bin/alacritty")),
            comm: "alacritty",
            ..Default::default()
        }));
    }
}
