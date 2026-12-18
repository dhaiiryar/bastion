//! macOS website, browser, application, session, tamper, clock, and window enforcement.

pub mod app_blocker;
pub mod browser_policy;
pub mod browser_process;
pub mod clock_guard;
pub mod pf;
pub mod session_locker;
pub mod tamper;
pub mod window_tracker;

pub use app_blocker::{
    MacosAppBlocker, MacosProcess, MacosProcessRunner, SystemMacosProcessRunner, extract_app_bundle_name,
    is_essential_macos_binary, parse_ps_output,
};
pub use bastion_platform_common::{
    BEGIN_MARKER, DEFAULT_BLOCKED_TTL_SECS, DEFAULT_DNS_PORT, DEFAULT_HOSTS_PATH, DOH_IPV4, DOH_IPV6, DnsConfig,
    DnsForwarder, END_MARKER, HostsWebBlocker, Sha256Cache, discover_upstreams, parse_resolv_conf, render_hosts,
};
pub use browser_policy::{
    DEFAULT_CHROMIUM_EXTENSION_ID, DEFAULT_FIREFOX_EXTENSION_ID, DEFAULT_NMH_BINARY_PATH, DEFAULT_NMH_HOST_NAME,
    MacosBrowserPolicyConfig, MacosBrowserPolicyEnforcer, xml_escape,
};
pub use browser_process::{
    MacosBrowserController, classify_macos_browser, detect_parent_browser, detect_parent_browser_with,
    parse_ps_ppid_comm,
};
pub use clock_guard::{JumpCallback, MacosClockGuard, detect_clock_jump};
pub use pf::{
    ANCHOR_NAME, DEFAULT_BYPASS_USER, DnsPfWebBlocker, PfFirewall, PfRunner, SystemPfRunner, discover_macos_upstreams,
    macos_dns_config, parse_scutil_dns, render_pf_rules, render_pf_teardown,
};
pub use session_locker::{
    MacosGuiSession, MacosSessionLocker, MacosSessionRunner, SystemMacosSessionRunner, parse_gui_sessions_ps,
    parse_ioreg_screen_locked,
};
pub use tamper::{
    MacosFlagsRunner, MacosTamperGuard, SystemMacosFlagsRunner, TamperCallback, clear_immutable_best_effort,
};
pub use window_tracker::{MacosWindowRunner, MacosWindowTracker, SystemMacosWindowRunner, parse_frontmost_window};

/// Creates a [`HostsWebBlocker`] for `path` that clears macOS `schg` immutable flags before writes.
pub fn macos_hosts_blocker(path: impl Into<std::path::PathBuf>) -> HostsWebBlocker {
    HostsWebBlocker::new(path).with_pre_write(|p| {
        tamper::clear_immutable_best_effort(p);
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use bastion_core::{Block, BlockSettings, Mode, PolicySnapshot};
    use bastion_platform::WebBlocker;
    use jiff::civil::date;
    use tempfile::TempDir;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn macos_hosts_blocker_applies_and_shuts_down_cleanly() {
        let dir = TempDir::new().expect("tempdir");
        let hosts_path = dir.path().join("hosts");
        fs::write(&hosts_path, "127.0.0.1 localhost\n").expect("seed hosts");

        let mut settings = BlockSettings::new("test");
        settings.mode = Mode::Blocklist;
        settings.web_rules = vec!["example.com".parse().expect("rule")];
        let block = Block::new(Uuid::from_u128(1), settings);
        let policy = PolicySnapshot::from_blocks(&[block], date(2026, 12, 18).at(12, 0, 0, 0));

        let blocker = macos_hosts_blocker(&hosts_path);
        blocker.apply(&policy).expect("apply hosts policy");
        let updated = fs::read_to_string(&hosts_path).expect("read updated hosts");
        assert!(updated.contains("example.com"));
        assert_eq!(blocker.managed_paths(), vec![hosts_path.clone()]);

        blocker.shutdown().expect("shutdown hosts blocker");
        let cleaned = fs::read_to_string(&hosts_path).expect("read cleaned hosts");
        assert!(!cleaned.contains("example.com"));
        assert!(cleaned.contains("127.0.0.1 localhost"));
        assert_eq!(blocker.managed_paths(), Vec::<std::path::PathBuf>::new());
    }
}
