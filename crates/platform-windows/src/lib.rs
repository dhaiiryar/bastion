//! Windows website and application blocking enforcers (DNS + WFP, Win32 process monitor,
//! Registry browser policies, clock guard, file tamper guard, session locker, and window tracker).

pub mod app_blocker;
pub mod browser_policy;
pub mod browser_process;
pub mod clock_guard;
mod cmd_util;
pub mod session_locker;
pub mod tamper;
pub mod wfp;
pub mod window_tracker;

pub use app_blocker::{
    SystemWindowsProcessRunner, WindowsAppBlocker, WindowsProcess, WindowsProcessRunner, is_essential_windows_binary,
    parse_process_csv,
};
pub use bastion_platform_common::{
    BEGIN_MARKER, DEFAULT_BLOCKED_TTL_SECS, DEFAULT_DNS_PORT, DEFAULT_HOSTS_PATH, DOH_IPV4, DOH_IPV6, DnsConfig,
    DnsForwarder, END_MARKER, HostsWebBlocker, Sha256Cache, discover_upstreams, parse_resolv_conf, render_hosts,
};
pub use browser_policy::{
    DEFAULT_CHROMIUM_EXTENSION_ID, DEFAULT_FIREFOX_EXTENSION_ID, DEFAULT_NMH_BINARY_PATH, DEFAULT_NMH_HOST_NAME,
    RegistryRunner, RegistryValue, SystemRegistryRunner, WindowsBrowserPolicyConfig, WindowsBrowserPolicyEnforcer,
    parse_reg_query_value,
};
pub use browser_process::{
    ParentProcessEntry, WindowsBrowserController, classify_windows_browser, detect_parent_browser,
    detect_parent_browser_in,
};
pub use clock_guard::{ClockSource, JumpCallback, SystemClockSource, WindowsClockGuard};
pub use session_locker::{
    SystemWindowsSessionRunner, WindowsSession, WindowsSessionLocker, WindowsSessionRunner, parse_query_session_output,
};
pub use tamper::{
    SystemWindowsAclRunner, TamperCallback, WindowsAclRunner, WindowsTamperGuard, clear_readonly_best_effort,
};
pub use wfp::{
    DnsWfpWebBlocker, RULE_PREFIX, SystemWfpRunner, WfpFirewall, WfpRuleSpec, WfpRunner, build_wfp_rules,
    discover_windows_upstreams, parse_ipconfig_dns, render_wfp_commands, render_wfp_teardown_commands,
    windows_dns_config,
};
pub use window_tracker::{
    SystemWindowsWindowRunner, WindowsWindowRunner, WindowsWindowTracker, parse_foreground_window,
};

/// Creates a [`HostsWebBlocker`] for `path` that clears Windows read-only attributes before writes.
pub fn windows_hosts_blocker(path: impl Into<std::path::PathBuf>) -> HostsWebBlocker {
    HostsWebBlocker::new(path).with_pre_write(|p| {
        tamper::clear_readonly_best_effort(p);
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
    fn windows_hosts_blocker_applies_and_shuts_down_over_readonly_file() {
        let dir = TempDir::new().expect("tempdir");
        let hosts_path = dir.path().join("hosts");
        fs::write(&hosts_path, "127.0.0.1 localhost\n").expect("seed hosts");

        let mut perms = fs::metadata(&hosts_path).expect("metadata").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&hosts_path, perms).expect("set readonly");

        let mut settings = BlockSettings::new("test");
        settings.mode = Mode::Blocklist;
        settings.web_rules = vec!["example.com".parse().expect("rule")];
        let block = Block::new(Uuid::from_u128(1), settings);
        let policy = PolicySnapshot::from_blocks(&[block], date(2026, 12, 18).at(12, 0, 0, 0));

        let blocker = windows_hosts_blocker(&hosts_path);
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
