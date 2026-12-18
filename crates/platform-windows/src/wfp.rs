//! Windows Filtering Platform (`netsh advfirewall` / PowerShell) DNS interception and anti-bypass firewall.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use bastion_core::PolicySnapshot;
use bastion_platform::{PlatformError, WebBlocker, WebEnforcerKind, WebEnforcerStatus};
use bastion_platform_common::{DOH_IPV4, DOH_IPV6, DnsConfig, DnsForwarder, HostsWebBlocker};
use tokio::runtime::{Handle, RuntimeFlavor};

use crate::cmd_util::{run_command_output, run_command_stdout};

/// Prefix applied to all Windows Firewall / WFP rule names managed by Bastion.
pub const RULE_PREFIX: &str = "Bastion_";

const DEFAULT_UPSTREAM_V4_PRIMARY: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const DEFAULT_UPSTREAM_V4_SECONDARY: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

const MANAGED_RULE_SUFFIXES: [&str; 6] = [
    "Block_DoT_UDP",
    "Block_DoT_TCP",
    "Block_DoH_IPv4_TCP",
    "Block_DoH_IPv4_UDP",
    "Block_DoH_IPv6_TCP",
    "Block_DoH_IPv6_UDP",
];

/// Declarative specification of a Windows Firewall / WFP rule managed by Bastion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpRuleSpec {
    pub name: String,
    pub direction: &'static str,
    pub action: &'static str,
    pub protocol: &'static str,
    pub remote_port: u16,
    pub remote_ips: Vec<String>,
    pub program: Option<String>,
}

impl WfpRuleSpec {
    /// Renders this rule as a `netsh advfirewall firewall add rule` command string.
    pub fn to_netsh_add_command(&self) -> String {
        let mut cmd = format!(
            "netsh advfirewall firewall add rule name=\"{}\" dir={} action={} protocol={} remoteport={}",
            self.name, self.direction, self.action, self.protocol, self.remote_port
        );
        if !self.remote_ips.is_empty() {
            cmd.push_str(" remoteip=");
            cmd.push_str(&self.remote_ips.join(","));
        }
        if let Some(ref program) = self.program {
            cmd.push_str(" program=\"");
            cmd.push_str(program);
            cmd.push('"');
        }
        cmd.push_str(" enable=yes");
        cmd
    }

    fn to_netsh_args(&self) -> Vec<String> {
        let mut args = vec![
            "advfirewall".to_owned(),
            "firewall".to_owned(),
            "add".to_owned(),
            "rule".to_owned(),
            format!("name={}", self.name),
            format!("dir={}", self.direction),
            format!("action={}", self.action),
            format!("protocol={}", self.protocol),
            format!("remoteport={}", self.remote_port),
        ];
        if !self.remote_ips.is_empty() {
            args.push(format!("remoteip={}", self.remote_ips.join(",")));
        }
        if let Some(ref program) = self.program {
            args.push(format!("program={program}"));
        }
        args.push("enable=yes".to_owned());
        args
    }
}

/// Builds the set of [`WfpRuleSpec`] entries enforcing `DoT` and `DoH` anti-bypass rules.
///
/// Blocks outbound `DoT` (port 853) and well-known public `DoH` resolvers (`DOH_IPV4` and `DOH_IPV6`)
/// on port 443 (TCP and UDP/QUIC). Explicit port-53 block rules are intentionally omitted because
/// Windows Defender Firewall evaluates `block` rules with higher precedence than `allow` rules,
/// which would block `bastiond.exe` itself from querying upstream DNS.
pub fn build_wfp_rules() -> Vec<WfpRuleSpec> {
    let doh_v4: Vec<String> = DOH_IPV4.iter().map(|ip| (*ip).to_owned()).collect();
    let doh_v6: Vec<String> = DOH_IPV6.iter().map(|ip| (*ip).to_owned()).collect();

    vec![
        WfpRuleSpec {
            name: format!("{RULE_PREFIX}Block_DoT_UDP"),
            direction: "out",
            action: "block",
            protocol: "UDP",
            remote_port: 853,
            remote_ips: Vec::new(),
            program: None,
        },
        WfpRuleSpec {
            name: format!("{RULE_PREFIX}Block_DoT_TCP"),
            direction: "out",
            action: "block",
            protocol: "TCP",
            remote_port: 853,
            remote_ips: Vec::new(),
            program: None,
        },
        WfpRuleSpec {
            name: format!("{RULE_PREFIX}Block_DoH_IPv4_TCP"),
            direction: "out",
            action: "block",
            protocol: "TCP",
            remote_port: 443,
            remote_ips: doh_v4.clone(),
            program: None,
        },
        WfpRuleSpec {
            name: format!("{RULE_PREFIX}Block_DoH_IPv4_UDP"),
            direction: "out",
            action: "block",
            protocol: "UDP",
            remote_port: 443,
            remote_ips: doh_v4,
            program: None,
        },
        WfpRuleSpec {
            name: format!("{RULE_PREFIX}Block_DoH_IPv6_TCP"),
            direction: "out",
            action: "block",
            protocol: "TCP",
            remote_port: 443,
            remote_ips: doh_v6.clone(),
            program: None,
        },
        WfpRuleSpec {
            name: format!("{RULE_PREFIX}Block_DoH_IPv6_UDP"),
            direction: "out",
            action: "block",
            protocol: "UDP",
            remote_port: 443,
            remote_ips: doh_v6,
            program: None,
        },
    ]
}

/// Renders `netsh advfirewall firewall` commands to install all Bastion WFP anti-bypass rules.
pub fn render_wfp_commands() -> Vec<String> {
    build_wfp_rules().into_iter().map(|spec| spec.to_netsh_add_command()).collect()
}

/// Renders `netsh advfirewall firewall` commands to remove all Bastion WFP anti-bypass rules.
pub fn render_wfp_teardown_commands() -> Vec<String> {
    MANAGED_RULE_SUFFIXES
        .iter()
        .map(|suffix| format!("netsh advfirewall firewall delete rule name=\"{RULE_PREFIX}{suffix}\""))
        .collect()
}

/// Abstraction over Windows Firewall / WFP command execution for cross-platform unit testing.
pub trait WfpRunner: Send + Sync + std::fmt::Debug {
    /// Verifies that the Windows firewall tooling (`netsh` / PowerShell) is available.
    fn check_available(&self) -> Result<(), PlatformError>;

    /// Applies the given [`WfpRuleSpec`] rules idempotently.
    fn apply_rules(&self, rules: &[WfpRuleSpec]) -> Result<(), PlatformError>;

    /// Removes all firewall rules whose name begins with `prefix`.
    fn remove_rules(&self, prefix: &str) -> Result<(), PlatformError>;

    /// Returns whether managed firewall rules matching `prefix` are currently installed.
    fn rules_present(&self, prefix: &str) -> Result<bool, PlatformError>;
}

/// Default [`WfpRunner`] executing `netsh advfirewall firewall` commands on Windows.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemWfpRunner;

impl WfpRunner for SystemWfpRunner {
    fn check_available(&self) -> Result<(), PlatformError> {
        run_command_stdout("netsh", &["advfirewall", "show", "allprofiles"]).map(|_| ())
    }

    fn apply_rules(&self, rules: &[WfpRuleSpec]) -> Result<(), PlatformError> {
        self.remove_rules(RULE_PREFIX)?;
        for rule in rules {
            let owned_args = rule.to_netsh_args();
            let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
            run_command_stdout("netsh", &arg_refs)?;
        }
        Ok(())
    }

    fn remove_rules(&self, prefix: &str) -> Result<(), PlatformError> {
        // Attempt PowerShell wildcard removal first; fall back to per-rule `netsh delete`.
        let ps_cmd = format!(
            "Get-NetFirewallRule -DisplayName '{prefix}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"
        );
        if run_command_stdout("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", &ps_cmd]).is_ok() {
            return Ok(());
        }

        for suffix in MANAGED_RULE_SUFFIXES {
            let rule_arg = format!("name={prefix}{suffix}");
            let output = run_command_output("netsh", &["advfirewall", "firewall", "delete", "rule", &rule_arg])?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let stdout = String::from_utf8_lossy(&output.stdout);
                let combined = format!("{stdout} {stderr}").to_ascii_lowercase();
                if !combined.contains("no rules match") {
                    return Err(PlatformError::CommandFailed {
                        command: format!("netsh advfirewall firewall delete rule {rule_arg}"),
                        stderr: stderr.trim().to_owned(),
                    });
                }
            }
        }
        Ok(())
    }

    fn rules_present(&self, prefix: &str) -> Result<bool, PlatformError> {
        all_managed_rules_present(prefix, |rule_name| {
            let probe_name = format!("name={rule_name}");
            let output = run_command_output("netsh", &["advfirewall", "firewall", "show", "rule", &probe_name])?;
            Ok(output.status.success())
        })
    }
}

fn all_managed_rules_present<F>(prefix: &str, mut exists: F) -> Result<bool, PlatformError>
where
    F: FnMut(&str) -> Result<bool, PlatformError>,
{
    for suffix in MANAGED_RULE_SUFFIXES {
        let rule_name = format!("{prefix}{suffix}");
        if !exists(&rule_name)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Manages the lifecycle of Bastion's Windows Filtering Platform / Defender Firewall rules.
#[derive(Debug)]
pub struct WfpFirewall<R: WfpRunner = SystemWfpRunner> {
    runner: R,
    active: AtomicBool,
}

impl WfpFirewall<SystemWfpRunner> {
    /// Creates a [`WfpFirewall`] backed by [`SystemWfpRunner`].
    pub fn new() -> Self {
        Self::with_runner(SystemWfpRunner)
    }
}

impl Default for WfpFirewall<SystemWfpRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: WfpRunner> WfpFirewall<R> {
    /// Creates a [`WfpFirewall`] backed by a custom [`WfpRunner`].
    pub fn with_runner(runner: R) -> Self {
        Self { runner, active: AtomicBool::new(false) }
    }

    /// Verifies that the underlying firewall tooling is available on the host.
    pub fn check_available(&self) -> Result<(), PlatformError> {
        self.runner.check_available()
    }

    /// Installs the WFP anti-bypass rules.
    pub fn enable(&self) -> Result<(), PlatformError> {
        let rules = build_wfp_rules();
        self.runner.apply_rules(&rules)?;
        self.active.store(true, Ordering::Release);
        Ok(())
    }

    /// Removes all Bastion-managed WFP firewall rules.
    pub fn disable(&self) -> Result<(), PlatformError> {
        self.runner.remove_rules(RULE_PREFIX)?;
        self.active.store(false, Ordering::Release);
        Ok(())
    }

    /// Returns whether managed firewall rules are currently active in the OS firewall store.
    pub fn is_active(&self) -> Result<bool, PlatformError> {
        let present = self.runner.rules_present(RULE_PREFIX)?;
        self.active.store(present, Ordering::Release);
        Ok(present)
    }

    /// Returns whether [`WfpFirewall::enable`] succeeded without a subsequent [`WfpFirewall::disable`].
    pub fn is_enabled(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

/// Windows [`WebBlocker`] combining a local [`DnsForwarder`] sinkhole, a [`WfpFirewall`],
/// and an optional paired [`HostsWebBlocker`].
#[derive(Debug)]
pub struct DnsWfpWebBlocker<R: WfpRunner = SystemWfpRunner> {
    policy: Arc<RwLock<PolicySnapshot>>,
    firewall: WfpFirewall<R>,
    hosts: Option<HostsWebBlocker>,
    op_lock: Mutex<()>,
    dns: Mutex<Option<DnsForwarder>>,
    handle: Handle,
    listen_v4: SocketAddr,
    listen_v6: Option<SocketAddr>,
    active: AtomicBool,
    shut_down: AtomicBool,
}

impl DnsWfpWebBlocker<SystemWfpRunner> {
    /// Verifies WFP firewall availability and starts the DNS forwarder using [`SystemWfpRunner`].
    pub async fn start(config: DnsConfig) -> Result<Self, PlatformError> {
        Self::start_with_runner(config, SystemWfpRunner).await
    }
}

impl<R: WfpRunner> DnsWfpWebBlocker<R> {
    /// Verifies WFP firewall availability via `runner` and starts the local [`DnsForwarder`].
    pub async fn start_with_runner(config: DnsConfig, runner: R) -> Result<Self, PlatformError> {
        let firewall = WfpFirewall::with_runner(runner);
        firewall.check_available()?;

        let policy = Arc::new(RwLock::new(PolicySnapshot::default()));
        let dns = DnsForwarder::start(config, Arc::clone(&policy)).await?;
        let listen_v4 = dns.listen_v4();
        let listen_v6 = dns.listen_v6();
        let handle = Handle::current();

        Ok(Self {
            policy,
            firewall,
            hosts: None,
            op_lock: Mutex::new(()),
            dns: Mutex::new(Some(dns)),
            handle,
            listen_v4,
            listen_v6,
            active: AtomicBool::new(false),
            shut_down: AtomicBool::new(false),
        })
    }

    /// Pairs an optional [`HostsWebBlocker`] to mirror blocked exact domains in the Windows `hosts` file.
    #[must_use]
    pub fn with_hosts_blocker(mut self, hosts: HostsWebBlocker) -> Self {
        self.hosts = Some(hosts);
        self
    }

    /// Returns the bound IPv4 address of the local DNS forwarder.
    pub fn listen_v4(&self) -> SocketAddr {
        self.listen_v4
    }

    /// Returns the bound IPv6 address of the local DNS forwarder, if IPv6 listening succeeded.
    pub fn listen_v6(&self) -> Option<SocketAddr> {
        self.listen_v6
    }

    fn shutdown_inner(&self, preserve_files: bool) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.shut_down.store(true, Ordering::Release);
        self.active.store(false, Ordering::Release);

        let firewall_result = self.firewall.disable();
        let hosts_result = match self.hosts.as_ref() {
            Some(hosts) if preserve_files => hosts.shutdown_preserving_files(),
            Some(hosts) => hosts.shutdown(),
            None => Ok(()),
        };

        if let Some(dns) = self.dns.lock().unwrap_or_else(PoisonError::into_inner).take() {
            match Handle::try_current() {
                Ok(current) if current.runtime_flavor() == RuntimeFlavor::MultiThread => {
                    tokio::task::block_in_place(|| self.handle.block_on(dns.shutdown()));
                }
                Ok(_) => {
                    self.handle.spawn(dns.shutdown());
                }
                Err(_) => {
                    self.handle.block_on(dns.shutdown());
                }
            }
        }

        firewall_result.and(hosts_result)
    }
}

impl<R: WfpRunner> WebBlocker for DnsWfpWebBlocker<R> {
    fn apply(&self, policy: &PolicySnapshot) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.shut_down.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable("DNS/WFP enforcer is shut down".to_owned()));
        }

        if policy.is_empty() {
            self.firewall.disable()?;
            if let Some(ref hosts) = self.hosts {
                hosts.apply(policy)?;
            }
            *self.policy.write().unwrap_or_else(PoisonError::into_inner) = policy.clone();
            self.active.store(false, Ordering::Release);
        } else {
            let prev_policy = {
                let mut guard = self.policy.write().unwrap_or_else(PoisonError::into_inner);
                std::mem::replace(&mut *guard, policy.clone())
            };
            if let Err(err) = self.firewall.enable() {
                *self.policy.write().unwrap_or_else(PoisonError::into_inner) = prev_policy;
                return Err(err);
            }
            if let Some(ref hosts) = self.hosts
                && let Err(err) = hosts.apply(policy)
            {
                if prev_policy.is_empty() {
                    let _ = self.firewall.disable();
                }
                *self.policy.write().unwrap_or_else(PoisonError::into_inner) = prev_policy;
                return Err(err);
            }
            self.active.store(true, Ordering::Release);
        }

        Ok(())
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        self.shutdown_inner(false)
    }

    fn status(&self) -> WebEnforcerStatus {
        let active = self.active.load(Ordering::Acquire);
        let detail = Some(match self.listen_v6 {
            Some(v6) => format!("WFP firewall `{RULE_PREFIX}*` (v4 {}, v6 {v6})", self.listen_v4),
            None => format!("WFP firewall `{RULE_PREFIX}*` (v4 {})", self.listen_v4),
        });

        WebEnforcerStatus {
            kind: WebEnforcerKind::DnsWfp,
            active,
            dns_listen_addr: Some(self.listen_v4.to_string()),
            detail,
        }
    }

    fn repair(&self, policy: &PolicySnapshot) -> Result<bool, PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.shut_down.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable("DNS/WFP enforcer is shut down".to_owned()));
        }
        if policy.is_empty() {
            return Ok(false);
        }

        let mut repaired = false;
        if !self.firewall.is_active()? {
            let prev_policy = {
                let mut guard = self.policy.write().unwrap_or_else(PoisonError::into_inner);
                std::mem::replace(&mut *guard, policy.clone())
            };
            if let Err(err) = self.firewall.enable() {
                *self.policy.write().unwrap_or_else(PoisonError::into_inner) = prev_policy;
                return Err(err);
            }
            self.active.store(true, Ordering::Release);
            repaired = true;
        }

        if let Some(ref hosts) = self.hosts
            && hosts.repair(policy)?
        {
            repaired = true;
        }

        Ok(repaired)
    }

    fn managed_paths(&self) -> Vec<PathBuf> {
        self.hosts.as_ref().map_or_else(Vec::new, HostsWebBlocker::managed_paths)
    }

    fn shutdown_preserving_files(&self) -> Result<(), PlatformError> {
        self.shutdown_inner(true)
    }
}

/// Parses DNS server addresses from Windows `ipconfig /all` output.
///
/// Filters out loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`, `::`), and legacy
/// Windows site-local (`fec0:...`) placeholder addresses, deduplicating in first-seen order.
pub fn parse_ipconfig_dns(output: &str) -> Vec<SocketAddr> {
    let mut upstreams = Vec::new();
    let mut in_dns_section = false;

    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            in_dns_section = false;
            continue;
        }

        // Top-level adapter headers start at column 0 without leading whitespace.
        if !raw_line.starts_with(char::is_whitespace) {
            in_dns_section = false;
            continue;
        }

        if let Some((key, value)) = split_ipconfig_kv(trimmed) {
            in_dns_section = key.to_ascii_lowercase().contains("dns servers");
            if in_dns_section {
                push_valid_dns_ip(value, &mut upstreams);
            }
        } else if in_dns_section {
            push_valid_dns_ip(trimmed, &mut upstreams);
        }
    }

    upstreams
}

fn split_ipconfig_kv(trimmed: &str) -> Option<(&str, &str)> {
    if let Some((key, value)) = trimmed.split_once(" : ") {
        return Some((key, value));
    }
    if let Some(key) = trimmed.strip_suffix(" :") {
        return Some((key, ""));
    }
    None
}

fn push_valid_dns_ip(raw: &str, out: &mut Vec<SocketAddr>) {
    let cleaned = raw.trim().split('(').next().unwrap_or("").trim();
    if cleaned.is_empty() {
        return;
    }
    // Drop IPv6 zone suffixes (e.g. `fe80::1%12` or `fec0:0:0:ffff::1%1`).
    let without_zone = cleaned.split('%').next().unwrap_or(cleaned).trim();
    let Ok(ip) = without_zone.parse::<IpAddr>() else {
        return;
    };
    if ip.is_loopback() || ip.is_unspecified() || is_disallowed_ipv6_dns(ip) {
        return;
    }
    let addr = SocketAddr::new(ip, 53);
    if !out.contains(&addr) {
        out.push(addr);
    }
}

fn is_disallowed_ipv6_dns(ip: IpAddr) -> bool {
    let IpAddr::V6(v6) = ip else {
        return false;
    };
    let seg0 = v6.segments()[0];
    // Exclude link-local (`fe80::/10`) and deprecated Windows site-local (`fec0::/10`).
    (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xffc0) == 0xfec0
}

/// Discovers non-loopback Windows upstream DNS servers via `ipconfig /all`,
/// falling back to `1.1.1.1:53` and `8.8.8.8:53`.
pub fn discover_windows_upstreams() -> Vec<SocketAddr> {
    if let Ok(output) = run_command_stdout("ipconfig", &["/all"]) {
        let parsed = parse_ipconfig_dns(&output);
        if !parsed.is_empty() {
            return parsed;
        }
    }

    vec![
        SocketAddr::new(IpAddr::V4(DEFAULT_UPSTREAM_V4_PRIMARY), 53),
        SocketAddr::new(IpAddr::V4(DEFAULT_UPSTREAM_V4_SECONDARY), 53),
    ]
}

/// Returns a [`DnsConfig`] initialized with Windows-discovered upstream DNS servers.
pub fn windows_dns_config() -> DnsConfig {
    DnsConfig { upstreams: discover_windows_upstreams(), ..DnsConfig::default() }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::fs;
    use std::net::Ipv6Addr;
    use std::str::FromStr;
    use std::sync::atomic::AtomicBool;

    use bastion_core::{Block, BlockSettings, Mode};
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, RecordType};
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
    use jiff::civil::date;
    use tempfile::TempDir;
    use tokio::net::UdpSocket;
    use uuid::Uuid;

    use super::*;

    #[derive(Debug, Default)]
    struct MockWfpState {
        applied_rules: Vec<Vec<WfpRuleSpec>>,
        removed_prefixes: Vec<String>,
        active_rules: HashSet<String>,
    }

    #[derive(Debug, Default, Clone)]
    struct MockWfpRunner {
        state: Arc<Mutex<MockWfpState>>,
        fail_available: bool,
        fail_apply: Arc<AtomicBool>,
        fail_remove: Arc<AtomicBool>,
    }

    impl WfpRunner for MockWfpRunner {
        fn check_available(&self) -> Result<(), PlatformError> {
            if self.fail_available {
                Err(PlatformError::Unavailable("mock WFP unavailable".to_owned()))
            } else {
                Ok(())
            }
        }

        fn apply_rules(&self, rules: &[WfpRuleSpec]) -> Result<(), PlatformError> {
            if self.fail_apply.load(Ordering::Acquire) {
                return Err(PlatformError::CommandFailed {
                    command: "netsh advfirewall".to_owned(),
                    stderr: "mock apply failure".to_owned(),
                });
            }
            let mut guard = self.state.lock().expect("mock lock");
            guard.applied_rules.push(rules.to_vec());
            guard.active_rules = rules.iter().map(|rule| rule.name.clone()).collect();
            Ok(())
        }

        fn remove_rules(&self, prefix: &str) -> Result<(), PlatformError> {
            if self.fail_remove.load(Ordering::Acquire) {
                return Err(PlatformError::CommandFailed {
                    command: "netsh advfirewall delete".to_owned(),
                    stderr: "mock remove failure".to_owned(),
                });
            }
            let mut guard = self.state.lock().expect("mock lock");
            guard.removed_prefixes.push(prefix.to_owned());
            guard.active_rules.retain(|name| !name.starts_with(prefix));
            Ok(())
        }

        fn rules_present(&self, prefix: &str) -> Result<bool, PlatformError> {
            let guard = self.state.lock().expect("mock lock");
            all_managed_rules_present(prefix, |rule_name| Ok(guard.active_rules.contains(rule_name)))
        }
    }

    fn snapshot(rules: &[&str]) -> PolicySnapshot {
        let mut settings = BlockSettings::new("test");
        settings.mode = Mode::Blocklist;
        settings.web_rules = rules.iter().map(|r| r.parse().expect("valid rule")).collect();
        let block = Block::new(Uuid::from_u128(1), settings);
        let at = date(2026, 12, 18).at(12, 0, 0, 0);
        PolicySnapshot::from_blocks(&[block], at)
    }

    fn test_dns_config() -> DnsConfig {
        DnsConfig {
            listen_v4: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            listen_v6: None,
            upstreams: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353)],
            upstream_mark: None,
            blocked_ttl: 5,
        }
    }

    #[test]
    fn render_wfp_commands_covers_dot_doh_and_teardown() {
        let cmds = render_wfp_commands();
        assert_eq!(cmds.len(), 6);
        assert!(cmds.iter().all(|c| c.contains(RULE_PREFIX) && c.contains("action=block")));
        assert!(cmds.iter().all(|c| !c.contains("remoteport=53") && !c.contains("action=allow")));
        assert!(cmds.iter().any(|c| c.contains("protocol=UDP remoteport=853")));
        assert!(cmds.iter().any(|c| c.contains("protocol=TCP remoteport=853")));
        assert!(cmds.iter().any(|c| c.contains("protocol=TCP remoteport=443") && c.contains(DOH_IPV4[0])));
        assert!(cmds.iter().any(|c| c.contains("protocol=UDP remoteport=443") && c.contains(DOH_IPV4[0])));
        assert!(cmds.iter().any(|c| c.contains("protocol=TCP remoteport=443") && c.contains(DOH_IPV6[0])));
        assert!(cmds.iter().any(|c| c.contains("protocol=UDP remoteport=443") && c.contains(DOH_IPV6[0])));

        let teardown = render_wfp_teardown_commands();
        assert_eq!(teardown.len(), 6);
        assert!(teardown.iter().all(|c| c.contains("delete rule") && c.contains(RULE_PREFIX)));
    }

    #[test]
    fn all_managed_rules_present_requires_every_dot_and_doh_rule() {
        let all_rules: HashSet<String> = build_wfp_rules().into_iter().map(|rule| rule.name).collect();
        assert_eq!(all_rules.len(), MANAGED_RULE_SUFFIXES.len());
        assert!(all_managed_rules_present(RULE_PREFIX, |name| Ok(all_rules.contains(name))).expect("all present"));

        for missing_suffix in MANAGED_RULE_SUFFIXES {
            let missing_name = format!("{RULE_PREFIX}{missing_suffix}");
            let present =
                all_managed_rules_present(RULE_PREFIX, |name| Ok(all_rules.contains(name) && name != missing_name))
                    .expect("partial check");
            assert!(!present, "deleting {missing_name} must mark rules incomplete");
        }
    }

    #[test]
    fn firewall_enable_disable_and_is_active_track_state() {
        let runner = MockWfpRunner::default();
        let fw = WfpFirewall::with_runner(runner.clone());
        fw.check_available().expect("available");
        assert!(!fw.is_enabled());
        assert!(!fw.is_active().expect("initial is_active"));

        fw.enable().expect("enable");
        assert!(fw.is_enabled());
        assert!(fw.is_active().expect("active after enable"));

        // Simulate external deletion of a single DoH rule.
        runner.state.lock().expect("lock").active_rules.remove(&format!("{RULE_PREFIX}Block_DoH_IPv4_TCP"));
        assert!(!fw.is_active().expect("inactive after partial deletion"));
        assert!(!fw.is_enabled());

        fw.enable().expect("re-enable");
        fw.disable().expect("disable");
        assert!(!fw.is_active().expect("inactive after disable"));
        assert!(!fw.is_enabled());
        assert_eq!(runner.state.lock().expect("lock").removed_prefixes, vec![RULE_PREFIX]);
    }

    #[tokio::test]
    async fn start_fails_early_when_wfp_is_unavailable() {
        let runner = MockWfpRunner { fail_available: true, ..MockWfpRunner::default() };
        let err = DnsWfpWebBlocker::start_with_runner(test_dns_config(), runner)
            .await
            .expect_err("unavailable WFP must fail before starting DNS");
        assert!(matches!(err, PlatformError::Unavailable(_)));
    }

    #[tokio::test]
    async fn apply_enables_disables_rolls_back_repairs_and_shuts_down() {
        let runner = MockWfpRunner::default();
        let blocker = Arc::new(
            DnsWfpWebBlocker::start_with_runner(test_dns_config(), runner.clone())
                .await
                .expect("start DnsWfpWebBlocker"),
        );

        let initial = blocker.status();
        assert_eq!(initial.kind, WebEnforcerKind::DnsWfp);
        assert!(!initial.active);
        assert_eq!(initial.dns_listen_addr, Some(blocker.listen_v4().to_string()));

        // Apply non-empty policy -> enables WFP and blocks domain in DNS forwarder.
        let b = Arc::clone(&blocker);
        let snap = snapshot(&["reddit.com"]);
        tokio::task::spawn_blocking(move || b.apply(&snap)).await.expect("join apply").expect("apply");
        assert!(blocker.status().active);
        assert_eq!(blocker.managed_paths(), Vec::<PathBuf>::new());
        assert!(runner.rules_present(RULE_PREFIX).expect("rules present"));

        // Live DNS sinkhole check.
        let mut msg = Message::new(99, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query(Name::from_str("reddit.com.").expect("name"), RecordType::A));
        let query_bytes = msg.to_bytes().expect("encode");
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        sock.send_to(&query_bytes, blocker.listen_v4()).await.expect("send");
        let mut buf = [0u8; 512];
        let (len, _) = sock.recv_from(&mut buf).await.expect("recv");
        let reply = Message::from_bytes(&buf[..len]).expect("decode");
        assert_eq!(reply.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));

        // Rollback on firewall enable failure.
        runner.fail_apply.store(true, Ordering::Release);
        let b = Arc::clone(&blocker);
        let news = snapshot(&["news.com"]);
        let err = tokio::task::spawn_blocking(move || b.apply(&news))
            .await
            .expect("join failed apply")
            .expect_err("enable failure propagates");
        assert!(matches!(err, PlatformError::CommandFailed { .. }));
        {
            let policy = blocker.policy.read().expect("read policy");
            assert!(policy.is_domain_blocked("reddit.com"));
            assert!(!policy.is_domain_blocked("news.com"));
        }
        runner.fail_apply.store(false, Ordering::Release);

        // Repair when intact returns false.
        let b = Arc::clone(&blocker);
        let p = snapshot(&["reddit.com"]);
        assert!(!tokio::task::spawn_blocking(move || b.repair(&p)).await.expect("join repair").expect("repair"));

        // Repair restores missing rules when even one DoT/DoH rule is removed.
        runner.state.lock().expect("lock").active_rules.remove(&format!("{RULE_PREFIX}Block_DoT_TCP"));
        let b = Arc::clone(&blocker);
        let p = snapshot(&["reddit.com"]);
        assert!(tokio::task::spawn_blocking(move || b.repair(&p)).await.expect("join repair").expect("repaired"));
        assert!(runner.rules_present(RULE_PREFIX).expect("rules restored"));

        // Empty policy repair is a no-op.
        runner.state.lock().expect("lock").active_rules.clear();
        let b = Arc::clone(&blocker);
        assert!(
            !tokio::task::spawn_blocking(move || b.repair(&PolicySnapshot::default()))
                .await
                .expect("join empty repair")
                .expect("empty repair")
        );

        // Apply empty policy disables WFP.
        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.apply(&PolicySnapshot::default()))
            .await
            .expect("join empty apply")
            .expect("empty apply");
        assert!(!blocker.status().active);

        // Shutdown tears down cleanly and rejects subsequent apply/repair.
        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.shutdown()).await.expect("join shutdown").expect("shutdown");
        assert!(!blocker.status().active);
        assert!(matches!(blocker.apply(&snapshot(&["reddit.com"])), Err(PlatformError::Unavailable(_))));
        assert!(matches!(blocker.repair(&snapshot(&["reddit.com"])), Err(PlatformError::Unavailable(_))));
    }

    #[tokio::test]
    async fn hosts_blocker_pairing_applies_repairs_and_preserves_files_on_shutdown() {
        let dir = TempDir::new().expect("tempdir");
        let hosts_path = dir.path().join("hosts");
        fs::write(&hosts_path, "127.0.0.1 localhost\n").expect("seed hosts");

        let runner = MockWfpRunner::default();
        let blocker = Arc::new(
            DnsWfpWebBlocker::start_with_runner(test_dns_config(), runner.clone())
                .await
                .expect("start DnsWfpWebBlocker")
                .with_hosts_blocker(crate::windows_hosts_blocker(&hosts_path)),
        );

        let snap = snapshot(&["reddit.com"]);
        let b = Arc::clone(&blocker);
        let p = snap.clone();
        tokio::task::spawn_blocking(move || b.apply(&p)).await.expect("join apply").expect("apply");
        assert!(fs::read_to_string(&hosts_path).expect("read").contains("reddit.com"));
        assert_eq!(blocker.managed_paths(), vec![hosts_path.clone()]);

        // Tampering only the hosts file triggers repair even while WFP rules remain intact.
        fs::write(&hosts_path, "127.0.0.1 localhost\n").expect("tamper hosts");
        let b = Arc::clone(&blocker);
        let p = snap.clone();
        assert!(tokio::task::spawn_blocking(move || b.repair(&p)).await.expect("join repair").expect("repair hosts"));
        assert!(fs::read_to_string(&hosts_path).expect("read repaired").contains("reddit.com"));

        // Deleting a single WFP rule also triggers repair.
        runner.state.lock().expect("lock").active_rules.remove(&format!("{RULE_PREFIX}Block_DoH_IPv6_UDP"));
        let b = Arc::clone(&blocker);
        let p = snap.clone();
        assert!(tokio::task::spawn_blocking(move || b.repair(&p)).await.expect("join repair").expect("repair wfp"));
        assert!(runner.rules_present(RULE_PREFIX).expect("wfp restored"));

        // shutdown_preserving_files disables WFP but leaves hosts entries intact.
        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.shutdown_preserving_files())
            .await
            .expect("join shutdown_preserving_files")
            .expect("shutdown_preserving_files");
        assert!(!blocker.status().active);
        assert_eq!(blocker.managed_paths(), Vec::<PathBuf>::new());
        assert!(!runner.rules_present(RULE_PREFIX).expect("wfp disabled"));
        assert!(fs::read_to_string(&hosts_path).expect("read preserved").contains("reddit.com"));

        // Full shutdown on a paired blocker strips the managed hosts entries.
        let runner2 = MockWfpRunner::default();
        let blocker2 = Arc::new(
            DnsWfpWebBlocker::start_with_runner(test_dns_config(), runner2)
                .await
                .expect("start second blocker")
                .with_hosts_blocker(crate::windows_hosts_blocker(&hosts_path)),
        );
        let b = Arc::clone(&blocker2);
        let p = snap;
        tokio::task::spawn_blocking(move || b.apply(&p)).await.expect("join apply2").expect("apply2");
        let b = Arc::clone(&blocker2);
        tokio::task::spawn_blocking(move || b.shutdown()).await.expect("join shutdown2").expect("shutdown2");
        let cleaned = fs::read_to_string(&hosts_path).expect("read cleaned");
        assert!(!cleaned.contains("reddit.com"));
        assert!(cleaned.contains("127.0.0.1 localhost"));
    }

    #[test]
    fn parse_ipconfig_dns_handles_multiline_ipv4_ipv6_and_filters_invalid() {
        let sample = "\
Windows IP Configuration

   Host Name . . . . . . . . . . . . : WORKSTATION
   Primary Dns Suffix  . . . . . . . :

Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . : home.arpa
   IPv4 Address. . . . . . . . . . . : 192.168.1.50(Preferred)
   DNS Servers . . . . . . . . . . . : 127.0.0.1
                                       ::1
                                       0.0.0.0
                                       fe80::1%12
                                       fec0:0:0:ffff::1%1
                                       192.168.1.1(Preferred)
                                       1.1.1.1
                                       2001:4860:4860::8888
   NetBIOS over Tcpip. . . . . . . . : Enabled

Wireless LAN adapter Wi-Fi:

   DNS Servers . . . . . . . . . . . : 1.1.1.1
                                       8.8.8.8
";

        assert_eq!(
            parse_ipconfig_dns(sample),
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from_str("2001:4860:4860::8888").expect("v6")), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
            ]
        );

        assert_eq!(parse_ipconfig_dns(""), Vec::<SocketAddr>::new());
        assert_ne!(discover_windows_upstreams(), [] as [SocketAddr; 0]);
    }
}
