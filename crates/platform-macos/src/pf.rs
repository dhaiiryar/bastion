//! macOS `pf` firewall ruleset rendering, DNS upstream discovery, and `DnsPfWebBlocker`.

use std::fmt::Write as _;
use std::io::{ErrorKind, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use bastion_core::PolicySnapshot;
use bastion_platform::{PlatformError, WebBlocker, WebEnforcerKind, WebEnforcerStatus};
use bastion_platform_common::dns::{DnsConfig, DnsForwarder, discover_upstreams};
use bastion_platform_common::doh::{DOH_IPV4, DOH_IPV6};
use tokio::runtime::{Handle, RuntimeFlavor};

/// Name of the macOS `pf` anchor managed by `bastion`.
pub const ANCHOR_NAME: &str = "com.bastion";

/// Default user exempted from outbound DNS redirection so the local forwarder can query upstreams.
pub const DEFAULT_BYPASS_USER: &str = "root";

/// Renders an idempotent macOS `pf` anchor ruleset that redirects DNS and blocks DoT/DoH bypasses.
pub fn render_pf_rules(listen_v4_port: u16, listen_v6_port: Option<u16>, bypass_user: &str) -> String {
    let mut out = String::new();
    let ipv4_set = DOH_IPV4.join(", ");
    let ipv6_set = DOH_IPV6.join(", ");
    let sanitized_user = sanitize_pf_user(bypass_user);

    let _ = writeln!(out, "table <bastion_doh_v4> const {{ {ipv4_set} }}");
    let _ = writeln!(out, "table <bastion_doh_v6> const {{ {ipv6_set} }}");
    let _ = writeln!(out);

    // Translation rules must precede filter rules in a `pf` ruleset.
    if listen_v4_port == 53 {
        let _ = writeln!(
            out,
            "rdr pass on lo0 inet proto {{ tcp, udp }} from any to !127.0.0.1 port 53 -> 127.0.0.1 port 53"
        );
    } else {
        let _ = writeln!(
            out,
            "rdr pass on lo0 inet proto {{ tcp, udp }} from any to any port 53 -> 127.0.0.1 port {listen_v4_port}"
        );
    }

    if let Some(port6) = listen_v6_port {
        if port6 == 53 {
            let _ = writeln!(out, "rdr pass on lo0 inet6 proto {{ tcp, udp }} from any to !::1 port 53 -> ::1 port 53");
        } else {
            let _ =
                writeln!(out, "rdr pass on lo0 inet6 proto {{ tcp, udp }} from any to any port 53 -> ::1 port {port6}");
        }
    }

    let _ = writeln!(out);
    // Allow loopback traffic so redirected queries reach the local forwarder without looping.
    let _ = writeln!(out, "pass quick on lo0 all");

    // Exempt the forwarder's user from outbound DNS redirection/blocking.
    if !sanitized_user.is_empty() {
        let _ = writeln!(out, "pass out quick proto {{ tcp, udp }} from any to any port 53 user {sanitized_user}");
    }

    // Route all other outbound DNS through loopback so `rdr on lo0` redirects it locally.
    let _ = writeln!(out, "pass out route-to (lo0 127.0.0.1) inet proto {{ tcp, udp }} from any to !127.0.0.1 port 53");

    if listen_v6_port.is_some() {
        let _ = writeln!(out, "pass out route-to (lo0 ::1) inet6 proto {{ tcp, udp }} from any to !::1 port 53");
    } else {
        let _ = writeln!(out, "block drop out quick inet6 proto {{ tcp, udp }} from any to any port 53");
    }

    // Block DoT (port 853) and well-known public DoH resolvers (port 443).
    let _ = writeln!(out, "block drop out quick proto {{ tcp, udp }} from any to any port 853");
    let _ = writeln!(out, "block drop out quick inet proto {{ tcp, udp }} from any to <bastion_doh_v4> port 443");
    let _ = writeln!(out, "block drop out quick inet6 proto {{ tcp, udp }} from any to <bastion_doh_v6> port 443");

    out
}

/// Renders an empty `pf` anchor ruleset used to clear [`ANCHOR_NAME`].
pub fn render_pf_teardown() -> String {
    "# bastion pf anchor teardown\n".to_owned()
}

fn sanitize_pf_user(user: &str) -> String {
    let trimmed = user.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')).collect()
}

/// Parses `scutil --dns` output into deduplicated non-loopback upstream DNS `SocketAddr`s on port `53`.
pub fn parse_scutil_dns(contents: &str) -> Vec<SocketAddr> {
    let mut upstreams = Vec::new();

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let key = lhs.trim();
        if !key.starts_with("nameserver") {
            continue;
        }

        let candidate = rhs.split_whitespace().next().unwrap_or("").trim();
        if candidate.is_empty() {
            continue;
        }

        // Ignore zone-scoped link-local literals (`fe80::1%en0`) which cannot be dialed as plain `SocketAddr`.
        let Ok(ip) = candidate.parse::<IpAddr>() else {
            continue;
        };
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }

        let addr = SocketAddr::new(ip, 53);
        if !upstreams.contains(&addr) {
            upstreams.push(addr);
        }
    }

    upstreams
}

/// Discovers upstream DNS servers on macOS via `scutil --dns`, falling back to `resolv.conf` / public resolvers.
pub fn discover_macos_upstreams() -> Vec<SocketAddr> {
    if let Ok(output) = Command::new("scutil").arg("--dns").output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let parsed = parse_scutil_dns(&stdout);
        if !parsed.is_empty() {
            return parsed;
        }
    }

    discover_upstreams()
}

/// Returns a [`DnsConfig`] populated with upstreams discovered via [`discover_macos_upstreams`].
pub fn macos_dns_config() -> DnsConfig {
    DnsConfig { upstreams: discover_macos_upstreams(), ..DnsConfig::default() }
}

/// Abstraction over invoking `pfctl` so macOS firewall logic can be unit-tested without root privileges.
pub trait PfRunner: Send + Sync + std::fmt::Debug {
    /// Verifies that `pfctl` is installed and accessible.
    fn check_available(&self) -> Result<(), PlatformError>;

    /// Ensures `pf` is enabled (`pfctl -e`).
    fn enable_pf(&self) -> Result<(), PlatformError>;

    /// Loads `rules` into `anchor` (`pfctl -a <anchor> -f -`).
    fn load_anchor(&self, anchor: &str, rules: &str) -> Result<(), PlatformError>;

    /// Flushes all rules and tables in `anchor` (`pfctl -a <anchor> -F all`).
    fn flush_anchor(&self, anchor: &str) -> Result<(), PlatformError>;

    /// Returns whether `anchor` currently contains loaded rules or NAT translations.
    fn is_anchor_present(&self, anchor: &str) -> Result<bool, PlatformError>;
}

/// Default [`PfRunner`] executing the system `/sbin/pfctl` (or `pfctl` on `PATH`) binary.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPfRunner;

impl SystemPfRunner {
    fn run_pfctl(args: &[&str], command_label: &str) -> Result<std::process::Output, PlatformError> {
        match Command::new("pfctl").args(args).output() {
            Ok(output) => Ok(output),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                Err(PlatformError::Unavailable("`pfctl` binary not found".to_owned()))
            }
            Err(err) => Err(PlatformError::Io(err)),
        }
        .and_then(|output| {
            if output.status.success() {
                Ok(output)
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                Err(PlatformError::CommandFailed { command: command_label.to_owned(), stderr })
            }
        })
    }
}

impl PfRunner for SystemPfRunner {
    fn check_available(&self) -> Result<(), PlatformError> {
        Self::run_pfctl(&["-s", "info"], "pfctl -s info").map(|_| ())
    }

    fn enable_pf(&self) -> Result<(), PlatformError> {
        let output = match Command::new("pfctl").arg("-e").output() {
            Ok(output) => output,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(PlatformError::Unavailable("`pfctl` binary not found".to_owned()));
            }
            Err(err) => return Err(PlatformError::Io(err)),
        };

        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if stderr.to_ascii_lowercase().contains("already enabled") {
            return Ok(());
        }

        Err(PlatformError::CommandFailed { command: "pfctl -e".to_owned(), stderr })
    }

    fn load_anchor(&self, anchor: &str, rules: &str) -> Result<(), PlatformError> {
        let mut child = match Command::new("pfctl")
            .args(["-a", anchor, "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(PlatformError::Unavailable("`pfctl` binary not found".to_owned()));
            }
            Err(err) => return Err(PlatformError::Io(err)),
        };

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(rules.as_bytes())?;
        }

        let output = child.wait_with_output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(PlatformError::CommandFailed { command: format!("pfctl -a {anchor} -f -"), stderr });
        }

        Ok(())
    }

    fn flush_anchor(&self, anchor: &str) -> Result<(), PlatformError> {
        Self::run_pfctl(&["-a", anchor, "-F", "all"], &format!("pfctl -a {anchor} -F all")).map(|_| ())
    }

    fn is_anchor_present(&self, anchor: &str) -> Result<bool, PlatformError> {
        for kind in ["rules", "nat"] {
            let output = match Command::new("pfctl").args(["-a", anchor, "-s", kind]).output() {
                Ok(output) => output,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(PlatformError::Unavailable("`pfctl` binary not found".to_owned()));
                }
                Err(err) => return Err(PlatformError::Io(err)),
            };
            if output.status.success() && !String::from_utf8_lossy(&output.stdout).trim().is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Manages the lifecycle of the `com.bastion` macOS `pf` anchor.
#[derive(Debug)]
pub struct PfFirewall<R = SystemPfRunner> {
    runner: R,
    bypass_user: String,
    enabled: AtomicBool,
}

impl PfFirewall<SystemPfRunner> {
    /// Creates a firewall manager backed by [`SystemPfRunner`] and [`DEFAULT_BYPASS_USER`].
    pub fn new() -> Self {
        Self::with_runner(SystemPfRunner)
    }
}

impl Default for PfFirewall<SystemPfRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: PfRunner> PfFirewall<R> {
    /// Creates a firewall manager using a custom [`PfRunner`] and [`DEFAULT_BYPASS_USER`].
    pub fn with_runner(runner: R) -> Self {
        Self::with_runner_and_bypass_user(runner, DEFAULT_BYPASS_USER)
    }

    /// Creates a firewall manager with an explicit `bypass_user` exempted from DNS redirection.
    pub fn with_runner_and_bypass_user(runner: R, bypass_user: impl Into<String>) -> Self {
        Self { runner, bypass_user: bypass_user.into(), enabled: AtomicBool::new(false) }
    }

    /// Returns the username exempted from DNS redirection rules.
    pub fn bypass_user(&self) -> &str {
        &self.bypass_user
    }

    /// Checks whether `pfctl` is available on the host.
    pub fn check_available(&self) -> Result<(), PlatformError> {
        self.runner.check_available()
    }

    /// Ensures `pf` is enabled and atomically loads the DNS redirect and anti-bypass anchor rules.
    pub fn enable(&self, ipv4_dns_port: u16, ipv6_dns_port: Option<u16>) -> Result<(), PlatformError> {
        self.runner.enable_pf()?;
        let rules = render_pf_rules(ipv4_dns_port, ipv6_dns_port, &self.bypass_user);
        self.runner.load_anchor(ANCHOR_NAME, &rules)?;
        self.enabled.store(true, Ordering::Release);
        Ok(())
    }

    /// Flushes all rules and tables in [`ANCHOR_NAME`].
    pub fn disable(&self) -> Result<(), PlatformError> {
        self.runner.flush_anchor(ANCHOR_NAME)?;
        self.enabled.store(false, Ordering::Release);
        Ok(())
    }

    /// Returns whether [`ANCHOR_NAME`] currently has loaded rules in `pf`.
    pub fn is_anchor_present(&self) -> Result<bool, PlatformError> {
        self.runner.is_anchor_present(ANCHOR_NAME)
    }

    /// Returns whether the firewall anchor was last enabled without being disabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }
}

/// macOS [`WebBlocker`] combining a local [`DnsForwarder`] sinkhole with a [`PfFirewall`].
#[derive(Debug)]
pub struct DnsPfWebBlocker<R: PfRunner = SystemPfRunner> {
    policy: Arc<RwLock<PolicySnapshot>>,
    firewall: PfFirewall<R>,
    op_lock: Mutex<()>,
    dns: Mutex<Option<DnsForwarder>>,
    handle: Handle,
    listen_v4: SocketAddr,
    listen_v6: Option<SocketAddr>,
    active: AtomicBool,
    shut_down: AtomicBool,
}

impl DnsPfWebBlocker<SystemPfRunner> {
    /// Verifies `pfctl` availability and starts the DNS forwarder using [`SystemPfRunner`].
    pub async fn start(config: DnsConfig) -> Result<Self, PlatformError> {
        Self::start_with_runner(config, SystemPfRunner).await
    }
}

impl<R: PfRunner> DnsPfWebBlocker<R> {
    /// Verifies `pfctl` availability via `runner` and starts the local DNS forwarder.
    pub async fn start_with_runner(config: DnsConfig, runner: R) -> Result<Self, PlatformError> {
        Self::start_with_runner_and_bypass_user(config, runner, DEFAULT_BYPASS_USER).await
    }

    /// Verifies `pfctl` availability via `runner`, sets `bypass_user`, and starts the DNS forwarder.
    pub async fn start_with_runner_and_bypass_user(
        config: DnsConfig,
        runner: R,
        bypass_user: impl Into<String>,
    ) -> Result<Self, PlatformError> {
        let firewall = PfFirewall::with_runner_and_bypass_user(runner, bypass_user);
        firewall.check_available()?;

        let policy = Arc::new(RwLock::new(PolicySnapshot::default()));
        let dns = DnsForwarder::start(config, Arc::clone(&policy)).await?;
        let listen_v4 = dns.listen_v4();
        let listen_v6 = dns.listen_v6();
        let handle = Handle::current();

        Ok(Self {
            policy,
            firewall,
            op_lock: Mutex::new(()),
            dns: Mutex::new(Some(dns)),
            handle,
            listen_v4,
            listen_v6,
            active: AtomicBool::new(false),
            shut_down: AtomicBool::new(false),
        })
    }

    /// Returns the bound IPv4 address of the local DNS forwarder.
    pub fn listen_v4(&self) -> SocketAddr {
        self.listen_v4
    }

    /// Returns the bound IPv6 address of the local DNS forwarder, if IPv6 listening succeeded.
    pub fn listen_v6(&self) -> Option<SocketAddr> {
        self.listen_v6
    }
}

impl<R: PfRunner> WebBlocker for DnsPfWebBlocker<R> {
    fn apply(&self, policy: &PolicySnapshot) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.shut_down.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable("DNS pf enforcer is shut down".to_owned()));
        }

        if policy.is_empty() {
            self.firewall.disable()?;
            *self.policy.write().unwrap_or_else(PoisonError::into_inner) = policy.clone();
            self.active.store(false, Ordering::Release);
        } else {
            let prev_policy = {
                let mut guard = self.policy.write().unwrap_or_else(PoisonError::into_inner);
                std::mem::replace(&mut *guard, policy.clone())
            };
            if let Err(err) = self.firewall.enable(self.listen_v4.port(), self.listen_v6.map(|a| a.port())) {
                *self.policy.write().unwrap_or_else(PoisonError::into_inner) = prev_policy;
                return Err(err);
            }
            self.active.store(true, Ordering::Release);
        }

        Ok(())
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.shut_down.store(true, Ordering::Release);
        self.active.store(false, Ordering::Release);

        let firewall_result = self.firewall.disable();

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

        firewall_result
    }

    fn status(&self) -> WebEnforcerStatus {
        let active = self.active.load(Ordering::Acquire);
        let detail = Some(match self.listen_v6 {
            Some(v6) => format!("pf anchor `{ANCHOR_NAME}` (v4 {}, v6 {v6})", self.listen_v4),
            None => format!("pf anchor `{ANCHOR_NAME}` (v4 {}, IPv6 DNS blocked)", self.listen_v4),
        });

        WebEnforcerStatus {
            kind: WebEnforcerKind::DnsPf,
            active,
            dns_listen_addr: Some(self.listen_v4.to_string()),
            detail,
        }
    }

    fn repair(&self, policy: &PolicySnapshot) -> Result<bool, PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.shut_down.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable("DNS pf enforcer is shut down".to_owned()));
        }
        if policy.is_empty() {
            return Ok(false);
        }
        if self.firewall.is_anchor_present()? {
            return Ok(false);
        }

        let prev_policy = {
            let mut guard = self.policy.write().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *guard, policy.clone())
        };
        if let Err(err) = self.firewall.enable(self.listen_v4.port(), self.listen_v6.map(|a| a.port())) {
            *self.policy.write().unwrap_or_else(PoisonError::into_inner) = prev_policy;
            return Err(err);
        }
        self.active.store(true, Ordering::Release);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::str::FromStr;

    use bastion_core::{Block, BlockSettings, Mode};
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, RecordType};
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
    use jiff::civil::date;
    use tokio::net::UdpSocket;
    use uuid::Uuid;

    use super::*;

    #[expect(clippy::struct_excessive_bools, reason = "Mock failure injection flags")]
    #[derive(Debug, Default)]
    struct MockPfState {
        loaded_rules: Vec<(String, String)>,
        flushed_anchors: Vec<String>,
        enable_pf_calls: usize,
        fail_available: bool,
        fail_enable_pf: bool,
        fail_load: bool,
        fail_flush: bool,
        anchor_present: bool,
    }

    #[derive(Debug, Clone, Default)]
    struct MockPfRunner {
        state: Arc<Mutex<MockPfState>>,
    }

    impl PfRunner for MockPfRunner {
        fn check_available(&self) -> Result<(), PlatformError> {
            if self.state.lock().expect("mock lock").fail_available {
                Err(PlatformError::Unavailable("mock pfctl unavailable".to_owned()))
            } else {
                Ok(())
            }
        }

        fn enable_pf(&self) -> Result<(), PlatformError> {
            let mut guard = self.state.lock().expect("mock lock");
            guard.enable_pf_calls += 1;
            if guard.fail_enable_pf {
                Err(PlatformError::CommandFailed {
                    command: "pfctl -e".to_owned(),
                    stderr: "mock pf -e fail".to_owned(),
                })
            } else {
                Ok(())
            }
        }

        fn load_anchor(&self, anchor: &str, rules: &str) -> Result<(), PlatformError> {
            let mut guard = self.state.lock().expect("mock lock");
            if guard.fail_load {
                return Err(PlatformError::CommandFailed {
                    command: format!("pfctl -a {anchor} -f -"),
                    stderr: "mock load failure".to_owned(),
                });
            }
            guard.anchor_present = true;
            guard.loaded_rules.push((anchor.to_owned(), rules.to_owned()));
            Ok(())
        }

        fn flush_anchor(&self, anchor: &str) -> Result<(), PlatformError> {
            let mut guard = self.state.lock().expect("mock lock");
            if guard.fail_flush {
                return Err(PlatformError::CommandFailed {
                    command: format!("pfctl -a {anchor} -F all"),
                    stderr: "mock flush failure".to_owned(),
                });
            }
            guard.anchor_present = false;
            guard.flushed_anchors.push(anchor.to_owned());
            Ok(())
        }

        fn is_anchor_present(&self, _anchor: &str) -> Result<bool, PlatformError> {
            Ok(self.state.lock().expect("mock lock").anchor_present)
        }
    }

    fn snapshot(rules: &[&str]) -> PolicySnapshot {
        let mut settings = BlockSettings::new("test");
        settings.mode = Mode::Blocklist;
        settings.web_rules = rules.iter().map(|r| r.parse().expect("valid rule")).collect();
        let block = Block::new(Uuid::from_u128(1), settings);
        let at = date(2026, 12, 14).at(12, 0, 0, 0);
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
    fn render_pf_rules_redirects_v4_v6_exempts_bypass_user_and_blocks_dot_doh() {
        let rules = render_pf_rules(53535, Some(53536), "root");
        assert!(rules.contains("table <bastion_doh_v4> const {"));
        assert!(rules.contains("1.1.1.1"));
        assert!(rules.contains("table <bastion_doh_v6> const {"));
        assert!(rules.contains("2606:4700:4700::1111"));
        assert!(
            rules.contains("rdr pass on lo0 inet proto { tcp, udp } from any to any port 53 -> 127.0.0.1 port 53535")
        );
        assert!(rules.contains("rdr pass on lo0 inet6 proto { tcp, udp } from any to any port 53 -> ::1 port 53536"));
        assert!(rules.contains("pass quick on lo0 all"));
        assert!(rules.contains("pass out quick proto { tcp, udp } from any to any port 53 user root"));
        assert!(
            rules.contains("pass out route-to (lo0 127.0.0.1) inet proto { tcp, udp } from any to !127.0.0.1 port 53")
        );
        assert!(rules.contains("pass out route-to (lo0 ::1) inet6 proto { tcp, udp } from any to !::1 port 53"));
        assert!(rules.contains("block drop out quick proto { tcp, udp } from any to any port 853"));
        assert!(rules.contains("block drop out quick inet proto { tcp, udp } from any to <bastion_doh_v4> port 443"));
        assert!(rules.contains("block drop out quick inet6 proto { tcp, udp } from any to <bastion_doh_v6> port 443"));
    }

    #[test]
    fn render_pf_rules_port_53_exempts_loopback_and_none_v6_blocks_ipv6_dns() {
        let rules = render_pf_rules(53, None, "_bastion");
        assert!(
            rules.contains(
                "rdr pass on lo0 inet proto { tcp, udp } from any to !127.0.0.1 port 53 -> 127.0.0.1 port 53"
            )
        );
        assert!(!rules.contains("rdr pass on lo0 inet6"));
        assert!(rules.contains("pass out quick proto { tcp, udp } from any to any port 53 user _bastion"));
        assert!(rules.contains("block drop out quick inet6 proto { tcp, udp } from any to any port 53"));
    }

    #[test]
    fn render_pf_teardown_produces_clear_comment() {
        assert_eq!(render_pf_teardown(), "# bastion pf anchor teardown\n");
    }

    #[test]
    fn parse_scutil_dns_extracts_non_loopback_deduped_nameservers() {
        let sample = "\
DNS configuration

resolver #1
  search domain[0] : corp.example
  nameserver[0] : 127.0.0.1
  nameserver[1] : ::1
  nameserver[2] : 0.0.0.0
  nameserver[3] : fe80::1%en0
  nameserver[4] : 192.168.1.1
  nameserver[5] : 1.1.1.1
  nameserver[6] : 192.168.1.1
  nameserver[7] : 2606:4700:4700::1111
  if_index : 6 (en0)

resolver #2
  domain   : local
  nameserver[0] : 8.8.8.8
";
        let parsed = parse_scutil_dns(sample);
        assert_eq!(
            parsed,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                SocketAddr::new(IpAddr::V6("2606:4700:4700::1111".parse().expect("v6")), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
            ]
        );
    }

    #[test]
    fn discover_macos_upstreams_never_returns_empty() {
        assert_ne!(discover_macos_upstreams(), [] as [SocketAddr; 0]);
    }

    #[test]
    fn pf_firewall_tracks_state_across_enable_disable_and_errors() {
        let runner = MockPfRunner::default();
        let fw = PfFirewall::with_runner_and_bypass_user(runner.clone(), "root");
        assert!(!fw.is_enabled());
        assert_eq!(fw.bypass_user(), "root");
        fw.check_available().expect("available");

        fw.enable(53535, Some(53536)).expect("enable");
        assert!(fw.is_enabled());
        assert!(fw.is_anchor_present().expect("present"));

        fw.disable().expect("disable");
        assert!(!fw.is_enabled());
        assert!(!fw.is_anchor_present().expect("absent"));

        let state = runner.state.lock().expect("lock");
        assert_eq!(state.enable_pf_calls, 1);
        assert_eq!(state.loaded_rules.len(), 1);
        assert_eq!(state.loaded_rules[0].0, ANCHOR_NAME);
        assert_eq!(state.flushed_anchors, vec![ANCHOR_NAME]);
    }

    #[tokio::test]
    async fn start_fails_early_when_pf_is_unavailable() {
        let runner = MockPfRunner::default();
        runner.state.lock().expect("lock").fail_available = true;
        let err = DnsPfWebBlocker::start_with_runner(test_dns_config(), runner)
            .await
            .expect_err("unavailable pfctl must fail before starting DNS");
        assert!(matches!(err, PlatformError::Unavailable(_)));
    }

    #[tokio::test]
    async fn apply_enables_disables_sinks_dns_and_shutdown_tears_down() {
        let runner = MockPfRunner::default();
        let blocker = Arc::new(
            DnsPfWebBlocker::start_with_runner(test_dns_config(), runner.clone()).await.expect("start DnsPfWebBlocker"),
        );

        let initial_status = blocker.status();
        assert_eq!(initial_status.kind, WebEnforcerKind::DnsPf);
        assert!(!initial_status.active);
        assert_eq!(initial_status.dns_listen_addr, Some(blocker.listen_v4().to_string()));

        let non_empty = snapshot(&["reddit.com"]);
        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.apply(&non_empty)).await.expect("join").expect("apply");
        assert!(blocker.status().active);

        // Live DNS sinkhole answers blocked domain.
        let mut msg = Message::new(42, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query(Name::from_str("reddit.com.").expect("name"), RecordType::A));
        let query_bytes = msg.to_bytes().expect("encode");
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        sock.send_to(&query_bytes, blocker.listen_v4()).await.expect("send");
        let mut buf = [0u8; 512];
        let (len, _) = sock.recv_from(&mut buf).await.expect("recv");
        let reply = Message::from_bytes(&buf[..len]).expect("decode");
        assert_eq!(reply.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));

        // Empty policy disables firewall.
        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.apply(&PolicySnapshot::default())).await.expect("join").expect("empty");
        assert!(!blocker.status().active);

        // Shutdown disables firewall and stops DNS.
        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.shutdown()).await.expect("join").expect("shutdown");
        assert!(!blocker.status().active);
        assert!(matches!(blocker.apply(&snapshot(&["reddit.com"])), Err(PlatformError::Unavailable(_))));

        let state = runner.state.lock().expect("lock");
        assert_eq!(state.loaded_rules.len(), 1);
        assert_eq!(state.flushed_anchors.len(), 2);
    }

    #[tokio::test]
    async fn apply_rolls_back_policy_on_pf_failure() {
        let runner = MockPfRunner::default();
        let blocker = Arc::new(
            DnsPfWebBlocker::start_with_runner(test_dns_config(), runner.clone()).await.expect("start DnsPfWebBlocker"),
        );

        runner.state.lock().expect("lock").fail_load = true;
        let b = Arc::clone(&blocker);
        let err = tokio::task::spawn_blocking(move || b.apply(&snapshot(&["reddit.com"])))
            .await
            .expect("join")
            .expect_err("load failure");
        assert!(matches!(err, PlatformError::CommandFailed { .. }));
        assert!(!blocker.status().active);
        assert!(blocker.policy.read().expect("read").is_empty());

        // Succeed with reddit.com.
        runner.state.lock().expect("lock").fail_load = false;
        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.apply(&snapshot(&["reddit.com"]))).await.expect("join").expect("ok");
        assert!(blocker.status().active);

        // Fail update to news.com -> rolls back to reddit.com.
        runner.state.lock().expect("lock").fail_load = true;
        let b = Arc::clone(&blocker);
        let err = tokio::task::spawn_blocking(move || b.apply(&snapshot(&["news.com"])))
            .await
            .expect("join")
            .expect_err("update failure");
        assert!(matches!(err, PlatformError::CommandFailed { .. }));
        assert!(blocker.status().active);
        {
            let policy = blocker.policy.read().expect("read");
            assert!(policy.is_domain_blocked("reddit.com"));
            assert!(!policy.is_domain_blocked("news.com"));
        }

        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.shutdown()).await.expect("join").expect("shutdown");
    }

    #[tokio::test]
    async fn repair_restores_missing_pf_anchor() {
        let runner = MockPfRunner::default();
        let blocker = Arc::new(
            DnsPfWebBlocker::start_with_runner(test_dns_config(), runner.clone()).await.expect("start DnsPfWebBlocker"),
        );

        let policy = snapshot(&["reddit.com"]);
        let b = Arc::clone(&blocker);
        let p = policy.clone();
        tokio::task::spawn_blocking(move || b.apply(&p)).await.expect("join").expect("apply");
        assert!(runner.state.lock().expect("lock").anchor_present);

        // Intact -> no-op returning false.
        let b = Arc::clone(&blocker);
        let p = policy.clone();
        assert!(!tokio::task::spawn_blocking(move || b.repair(&p)).await.expect("join").expect("repair"));

        // Simulate external `pfctl -a com.bastion -F all`.
        runner.state.lock().expect("lock").anchor_present = false;

        // Empty policy -> false.
        let b = Arc::clone(&blocker);
        assert!(
            !tokio::task::spawn_blocking(move || b.repair(&PolicySnapshot::default()))
                .await
                .expect("join")
                .expect("empty")
        );

        // Non-empty policy -> true and reloads anchor.
        let b = Arc::clone(&blocker);
        let p = policy.clone();
        assert!(tokio::task::spawn_blocking(move || b.repair(&p)).await.expect("join").expect("repair"));
        assert!(runner.state.lock().expect("lock").anchor_present);
        assert_eq!(runner.state.lock().expect("lock").loaded_rules.len(), 2);

        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.shutdown()).await.expect("join").expect("shutdown");
        let b = Arc::clone(&blocker);
        let p = policy.clone();
        assert!(matches!(
            tokio::task::spawn_blocking(move || b.repair(&p)).await.expect("join"),
            Err(PlatformError::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn shutdown_stops_dns_even_if_firewall_teardown_fails() {
        let runner = MockPfRunner::default();
        let blocker = Arc::new(
            DnsPfWebBlocker::start_with_runner(test_dns_config(), runner.clone()).await.expect("start DnsPfWebBlocker"),
        );

        runner.state.lock().expect("lock").fail_flush = true;
        let b = Arc::clone(&blocker);
        let err = tokio::task::spawn_blocking(move || b.shutdown())
            .await
            .expect("join shutdown")
            .expect_err("teardown failure propagates");
        assert!(matches!(err, PlatformError::CommandFailed { .. }));
        assert!(!blocker.status().active);
        assert!(matches!(blocker.apply(&snapshot(&["reddit.com"])), Err(PlatformError::Unavailable(_))));
    }
}
