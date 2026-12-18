//! nftables ruleset rendering and execution for Linux DNS interception and anti-bypass.

use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use bastion_platform::PlatformError;

/// Name of the `inet` nftables table managed by `bastion`.
pub const TABLE_NAME: &str = "bastion";

/// Socket `SO_MARK` / `meta mark` value used by the local DNS forwarder to bypass redirection.
pub const BYPASS_FWMARK: u32 = 0x0000_b10c;

/// Well-known public DNS-over-HTTPS resolver IPv4 addresses blocked on port 443.
pub const DOH_IPV4: &[&str] = &[
    // Cloudflare
    "1.1.1.1",
    "1.0.0.1",
    // Google
    "8.8.8.8",
    "8.8.4.4",
    // Quad9
    "9.9.9.9",
    "149.112.112.112",
    // OpenDNS
    "208.67.222.222",
    "208.67.220.220",
    // AdGuard
    "94.140.14.14",
    "94.140.15.15",
    // NextDNS
    "45.90.28.0",
    "45.90.30.0",
];

/// Well-known public DNS-over-HTTPS resolver IPv6 addresses blocked on port 443.
pub const DOH_IPV6: &[&str] = &[
    // Cloudflare
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    // Google
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    // Quad9
    "2620:fe::fe",
    "2620:fe::9",
    // OpenDNS
    "2620:119:35::35",
    "2620:119:53::53",
    // AdGuard
    "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff",
    // NextDNS
    "2a07:a8c0::",
    "2a07:a8c1::",
];

/// Renders an atomic, idempotent nftables script that redirects DNS and blocks DoT/DoH bypasses.
pub fn render_ruleset(ipv4_dns_port: u16, ipv6_dns_port: Option<u16>, fwmark: u32) -> String {
    let mut out = render_teardown();
    let ipv4_set = DOH_IPV4.join(", ");
    let ipv6_set = DOH_IPV6.join(", ");

    let _ = writeln!(out);
    let _ = writeln!(out, "table inet {TABLE_NAME} {{");
    let _ = writeln!(out, "    chain dns_redirect {{");
    let _ = writeln!(out, "        type nat hook output priority dstnat; policy accept;");
    let _ = writeln!(out, "        meta mark {fwmark:#x} return");
    if ipv4_dns_port == 53 {
        let _ = writeln!(out, "        meta l4proto {{ tcp, udp }} th dport 53 ip daddr != 127.0.0.1 redirect to :53");
    } else {
        let _ = writeln!(out, "        meta l4proto {{ tcp, udp }} th dport 53 redirect to :{ipv4_dns_port}");
    }
    if let Some(port6) = ipv6_dns_port {
        if port6 == 53 {
            let _ = writeln!(out, "        meta l4proto {{ tcp, udp }} th dport 53 ip6 daddr != ::1 redirect to :53");
        } else {
            let _ = writeln!(out, "        meta l4proto {{ tcp, udp }} th dport 53 redirect to :{port6}");
        }
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    chain anti_bypass {{");
    let _ = writeln!(out, "        type filter hook output priority filter; policy accept;");
    let _ = writeln!(out, "        meta mark {fwmark:#x} return");
    if ipv6_dns_port.is_none() {
        let _ = writeln!(out, "        meta nfproto ipv6 meta l4proto {{ tcp, udp }} th dport 53 counter reject");
    }
    let _ = writeln!(out, "        meta l4proto {{ tcp, udp }} th dport 853 counter reject");
    let _ = writeln!(out, "        ip daddr {{ {ipv4_set} }} meta l4proto {{ tcp, udp }} th dport 443 counter reject");
    let _ = writeln!(out, "        ip6 daddr {{ {ipv6_set} }} meta l4proto {{ tcp, udp }} th dport 443 counter reject");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");

    out
}

/// Renders an idempotent nftables script that removes [`TABLE_NAME`] if present.
pub fn render_teardown() -> String {
    format!("table inet {TABLE_NAME}\ndelete table inet {TABLE_NAME}\n")
}

/// Abstraction over invoking `nft` so firewall logic can be tested without root privileges.
pub trait NftRunner: Send + Sync + std::fmt::Debug {
    /// Verifies that the `nft` tooling is installed and accessible.
    fn check_available(&self) -> Result<(), PlatformError>;

    /// Applies an nftables script atomically.
    fn apply_script(&self, script: &str) -> Result<(), PlatformError>;

    /// Returns whether the managed `inet bastion` nftables table currently exists.
    fn is_table_present(&self) -> Result<bool, PlatformError> {
        Ok(true)
    }
}

/// Default [`NftRunner`] executing the system `nft` binary.
#[derive(Debug, Default)]
pub struct SystemNftRunner;

impl SystemNftRunner {
    fn run_check(args: &[&str], command_label: &str) -> Result<(), PlatformError> {
        let output = match Command::new("nft").args(args).output() {
            Ok(output) => output,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(PlatformError::Unavailable("`nft` binary not found".to_owned()));
            }
            Err(err) => return Err(PlatformError::Io(err)),
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(PlatformError::CommandFailed { command: command_label.to_owned(), stderr });
        }

        Ok(())
    }
}

impl NftRunner for SystemNftRunner {
    fn check_available(&self) -> Result<(), PlatformError> {
        Self::run_check(&["--version"], "nft --version")?;
        Self::run_check(&["list", "tables"], "nft list tables")
    }

    fn apply_script(&self, script: &str) -> Result<(), PlatformError> {
        let mut child = match Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(PlatformError::Unavailable("`nft` binary not found".to_owned()));
            }
            Err(err) => return Err(PlatformError::Io(err)),
        };

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes())?;
        }

        let output = child.wait_with_output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(PlatformError::CommandFailed { command: "nft -f -".to_owned(), stderr });
        }

        Ok(())
    }

    fn is_table_present(&self) -> Result<bool, PlatformError> {
        let output = match Command::new("nft").args(["list", "table", "inet", TABLE_NAME]).output() {
            Ok(output) => output,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(PlatformError::Unavailable("`nft` binary not found".to_owned()));
            }
            Err(err) => return Err(PlatformError::Io(err)),
        };

        Ok(output.status.success())
    }
}

/// Manages the lifecycle of the `bastion` nftables ruleset.
#[derive(Debug)]
pub struct NftablesFirewall<R = SystemNftRunner> {
    runner: R,
    fwmark: u32,
    enabled: AtomicBool,
}

impl NftablesFirewall<SystemNftRunner> {
    /// Creates a firewall manager backed by [`SystemNftRunner`] and [`BYPASS_FWMARK`].
    pub fn new() -> Self {
        Self::with_runner(SystemNftRunner)
    }
}

impl Default for NftablesFirewall<SystemNftRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: NftRunner> NftablesFirewall<R> {
    /// Creates a firewall manager using a custom [`NftRunner`] and [`BYPASS_FWMARK`].
    pub fn with_runner(runner: R) -> Self {
        Self::with_runner_and_fwmark(runner, BYPASS_FWMARK)
    }

    /// Creates a firewall manager with an explicit bypass `fwmark`.
    pub fn with_runner_and_fwmark(runner: R, fwmark: u32) -> Self {
        Self { runner, fwmark, enabled: AtomicBool::new(false) }
    }

    /// Returns the socket mark value exempted from redirection and anti-bypass rules.
    pub fn fwmark(&self) -> u32 {
        self.fwmark
    }

    /// Checks whether `nft` is available on the host.
    pub fn check_available(&self) -> Result<(), PlatformError> {
        self.runner.check_available()
    }

    /// Atomically installs the DNS redirect and anti-bypass nftables table.
    pub fn enable(&self, ipv4_dns_port: u16, ipv6_dns_port: Option<u16>) -> Result<(), PlatformError> {
        let script = render_ruleset(ipv4_dns_port, ipv6_dns_port, self.fwmark);
        self.runner.apply_script(&script)?;
        self.enabled.store(true, Ordering::Release);
        Ok(())
    }

    /// Atomically removes the managed nftables table.
    pub fn disable(&self) -> Result<(), PlatformError> {
        let script = render_teardown();
        self.runner.apply_script(&script)?;
        self.enabled.store(false, Ordering::Release);
        Ok(())
    }

    /// Returns whether the managed nftables table is currently present in the kernel.
    pub fn is_table_present(&self) -> Result<bool, PlatformError> {
        self.runner.is_table_present()
    }

    /// Returns whether the firewall ruleset was last enabled without being disabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Debug, Default)]
    struct MockNftRunner {
        scripts: Mutex<Vec<String>>,
        fail_available: bool,
        fail_apply: bool,
    }

    impl NftRunner for MockNftRunner {
        fn check_available(&self) -> Result<(), PlatformError> {
            if self.fail_available { Err(PlatformError::Unavailable("mock unavailable".to_owned())) } else { Ok(()) }
        }

        fn apply_script(&self, script: &str) -> Result<(), PlatformError> {
            if self.fail_apply {
                return Err(PlatformError::CommandFailed {
                    command: "nft -f -".to_owned(),
                    stderr: "mock failure".to_owned(),
                });
            }
            self.scripts.lock().expect("mock lock").push(script.to_owned());
            Ok(())
        }
    }

    #[test]
    fn render_ruleset_non_53_ports_redirect_all_dns_including_loopback() {
        let script = render_ruleset(53535, Some(53536), BYPASS_FWMARK);
        assert!(script.starts_with("table inet bastion\ndelete table inet bastion\n"));
        assert!(script.contains("meta mark 0xb10c return"));
        assert!(script.contains("meta l4proto { tcp, udp } th dport 53 redirect to :53535"));
        assert!(script.contains("meta l4proto { tcp, udp } th dport 53 redirect to :53536"));
        assert!(!script.contains("ip daddr != 127.0.0.1"));
        assert!(!script.contains("ip6 daddr != ::1"));
        assert!(!script.contains("meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 counter reject"));
        assert!(script.contains("meta l4proto { tcp, udp } th dport 853 counter reject"));
        assert!(script.contains("1.1.1.1"));
        assert!(script.contains("2606:4700:4700::1111"));
    }

    #[test]
    fn render_ruleset_port_53_exempts_loopback_to_avoid_self_loop() {
        let script = render_ruleset(53, Some(53), BYPASS_FWMARK);
        assert!(script.contains("meta l4proto { tcp, udp } th dport 53 ip daddr != 127.0.0.1 redirect to :53"));
        assert!(script.contains("meta l4proto { tcp, udp } th dport 53 ip6 daddr != ::1 redirect to :53"));
    }

    #[test]
    fn render_ruleset_without_ipv6_rejects_outbound_ipv6_dns() {
        let script = render_ruleset(53535, None, BYPASS_FWMARK);
        assert!(script.contains("meta l4proto { tcp, udp } th dport 53 redirect to :53535"));
        assert!(!script.contains("ip6 daddr != ::1 redirect"));
        assert!(!script.contains("redirect to :53536"));
        assert!(script.contains("meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 counter reject"));
    }

    #[test]
    fn render_teardown_is_idempotent_delete() {
        assert_eq!(render_teardown(), "table inet bastion\ndelete table inet bastion\n");
    }

    #[test]
    fn firewall_tracks_state_across_enable_disable_and_errors() {
        let fw = NftablesFirewall::with_runner(MockNftRunner::default());
        assert!(!fw.is_enabled());
        assert_eq!(fw.fwmark(), BYPASS_FWMARK);
        fw.check_available().expect("available");

        fw.enable(5353, Some(5353)).expect("enable");
        assert!(fw.is_enabled());

        fw.disable().expect("disable");
        assert!(!fw.is_enabled());

        let recorded = fw.runner.scripts.lock().expect("mock lock");
        assert_eq!(recorded.len(), 2);
        assert!(recorded[0].contains("chain dns_redirect"));
        assert_eq!(recorded[1], render_teardown());
        drop(recorded);

        let failing_fw = NftablesFirewall::with_runner(MockNftRunner {
            scripts: Mutex::default(),
            fail_available: true,
            fail_apply: true,
        });
        assert!(failing_fw.check_available().is_err());
        assert!(failing_fw.enable(5353, None).is_err());
        assert!(!failing_fw.is_enabled());
    }
}
