//! Linux website and application blocking enforcers (`fanotify`, netlink `cn_proc`, DNS forwarder, nftables, and `/etc/hosts`).

pub mod app_identity;
pub mod app_policy;
pub mod browser_policy;
pub mod browser_process;
pub mod clock_guard;
pub mod desktop;
pub mod dns;
pub mod fanotify;
pub mod hosts;
pub mod immutable;
pub mod nftables;
pub mod proc_connector;
pub mod session_locker;
mod sys_poll;
pub mod tamper;
pub mod window_tracker;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use bastion_core::PolicySnapshot;
use bastion_platform::{PlatformError, WebBlocker, WebEnforcerKind, WebEnforcerStatus};
use tokio::runtime::{Handle, RuntimeFlavor};

pub use app_identity::{
    OwnedAppIdentity, ProcessKiller, Sha256Cache, SignalProcessKiller, inspect_process_in, scan_running_processes_in,
    sweep_blocked_processes_in,
};
pub use app_policy::{CompiledAppPolicy, is_essential_system_binary};
pub use browser_policy::{
    BrowserPolicyConfig, DEFAULT_CHROMIUM_EXTENSION_ID, DEFAULT_FIREFOX_EXTENSION_ID, DEFAULT_NMH_BINARY_PATH,
    DEFAULT_NMH_HOST_NAME, LinuxBrowserPolicyEnforcer,
};
pub use browser_process::{ProcfsBrowserController, classify_browser_name, detect_parent_browser};
pub use clock_guard::{BoottimeClockGuard, LinuxClockGuard};
pub use desktop::{DesktopResolver, parse_desktop_entry};
pub use dns::{
    DEFAULT_BLOCKED_TTL_SECS, DEFAULT_DNS_PORT, DnsConfig, DnsForwarder, discover_upstreams, linux_dns_config,
    parse_resolv_conf,
};
pub use fanotify::{FanotifyAppBlocker, FanotifyEventMeta, parse_event_metadata, parse_executable_mount_points};
pub use hosts::{BEGIN_MARKER, DEFAULT_HOSTS_PATH, END_MARKER, HostsWebBlocker, linux_hosts_blocker, render_hosts};
pub use immutable::{get_immutable, set_immutable, set_immutable_best_effort};
pub use nftables::{
    BYPASS_FWMARK, DOH_IPV4, DOH_IPV6, NftRunner, NftablesFirewall, SystemNftRunner, TABLE_NAME, render_ruleset,
    render_teardown,
};
pub use proc_connector::{ProcConnectorAppBlocker, build_mcast_op_packet, parse_proc_exec_pids};
pub use session_locker::{LogindRunner, LogindSession, LogindSessionLocker, SystemLogindRunner};
pub use tamper::LinuxTamperGuard;
pub use window_tracker::{LinuxWindowTracker, SystemWindowCommandRunner, WindowCommandRunner};

/// Linux [`WebBlocker`] combining a local [`DnsForwarder`] sinkhole with an [`NftablesFirewall`].
#[derive(Debug)]
pub struct DnsNftablesWebBlocker<R: NftRunner = SystemNftRunner> {
    policy: Arc<RwLock<PolicySnapshot>>,
    firewall: NftablesFirewall<R>,
    op_lock: Mutex<()>,
    dns: Mutex<Option<DnsForwarder>>,
    handle: Handle,
    listen_v4: SocketAddr,
    listen_v6: Option<SocketAddr>,
    active: AtomicBool,
    shut_down: AtomicBool,
}

impl DnsNftablesWebBlocker<SystemNftRunner> {
    /// Verifies `nft` availability and starts the DNS forwarder using [`SystemNftRunner`].
    pub async fn start(config: DnsConfig) -> Result<Self, PlatformError> {
        Self::start_with_runner(config, SystemNftRunner).await
    }
}

impl<R: NftRunner> DnsNftablesWebBlocker<R> {
    /// Verifies `nft` availability via `runner` and starts the local DNS forwarder.
    pub async fn start_with_runner(config: DnsConfig, runner: R) -> Result<Self, PlatformError> {
        let fwmark = config.upstream_mark.unwrap_or(BYPASS_FWMARK);
        let firewall = NftablesFirewall::with_runner_and_fwmark(runner, fwmark);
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

impl<R: NftRunner> WebBlocker for DnsNftablesWebBlocker<R> {
    fn apply(&self, policy: &PolicySnapshot) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().expect("enforcer op lock poisoned");
        if self.shut_down.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable("DNS enforcer is shut down".to_owned()));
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
        let _guard = self.op_lock.lock().expect("enforcer op lock poisoned");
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
            Some(v6) => format!("nftables table `{TABLE_NAME}` (v4 {}, v6 {v6})", self.listen_v4),
            None => format!("nftables table `{TABLE_NAME}` (v4 {}, IPv6 DNS blocked)", self.listen_v4),
        });

        WebEnforcerStatus {
            kind: WebEnforcerKind::DnsNftables,
            active,
            dns_listen_addr: Some(self.listen_v4.to_string()),
            detail,
        }
    }

    fn repair(&self, policy: &PolicySnapshot) -> Result<bool, PlatformError> {
        let _guard = self.op_lock.lock().expect("enforcer op lock poisoned");
        if self.shut_down.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable("DNS enforcer is shut down".to_owned()));
        }
        if policy.is_empty() {
            return Ok(false);
        }
        if self.firewall.is_table_present()? {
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
    use std::sync::atomic::AtomicBool;

    use bastion_core::{Block, BlockSettings, Mode};
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, RecordType};
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
    use jiff::civil::date;
    use tokio::net::UdpSocket;
    use uuid::Uuid;

    use super::*;

    #[derive(Debug, Default)]
    struct MockNftRunner {
        scripts: Arc<Mutex<Vec<String>>>,
        fail_available: bool,
        fail_apply: Arc<AtomicBool>,
        table_present: Arc<AtomicBool>,
    }

    impl NftRunner for MockNftRunner {
        fn check_available(&self) -> Result<(), PlatformError> {
            if self.fail_available { Err(PlatformError::Unavailable("mock unavailable".to_owned())) } else { Ok(()) }
        }

        fn apply_script(&self, script: &str) -> Result<(), PlatformError> {
            if self.fail_apply.load(Ordering::Acquire) {
                return Err(PlatformError::CommandFailed {
                    command: "nft -f -".to_owned(),
                    stderr: "mock apply failure".to_owned(),
                });
            }
            self.table_present.store(script.contains("chain dns_redirect"), Ordering::Release);
            self.scripts.lock().expect("mock lock").push(script.to_owned());
            Ok(())
        }

        fn is_table_present(&self) -> Result<bool, PlatformError> {
            Ok(self.table_present.load(Ordering::Acquire))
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

    #[tokio::test]
    async fn start_fails_early_when_nft_is_unavailable() {
        let runner = MockNftRunner { fail_available: true, ..MockNftRunner::default() };
        let err = DnsNftablesWebBlocker::start_with_runner(test_dns_config(), runner)
            .await
            .expect_err("unavailable nft must fail before starting DNS");
        assert!(matches!(err, PlatformError::Unavailable(_)));
    }

    #[tokio::test]
    async fn apply_enables_disables_and_shutdown_tears_down() {
        let scripts = Arc::new(Mutex::new(Vec::new()));
        let fail_apply = Arc::new(AtomicBool::new(false));
        let runner = MockNftRunner {
            scripts: Arc::clone(&scripts),
            fail_available: false,
            fail_apply: Arc::clone(&fail_apply),
            table_present: Arc::new(AtomicBool::new(false)),
        };

        let blocker = Arc::new(
            DnsNftablesWebBlocker::start_with_runner(test_dns_config(), runner)
                .await
                .expect("start DnsNftablesWebBlocker"),
        );

        let initial_status = blocker.status();
        assert_eq!(initial_status.kind, WebEnforcerKind::DnsNftables);
        assert!(!initial_status.active);
        assert_eq!(initial_status.dns_listen_addr, Some(blocker.listen_v4().to_string()));

        // Applying a non-empty policy enables nftables and sinks blocked DNS queries.
        let non_empty = snapshot(&["reddit.com"]);
        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.apply(&non_empty)).await.expect("join apply").expect("apply non-empty");
        assert!(blocker.status().active);

        // Verify live DNS sinkhole responds for blocked domain.
        let mut msg = Message::new(42, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query(Name::from_str("reddit.com.").expect("name"), RecordType::A));
        let query_bytes = msg.to_bytes().expect("encode");
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        sock.send_to(&query_bytes, blocker.listen_v4()).await.expect("send");
        let mut buf = [0u8; 512];
        let (len, _) = sock.recv_from(&mut buf).await.expect("recv");
        let reply = Message::from_bytes(&buf[..len]).expect("decode");
        assert_eq!(reply.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));

        // Applying an empty policy disables nftables and marks inactive.
        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.apply(&PolicySnapshot::default()))
            .await
            .expect("join empty apply")
            .expect("apply empty");
        assert!(!blocker.status().active);

        // Re-applying non-empty re-enables nftables.
        let non_empty_again = snapshot(&["news.com"]);
        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.apply(&non_empty_again))
            .await
            .expect("join re-apply")
            .expect("re-apply non-empty");
        assert!(blocker.status().active);

        // Shutdown disables nftables and stops the DNS forwarder cleanly.
        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.shutdown()).await.expect("join shutdown").expect("shutdown");
        assert!(!blocker.status().active);

        // Applying after shutdown returns an error.
        let after_shutdown = snapshot(&["reddit.com"]);
        assert!(matches!(blocker.apply(&after_shutdown), Err(PlatformError::Unavailable(_))));

        let recorded = scripts.lock().expect("lock scripts");
        assert_eq!(recorded.len(), 4);
        assert!(recorded[0].contains(&format!("redirect to :{}", blocker.listen_v4().port())));
        assert_eq!(recorded[1], render_teardown());
        assert!(recorded[2].contains(&format!("redirect to :{}", blocker.listen_v4().port())));
        assert_eq!(recorded[3], render_teardown());
    }

    #[tokio::test]
    async fn shutdown_stops_dns_even_if_firewall_teardown_fails() {
        let fail_apply = Arc::new(AtomicBool::new(false));
        let runner = MockNftRunner {
            scripts: Arc::default(),
            fail_available: false,
            fail_apply: Arc::clone(&fail_apply),
            table_present: Arc::new(AtomicBool::new(false)),
        };
        let blocker = Arc::new(
            DnsNftablesWebBlocker::start_with_runner(test_dns_config(), runner)
                .await
                .expect("start DnsNftablesWebBlocker"),
        );

        fail_apply.store(true, Ordering::Release);
        let b = Arc::clone(&blocker);
        let err = tokio::task::spawn_blocking(move || b.shutdown())
            .await
            .expect("join shutdown")
            .expect_err("teardown failure propagates");
        assert!(matches!(err, PlatformError::CommandFailed { .. }));
        assert!(!blocker.status().active);
        assert!(matches!(blocker.apply(&snapshot(&["reddit.com"])), Err(PlatformError::Unavailable(_))));
    }

    #[tokio::test]
    async fn apply_rolls_back_policy_and_preserves_active_state_on_firewall_failure() {
        let fail_apply = Arc::new(AtomicBool::new(false));
        let runner = MockNftRunner {
            scripts: Arc::default(),
            fail_available: false,
            fail_apply: Arc::clone(&fail_apply),
            table_present: Arc::new(AtomicBool::new(false)),
        };
        let blocker = Arc::new(
            DnsNftablesWebBlocker::start_with_runner(test_dns_config(), runner)
                .await
                .expect("start DnsNftablesWebBlocker"),
        );

        // Failing initial enable keeps policy empty and active false.
        fail_apply.store(true, Ordering::Release);
        let b = Arc::clone(&blocker);
        let err = tokio::task::spawn_blocking(move || b.apply(&snapshot(&["reddit.com"])))
            .await
            .expect("join apply")
            .expect_err("initial enable failure must propagate");
        assert!(matches!(err, PlatformError::CommandFailed { .. }));
        assert!(!blocker.status().active);
        assert!(blocker.policy.read().expect("read policy").is_empty());

        // Succeed enabling with reddit.com.
        fail_apply.store(false, Ordering::Release);
        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.apply(&snapshot(&["reddit.com"])))
            .await
            .expect("join apply")
            .expect("apply reddit.com");
        assert!(blocker.status().active);
        assert!(blocker.policy.read().expect("read policy").is_domain_blocked("reddit.com"));

        // Failing update to news.com rolls back to reddit.com and stays active.
        fail_apply.store(true, Ordering::Release);
        let b = Arc::clone(&blocker);
        let err = tokio::task::spawn_blocking(move || b.apply(&snapshot(&["news.com"])))
            .await
            .expect("join apply")
            .expect_err("enable failure must propagate");
        assert!(matches!(err, PlatformError::CommandFailed { .. }));
        assert!(blocker.status().active);
        {
            let policy = blocker.policy.read().expect("read policy");
            assert!(policy.is_domain_blocked("reddit.com"));
            assert!(!policy.is_domain_blocked("news.com"));
        }

        // Failing disable (empty policy) preserves blocking policy and active true.
        let b = Arc::clone(&blocker);
        let err = tokio::task::spawn_blocking(move || b.apply(&PolicySnapshot::default()))
            .await
            .expect("join apply")
            .expect_err("disable failure must propagate");
        assert!(matches!(err, PlatformError::CommandFailed { .. }));
        assert!(blocker.status().active);
        assert!(blocker.policy.read().expect("read policy").is_domain_blocked("reddit.com"));

        fail_apply.store(false, Ordering::Release);
        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.shutdown()).await.expect("join shutdown").expect("shutdown");
    }

    #[tokio::test]
    async fn repair_restores_deleted_nftables_table() {
        let scripts = Arc::new(Mutex::new(Vec::new()));
        let table_present = Arc::new(AtomicBool::new(false));
        let runner = MockNftRunner {
            scripts: Arc::clone(&scripts),
            fail_available: false,
            fail_apply: Arc::new(AtomicBool::new(false)),
            table_present: Arc::clone(&table_present),
        };

        let blocker = Arc::new(
            DnsNftablesWebBlocker::start_with_runner(test_dns_config(), runner)
                .await
                .expect("start DnsNftablesWebBlocker"),
        );

        let policy = snapshot(&["reddit.com"]);
        let b = Arc::clone(&blocker);
        let p = policy.clone();
        tokio::task::spawn_blocking(move || b.apply(&p)).await.expect("join apply").expect("apply");
        assert!(table_present.load(Ordering::Acquire));

        // When table is intact, repair is a no-op returning false.
        let b = Arc::clone(&blocker);
        let p = policy.clone();
        assert!(!tokio::task::spawn_blocking(move || b.repair(&p)).await.expect("join repair").expect("repair"));

        // Empty policy does not repair even if table is absent.
        table_present.store(false, Ordering::Release);
        let b = Arc::clone(&blocker);
        assert!(
            !tokio::task::spawn_blocking(move || b.repair(&PolicySnapshot::default()))
                .await
                .expect("join empty repair")
                .expect("empty repair")
        );

        // Simulate external `nft delete table inet bastion` while policy is active.
        let b = Arc::clone(&blocker);
        let p = policy.clone();
        assert!(
            tokio::task::spawn_blocking(move || b.repair(&p))
                .await
                .expect("join repair")
                .expect("repair deleted table")
        );
        assert!(table_present.load(Ordering::Acquire));
        assert!(blocker.status().active);
        assert_eq!(scripts.lock().expect("lock scripts").len(), 2);

        let b = Arc::clone(&blocker);
        tokio::task::spawn_blocking(move || b.shutdown()).await.expect("join shutdown").expect("shutdown");

        let b = Arc::clone(&blocker);
        let p = policy.clone();
        let err = tokio::task::spawn_blocking(move || b.repair(&p))
            .await
            .expect("join repair after shutdown")
            .expect_err("repair after shutdown must fail");
        assert!(matches!(err, PlatformError::Unavailable(_)));
    }
}
