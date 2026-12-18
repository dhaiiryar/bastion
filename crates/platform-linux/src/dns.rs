//! Local DNS forwarder and sinkhole for Linux website blocking (re-exported from `bastion-platform-common`).

pub use bastion_platform_common::dns::{
    DEFAULT_BLOCKED_TTL_SECS, DEFAULT_DNS_PORT, DnsConfig, DnsForwarder, discover_upstreams, parse_resolv_conf,
};

use crate::nftables::BYPASS_FWMARK;

/// Returns a [`DnsConfig`] preconfigured with the Linux nftables [`BYPASS_FWMARK`].
pub fn linux_dns_config() -> DnsConfig {
    DnsConfig::default().with_upstream_mark(BYPASS_FWMARK)
}
