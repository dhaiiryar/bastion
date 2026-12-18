//! Shared OS-agnostic enforcement building blocks for platform backends.

pub mod dns;
pub mod doh;
pub mod hosts;
pub mod sha256;

pub use dns::{
    DEFAULT_BLOCKED_TTL_SECS, DEFAULT_DNS_PORT, DnsConfig, DnsForwarder, discover_upstreams, parse_resolv_conf,
};
pub use doh::{DOH_IPV4, DOH_IPV6};
pub use hosts::{BEGIN_MARKER, DEFAULT_HOSTS_PATH, END_MARKER, HostsWebBlocker, render_hosts};
pub use sha256::{Sha256Cache, hash_file_sha256};
