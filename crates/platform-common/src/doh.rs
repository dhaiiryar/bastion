//! Well-known public DNS-over-HTTPS (`DoH`) resolver IP addresses blocked on port 443.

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

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn doh_ip_lists_parse_cleanly() {
        assert_ne!(DOH_IPV4, [] as [&str; 0]);
        assert_ne!(DOH_IPV6, [] as [&str; 0]);
        for ip in DOH_IPV4 {
            assert!(ip.parse::<Ipv4Addr>().is_ok(), "invalid IPv4 DoH entry: {ip}");
        }
        for ip in DOH_IPV6 {
            assert!(ip.parse::<Ipv6Addr>().is_ok(), "invalid IPv6 DoH entry: {ip}");
        }
    }
}
