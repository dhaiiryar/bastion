//! Raw IPv4/IPv6 UDP DNS packet parsing, `DoT`/`DoH` leak blocking, and local sinkhole reply synthesis.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use bastion_core::WebRule;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};

use crate::{MobileFfiError, doh};

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const IPV6_HOP_BY_HOP: u8 = 0;
const IPV6_ROUTING: u8 = 43;
#[cfg(test)]
const IPV6_FRAGMENT: u8 = 44;
const IPV6_DEST_OPTIONS: u8 = 60;
const DNS_PORT: u16 = 53;
const DOT_PORT: u16 = 853;
const DOH_PORT: u16 = 443;
const BLOCKED_TTL_SECS: u32 = 5;
const MAX_IPV6_EXT_HEADERS: usize = 8;

/// Action the Android `VpnService` TUN loop should take for a raw packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TunPacketAction {
    /// Write `packet` directly back to the TUN interface (local sinkhole reply).
    ReplyLocal,
    /// Forward `dns_query` over a `VpnService.protect()`-ed UDP socket to the upstream resolver,
    /// then wrap the response with [`build_tun_dns_reply`].
    ForwardDns,
    /// Drop the packet without forwarding outside the tunnel.
    Drop,
}

/// Decision returned for one raw IP packet read from the Android TUN fd.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TunPacketResult {
    pub action: TunPacketAction,
    /// Synthesized IPv4/IPv6 UDP reply when `action == ReplyLocal`.
    pub packet: Vec<u8>,
    /// Raw DNS query payload when `action == ForwardDns`.
    pub dns_query: Vec<u8>,
    /// Domain that triggered blocking, when applicable.
    pub matched_domain: Option<String>,
    /// Short machine-readable reason for drops or blocks.
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedIpUdp {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload_start: usize,
    payload_end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedIpTransport {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    payload_start: usize,
    payload_end: usize,
}

/// Evaluates one raw IPv4 or IPv6 packet from the Android TUN interface against `blocked_rules`.
///
/// Direct `DoT` (port 853), known `DoH` resolver traffic (port 443 TCP/UDP), stray direct DNS
/// queries addressed outside `vpn_dns_ipv4`/`vpn_dns_ipv6`, fragmented IPv6 packets, and
/// unhandled IPv6/IPv4 packets are dropped so nothing leaks outside the local sinkhole.
#[uniffi::export]
pub fn process_tun_packet(
    packet: Vec<u8>,
    blocked_rules: Vec<String>,
    vpn_dns_ipv4: String,
    vpn_dns_ipv6: String,
) -> TunPacketResult {
    let Some(parsed) = parse_ip_transport(&packet) else {
        return drop_result("malformed_or_unsupported_ip");
    };

    if parsed.dst_port == DOT_PORT {
        return drop_result("dot_blocked");
    }
    if parsed.dst_port == DOH_PORT && is_known_doh_ip(parsed.dst_ip) {
        return drop_result("doh_blocked");
    }

    if parsed.protocol != PROTO_UDP || parsed.dst_port != DNS_PORT {
        let reason = match parsed.dst_ip {
            IpAddr::V6(_) => "ipv6_unhandled",
            IpAddr::V4(_) => "unhandled_packet",
        };
        return drop_result(reason);
    }

    let dns_bytes = &packet[parsed.payload_start..parsed.payload_end];
    let Ok(req) = Message::from_vec(dns_bytes) else {
        return drop_result("malformed_dns");
    };
    if req.message_type != MessageType::Query || req.op_code != OpCode::Query || req.queries.is_empty() {
        return drop_result("invalid_dns_query");
    }

    let rules: Vec<WebRule> = blocked_rules.iter().filter_map(|raw| WebRule::from_str(raw).ok()).collect();
    if let Some((matched_query, matched_domain)) = first_blocked_query(&req, &rules) {
        let Some(reply_dns) = build_blocked_dns_reply(&req, matched_query) else {
            return drop_result("dns_encode_failed");
        };
        let Ok(reply_pkt) = build_udp_reply_packet(
            ParsedIpUdp {
                src_ip: parsed.src_ip,
                dst_ip: parsed.dst_ip,
                src_port: parsed.src_port,
                dst_port: parsed.dst_port,
                payload_start: parsed.payload_start,
                payload_end: parsed.payload_end,
            },
            &reply_dns,
        ) else {
            return drop_result("reply_encode_failed");
        };
        return TunPacketResult {
            action: TunPacketAction::ReplyLocal,
            packet: reply_pkt,
            dns_query: Vec::new(),
            matched_domain: Some(matched_domain),
            reason: "domain_blocked".to_owned(),
        };
    }

    let expected_v4 = vpn_dns_ipv4.parse::<Ipv4Addr>().ok().map(IpAddr::V4);
    let expected_v6 = vpn_dns_ipv6.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    if Some(parsed.dst_ip) != expected_v4 && Some(parsed.dst_ip) != expected_v6 {
        let reason = match parsed.dst_ip {
            IpAddr::V6(_) => "ipv6_direct_dns_bypass",
            IpAddr::V4(_) => "ipv4_direct_dns_bypass",
        };
        return drop_result(reason);
    }

    TunPacketResult {
        action: TunPacketAction::ForwardDns,
        packet: Vec::new(),
        dns_query: dns_bytes.to_vec(),
        matched_domain: None,
        reason: "allowed_dns".to_owned(),
    }
}

/// Wraps an upstream DNS response payload back into a swapped IPv4/UDP or IPv6/UDP TUN reply packet.
#[uniffi::export]
pub fn build_tun_dns_reply(request_packet: Vec<u8>, dns_response: Vec<u8>) -> Result<Vec<u8>, MobileFfiError> {
    let parsed = parse_ip_transport(&request_packet).filter(|p| p.protocol == PROTO_UDP).ok_or_else(|| {
        MobileFfiError::Packet { detail: "request packet is not a valid IPv4/IPv6 UDP packet".into() }
    })?;
    build_udp_reply_packet(
        ParsedIpUdp {
            src_ip: parsed.src_ip,
            dst_ip: parsed.dst_ip,
            src_port: parsed.src_port,
            dst_port: parsed.dst_port,
            payload_start: parsed.payload_start,
            payload_end: parsed.payload_end,
        },
        &dns_response,
    )
}

fn drop_result(reason: &str) -> TunPacketResult {
    TunPacketResult {
        action: TunPacketAction::Drop,
        packet: Vec::new(),
        dns_query: Vec::new(),
        matched_domain: None,
        reason: reason.to_owned(),
    }
}

fn is_known_doh_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => doh::DOH_IPV4.iter().any(|entry| entry.parse::<Ipv4Addr>().ok() == Some(v4)),
        IpAddr::V6(v6) => doh::DOH_IPV6.iter().any(|entry| entry.parse::<Ipv6Addr>().ok() == Some(v6)),
    }
}

fn first_blocked_query<'a>(req: &'a Message, rules: &[WebRule]) -> Option<(&'a Query, String)> {
    for query in &req.queries {
        let host = query.name().to_utf8();
        let normalized = host.trim_end_matches('.').to_ascii_lowercase();
        if rules.iter().any(|rule| rule.matches_domain(&normalized)) {
            return Some((query, normalized));
        }
    }
    None
}

fn build_blocked_dns_reply(req: &Message, query: &Query) -> Option<Vec<u8>> {
    let mut resp = Message::response(req.id, req.op_code);
    resp.metadata.recursion_desired = req.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = ResponseCode::NoError;
    resp.add_query(query.clone());

    if let Some(req_edns) = &req.edns {
        let mut edns = Edns::new();
        edns.set_max_payload(req_edns.max_payload());
        resp.set_edns(edns);
    }

    if query.query_class() == DNSClass::IN {
        match query.query_type() {
            RecordType::A => {
                resp.add_answer(Record::from_rdata(
                    query.name().clone(),
                    BLOCKED_TTL_SECS,
                    RData::A(A(Ipv4Addr::UNSPECIFIED)),
                ));
            }
            RecordType::AAAA => {
                resp.add_answer(Record::from_rdata(
                    query.name().clone(),
                    BLOCKED_TTL_SECS,
                    RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                ));
            }
            _ => {}
        }
    }

    let mut bytes = Vec::with_capacity(512);
    let mut encoder = BinEncoder::new(&mut bytes);
    encoder.set_max_size(req.max_payload());
    resp.emit(&mut encoder).ok()?;
    Some(bytes)
}

fn parse_ip_transport(packet: &[u8]) -> Option<ParsedIpTransport> {
    let version = packet.first()? >> 4;
    match version {
        4 => parse_ipv4_transport(packet),
        6 => parse_ipv6_transport(packet),
        _ => None,
    }
}

fn parse_ipv4_transport(packet: &[u8]) -> Option<ParsedIpTransport> {
    if packet.len() < 20 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < ihl || total_len > packet.len() {
        return None;
    }
    // Reject fragmented IPv4 packets so split DNS/DoT headers cannot bypass inspection.
    let frag_field = u16::from_be_bytes([packet[6], packet[7]]);
    if (frag_field & 0x3fff) != 0 {
        return None;
    }
    let protocol = packet[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]));
    let l4 = &packet[ihl..total_len];
    parse_l4(src_ip, dst_ip, protocol, l4, ihl)
}

fn parse_ipv6_transport(packet: &[u8]) -> Option<ParsedIpTransport> {
    if packet.len() < 40 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let end = 40usize.checked_add(payload_len)?;
    if end > packet.len() {
        return None;
    }
    let src_bytes: [u8; 16] = packet[8..24].try_into().ok()?;
    let dst_bytes: [u8; 16] = packet[24..40].try_into().ok()?;
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));

    let mut next_header = packet[6];
    let mut offset = 40usize;
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        if next_header == PROTO_TCP || next_header == PROTO_UDP {
            return parse_l4(src_ip, dst_ip, next_header, &packet[offset..end], offset);
        }
        if matches!(next_header, IPV6_HOP_BY_HOP | IPV6_ROUTING | IPV6_DEST_OPTIONS) {
            if offset + 2 > end {
                return None;
            }
            let ext_next = packet[offset];
            let ext_len = (usize::from(packet[offset + 1]) + 1) * 8;
            offset = offset.checked_add(ext_len)?;
            if offset > end {
                return None;
            }
            next_header = ext_next;
            continue;
        }
        // Drops Fragment (44), No-Next-Header (59), and unknown extension headers conservatively.
        return None;
    }
    None
}

fn parse_l4(src_ip: IpAddr, dst_ip: IpAddr, protocol: u8, l4: &[u8], l4_offset: usize) -> Option<ParsedIpTransport> {
    match protocol {
        PROTO_UDP => {
            if l4.len() < 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let udp_len = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
            if udp_len < 8 || udp_len > l4.len() {
                return None;
            }
            Some(ParsedIpTransport {
                src_ip,
                dst_ip,
                protocol,
                src_port,
                dst_port,
                payload_start: l4_offset + 8,
                payload_end: l4_offset + udp_len,
            })
        }
        PROTO_TCP => {
            if l4.len() < 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let data_offset = usize::from(l4[12] >> 4) * 4;
            if data_offset < 20 || data_offset > l4.len() {
                return None;
            }
            Some(ParsedIpTransport {
                src_ip,
                dst_ip,
                protocol,
                src_port,
                dst_port,
                payload_start: l4_offset + data_offset,
                payload_end: l4_offset + l4.len(),
            })
        }
        _ => None,
    }
}

fn build_udp_reply_packet(req: ParsedIpUdp, payload: &[u8]) -> Result<Vec<u8>, MobileFfiError> {
    let udp_len = 8usize
        .checked_add(payload.len())
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| MobileFfiError::Packet { detail: "UDP reply payload exceeds u16 length".into() })?;

    match (req.src_ip, req.dst_ip) {
        (IpAddr::V4(req_src), IpAddr::V4(req_dst)) => {
            let total_len = 20u16
                .checked_add(udp_len)
                .ok_or_else(|| MobileFfiError::Packet { detail: "IPv4 reply exceeds u16 length".into() })?;
            let mut pkt = vec![0u8; usize::from(total_len)];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = PROTO_UDP;
            pkt[12..16].copy_from_slice(&req_dst.octets());
            pkt[16..20].copy_from_slice(&req_src.octets());
            let ip_cksum = ones_complement_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

            pkt[20..22].copy_from_slice(&req.dst_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&req.src_port.to_be_bytes());
            pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
            pkt[28..].copy_from_slice(payload);
            let udp_cksum = ipv4_udp_checksum(req_dst, req_src, &pkt[20..]);
            pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());
            Ok(pkt)
        }
        (IpAddr::V6(req_src), IpAddr::V6(req_dst)) => {
            let mut pkt = vec![0u8; 40 + usize::from(udp_len)];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
            pkt[6] = PROTO_UDP;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&req_dst.octets());
            pkt[24..40].copy_from_slice(&req_src.octets());

            pkt[40..42].copy_from_slice(&req.dst_port.to_be_bytes());
            pkt[42..44].copy_from_slice(&req.src_port.to_be_bytes());
            pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
            pkt[48..].copy_from_slice(payload);
            let udp_cksum = ipv6_udp_checksum(req_dst, req_src, &pkt[40..]);
            pkt[46..48].copy_from_slice(&udp_cksum.to_be_bytes());
            Ok(pkt)
        }
        _ => Err(MobileFfiError::Packet { detail: "mismatched IP address families".into() }),
    }
}

fn sum_words(mut acc: u32, data: &[u8]) -> u32 {
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        acc += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = remainder.first() {
        acc += u32::from(last) << 8;
    }
    acc
}

fn finalize_checksum(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !u16::try_from(acc).expect("folded checksum fits in u16")
}

fn ones_complement_checksum(header: &[u8]) -> u16 {
    finalize_checksum(sum_words(0, header))
}

fn ipv4_udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let udp_len = u16::try_from(udp_segment.len()).expect("caller bounds UDP length to u16");
    let mut acc = 0u32;
    acc = sum_words(acc, &src.octets());
    acc = sum_words(acc, &dst.octets());
    acc += u32::from(PROTO_UDP);
    acc += u32::from(udp_len);
    acc = sum_words(acc, udp_segment);
    let cksum = finalize_checksum(acc);
    if cksum == 0 { 0xffff } else { cksum }
}

fn ipv6_udp_checksum(src: Ipv6Addr, dst: Ipv6Addr, udp_segment: &[u8]) -> u16 {
    let udp_len = u32::try_from(udp_segment.len()).expect("caller bounds UDP length to u32");
    let mut acc = 0u32;
    acc = sum_words(acc, &src.octets());
    acc = sum_words(acc, &dst.octets());
    acc += udp_len >> 16;
    acc += udp_len & 0xffff;
    acc += u32::from(PROTO_UDP);
    acc = sum_words(acc, udp_segment);
    let cksum = finalize_checksum(acc);
    // RFC 8200 section 8.1: zero UDP checksum over IPv6 must be transmitted as 0xffff.
    if cksum == 0 { 0xffff } else { cksum }
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::Name;

    use super::*;

    const VPN_DNS_V4: &str = "10.111.222.1";
    const VPN_DNS_V6: &str = "fd00:b457:10::1";

    fn dns_query_bytes(id: u16, name: &str, rtype: RecordType) -> Vec<u8> {
        let mut msg = Message::query();
        msg.metadata.id = id;
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_str(name).unwrap(), rtype));
        msg.to_vec().unwrap()
    }

    fn wrap_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = u16::try_from(8 + payload.len()).unwrap();
        let total_len = 20 + udp_len;
        let mut pkt = vec![0u8; usize::from(total_len)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = PROTO_UDP;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_cksum = ones_complement_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let udp_cksum = ipv4_udp_checksum(src, dst, &pkt[20..]);
        pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());
        pkt
    }

    fn wrap_ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = u16::try_from(8 + payload.len()).unwrap();
        let mut pkt = vec![0u8; 40 + usize::from(udp_len)];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
        pkt[6] = PROTO_UDP;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
        pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
        pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
        pkt[48..].copy_from_slice(payload);
        let udp_cksum = ipv6_udp_checksum(src, dst, &pkt[40..]);
        pkt[46..48].copy_from_slice(&udp_cksum.to_be_bytes());
        pkt
    }

    fn wrap_ipv6_tcp(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 60];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
        pkt[6] = PROTO_TCP;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
        pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
        pkt[52] = 0x50;
        pkt
    }

    #[test]
    fn blocks_ipv4_and_ipv6_dns_queries_with_valid_checksums() {
        let client_v4 = Ipv4Addr::new(10, 111, 222, 2);
        let dns_v4 = VPN_DNS_V4.parse().unwrap();
        let query_a = dns_query_bytes(0x1234, "www.blocked.test.", RecordType::A);
        let pkt_v4 = wrap_ipv4_udp(client_v4, dns_v4, 41234, DNS_PORT, &query_a);

        let res = process_tun_packet(pkt_v4, vec!["blocked.test".into()], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(res.action, TunPacketAction::ReplyLocal);
        assert_eq!(res.matched_domain.as_deref(), Some("www.blocked.test"));
        assert_eq!(ones_complement_checksum(&res.packet[..20]), 0);
        let reply_msg = Message::from_vec(&res.packet[28..]).unwrap();
        assert_eq!(reply_msg.id, 0x1234);
        assert_eq!(reply_msg.response_code, ResponseCode::NoError);
        assert_eq!(reply_msg.answers.len(), 1);
        assert_eq!(reply_msg.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));

        let client_v6: Ipv6Addr = "fd00:b457:10::2".parse().unwrap();
        let dns_v6: Ipv6Addr = VPN_DNS_V6.parse().unwrap();
        let query_aaaa = dns_query_bytes(0x5678, "blocked.test.", RecordType::AAAA);
        let pkt_v6 = wrap_ipv6_udp(client_v6, dns_v6, 51234, DNS_PORT, &query_aaaa);

        let res_v6 = process_tun_packet(pkt_v6, vec!["blocked.test".into()], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(res_v6.action, TunPacketAction::ReplyLocal);
        let udp_cksum = u16::from_be_bytes([res_v6.packet[46], res_v6.packet[47]]);
        assert_ne!(udp_cksum, 0);
        let mut zeroed_seg = res_v6.packet[40..].to_vec();
        zeroed_seg[6..8].copy_from_slice(&[0, 0]);
        assert_eq!(ipv6_udp_checksum(dns_v6, client_v6, &zeroed_seg), udp_cksum);
        let reply_v6 = Message::from_vec(&res_v6.packet[48..]).unwrap();
        assert_eq!(reply_v6.answers[0].data, RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)));
    }

    #[test]
    fn forwards_allowed_dns_and_wraps_reply() {
        let client_v4 = Ipv4Addr::new(10, 111, 222, 2);
        let dns_v4 = VPN_DNS_V4.parse().unwrap();
        let query = dns_query_bytes(0x4321, "allowed.example.", RecordType::A);
        let req_pkt = wrap_ipv4_udp(client_v4, dns_v4, 42000, DNS_PORT, &query);

        let res =
            process_tun_packet(req_pkt.clone(), vec!["blocked.test".into()], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(res.action, TunPacketAction::ForwardDns);
        assert_eq!(res.dns_query, query);

        let wrapped = build_tun_dns_reply(req_pkt, query).unwrap();
        assert_eq!(&wrapped[12..16], &dns_v4.octets());
        assert_eq!(&wrapped[16..20], &client_v4.octets());
        assert_eq!(u16::from_be_bytes([wrapped[20], wrapped[21]]), DNS_PORT);
        assert_eq!(u16::from_be_bytes([wrapped[22], wrapped[23]]), 42000);
    }

    #[test]
    fn drops_dot_doh_direct_dns_bypass_and_unhandled_ipv6() {
        let client_v4 = Ipv4Addr::new(10, 111, 222, 2);
        let client_v6: Ipv6Addr = "fd00:b457:10::2".parse().unwrap();
        let query = dns_query_bytes(1, "allowed.example.", RecordType::A);

        // Direct IPv4 UDP/53 bypass to 8.8.8.8 is dropped rather than leaked.
        let direct_v4 = wrap_ipv4_udp(client_v4, Ipv4Addr::new(8, 8, 8, 8), 40000, DNS_PORT, &query);
        let r1 = process_tun_packet(direct_v4, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(r1.action, TunPacketAction::Drop);
        assert_eq!(r1.reason, "ipv4_direct_dns_bypass");

        // Direct IPv6 UDP/53 bypass to Google IPv6 DNS is dropped.
        let direct_v6 = wrap_ipv6_udp(client_v6, "2001:4860:4860::8888".parse().unwrap(), 40000, DNS_PORT, &query);
        let r2 = process_tun_packet(direct_v6, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(r2.action, TunPacketAction::Drop);
        assert_eq!(r2.reason, "ipv6_direct_dns_bypass");

        // DoT TCP/853 over IPv6 is dropped.
        let dot_v6 = wrap_ipv6_tcp(client_v6, "2001:4860:4860::8888".parse().unwrap(), 40001, DOT_PORT);
        let r3 = process_tun_packet(dot_v6, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(r3.action, TunPacketAction::Drop);
        assert_eq!(r3.reason, "dot_blocked");

        // DoH TCP/443 and UDP/443 (QUIC) to Cloudflare IPv6 resolver are dropped.
        let doh_tcp = wrap_ipv6_tcp(client_v6, "2606:4700:4700::1111".parse().unwrap(), 40002, DOH_PORT);
        let r4 = process_tun_packet(doh_tcp, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(r4.action, TunPacketAction::Drop);
        assert_eq!(r4.reason, "doh_blocked");

        let doh_quic = wrap_ipv6_udp(client_v6, "2606:4700:4700::1111".parse().unwrap(), 40003, DOH_PORT, b"quic");
        let r5 = process_tun_packet(doh_quic, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(r5.action, TunPacketAction::Drop);
        assert_eq!(r5.reason, "doh_blocked");

        // Unhandled IPv6 UDP traffic (non-DNS, non-DoH) is dropped cleanly.
        let stray_v6 = wrap_ipv6_udp(client_v6, "2001:db8::1".parse().unwrap(), 40004, 12345, b"hi");
        let r6 = process_tun_packet(stray_v6, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(r6.action, TunPacketAction::Drop);
        assert_eq!(r6.reason, "ipv6_unhandled");
    }

    #[test]
    fn handles_ipv6_extension_headers_and_drops_fragments() {
        let client_v6: Ipv6Addr = "fd00:b457:10::2".parse().unwrap();
        let dns_v6: Ipv6Addr = VPN_DNS_V6.parse().unwrap();
        let query = dns_query_bytes(9, "blocked.test.", RecordType::AAAA);
        let base = wrap_ipv6_udp(client_v6, dns_v6, 50000, DNS_PORT, &query);

        // Insert an 8-byte Destination Options header (next=UDP, hdr_ext_len=0 => 8 bytes).
        let mut with_ext = Vec::with_capacity(base.len() + 8);
        with_ext.extend_from_slice(&base[..40]);
        let new_payload_len = u16::from_be_bytes([base[4], base[5]]) + 8;
        with_ext[4..6].copy_from_slice(&new_payload_len.to_be_bytes());
        with_ext[6] = IPV6_DEST_OPTIONS;
        with_ext.extend_from_slice(&[PROTO_UDP, 0, 1, 4, 0, 0, 0, 0]);
        with_ext.extend_from_slice(&base[40..]);
        let res = process_tun_packet(with_ext, vec!["blocked.test".into()], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(res.action, TunPacketAction::ReplyLocal);

        // Fragment header must be dropped so split DNS cannot evade filtering.
        let mut frag = base.clone();
        frag[6] = IPV6_FRAGMENT;
        let res_frag = process_tun_packet(frag, vec!["blocked.test".into()], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(res_frag.action, TunPacketAction::Drop);
    }

    #[test]
    fn multi_question_query_answers_the_blocked_question() {
        let client_v4 = Ipv4Addr::new(10, 111, 222, 2);
        let dns_v4 = VPN_DNS_V4.parse().unwrap();
        let mut msg = Message::query();
        msg.metadata.id = 0x7777;
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_str("allowed.test.").unwrap(), RecordType::A));
        msg.add_query(Query::query(Name::from_str("blocked.test.").unwrap(), RecordType::A));
        let pkt = wrap_ipv4_udp(client_v4, dns_v4, 44444, DNS_PORT, &msg.to_vec().unwrap());

        let res = process_tun_packet(pkt, vec!["blocked.test".into()], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(res.action, TunPacketAction::ReplyLocal);
        assert_eq!(res.matched_domain.as_deref(), Some("blocked.test"));
        let reply = Message::from_vec(&res.packet[28..]).unwrap();
        assert_eq!(reply.queries.len(), 1);
        assert_eq!(reply.queries[0].name().to_utf8(), "blocked.test.");
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(reply.answers[0].name.to_utf8(), "blocked.test.");
        assert_eq!(reply.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));
    }
}
