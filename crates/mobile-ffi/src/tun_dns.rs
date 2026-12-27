//! Raw IPv4/IPv6 UDP DNS packet parsing, `DoT`/`DoH`/`TCP-DNS` leak blocking, and local sinkhole reply synthesis.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::{Arc, LazyLock, RwLock};

use bastion_core::{Block, BlockId, PolicySnapshot, RuntimeBlockState, WebRule};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
use jiff::Timestamp;

use crate::{MobileFfiError, doh, parse_json, resolve_timezone};

pub(crate) const PROTO_TCP: u8 = 6;
pub(crate) const PROTO_UDP: u8 = 17;
const IPV6_HOP_BY_HOP: u8 = 0;
const IPV6_ROUTING: u8 = 43;
#[cfg(test)]
const IPV6_FRAGMENT: u8 = 44;
const IPV6_DEST_OPTIONS: u8 = 60;
pub(crate) const DNS_PORT: u16 = 53;
pub(crate) const DOT_PORT: u16 = 853;
pub(crate) const DOH_PORT: u16 = 443;
pub(crate) const TCP_FLAG_SYN: u8 = 0x02;
pub(crate) const TCP_FLAG_RST: u8 = 0x04;
pub(crate) const TCP_FLAG_ACK: u8 = 0x10;
const BLOCKED_TTL_SECS: u32 = 5;
const MAX_IPV6_EXT_HEADERS: usize = 8;

/// Action the Android `VpnService` TUN loop should take for a raw packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TunPacketAction {
    /// Write `packet` directly back to the TUN interface (local sinkhole reply or TCP RST).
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
    /// Synthesized IPv4/IPv6 UDP DNS reply (or TCP RST) when `action == ReplyLocal`.
    pub packet: Vec<u8>,
    /// Raw DNS query payload when `action == ForwardDns`.
    pub dns_query: Vec<u8>,
    /// Domain that triggered blocking, when applicable.
    pub matched_domain: Option<String>,
    /// Short machine-readable reason for drops or blocks.
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParsedIpUdp {
    pub(crate) src_ip: IpAddr,
    pub(crate) dst_ip: IpAddr,
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParsedIpTransport {
    pub(crate) src_ip: IpAddr,
    pub(crate) dst_ip: IpAddr,
    pub(crate) protocol: u8,
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    pub(crate) tcp_seq: u32,
    pub(crate) tcp_ack: u32,
    pub(crate) tcp_flags: u8,
    pub(crate) payload_start: usize,
    pub(crate) payload_end: usize,
}

impl ParsedIpTransport {
    pub(crate) fn to_udp_meta(self) -> ParsedIpUdp {
        ParsedIpUdp { src_ip: self.src_ip, dst_ip: self.dst_ip, src_port: self.src_port, dst_port: self.dst_port }
    }

    pub(crate) fn payload_len(self) -> usize {
        self.payload_end.saturating_sub(self.payload_start)
    }
}

#[derive(Debug, Clone)]
enum CachedMatcher {
    Snapshot(Arc<PolicySnapshot>),
    Rules(Arc<[WebRule]>),
}

impl CachedMatcher {
    fn is_domain_blocked(&self, host: &str) -> bool {
        match self {
            Self::Snapshot(snap) => snap.is_domain_blocked(host),
            Self::Rules(rules) => rules.iter().any(|rule| rule.matches_domain(host)),
        }
    }
}

/// Stateful DNS policy engine that caches parsed `bastion-core` rules across packets.
#[derive(Debug, uniffi::Object)]
pub struct TunDnsEngine {
    matcher: RwLock<CachedMatcher>,
}

impl Default for TunDnsEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[uniffi::export]
impl TunDnsEngine {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self { matcher: RwLock::new(CachedMatcher::Rules(Arc::from([]))) }
    }

    /// Replaces cached rules with raw blocklist rule strings.
    pub fn update_blocked_rules(&self, blocked_rules: Vec<String>) {
        let parsed: Arc<[WebRule]> =
            blocked_rules.iter().filter_map(|raw| WebRule::from_str(raw).ok()).collect::<Vec<_>>().into();
        if let Ok(mut guard) = self.matcher.write() {
            *guard = CachedMatcher::Rules(parsed);
        }
    }

    /// Replaces the cached policy with a full `bastion-core` [`PolicySnapshot`] (supporting
    /// both blocklist and allowlist modes, schedules, allowance exemptions, and Pomodoro breaks).
    pub fn update_policy(
        &self,
        blocks_json: String,
        allowance_remaining_ids: Vec<String>,
        on_break_ids: Vec<String>,
        now_epoch_secs: i64,
        tz_id: Option<String>,
    ) -> Result<(), MobileFfiError> {
        let snapshot = build_policy_snapshot(
            &blocks_json,
            &allowance_remaining_ids,
            &on_break_ids,
            now_epoch_secs,
            tz_id.as_deref(),
        )?;
        if let Ok(mut guard) = self.matcher.write() {
            *guard = CachedMatcher::Snapshot(Arc::new(snapshot));
        }
        Ok(())
    }

    /// Evaluates one raw IPv4/IPv6 packet against the cached policy without re-parsing rules.
    pub fn process_packet(&self, packet: Vec<u8>, vpn_dns_ipv4: String, vpn_dns_ipv6: String) -> TunPacketResult {
        let matcher = self.matcher.read().map_or_else(|poisoned| poisoned.into_inner().clone(), |guard| guard.clone());
        evaluate_tun_packet(&packet, &matcher, &vpn_dns_ipv4, &vpn_dns_ipv6, false)
    }
}

pub(crate) fn build_policy_snapshot(
    blocks_json: &str,
    allowance_remaining_ids: &[String],
    on_break_ids: &[String],
    now_epoch_secs: i64,
    tz_id: Option<&str>,
) -> Result<PolicySnapshot, MobileFfiError> {
    let blocks: Vec<Block> = parse_json(blocks_json)?;
    let now = Timestamp::from_second(now_epoch_secs).map_err(|e| MobileFfiError::TimeZone { detail: e.to_string() })?;
    let tz = resolve_timezone(tz_id)?;
    let local = now.to_zoned_datetime(tz).datetime();
    let runtime = RuntimeBlockState {
        allowance_remaining: parse_block_ids(allowance_remaining_ids)?,
        on_break: parse_block_ids(on_break_ids)?,
    };
    Ok(PolicySnapshot::from_blocks_with_runtime(&blocks, local, None, now, &runtime))
}

fn parse_block_ids(raw_ids: &[String]) -> Result<HashSet<BlockId>, MobileFfiError> {
    let mut set = HashSet::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let id = BlockId::parse_str(raw.trim())
            .map_err(|e| MobileFfiError::Validation { detail: format!("invalid block id `{raw}`: {e}") })?;
        set.insert(id);
    }
    Ok(set)
}

/// Evaluates one raw IPv4 or IPv6 packet from the Android TUN interface against `blocked_rules`.
///
/// Direct `DoT`/`DoQ` (port 853), `TCP/53` DNS, known `DoH` resolver traffic (port 443 TCP/UDP),
/// stray direct DNS queries addressed outside `vpn_dns_ipv4`/`vpn_dns_ipv6`, fragmented packets,
/// and unhandled packets are dropped so nothing leaks outside the local sinkhole.
#[uniffi::export]
pub fn process_tun_packet(
    packet: Vec<u8>,
    blocked_rules: Vec<String>,
    vpn_dns_ipv4: String,
    vpn_dns_ipv6: String,
) -> TunPacketResult {
    let parsed_rules: Arc<[WebRule]> =
        blocked_rules.iter().filter_map(|raw| WebRule::from_str(raw).ok()).collect::<Vec<_>>().into();
    evaluate_tun_packet(&packet, &CachedMatcher::Rules(parsed_rules), &vpn_dns_ipv4, &vpn_dns_ipv6, false)
}

static DOH_IPV4_SET: LazyLock<HashSet<Ipv4Addr>> =
    LazyLock::new(|| doh::DOH_IPV4.iter().filter_map(|s| s.parse().ok()).collect());
static DOH_IPV6_SET: LazyLock<HashSet<Ipv6Addr>> =
    LazyLock::new(|| doh::DOH_IPV6.iter().filter_map(|s| s.parse().ok()).collect());

/// Shared packet decision routine used by both [`process_tun_packet`] and [`TunDnsEngine`].
fn evaluate_tun_packet(
    packet: &[u8],
    matcher: &CachedMatcher,
    vpn_dns_ipv4: &str,
    vpn_dns_ipv6: &str,
    emit_tcp_rst: bool,
) -> TunPacketResult {
    let Some(parsed) = parse_ip_transport(packet) else {
        return drop_result("malformed_or_unsupported_ip");
    };

    if parsed.dst_port == DOT_PORT {
        return blocked_transport_result(parsed, emit_tcp_rst, "dot_blocked");
    }
    if parsed.dst_port == DOH_PORT && is_known_doh_ip(parsed.dst_ip) {
        return blocked_transport_result(parsed, emit_tcp_rst, "doh_blocked");
    }
    if parsed.protocol == PROTO_TCP && parsed.dst_port == DNS_PORT {
        return blocked_transport_result(parsed, emit_tcp_rst, "tcp_dns_blocked");
    }

    if parsed.protocol != PROTO_UDP || parsed.dst_port != DNS_PORT {
        let reason = match parsed.dst_ip {
            IpAddr::V6(_) => "ipv6_unhandled",
            IpAddr::V4(_) => "unhandled_packet",
        };
        return drop_result(reason);
    }

    let dns_bytes = &packet[parsed.payload_start..parsed.payload_end];
    evaluate_dns_with_matcher(parsed, dns_bytes, |h| matcher.is_domain_blocked(h), vpn_dns_ipv4, vpn_dns_ipv6)
}

pub(crate) fn evaluate_dns_for_shared_snapshot(
    parsed: ParsedIpTransport,
    dns_bytes: &[u8],
    snapshot: &Arc<PolicySnapshot>,
    vpn_dns_ipv4: &str,
    vpn_dns_ipv6: &str,
) -> TunPacketResult {
    evaluate_dns_with_matcher(parsed, dns_bytes, |h| snapshot.is_domain_blocked(h), vpn_dns_ipv4, vpn_dns_ipv6)
}

fn evaluate_dns_with_matcher(
    parsed: ParsedIpTransport,
    dns_bytes: &[u8],
    matches_host: impl Fn(&str) -> bool,
    vpn_dns_ipv4: &str,
    vpn_dns_ipv6: &str,
) -> TunPacketResult {
    let Ok(req) = Message::from_vec(dns_bytes) else {
        return drop_result("malformed_dns");
    };
    if req.message_type != MessageType::Query || req.op_code != OpCode::Query || req.queries.is_empty() {
        return drop_result("invalid_dns_query");
    }
    if let Some((matched_query, matched_domain)) = first_blocked_query(&req, matches_host) {
        return reply_blocked_dns(parsed, &req, matched_query, matched_domain);
    }
    check_allowed_dns_target(parsed, dns_bytes, vpn_dns_ipv4, vpn_dns_ipv6)
}

fn reply_blocked_dns(
    parsed: ParsedIpTransport,
    req: &Message,
    matched_query: &Query,
    matched_domain: String,
) -> TunPacketResult {
    let Some(reply_dns) = build_blocked_dns_reply(req, matched_query) else {
        return drop_result("dns_encode_failed");
    };
    let Ok(reply_pkt) = build_udp_reply_packet(parsed.to_udp_meta(), &reply_dns) else {
        return drop_result("reply_encode_failed");
    };
    TunPacketResult {
        action: TunPacketAction::ReplyLocal,
        packet: reply_pkt,
        dns_query: Vec::new(),
        matched_domain: Some(matched_domain),
        reason: "domain_blocked".to_owned(),
    }
}

fn check_allowed_dns_target(
    parsed: ParsedIpTransport,
    dns_bytes: &[u8],
    vpn_dns_ipv4: &str,
    vpn_dns_ipv6: &str,
) -> TunPacketResult {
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

fn blocked_transport_result(parsed: ParsedIpTransport, emit_tcp_rst: bool, reason: &str) -> TunPacketResult {
    if emit_tcp_rst
        && parsed.protocol == PROTO_TCP
        && let Some(rst) = build_tcp_rst_for_packet(parsed)
    {
        return TunPacketResult {
            action: TunPacketAction::ReplyLocal,
            packet: rst,
            dns_query: Vec::new(),
            matched_domain: None,
            reason: reason.to_owned(),
        };
    }
    drop_result(reason)
}

/// Wraps an upstream DNS response payload back into a swapped IPv4/UDP or IPv6/UDP TUN reply packet.
#[uniffi::export]
pub fn build_tun_dns_reply(request_packet: Vec<u8>, dns_response: Vec<u8>) -> Result<Vec<u8>, MobileFfiError> {
    let parsed = parse_ip_transport(&request_packet).filter(|p| p.protocol == PROTO_UDP).ok_or_else(|| {
        MobileFfiError::Packet { detail: "request packet is not a valid IPv4/IPv6 UDP packet".into() }
    })?;
    build_udp_reply_packet(parsed.to_udp_meta(), &dns_response)
}

/// Synthesizes a valid RFC-checksummed TCP RST reply for a blocked TCP packet so apps fail fast.
#[uniffi::export]
pub fn build_tcp_rst_reply(packet: Vec<u8>) -> Option<Vec<u8>> {
    let parsed = parse_ip_transport(&packet)?;
    build_tcp_rst_for_packet(parsed)
}

pub(crate) fn build_tcp_rst_for_packet(parsed: ParsedIpTransport) -> Option<Vec<u8>> {
    if parsed.protocol != PROTO_TCP || (parsed.tcp_flags & TCP_FLAG_RST) != 0 {
        return None;
    }
    let payload_len = u32::try_from(parsed.payload_len()).unwrap_or(0);
    let (seq, ack, flags) = if (parsed.tcp_flags & TCP_FLAG_SYN) != 0 {
        (0u32, parsed.tcp_seq.wrapping_add(1).wrapping_add(payload_len), TCP_FLAG_RST | TCP_FLAG_ACK)
    } else if (parsed.tcp_flags & TCP_FLAG_ACK) != 0 {
        (parsed.tcp_ack, 0u32, TCP_FLAG_RST)
    } else {
        (0u32, parsed.tcp_seq.wrapping_add(payload_len), TCP_FLAG_RST | TCP_FLAG_ACK)
    };

    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&parsed.dst_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&parsed.src_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50; // 20-byte header
    tcp[13] = flags;

    match (parsed.src_ip, parsed.dst_ip) {
        (IpAddr::V4(req_src), IpAddr::V4(req_dst)) => {
            let total_len: u16 = 40;
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = PROTO_TCP;
            pkt[12..16].copy_from_slice(&req_dst.octets());
            pkt[16..20].copy_from_slice(&req_src.octets());
            let ip_cksum = ones_complement_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
            pkt[20..40].copy_from_slice(&tcp);
            let tcp_cksum = ipv4_transport_checksum(req_dst, req_src, PROTO_TCP, &pkt[20..40]);
            pkt[36..38].copy_from_slice(&tcp_cksum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(req_src), IpAddr::V6(req_dst)) => {
            let mut pkt = vec![0u8; 60];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
            pkt[6] = PROTO_TCP;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&req_dst.octets());
            pkt[24..40].copy_from_slice(&req_src.octets());
            pkt[40..60].copy_from_slice(&tcp);
            let tcp_cksum = ipv6_transport_checksum(req_dst, req_src, PROTO_TCP, &pkt[40..60]);
            pkt[56..58].copy_from_slice(&tcp_cksum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

pub(crate) fn drop_result(reason: &str) -> TunPacketResult {
    TunPacketResult {
        action: TunPacketAction::Drop,
        packet: Vec::new(),
        dns_query: Vec::new(),
        matched_domain: None,
        reason: reason.to_owned(),
    }
}

pub(crate) fn is_known_doh_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => DOH_IPV4_SET.contains(&v4),
        IpAddr::V6(v6) => DOH_IPV6_SET.contains(&v6),
    }
}

fn first_blocked_query(req: &Message, matches: impl Fn(&str) -> bool) -> Option<(&Query, String)> {
    for query in &req.queries {
        let host = query.name().to_utf8();
        let normalized = host.trim_end_matches('.').to_ascii_lowercase();
        if matches(&normalized) {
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

pub(crate) fn parse_ip_transport(packet: &[u8]) -> Option<ParsedIpTransport> {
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
                tcp_seq: 0,
                tcp_ack: 0,
                tcp_flags: 0,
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
            let tcp_seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let tcp_ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
            let data_offset = usize::from(l4[12] >> 4) * 4;
            let tcp_flags = l4[13];
            if data_offset < 20 || data_offset > l4.len() {
                return None;
            }
            Some(ParsedIpTransport {
                src_ip,
                dst_ip,
                protocol,
                src_port,
                dst_port,
                tcp_seq,
                tcp_ack,
                tcp_flags,
                payload_start: l4_offset + data_offset,
                payload_end: l4_offset + l4.len(),
            })
        }
        _ => None,
    }
}

pub(crate) fn build_udp_reply_packet(req: ParsedIpUdp, payload: &[u8]) -> Result<Vec<u8>, MobileFfiError> {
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
            let udp_cksum = ipv4_transport_checksum(req_dst, req_src, PROTO_UDP, &pkt[20..]);
            pkt[26..28].copy_from_slice(&(if udp_cksum == 0 { 0xffff } else { udp_cksum }).to_be_bytes());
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
            let udp_cksum = ipv6_transport_checksum(req_dst, req_src, PROTO_UDP, &pkt[40..]);
            // RFC 8200 section 8.1: zero UDP checksum over IPv6 must be transmitted as 0xffff.
            pkt[46..48].copy_from_slice(&(if udp_cksum == 0 { 0xffff } else { udp_cksum }).to_be_bytes());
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

fn ipv4_transport_checksum(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, segment: &[u8]) -> u16 {
    let seg_len = u16::try_from(segment.len()).expect("caller bounds segment length to u16");
    let mut acc = 0u32;
    acc = sum_words(acc, &src.octets());
    acc = sum_words(acc, &dst.octets());
    acc += u32::from(protocol);
    acc += u32::from(seg_len);
    acc = sum_words(acc, segment);
    finalize_checksum(acc)
}

fn ipv6_transport_checksum(src: Ipv6Addr, dst: Ipv6Addr, protocol: u8, segment: &[u8]) -> u16 {
    let seg_len = u32::try_from(segment.len()).expect("caller bounds segment length to u32");
    let mut acc = 0u32;
    acc = sum_words(acc, &src.octets());
    acc = sum_words(acc, &dst.octets());
    acc += seg_len >> 16;
    acc += seg_len & 0xffff;
    acc += u32::from(protocol);
    acc = sum_words(acc, segment);
    finalize_checksum(acc)
}

#[cfg(test)]
pub(crate) mod tests {
    use bastion_core::{BlockSettings, Mode};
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

    pub(crate) fn wrap_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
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
        let udp_cksum = ipv4_transport_checksum(src, dst, PROTO_UDP, &pkt[20..]);
        pkt[26..28].copy_from_slice(&(if udp_cksum == 0 { 0xffff } else { udp_cksum }).to_be_bytes());
        pkt
    }

    pub(crate) fn wrap_ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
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
        let udp_cksum = ipv6_transport_checksum(src, dst, PROTO_UDP, &pkt[40..]);
        pkt[46..48].copy_from_slice(&(if udp_cksum == 0 { 0xffff } else { udp_cksum }).to_be_bytes());
        pkt
    }

    pub(crate) fn wrap_ipv4_tcp(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, flags: u8) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_cksum = ones_complement_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..28].copy_from_slice(&100u32.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        let tcp_cksum = ipv4_transport_checksum(src, dst, PROTO_TCP, &pkt[20..40]);
        pkt[36..38].copy_from_slice(&tcp_cksum.to_be_bytes());
        pkt
    }

    pub(crate) fn wrap_ipv6_tcp(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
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
        pkt[53] = TCP_FLAG_SYN;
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
        assert_eq!(ipv6_transport_checksum(dns_v6, client_v6, PROTO_UDP, &zeroed_seg), udp_cksum);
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
    fn drops_dot_doh_tcp_dns_direct_dns_and_unhandled_ipv6() {
        let client_v4 = Ipv4Addr::new(10, 111, 222, 2);
        let client_v6: Ipv6Addr = "fd00:b457:10::2".parse().unwrap();
        let query = dns_query_bytes(1, "allowed.example.", RecordType::A);

        let direct_v4 = wrap_ipv4_udp(client_v4, Ipv4Addr::new(4, 2, 2, 1), 40000, DNS_PORT, &query);
        let r1 = process_tun_packet(direct_v4, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(r1.action, TunPacketAction::Drop);
        assert_eq!(r1.reason, "ipv4_direct_dns_bypass");

        let tcp_dns_v4 = wrap_ipv4_tcp(client_v4, Ipv4Addr::new(4, 2, 2, 1), 40010, DNS_PORT, TCP_FLAG_SYN);
        let r_tcp = process_tun_packet(tcp_dns_v4.clone(), vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(r_tcp.action, TunPacketAction::Drop);
        assert_eq!(r_tcp.reason, "tcp_dns_blocked");
        let rst = build_tcp_rst_reply(tcp_dns_v4).unwrap();
        assert_eq!(ones_complement_checksum(&rst[..20]), 0);
        assert_eq!(rst[33], TCP_FLAG_RST | TCP_FLAG_ACK);
        assert_eq!(u32::from_be_bytes([rst[28], rst[29], rst[30], rst[31]]), 101);

        let direct_v6 = wrap_ipv6_udp(client_v6, "2001:4860:4860::8888".parse().unwrap(), 40000, DNS_PORT, &query);
        let r2 = process_tun_packet(direct_v6, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(r2.action, TunPacketAction::Drop);
        assert_eq!(r2.reason, "ipv6_direct_dns_bypass");

        let dot_v6 = wrap_ipv6_tcp(client_v6, "2001:4860:4860::8888".parse().unwrap(), 40001, DOT_PORT);
        let r3 = process_tun_packet(dot_v6, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(r3.action, TunPacketAction::Drop);
        assert_eq!(r3.reason, "dot_blocked");

        let doh_tcp = wrap_ipv6_tcp(client_v6, "2606:4700:4700::1111".parse().unwrap(), 40002, DOH_PORT);
        let r4 = process_tun_packet(doh_tcp, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(r4.action, TunPacketAction::Drop);
        assert_eq!(r4.reason, "doh_blocked");

        let doh_quic = wrap_ipv6_udp(client_v6, "2606:4700:4700::1111".parse().unwrap(), 40003, DOH_PORT, b"quic");
        let r5 = process_tun_packet(doh_quic, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(r5.action, TunPacketAction::Drop);
        assert_eq!(r5.reason, "doh_blocked");

        let stray_v6 = wrap_ipv6_udp(client_v6, "2001:db8::1".parse().unwrap(), 40004, 12345, b"hi");
        let r6 = process_tun_packet(stray_v6, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(r6.action, TunPacketAction::Drop);
        assert_eq!(r6.reason, "ipv6_unhandled");
    }

    #[test]
    fn cached_engine_supports_allowlist_and_runtime_exemptions() {
        let engine = TunDnsEngine::new();
        let client_v4 = Ipv4Addr::new(10, 111, 222, 2);
        let dns_v4 = VPN_DNS_V4.parse().unwrap();

        let mut allow = BlockSettings::new("Focus allowlist");
        allow.mode = Mode::Allowlist;
        allow.web_rules = vec!["docs.rs".parse().unwrap()];
        let block = Block::new(uuid::Uuid::from_u128(99), allow);
        let blocks_json = serde_json::to_string(&vec![block]).unwrap();

        engine.update_policy(blocks_json.clone(), vec![], vec![], 1_800_000_000, Some("UTC".into())).unwrap();

        let blocked_pkt =
            wrap_ipv4_udp(client_v4, dns_v4, 40001, DNS_PORT, &dns_query_bytes(1, "reddit.com.", RecordType::A));
        let allowed_pkt =
            wrap_ipv4_udp(client_v4, dns_v4, 40002, DNS_PORT, &dns_query_bytes(2, "docs.rs.", RecordType::A));
        assert_eq!(
            engine.process_packet(blocked_pkt.clone(), VPN_DNS_V4.into(), VPN_DNS_V6.into()).action,
            TunPacketAction::ReplyLocal
        );
        assert_eq!(
            engine.process_packet(allowed_pkt, VPN_DNS_V4.into(), VPN_DNS_V6.into()).action,
            TunPacketAction::ForwardDns
        );

        // Exempting the block for a Pomodoro break immediately stops blocking.
        engine
            .update_policy(
                blocks_json,
                vec![],
                vec![uuid::Uuid::from_u128(99).to_string()],
                1_800_000_000,
                Some("UTC".into()),
            )
            .unwrap();
        assert_eq!(
            engine.process_packet(blocked_pkt, VPN_DNS_V4.into(), VPN_DNS_V6.into()).action,
            TunPacketAction::ForwardDns
        );
    }

    #[test]
    fn handles_ipv6_extension_headers_and_drops_fragments() {
        let client_v6: Ipv6Addr = "fd00:b457:10::2".parse().unwrap();
        let dns_v6: Ipv6Addr = VPN_DNS_V6.parse().unwrap();
        let query = dns_query_bytes(9, "blocked.test.", RecordType::AAAA);
        let base = wrap_ipv6_udp(client_v6, dns_v6, 50000, DNS_PORT, &query);

        let mut with_ext = Vec::with_capacity(base.len() + 8);
        with_ext.extend_from_slice(&base[..40]);
        let new_payload_len = u16::from_be_bytes([base[4], base[5]]) + 8;
        with_ext[4..6].copy_from_slice(&new_payload_len.to_be_bytes());
        with_ext[6] = IPV6_DEST_OPTIONS;
        with_ext.extend_from_slice(&[PROTO_UDP, 0, 1, 4, 0, 0, 0, 0]);
        with_ext.extend_from_slice(&base[40..]);
        let res = process_tun_packet(with_ext, vec!["blocked.test".into()], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(res.action, TunPacketAction::ReplyLocal);

        let mut frag = base.clone();
        frag[6] = IPV6_FRAGMENT;
        let res_frag = process_tun_packet(frag, vec!["blocked.test".into()], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(res_frag.action, TunPacketAction::Drop);
    }

    #[test]
    fn drops_fragmented_ipv4_dns_dot_and_doh_packets() {
        let client_v4 = Ipv4Addr::new(10, 111, 222, 2);
        let dns_v4 = VPN_DNS_V4.parse().unwrap();
        let query = dns_query_bytes(11, "blocked.test.", RecordType::A);
        let fragment = |mut packet: Vec<u8>, frag_field: u16| {
            packet[6..8].copy_from_slice(&frag_field.to_be_bytes());
            packet
        };

        let dns_mf = fragment(wrap_ipv4_udp(client_v4, dns_v4, 51000, DNS_PORT, &query), 0x2000);
        assert_eq!(parse_ip_transport(&dns_mf), None);
        let res_mf = process_tun_packet(dns_mf, vec!["blocked.test".into()], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(res_mf.action, TunPacketAction::Drop);
        assert_eq!(res_mf.reason, "malformed_or_unsupported_ip");

        let dns_offset = fragment(wrap_ipv4_udp(client_v4, dns_v4, 51001, DNS_PORT, &query), 0x0001);
        let res_offset =
            process_tun_packet(dns_offset, vec!["blocked.test".into()], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(res_offset.action, TunPacketAction::Drop);
        assert_eq!(res_offset.reason, "malformed_or_unsupported_ip");

        let dot_frag =
            fragment(wrap_ipv4_tcp(client_v4, Ipv4Addr::new(1, 1, 1, 1), 52000, DOT_PORT, TCP_FLAG_SYN), 0x2000);
        let res_dot = process_tun_packet(dot_frag, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(res_dot.action, TunPacketAction::Drop);
        assert_eq!(res_dot.reason, "malformed_or_unsupported_ip");

        let doh_tcp_frag =
            fragment(wrap_ipv4_tcp(client_v4, Ipv4Addr::new(1, 1, 1, 1), 52001, DOH_PORT, TCP_FLAG_SYN), 0x2000);
        let res_doh_tcp = process_tun_packet(doh_tcp_frag, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(res_doh_tcp.action, TunPacketAction::Drop);
        assert_eq!(res_doh_tcp.reason, "malformed_or_unsupported_ip");

        let doh_udp_frag =
            fragment(wrap_ipv4_udp(client_v4, Ipv4Addr::new(1, 1, 1, 1), 52002, DOH_PORT, b"quic"), 0x2000);
        let res_doh_udp = process_tun_packet(doh_udp_frag, vec![], VPN_DNS_V4.into(), VPN_DNS_V6.into());
        assert_eq!(res_doh_udp.action, TunPacketAction::Drop);
        assert_eq!(res_doh_udp.reason, "malformed_or_unsupported_ip");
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
