//! Userspace IPv4/IPv6 TCP and UDP relay with inline DNS/DoT/DoH/TCP-DNS enforcement.
//!
//! Captures `0.0.0.0/0` and `::/0` (minus LAN exclusions) from Android's `VpnService` TUN fd
//! without using any `unsafe` code:
//! - Port 853 (TCP/UDP `DoT`/`DoQ`), port 53 TCP (`DNS-over-TCP`), and port 443 to known `DoH`
//!   resolver IPs are dropped (sending RFC-checksummed TCP RST for TCP flows so apps fail fast).
//! - Port 53 UDP is evaluated against the cached `bastion-core` [`PolicySnapshot`]. Blocked queries
//!   receive local `0.0.0.0` / `::` replies; allowed queries to Bastion's virtual DNS endpoints are
//!   handed back to Kotlin for upstream forwarding; allowed queries addressed to any other IP
//!   (including unlisted IPv4/IPv6 resolvers) are dropped.
//! - Ordinary non-DNS IPv4 and IPv6 TCP flows are terminated in `smoltcp` and relayed over
//!   protected non-blocking sockets; ordinary non-DNS IPv4 and IPv6 UDP flows are relayed over
//!   protected non-blocking UDP sockets.
//! - Non-TCP/non-UDP packets (such as raw ICMP/ICMPv6) are dropped and counted honestly.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, UdpSocket};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bastion_core::PolicySnapshot;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::MobileFfiError;
use crate::tun_dns::{
    DNS_PORT, DOH_PORT, DOT_PORT, PROTO_TCP, PROTO_UDP, ParsedIpTransport, ParsedIpUdp, TCP_FLAG_ACK, TCP_FLAG_SYN,
    TunPacketAction, build_policy_snapshot, build_tcp_rst_for_packet, build_udp_reply_packet,
    evaluate_dns_for_shared_snapshot, is_known_doh_ip, parse_ip_transport,
};

const MAX_TCP_SESSIONS: usize = 128;
const MAX_UDP_SESSIONS: usize = 128;
const TCP_BUF_BYTES: usize = 32 * 1024;
const MAX_RELAY_QUEUE_BYTES: usize = 64 * 1024;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_UDP_RECV_PER_TICK: usize = 16;
const TUN_MTU: usize = 1500;

#[cfg(unix)]
fn socket_fd<S: AsRawFd>(socket: &S) -> i32 {
    socket.as_raw_fd()
}

// Android's `VpnService.protect` takes an i32 Unix fd; Windows builds only compile this
// Android-facing crate for workspace checks, where a socket handle must be narrowed.
#[cfg(windows)]
fn socket_fd<S: AsRawSocket>(socket: &S) -> i32 {
    i32::try_from(socket.as_raw_socket()).unwrap_or(-1)
}

/// Host-side callback that invokes `VpnService.protect(fd)` before a socket connects.
#[uniffi::export(with_foreign)]
pub trait SocketProtector: Send + Sync {
    fn protect_fd(&self, fd: i32) -> bool;
}

/// Action counters snapshotted from [`TunRelayEngine`].
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct RelayCounters {
    pub blocked_dns: u64,
    pub forwarded_dns: u64,
    pub dropped_dot: u64,
    pub dropped_doh: u64,
    pub dropped_tcp_dns: u64,
    pub dropped_direct_dns_ipv4: u64,
    pub dropped_direct_dns_ipv6: u64,
    pub dropped_other: u64,
    pub tcp_sessions_opened: u64,
    pub tcp_active_sessions: u64,
    pub udp_sessions_opened: u64,
    pub udp_active_sessions: u64,
    pub protect_failures: u64,
    pub last_blocked_domain: Option<String>,
    pub last_error: Option<String>,
}

/// Output batch returned to Kotlin for one ingested packet or pump tick.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct RelayOutput {
    /// Raw IPv4/IPv6 packets to write back to the Android TUN fd.
    pub tun_packets: Vec<Vec<u8>>,
    /// Allowed DNS queries addressed to Bastion's virtual DNS endpoints that Kotlin should forward
    /// over a protected upstream UDP socket and wrap via [`crate::build_tun_dns_reply`].
    pub dns_forwards: Vec<DnsForwardRequest>,
}

/// Allowed DNS query waiting to be sent to the upstream DNS resolver.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsForwardRequest {
    pub request_packet: Vec<u8>,
    pub dns_query: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

impl From<ParsedIpTransport> for FlowKey {
    fn from(p: ParsedIpTransport) -> Self {
        Self { src_ip: p.src_ip, src_port: p.src_port, dst_ip: p.dst_ip, dst_port: p.dst_port }
    }
}

struct VirtualTunDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualTunDevice {
    fn new() -> Self {
        Self { rx_queue: VecDeque::new(), tx_queue: VecDeque::new() }
    }

    fn drain_tx(&mut self, out: &mut Vec<Vec<u8>>) {
        while let Some(pkt) = self.tx_queue.pop_front() {
            out.push(pkt);
        }
    }
}

struct VirtualRxToken(Vec<u8>);

impl RxToken for VirtualRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VirtualTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for VirtualTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

impl Device for VirtualTunDevice {
    type RxToken<'a>
        = VirtualRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VirtualTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VirtualRxToken(pkt), VirtualTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtualTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = TUN_MTU;
        caps
    }
}

struct TcpSession {
    handle: SocketHandle,
    upstream: TcpStream,
    to_upstream: Vec<u8>,
    to_client: Vec<u8>,
    client_eof: bool,
    upstream_eof: bool,
    last_active: Instant,
    closed: bool,
}

struct UdpSession {
    meta: ParsedIpUdp,
    socket: UdpSocket,
    last_active: Instant,
}

struct RelayState {
    vpn_dns_ipv4: String,
    vpn_dns_ipv6: String,
    policy: Arc<PolicySnapshot>,
    start_instant: Instant,
    device: VirtualTunDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_sessions: HashMap<FlowKey, TcpSession>,
    udp_sessions: HashMap<FlowKey, UdpSession>,
    counters: RelayCounters,
    protector: Arc<dyn SocketProtector>,
    /// Optional loopback override used only by Rust unit tests when relaying without a TUN device.
    #[cfg(test)]
    allow_protect_failure: bool,
}

impl RelayState {
    fn new(
        vpn_dns_ipv4: String,
        vpn_dns_ipv6: String,
        protector: Arc<dyn SocketProtector>,
    ) -> Result<Self, MobileFfiError> {
        let v4: Ipv4Addr = vpn_dns_ipv4
            .parse()
            .map_err(|_| MobileFfiError::Packet { detail: format!("invalid VPN IPv4 DNS `{vpn_dns_ipv4}`") })?;
        let v6: Ipv6Addr = vpn_dns_ipv6
            .parse()
            .map_err(|_| MobileFfiError::Packet { detail: format!("invalid VPN IPv6 DNS `{vpn_dns_ipv6}`") })?;

        let start_instant = Instant::now();
        let mut device = VirtualTunDevice::new();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 0x51A7_B457_0000_0012;
        let mut iface = Interface::new(config, &mut device, SmolInstant::ZERO);
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::from(v4), 32));
            let _ = addrs.push(IpCidr::new(IpAddress::from(v6), 128));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(v4);
        let _ = iface.routes_mut().add_default_ipv6_route(v6);

        Ok(Self {
            vpn_dns_ipv4,
            vpn_dns_ipv6,
            policy: Arc::new(PolicySnapshot::default()),
            start_instant,
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            tcp_sessions: HashMap::new(),
            udp_sessions: HashMap::new(),
            counters: RelayCounters::default(),
            protector,
            #[cfg(test)]
            allow_protect_failure: false,
        })
    }

    fn smol_now(&self) -> SmolInstant {
        let elapsed = self.start_instant.elapsed();
        let micros = i64::try_from(elapsed.as_micros()).unwrap_or(i64::MAX);
        SmolInstant::from_micros(micros)
    }

    fn ingest(&mut self, packet: Vec<u8>) -> RelayOutput {
        let mut out = RelayOutput::default();
        let Some(parsed) = parse_ip_transport(&packet) else {
            self.counters.dropped_other += 1;
            return out;
        };

        if parsed.dst_port == DOT_PORT {
            self.counters.dropped_dot += 1;
            if parsed.protocol == PROTO_TCP
                && let Some(rst) = build_tcp_rst_for_packet(parsed)
            {
                out.tun_packets.push(rst);
            }
            return out;
        }
        if parsed.dst_port == DOH_PORT && is_known_doh_ip(parsed.dst_ip) {
            self.counters.dropped_doh += 1;
            if parsed.protocol == PROTO_TCP
                && let Some(rst) = build_tcp_rst_for_packet(parsed)
            {
                out.tun_packets.push(rst);
            }
            return out;
        }
        if parsed.protocol == PROTO_TCP && parsed.dst_port == DNS_PORT {
            self.counters.dropped_tcp_dns += 1;
            if let Some(rst) = build_tcp_rst_for_packet(parsed) {
                out.tun_packets.push(rst);
            }
            return out;
        }

        if parsed.protocol == PROTO_UDP && parsed.dst_port == DNS_PORT {
            let dns_bytes = &packet[parsed.payload_start..parsed.payload_end];
            let res = evaluate_dns_for_shared_snapshot(
                parsed,
                dns_bytes,
                &self.policy,
                &self.vpn_dns_ipv4,
                &self.vpn_dns_ipv6,
            );
            match res.action {
                TunPacketAction::ReplyLocal => {
                    self.counters.blocked_dns += 1;
                    if let Some(domain) = res.matched_domain {
                        self.counters.last_blocked_domain = Some(domain);
                    }
                    out.tun_packets.push(res.packet);
                }
                TunPacketAction::ForwardDns => {
                    // Incremented via record_forwarded_dns() only after an upstream reply is received and written.
                    out.dns_forwards.push(DnsForwardRequest { request_packet: packet, dns_query: res.dns_query });
                }
                TunPacketAction::Drop => match res.reason.as_str() {
                    "ipv4_direct_dns_bypass" => self.counters.dropped_direct_dns_ipv4 += 1,
                    "ipv6_direct_dns_bypass" => self.counters.dropped_direct_dns_ipv6 += 1,
                    _ => self.counters.dropped_other += 1,
                },
            }
            return out;
        }

        match parsed.protocol {
            PROTO_UDP => self.handle_udp_packet(parsed, &packet[parsed.payload_start..parsed.payload_end], &mut out),
            PROTO_TCP => self.handle_tcp_packet(parsed, packet, &mut out),
            _ => self.counters.dropped_other += 1,
        }
        out
    }

    fn handle_udp_packet(&mut self, parsed: ParsedIpTransport, payload: &[u8], _out: &mut RelayOutput) {
        let key = FlowKey::from(parsed);
        let now = Instant::now();
        if let Some(session) = self.udp_sessions.get_mut(&key) {
            session.last_active = now;
            if let Err(err) = session.socket.send(payload)
                && err.kind() != io::ErrorKind::WouldBlock
            {
                self.udp_sessions.remove(&key);
            }
            return;
        }

        if self.udp_sessions.len() >= MAX_UDP_SESSIONS
            && let Some(oldest_key) = self.udp_sessions.iter().min_by_key(|(_, s)| s.last_active).map(|(k, _)| *k)
        {
            self.udp_sessions.remove(&oldest_key);
        }

        let bind_addr: SocketAddr = match parsed.dst_ip {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let Ok(socket) = UdpSocket::bind(bind_addr) else {
            self.counters.dropped_other += 1;
            return;
        };
        if socket.set_nonblocking(true).is_err() {
            self.counters.dropped_other += 1;
            return;
        }
        if !self.protect_socket(socket_fd(&socket)) {
            self.counters.protect_failures += 1;
            self.counters.last_error = Some("VpnService.protect() returned false for UDP relay".to_owned());
            return;
        }
        if socket.connect(SocketAddr::new(parsed.dst_ip, parsed.dst_port)).is_err() {
            self.counters.dropped_other += 1;
            return;
        }
        if let Err(err) = socket.send(payload)
            && err.kind() != io::ErrorKind::WouldBlock
        {
            self.counters.dropped_other += 1;
            return;
        }
        self.udp_sessions.insert(key, UdpSession { meta: parsed.to_udp_meta(), socket, last_active: now });
        self.counters.udp_sessions_opened += 1;
    }

    fn handle_tcp_packet(&mut self, parsed: ParsedIpTransport, packet: Vec<u8>, out: &mut RelayOutput) {
        let key = FlowKey::from(parsed);
        let is_pure_syn = (parsed.tcp_flags & TCP_FLAG_SYN) != 0 && (parsed.tcp_flags & TCP_FLAG_ACK) == 0;
        let smol_now = self.smol_now();

        if let Some(session) = self.tcp_sessions.get_mut(&key) {
            let smol_closed = self.sockets.get::<tcp::Socket>(session.handle).state() == TcpState::Closed;
            if !session.closed && !smol_closed {
                session.last_active = Instant::now();
                self.device.rx_queue.push_back(packet);
                let _ = self.iface.poll(smol_now, &mut self.device, &mut self.sockets);
                self.device.drain_tx(&mut out.tun_packets);
                return;
            }
            let handle = session.handle;
            self.tcp_sessions.remove(&key);
            self.sockets.remove(handle);
        }

        if !is_pure_syn {
            if let Some(rst) = build_tcp_rst_for_packet(parsed) {
                out.tun_packets.push(rst);
            }
            return;
        }

        if self.tcp_sessions.len() >= MAX_TCP_SESSIONS {
            self.reap_oldest_tcp_session();
        }

        let domain = match parsed.dst_ip {
            IpAddr::V4(_) => Domain::IPV4,
            IpAddr::V6(_) => Domain::IPV6,
        };
        let Ok(sock) = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) else {
            if let Some(rst) = build_tcp_rst_for_packet(parsed) {
                out.tun_packets.push(rst);
            }
            return;
        };
        if sock.set_nonblocking(true).is_err() || sock.set_tcp_nodelay(true).is_err() {
            if let Some(rst) = build_tcp_rst_for_packet(parsed) {
                out.tun_packets.push(rst);
            }
            return;
        }
        if !self.protect_socket(socket_fd(&sock)) {
            self.counters.protect_failures += 1;
            self.counters.last_error = Some("VpnService.protect() returned false for TCP relay".to_owned());
            if let Some(rst) = build_tcp_rst_for_packet(parsed) {
                out.tun_packets.push(rst);
            }
            return;
        }
        let dst_addr = SockAddr::from(SocketAddr::new(parsed.dst_ip, parsed.dst_port));
        match sock.connect(&dst_addr) {
            Ok(()) => {}
            Err(err) if is_connect_in_progress(&err) => {}
            Err(_) => {
                if let Some(rst) = build_tcp_rst_for_packet(parsed) {
                    out.tun_packets.push(rst);
                }
                return;
            }
        }

        let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_BYTES]);
        let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_BYTES]);
        let mut smol_sock = tcp::Socket::new(rx_buf, tx_buf);
        let listen_ep = IpListenEndpoint { addr: Some(IpAddress::from(parsed.dst_ip)), port: parsed.dst_port };
        if smol_sock.listen(listen_ep).is_err() {
            if let Some(rst) = build_tcp_rst_for_packet(parsed) {
                out.tun_packets.push(rst);
            }
            return;
        }

        let handle = self.sockets.add(smol_sock);
        self.device.rx_queue.push_back(packet);
        let _ = self.iface.poll(smol_now, &mut self.device, &mut self.sockets);
        self.device.drain_tx(&mut out.tun_packets);

        let bound = self.sockets.get::<tcp::Socket>(handle).state() != TcpState::Listen;
        if !bound {
            self.sockets.remove(handle);
            if let Some(rst) = build_tcp_rst_for_packet(parsed) {
                out.tun_packets.push(rst);
            }
            return;
        }

        let upstream: TcpStream = sock.into();
        self.tcp_sessions.insert(
            key,
            TcpSession {
                handle,
                upstream,
                to_upstream: Vec::new(),
                to_client: Vec::new(),
                client_eof: false,
                upstream_eof: false,
                last_active: Instant::now(),
                closed: false,
            },
        );
        self.counters.tcp_sessions_opened += 1;
    }

    fn protect_socket(&self, fd: i32) -> bool {
        #[cfg(test)]
        {
            self.protector.protect_fd(fd) || self.allow_protect_failure
        }
        #[cfg(not(test))]
        {
            self.protector.protect_fd(fd)
        }
    }

    fn reap_oldest_tcp_session(&mut self) {
        if let Some(oldest_key) = self.tcp_sessions.iter().min_by_key(|(_, s)| s.last_active).map(|(k, _)| *k)
            && let Some(old) = self.tcp_sessions.remove(&oldest_key)
        {
            self.sockets.remove(old.handle);
        }
    }

    fn pump(&mut self) -> RelayOutput {
        let mut out = RelayOutput::default();
        let now = Instant::now();
        let smol_now = self.smol_now();

        let _ = self.iface.poll(smol_now, &mut self.device, &mut self.sockets);
        self.pump_tcp_sessions(now);
        let _ = self.iface.poll(self.smol_now(), &mut self.device, &mut self.sockets);
        self.device.drain_tx(&mut out.tun_packets);
        self.pump_udp_sessions(now, &mut out.tun_packets);
        out
    }

    fn pump_tcp_sessions(&mut self, now: Instant) {
        let mut remove_tcp = Vec::new();
        let mut recv_buf = [0u8; 8192];
        for (key, session) in &mut self.tcp_sessions {
            let sock = self.sockets.get_mut::<tcp::Socket>(session.handle);
            let progressed = pump_one_tcp_session(sock, session, &mut recv_buf);
            if progressed {
                session.last_active = now;
            }
            let timeout = if sock.state() == TcpState::Established { TCP_IDLE_TIMEOUT } else { TCP_HANDSHAKE_TIMEOUT };
            if session.closed || sock.state() == TcpState::Closed || now.duration_since(session.last_active) > timeout {
                remove_tcp.push((*key, session.handle));
            }
        }
        for (key, handle) in remove_tcp {
            self.tcp_sessions.remove(&key);
            self.sockets.remove(handle);
        }
    }

    fn pump_udp_sessions(&mut self, now: Instant, tun_packets: &mut Vec<Vec<u8>>) {
        let mut remove_udp = Vec::new();
        let mut udp_buf = [0u8; 2048];
        for (key, session) in &mut self.udp_sessions {
            let max_payload = match session.meta.src_ip {
                IpAddr::V4(_) => TUN_MTU - 28,
                IpAddr::V6(_) => TUN_MTU - 48,
            };
            for _ in 0..MAX_UDP_RECV_PER_TICK {
                match session.socket.recv(&mut udp_buf) {
                    Ok(n) => {
                        session.last_active = now;
                        if n > max_payload {
                            self.counters.dropped_other += 1;
                            continue;
                        }
                        if let Ok(pkt) = build_udp_reply_packet(session.meta, &udp_buf[..n]) {
                            tun_packets.push(pkt);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        remove_udp.push(*key);
                        break;
                    }
                }
            }
            if now.duration_since(session.last_active) > UDP_IDLE_TIMEOUT {
                remove_udp.push(*key);
            }
        }
        for key in remove_udp {
            self.udp_sessions.remove(&key);
        }
    }

    fn counters(&self) -> RelayCounters {
        let mut c = self.counters.clone();
        c.tcp_active_sessions = u64::try_from(self.tcp_sessions.len()).unwrap_or(u64::MAX);
        c.udp_active_sessions = u64::try_from(self.udp_sessions.len()).unwrap_or(u64::MAX);
        c
    }

    fn shutdown(&mut self) {
        let handles: Vec<SocketHandle> = self.tcp_sessions.drain().map(|(_, s)| s.handle).collect();
        for handle in handles {
            self.sockets.remove(handle);
        }
        self.udp_sessions.clear();
    }
}

fn pump_one_tcp_session(sock: &mut tcp::Socket<'_>, session: &mut TcpSession, recv_buf: &mut [u8; 8192]) -> bool {
    let mut progressed = false;

    if sock.can_recv() && session.to_upstream.len() < MAX_RELAY_QUEUE_BYTES {
        let space = MAX_RELAY_QUEUE_BYTES - session.to_upstream.len();
        let to_read = space.min(recv_buf.len());
        if let Ok(n) = sock.recv_slice(&mut recv_buf[..to_read])
            && n > 0
        {
            session.to_upstream.extend_from_slice(&recv_buf[..n]);
            progressed = true;
        }
    }
    if !session.to_upstream.is_empty() {
        match session.upstream.write(&session.to_upstream) {
            Ok(0) => {
                sock.abort();
                session.closed = true;
            }
            Ok(n) => {
                session.to_upstream.drain(..n);
                progressed = true;
            }
            Err(err) if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::NotConnected) => {}
            Err(_) => {
                sock.abort();
                session.closed = true;
            }
        }
    }
    if !session.closed
        && !session.client_eof
        && session.to_upstream.is_empty()
        && matches!(sock.state(), TcpState::CloseWait | TcpState::Closing | TcpState::LastAck | TcpState::Closed)
    {
        let _ = session.upstream.shutdown(Shutdown::Write);
        session.client_eof = true;
        progressed = true;
    }

    if !session.closed && !session.upstream_eof && session.to_client.len() < MAX_RELAY_QUEUE_BYTES {
        let space = MAX_RELAY_QUEUE_BYTES - session.to_client.len();
        let to_read = space.min(recv_buf.len());
        match session.upstream.read(&mut recv_buf[..to_read]) {
            Ok(0) => {
                session.upstream_eof = true;
                progressed = true;
            }
            Ok(n) => {
                session.to_client.extend_from_slice(&recv_buf[..n]);
                progressed = true;
            }
            Err(err) if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::NotConnected) => {}
            Err(_) => {
                sock.abort();
                session.closed = true;
            }
        }
    }
    if !session.closed
        && !session.to_client.is_empty()
        && sock.can_send()
        && let Ok(n) = sock.send_slice(&session.to_client)
        && n > 0
    {
        session.to_client.drain(..n);
        progressed = true;
    }
    if !session.closed && session.upstream_eof && session.to_client.is_empty() {
        sock.close();
    }
    progressed
}

fn is_connect_in_progress(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::WouldBlock || err.raw_os_error() == Some(libc_einprogress())
}

#[cfg(target_os = "linux")]
const fn libc_einprogress() -> i32 {
    115
}

#[cfg(target_os = "android")]
const fn libc_einprogress() -> i32 {
    115
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
const fn libc_einprogress() -> i32 {
    36
}

/// Stateful userspace TUN relay combining DNS/DoT/DoH/TCP-DNS enforcement with IPv4/IPv6 TCP+UDP forwarding.
#[derive(uniffi::Object)]
pub struct TunRelayEngine {
    state: Mutex<RelayState>,
}

impl std::fmt::Debug for TunRelayEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunRelayEngine").finish_non_exhaustive()
    }
}

#[uniffi::export]
impl TunRelayEngine {
    #[uniffi::constructor]
    pub fn new(
        vpn_dns_ipv4: String,
        vpn_dns_ipv6: String,
        protector: Arc<dyn SocketProtector>,
    ) -> Result<Self, MobileFfiError> {
        Ok(Self { state: Mutex::new(RelayState::new(vpn_dns_ipv4, vpn_dns_ipv6, protector)?) })
    }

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
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.policy = Arc::new(snapshot);
        Ok(())
    }

    pub fn ingest_packet(&self, packet: Vec<u8>) -> RelayOutput {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.ingest(packet)
    }

    pub fn pump(&self) -> RelayOutput {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.pump()
    }

    pub fn has_active_sessions(&self) -> bool {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        !guard.tcp_sessions.is_empty() || !guard.udp_sessions.is_empty()
    }

    pub fn counters(&self) -> RelayCounters {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.counters()
    }

    pub fn record_forwarded_dns(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.counters.forwarded_dns += 1;
    }

    pub fn shutdown(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use bastion_core::{Block, BlockSettings};
    use hickory_proto::op::{Message, Query};
    use hickory_proto::rr::{Name, RecordType};
    use std::str::FromStr;

    use super::*;
    use crate::tun_dns::tests::{wrap_ipv4_tcp, wrap_ipv4_udp, wrap_ipv6_tcp, wrap_ipv6_udp};

    struct AllowAllProtector;
    impl SocketProtector for AllowAllProtector {
        fn protect_fd(&self, _fd: i32) -> bool {
            true
        }
    }

    fn dns_query_bytes(id: u16, name: &str, rtype: RecordType) -> Vec<u8> {
        let mut msg = Message::query();
        msg.metadata.id = id;
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_str(name).unwrap(), rtype));
        msg.to_vec().unwrap()
    }

    #[test]
    fn relay_blocks_dot_doh_tcp_dns_and_unlisted_direct_dns() {
        let relay =
            TunRelayEngine::new("10.111.222.1".into(), "fd00:b457:10::1".into(), Arc::new(AllowAllProtector)).unwrap();

        let mut settings = BlockSettings::new("social");
        settings.web_rules = vec!["blocked.test".parse().unwrap()];
        let block = Block::new(uuid::Uuid::from_u128(1), settings);
        relay
            .update_policy(
                serde_json::to_string(&vec![block]).unwrap(),
                vec![],
                vec![],
                1_800_000_000,
                Some("UTC".into()),
            )
            .unwrap();

        let client_v4 = Ipv4Addr::new(10, 111, 222, 2);
        let client_v6: Ipv6Addr = "fd00:b457:10::2".parse().unwrap();

        // Unlisted IPv4 resolver 4.2.2.1:53 allowed domain -> dropped, never forwarded.
        let unlisted_q = wrap_ipv4_udp(
            client_v4,
            Ipv4Addr::new(4, 2, 2, 1),
            40000,
            DNS_PORT,
            &dns_query_bytes(1, "allowed.test.", RecordType::A),
        );
        let r1 = relay.ingest_packet(unlisted_q);
        assert_eq!(r1.tun_packets, Vec::<Vec<u8>>::new());
        assert_eq!(r1.dns_forwards, Vec::<DnsForwardRequest>::new());

        // TCP/53 DNS to unlisted IPv4 -> RST sent, counted.
        let tcp_dns = wrap_ipv4_tcp(client_v4, Ipv4Addr::new(4, 2, 2, 1), 40001, DNS_PORT, TCP_FLAG_SYN);
        let r2 = relay.ingest_packet(tcp_dns);
        assert_eq!(r2.tun_packets.len(), 1);
        assert_eq!(r2.tun_packets[0][33], 0x14);

        // DoT TCP/853 to unlisted IPv4 -> RST sent, counted.
        let dot_v4 = wrap_ipv4_tcp(client_v4, Ipv4Addr::new(4, 2, 2, 1), 40002, DOT_PORT, TCP_FLAG_SYN);
        let r3 = relay.ingest_packet(dot_v4);
        assert_eq!(r3.tun_packets.len(), 1);

        // Blocked domain on VPN DNS -> local reply, zero forwards.
        let blocked_q = wrap_ipv4_udp(
            client_v4,
            Ipv4Addr::new(10, 111, 222, 1),
            40003,
            DNS_PORT,
            &dns_query_bytes(2, "www.blocked.test.", RecordType::A),
        );
        let r4 = relay.ingest_packet(blocked_q);
        assert_eq!(r4.tun_packets.len(), 1);
        assert_eq!(r4.dns_forwards, Vec::<DnsForwardRequest>::new());

        // Allowed domain on VPN DNS -> ForwardDns request emitted.
        let allowed_q = wrap_ipv4_udp(
            client_v4,
            Ipv4Addr::new(10, 111, 222, 1),
            40004,
            DNS_PORT,
            &dns_query_bytes(3, "allowed.test.", RecordType::A),
        );
        let r5 = relay.ingest_packet(allowed_q);
        assert_eq!(r5.tun_packets, Vec::<Vec<u8>>::new());
        assert_eq!(r5.dns_forwards.len(), 1);

        // DoH IPv6 TCP/443 -> RST sent, counted.
        let doh_ipv6_pkt = wrap_ipv6_tcp(client_v6, "2606:4700:4700::1111".parse().unwrap(), 40005, DOH_PORT);
        let r6 = relay.ingest_packet(doh_ipv6_pkt);
        assert_eq!(r6.tun_packets.len(), 1);

        let c = relay.counters();
        assert_eq!(c.dropped_direct_dns_ipv4, 1);
        assert_eq!(c.dropped_tcp_dns, 1);
        assert_eq!(c.dropped_dot, 1);
        assert_eq!(c.dropped_doh, 1);
        assert_eq!(c.blocked_dns, 1);
        assert_eq!(c.forwarded_dns, 0);
        assert_eq!(c.last_blocked_domain.as_deref(), Some("www.blocked.test"));

        relay.record_forwarded_dns();
        assert_eq!(relay.counters().forwarded_dns, 1);
    }

    #[test]
    fn relay_forwards_ordinary_udp_ipv4_and_tcp_ipv4_loopback() {
        let udp_echo = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_port = udp_echo.local_addr().unwrap().port();
        udp_echo.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let udp_thread = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (n, peer) = udp_echo.recv_from(&mut buf).unwrap();
            udp_echo.send_to(&buf[..n], peer).unwrap();
        });

        let relay =
            TunRelayEngine::new("10.111.222.1".into(), "fd00:b457:10::1".into(), Arc::new(AllowAllProtector)).unwrap();
        let client_v4 = Ipv4Addr::new(10, 111, 222, 2);
        let pkt = wrap_ipv4_udp(client_v4, Ipv4Addr::LOCALHOST, 51234, udp_port, b"bastion-udp");
        let _ = relay.ingest_packet(pkt);

        let mut reply_payload = None;
        for _ in 0..40 {
            let out = relay.pump();
            if let Some(rp) = out.tun_packets.into_iter().next() {
                reply_payload = Some(rp[28..].to_vec());
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        udp_thread.join().unwrap();
        assert_eq!(reply_payload.as_deref(), Some(b"bastion-udp".as_slice()));

        // Verify ordinary TCP over smoltcp <-> protected socket loopback echo!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_port = listener.local_addr().unwrap().port();
        let tcp_thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).unwrap();
            stream.write_all(&buf[..n]).unwrap();
        });

        let mut client_dev = VirtualTunDevice::new();
        let mut client_cfg = Config::new(HardwareAddress::Ip);
        client_cfg.random_seed = 0x1111_2222_3333_4444;
        let mut client_iface = Interface::new(client_cfg, &mut client_dev, SmolInstant::ZERO);
        client_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 111, 222, 2), 32));
        });
        let _ = client_iface.routes_mut().add_default_ipv4_route(Ipv4Addr::new(10, 111, 222, 1));
        let mut client_sockets = SocketSet::new(Vec::new());
        let client_sock =
            tcp::Socket::new(tcp::SocketBuffer::new(vec![0u8; 4096]), tcp::SocketBuffer::new(vec![0u8; 4096]));
        let ch = client_sockets.add(client_sock);
        client_sockets
            .get_mut::<tcp::Socket>(ch)
            .connect(client_iface.context(), (Ipv4Addr::LOCALHOST, tcp_port), 52000)
            .unwrap();

        let start = Instant::now();
        let mut sent = false;
        let mut echoed = Vec::new();
        for _ in 0..200 {
            let now = SmolInstant::from_micros(i64::try_from(start.elapsed().as_micros()).unwrap_or(0));
            let _ = client_iface.poll(now, &mut client_dev, &mut client_sockets);
            let mut to_relay = Vec::new();
            client_dev.drain_tx(&mut to_relay);
            for pkt in to_relay {
                let out = relay.ingest_packet(pkt);
                for rp in out.tun_packets {
                    client_dev.rx_queue.push_back(rp);
                }
            }
            let out = relay.pump();
            for rp in out.tun_packets {
                client_dev.rx_queue.push_back(rp);
            }
            let cs = client_sockets.get_mut::<tcp::Socket>(ch);
            if !sent && cs.can_send() {
                cs.send_slice(b"hello-tcp").unwrap();
                sent = true;
            }
            if cs.can_recv() {
                let mut buf = [0u8; 64];
                let n = cs.recv_slice(&mut buf).unwrap();
                echoed.extend_from_slice(&buf[..n]);
                if echoed.len() >= 9 {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(5));
        }
        tcp_thread.join().unwrap();
        assert_eq!(echoed, b"hello-tcp");
    }

    #[test]
    fn relay_forwards_ordinary_udp_ipv6_loopback_when_available() {
        let Ok(udp_echo) = UdpSocket::bind("[::1]:0") else {
            return;
        };
        let udp_port = udp_echo.local_addr().unwrap().port();
        udp_echo.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let udp_thread = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (n, peer) = udp_echo.recv_from(&mut buf).unwrap();
            udp_echo.send_to(&buf[..n], peer).unwrap();
        });

        let relay =
            TunRelayEngine::new("10.111.222.1".into(), "fd00:b457:10::1".into(), Arc::new(AllowAllProtector)).unwrap();
        let client_v6: Ipv6Addr = "fd00:b457:10::2".parse().unwrap();
        let pkt = wrap_ipv6_udp(client_v6, Ipv6Addr::LOCALHOST, 51235, udp_port, b"bastion-v6");
        let _ = relay.ingest_packet(pkt);

        let mut reply_payload = None;
        for _ in 0..40 {
            let out = relay.pump();
            if let Some(rp) = out.tun_packets.into_iter().next() {
                reply_payload = Some(rp[48..].to_vec());
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        udp_thread.join().unwrap();
        assert_eq!(reply_payload.as_deref(), Some(b"bastion-v6".as_slice()));
    }
}
