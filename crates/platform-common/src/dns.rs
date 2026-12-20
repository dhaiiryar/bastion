//! Local DNS forwarder and sinkhole for website blocking.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use bastion_core::PolicySnapshot;
use bastion_core::rules::normalize_host;
use bastion_platform::PlatformError;
use hickory_proto::op::{Edns, Header, Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Default local UDP/TCP port for the `bastion` DNS forwarder.
pub const DEFAULT_DNS_PORT: u16 = 53535;
/// Default TTL (in seconds) on synthetic sinkhole DNS replies so policy changes take effect quickly.
pub const DEFAULT_BLOCKED_TTL_SECS: u32 = 5;

const MAX_UDP_PACKET_BYTES: usize = 4096;
const MAX_TCP_MESSAGE_BYTES: usize = 65_535;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_WAIT: Duration = Duration::from_secs(2);

#[cfg(unix)]
const RESOLV_CONF_PATHS: [&str; 2] = ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"];

/// Parses `nameserver <ip>` entries from `resolv.conf` contents.
///
/// Loopback (`127.0.0.0/8`, `::1`) and unspecified (`0.0.0.0`, `::`) addresses are filtered out
/// so the forwarder never routes upstream queries back to itself or `systemd-resolved`'s stub.
/// Remaining entries are returned on port `53`, deduplicated in first-seen order.
pub fn parse_resolv_conf(contents: &str) -> Vec<SocketAddr> {
    let mut upstreams = Vec::new();
    for line in contents.lines() {
        let without_comment = line.split(['#', ';']).next().unwrap_or("");
        let mut tokens = without_comment.split_whitespace();
        if tokens.next() != Some("nameserver") {
            continue;
        }
        let Some(ip_str) = tokens.next() else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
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

/// Discovers non-loopback upstream DNS servers from host configuration.
///
/// On Unix, checks `/etc/resolv.conf` and then `/run/systemd/resolve/resolv.conf`, falling back
/// to `1.1.1.1:53` and `8.8.8.8:53` if no usable nameservers are found.
pub fn discover_upstreams() -> Vec<SocketAddr> {
    #[cfg(unix)]
    for path in RESOLV_CONF_PATHS {
        if let Ok(contents) = std::fs::read_to_string(path) {
            let parsed = parse_resolv_conf(&contents);
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
    ]
}

/// Configuration for [`DnsForwarder`].
#[derive(Debug, Clone)]
pub struct DnsConfig {
    /// IPv4 socket address to listen on for UDP and TCP DNS queries.
    pub listen_v4: SocketAddr,
    /// Optional IPv6 socket address to listen on (best-effort if IPv6 is disabled on the host).
    pub listen_v6: Option<SocketAddr>,
    /// Upstream DNS servers queried sequentially for allowed domains.
    pub upstreams: Vec<SocketAddr>,
    /// Optional Linux `SO_MARK` applied to upstream sockets to bypass nftables redirection.
    pub upstream_mark: Option<u32>,
    /// TTL (in seconds) returned on synthetic blocked responses.
    pub blocked_ttl: u32,
}

impl DnsConfig {
    /// Sets the `SO_MARK` value applied to upstream sockets.
    #[must_use]
    pub fn with_upstream_mark(mut self, mark: u32) -> Self {
        self.upstream_mark = Some(mark);
        self
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            listen_v4: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_DNS_PORT),
            listen_v6: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), DEFAULT_DNS_PORT)),
            upstreams: discover_upstreams(),
            upstream_mark: None,
            blocked_ttl: DEFAULT_BLOCKED_TTL_SECS,
        }
    }
}

#[derive(Debug)]
struct ForwarderState {
    policy: Arc<RwLock<PolicySnapshot>>,
    upstreams: Vec<SocketAddr>,
    upstream_mark: Option<u32>,
    blocked_ttl: u32,
}

#[derive(Debug, Clone, Copy)]
enum Transport {
    Udp,
    Tcp,
}

/// Running local DNS forwarder and policy sinkhole.
#[derive(Debug)]
pub struct DnsForwarder {
    listen_v4: SocketAddr,
    listen_v6: Option<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl DnsForwarder {
    /// Binds UDP/TCP listeners and starts forwarding/filtering DNS queries on the active Tokio runtime.
    pub async fn start(config: DnsConfig, policy: Arc<RwLock<PolicySnapshot>>) -> Result<Self, PlatformError> {
        if config.upstreams.is_empty() {
            return Err(PlatformError::Dns("at least one upstream DNS server is required".to_owned()));
        }

        let (udp_v4, tcp_v4, actual_v4) = bind_pair(config.listen_v4).await.map_err(|err| {
            PlatformError::Dns(format!("failed to bind IPv4 DNS listener on {}: {err}", config.listen_v4))
        })?;

        let v6_listeners = match config.listen_v6 {
            Some(v6_addr) => match bind_pair(v6_addr).await {
                Ok(pair) => Some(pair),
                Err(err) => {
                    tracing::debug!(addr = %v6_addr, error = %err, "IPv6 DNS listener unavailable; continuing with IPv4 only");
                    None
                }
            },
            None => None,
        };
        let actual_v6 = v6_listeners.as_ref().map(|(_, _, addr)| *addr);

        let state = Arc::new(ForwarderState {
            policy,
            upstreams: config.upstreams,
            upstream_mark: config.upstream_mark,
            blocked_ttl: config.blocked_ttl,
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::with_capacity(if v6_listeners.is_some() { 4 } else { 2 });

        tasks.push(tokio::spawn(run_udp_loop(Arc::new(udp_v4), Arc::clone(&state), shutdown_rx.clone())));
        tasks.push(tokio::spawn(run_tcp_loop(tcp_v4, Arc::clone(&state), shutdown_rx.clone())));

        if let Some((udp_v6, tcp_v6, _)) = v6_listeners {
            tasks.push(tokio::spawn(run_udp_loop(Arc::new(udp_v6), Arc::clone(&state), shutdown_rx.clone())));
            tasks.push(tokio::spawn(run_tcp_loop(tcp_v6, state, shutdown_rx)));
        }

        Ok(Self { listen_v4: actual_v4, listen_v6: actual_v6, shutdown_tx, tasks })
    }

    /// Returns the bound IPv4 socket address.
    pub fn listen_v4(&self) -> SocketAddr {
        self.listen_v4
    }

    /// Returns the bound IPv6 socket address, if IPv6 listening succeeded.
    pub fn listen_v6(&self) -> Option<SocketAddr> {
        self.listen_v6
    }

    /// Signals all listener loops to stop and awaits their completion.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for mut handle in self.tasks {
            let abort_handle = handle.abort_handle();
            if tokio::time::timeout(SHUTDOWN_WAIT, &mut handle).await.is_err() {
                abort_handle.abort();
                let _ = handle.await;
            }
        }
    }
}

async fn bind_pair(addr: SocketAddr) -> std::io::Result<(UdpSocket, TcpListener, SocketAddr)> {
    const MAX_EPHEMERAL_ATTEMPTS: u8 = 16;

    if addr.port() != 0 {
        let udp = UdpSocket::bind(addr).await?;
        let actual_addr = udp.local_addr()?;
        let tcp = TcpListener::bind(actual_addr).await?;
        return Ok((udp, tcp, actual_addr));
    }

    // UDP and TCP ephemeral port spaces are independent, so port 0 can yield a UDP port
    // that is already bound on TCP.
    let mut attempt = 1;
    loop {
        let udp = UdpSocket::bind(addr).await?;
        let actual_addr = udp.local_addr()?;
        match TcpListener::bind(actual_addr).await {
            Ok(tcp) => return Ok((udp, tcp, actual_addr)),
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse && attempt < MAX_EPHEMERAL_ATTEMPTS => {
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

async fn run_udp_loop(socket: Arc<UdpSocket>, state: Arc<ForwarderState>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut buf = [0u8; MAX_UDP_PACKET_BYTES];
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            recv = socket.recv_from(&mut buf) => {
                match recv {
                    Ok((len, peer)) => {
                        let query = buf[..len].to_vec();
                        let sock = Arc::clone(&socket);
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            if let Some(reply) = handle_dns_query(&query, &st, Transport::Udp).await
                                && let Err(err) = sock.send_to(&reply, peer).await
                            {
                                tracing::debug!(%peer, error = %err, "failed to send UDP DNS reply");
                            }
                        });
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "UDP DNS recv_from error");
                    }
                }
            }
        }
    }
}

async fn run_tcp_loop(listener: TcpListener, state: Arc<ForwarderState>, mut shutdown_rx: watch::Receiver<bool>) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        tokio::spawn(handle_tcp_connection(stream, Arc::clone(&state), shutdown_rx.clone()));
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "TCP DNS accept error");
                    }
                }
            }
        }
    }
}

async fn handle_tcp_connection(
    mut stream: TcpStream,
    state: Arc<ForwarderState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        let mut len_buf = [0u8; 2];
        if await_tcp_io(stream.read_exact(&mut len_buf), &mut shutdown_rx, "TCP DNS frame length read").await.is_none()
        {
            break;
        }

        let msg_len = usize::from(u16::from_be_bytes(len_buf));
        if msg_len == 0 || msg_len > MAX_TCP_MESSAGE_BYTES {
            break;
        }

        let mut query = vec![0u8; msg_len];
        if await_tcp_io(stream.read_exact(&mut query), &mut shutdown_rx, "TCP DNS payload read").await.is_none() {
            break;
        }

        let Some(reply) = handle_dns_query(&query, &state, Transport::Tcp).await else {
            break;
        };

        let Ok(reply_len) = u16::try_from(reply.len()) else {
            tracing::warn!(len = reply.len(), "DNS reply exceeds TCP frame limit");
            break;
        };
        if await_tcp_io(write_tcp_frame(&mut stream, reply_len, &reply), &mut shutdown_rx, "TCP DNS write")
            .await
            .is_none()
        {
            break;
        }
    }
}

async fn await_tcp_io<F, T>(fut: F, shutdown_rx: &mut watch::Receiver<bool>, context: &str) -> Option<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    let timeout_fut = tokio::time::timeout(TCP_IO_TIMEOUT, fut);
    tokio::pin!(timeout_fut);
    loop {
        if *shutdown_rx.borrow() {
            return None;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return None;
                }
            }
            timed = &mut timeout_fut => {
                return match timed {
                    Ok(Ok(val)) => Some(val),
                    Ok(Err(err)) => {
                        if err.kind() != std::io::ErrorKind::UnexpectedEof {
                            tracing::debug!(error = %err, "{context} error");
                        }
                        None
                    }
                    Err(_) => {
                        tracing::debug!("{context} timed out");
                        None
                    }
                };
            }
        }
    }
}

async fn write_tcp_frame(stream: &mut TcpStream, reply_len: u16, reply: &[u8]) -> std::io::Result<()> {
    stream.write_all(&reply_len.to_be_bytes()).await?;
    stream.write_all(reply).await?;
    stream.flush().await
}

async fn handle_dns_query(raw: &[u8], state: &ForwarderState, transport: Transport) -> Option<Vec<u8>> {
    let req = match Message::from_bytes(raw) {
        Ok(msg) => msg,
        Err(err) => {
            tracing::debug!(error = %err, "failed to parse incoming DNS message");
            return Header::from_bytes(raw)
                .ok()
                .filter(|hdr| hdr.message_type == MessageType::Query)
                .and_then(|hdr| Message::error_msg(hdr.id, hdr.op_code, ResponseCode::FormErr).to_bytes().ok());
        }
    };

    if req.message_type != MessageType::Query {
        return None;
    }

    let Some(query) = req.queries.first() else {
        return build_error_reply(&req, ResponseCode::FormErr);
    };

    let host = normalize_host(&query.name().to_utf8());
    let blocked = {
        let policy = state.policy.read().unwrap_or_else(PoisonError::into_inner);
        policy.is_domain_blocked(&host)
    };

    if blocked {
        return build_blocked_reply(&req, query, state.blocked_ttl, transport);
    }

    for &upstream in &state.upstreams {
        match forward_upstream(upstream, raw, state.upstream_mark, transport).await {
            Ok(reply) => return Some(reply),
            Err(err) => {
                tracing::debug!(%upstream, error = %err, "upstream DNS query failed");
            }
        }
    }

    build_error_reply(&req, ResponseCode::ServFail)
}

fn build_blocked_reply(req: &Message, query: &Query, blocked_ttl: u32, transport: Transport) -> Option<Vec<u8>> {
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
                    blocked_ttl,
                    RData::A(A(Ipv4Addr::UNSPECIFIED)),
                ));
            }
            RecordType::AAAA => {
                resp.add_answer(Record::from_rdata(
                    query.name().clone(),
                    blocked_ttl,
                    RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                ));
            }
            _ => {}
        }
    }

    encode_message(&resp, transport, req.max_payload())
}

fn build_error_reply(req: &Message, code: ResponseCode) -> Option<Vec<u8>> {
    let mut resp = Message::error_msg(req.id, req.op_code, code);
    resp.metadata.recursion_desired = req.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.add_queries(req.queries.iter().cloned());
    if let Some(req_edns) = &req.edns {
        let mut edns = Edns::new();
        edns.set_max_payload(req_edns.max_payload());
        resp.set_edns(edns);
    }
    resp.to_bytes().ok()
}

fn encode_message(msg: &Message, transport: Transport, max_udp_payload: u16) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(512);
    let mut encoder = BinEncoder::new(&mut bytes);
    if matches!(transport, Transport::Udp) {
        encoder.set_max_size(max_udp_payload);
    }
    if let Err(err) = msg.emit(&mut encoder) {
        tracing::debug!(error = %err, "failed to encode DNS response");
        return None;
    }
    Some(bytes)
}

async fn forward_upstream(
    upstream: SocketAddr,
    raw: &[u8],
    upstream_mark: Option<u32>,
    transport: Transport,
) -> std::io::Result<Vec<u8>> {
    match transport {
        Transport::Udp => forward_upstream_udp(upstream, raw, upstream_mark).await,
        Transport::Tcp => forward_upstream_tcp(upstream, raw, upstream_mark).await,
    }
}

#[cfg_attr(
    not(any(target_os = "android", target_os = "fuchsia", target_os = "linux")),
    allow(clippy::unnecessary_wraps)
)]
fn apply_upstream_mark(sock: &Socket, mark: Option<u32>) -> std::io::Result<()> {
    let Some(mark) = mark else {
        return Ok(());
    };
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    {
        sock.set_mark(mark)
    }
    #[cfg(not(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))]
    {
        let _ = (sock, mark);
        Ok(())
    }
}

async fn forward_upstream_udp(
    upstream: SocketAddr,
    raw: &[u8],
    upstream_mark: Option<u32>,
) -> std::io::Result<Vec<u8>> {
    let sock = Socket::new(Domain::for_address(upstream), Type::DGRAM, Some(Protocol::UDP))?;
    apply_upstream_mark(&sock, upstream_mark)?;
    sock.set_nonblocking(true)?;

    let bind_addr = match upstream {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    sock.bind(&SockAddr::from(bind_addr))?;

    let std_sock: std::net::UdpSocket = sock.into();
    let tokio_sock = UdpSocket::from_std(std_sock)?;

    tokio::time::timeout(UPSTREAM_TIMEOUT, async {
        tokio_sock.connect(upstream).await?;
        tokio_sock.send(raw).await?;
        let mut buf = vec![0u8; MAX_UDP_PACKET_BYTES];
        let len = tokio_sock.recv(&mut buf).await?;
        buf.truncate(len);
        Ok(buf)
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream UDP DNS query timed out"))?
}

async fn forward_upstream_tcp(
    upstream: SocketAddr,
    raw: &[u8],
    upstream_mark: Option<u32>,
) -> std::io::Result<Vec<u8>> {
    let query_len = u16::try_from(raw.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "DNS query exceeds TCP frame limit"))?;

    let sock = Socket::new(Domain::for_address(upstream), Type::STREAM, Some(Protocol::TCP))?;
    apply_upstream_mark(&sock, upstream_mark)?;
    sock.set_nonblocking(true)?;

    let std_stream: std::net::TcpStream = sock.into();
    let tokio_sock = TcpSocket::from_std_stream(std_stream);

    tokio::time::timeout(UPSTREAM_TIMEOUT, async {
        let mut stream = tokio_sock.connect(upstream).await?;
        stream.write_all(&query_len.to_be_bytes()).await?;
        stream.write_all(raw).await?;
        stream.flush().await?;

        let mut resp_len_buf = [0u8; 2];
        stream.read_exact(&mut resp_len_buf).await?;
        let resp_len = usize::from(u16::from_be_bytes(resp_len_buf));
        if resp_len == 0 || resp_len > MAX_TCP_MESSAGE_BYTES {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid upstream TCP DNS frame length"));
        }

        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        Ok(resp)
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream TCP DNS query timed out"))?
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV4;
    use std::str::FromStr;

    use bastion_core::{Block, BlockSettings, Mode};
    use hickory_proto::op::OpCode;
    use hickory_proto::rr::Name;
    use hickory_proto::rr::rdata::TXT;
    use jiff::civil::date;
    use uuid::Uuid;

    use super::*;

    fn snapshot(rules: &[&str], mode: Mode) -> PolicySnapshot {
        let mut settings = BlockSettings::new("test");
        settings.mode = mode;
        settings.web_rules = rules.iter().map(|r| r.parse().expect("valid rule")).collect();
        let block = Block::new(Uuid::from_u128(1), settings);
        let at = date(2026, 12, 14).at(12, 0, 0, 0);
        PolicySnapshot::from_blocks(&[block], at)
    }

    fn build_query(name: &str, rtype: RecordType, id: u16) -> Vec<u8> {
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_str(name).expect("valid domain name"), rtype));
        msg.to_bytes().expect("encode query")
    }

    async fn send_udp_query(server: SocketAddr, query: &[u8]) -> Message {
        let sock = UdpSocket::bind(SocketAddr::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind client udp");
        sock.send_to(query, server).await.expect("send udp query");
        let mut buf = [0u8; MAX_UDP_PACKET_BYTES];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("udp reply timeout")
            .expect("recv udp reply");
        Message::from_bytes(&buf[..len]).expect("decode udp reply")
    }

    async fn send_tcp_query(server: SocketAddr, query: &[u8]) -> Message {
        let mut stream = TcpStream::connect(server).await.expect("connect tcp");
        send_tcp_query_on_stream(&mut stream, query).await
    }

    async fn send_tcp_query_on_stream(stream: &mut TcpStream, query: &[u8]) -> Message {
        let len = u16::try_from(query.len()).expect("query fits u16");
        stream.write_all(&len.to_be_bytes()).await.expect("write tcp len");
        stream.write_all(query).await.expect("write tcp query");
        stream.flush().await.expect("flush tcp query");

        let mut resp_len_buf = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut resp_len_buf))
            .await
            .expect("tcp reply len timeout")
            .expect("read tcp reply len");
        let resp_len = usize::from(u16::from_be_bytes(resp_len_buf));
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await.expect("read tcp reply");
        Message::from_bytes(&resp).expect("decode tcp reply")
    }

    struct MockUpstream {
        addr: SocketAddr,
        shutdown_tx: watch::Sender<bool>,
        tasks: Vec<JoinHandle<()>>,
    }

    impl MockUpstream {
        async fn start() -> Self {
            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            let (udp, tcp, addr) = bind_pair(bind_addr).await.expect("bind mock upstream");
            let udp = Arc::new(udp);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            let udp_task = {
                let udp = Arc::clone(&udp);
                let mut rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; MAX_UDP_PACKET_BYTES];
                    loop {
                        tokio::select! {
                            _ = rx.changed() => break,
                            res = udp.recv_from(&mut buf) => {
                                let Ok((len, peer)) = res else { break; };
                                let reply = mock_upstream_reply(&buf[..len]);
                                let _ = udp.send_to(&reply, peer).await;
                            }
                        }
                    }
                })
            };

            let tcp_task = {
                let mut rx = shutdown_rx;
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = rx.changed() => break,
                            res = tcp.accept() => {
                                let Ok((mut stream, _)) = res else { break; };
                                tokio::spawn(async move {
                                    loop {
                                        let mut len_buf = [0u8; 2];
                                        if stream.read_exact(&mut len_buf).await.is_err() {
                                            break;
                                        }
                                        let len = usize::from(u16::from_be_bytes(len_buf));
                                        let mut q = vec![0u8; len];
                                        if stream.read_exact(&mut q).await.is_err() {
                                            break;
                                        }
                                        let reply = mock_upstream_reply(&q);
                                        let rlen = u16::try_from(reply.len()).expect("reply fits");
                                        if stream.write_all(&rlen.to_be_bytes()).await.is_err()
                                            || stream.write_all(&reply).await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                });
                            }
                        }
                    }
                })
            };

            Self { addr, shutdown_tx, tasks: vec![udp_task, tcp_task] }
        }

        async fn shutdown(self) {
            let _ = self.shutdown_tx.send(true);
            for task in self.tasks {
                let _ = task.await;
            }
        }
    }

    fn mock_upstream_reply(raw: &[u8]) -> Vec<u8> {
        let req = Message::from_bytes(raw).expect("valid query at mock upstream");
        let query = req.queries.first().expect("query present").clone();
        let mut resp = Message::response(req.id, req.op_code);
        resp.metadata.recursion_desired = req.recursion_desired;
        resp.metadata.recursion_available = true;
        resp.metadata.response_code = ResponseCode::NoError;
        resp.add_query(query.clone());

        let rdata = match query.query_type() {
            RecordType::A => RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
            RecordType::AAAA => {
                RData::AAAA(AAAA(Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0x248, 0x1893, 0x25c8, 0x1946)))
            }
            _ => RData::TXT(TXT::try_new([b"upstream-ok".as_slice()].into_iter()).expect("valid txt")),
        };
        resp.add_answer(Record::from_rdata(query.name().clone(), 60, rdata));
        resp.to_bytes().expect("encode mock upstream reply")
    }

    fn test_config(upstream: SocketAddr) -> DnsConfig {
        DnsConfig {
            listen_v4: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            listen_v6: None,
            upstreams: vec![upstream],
            upstream_mark: None,
            blocked_ttl: 7,
        }
    }

    #[test]
    fn default_config_has_no_upstream_mark() {
        let cfg = DnsConfig::default();
        assert_eq!(cfg.upstream_mark, None);
        assert_eq!(cfg.with_upstream_mark(0x1234).upstream_mark, Some(0x1234));
    }

    #[test]
    fn parse_resolv_conf_filters_loopback_comments_and_dedups() {
        let input = r"
            # Comment line
            ; Semicolon comment
            search example.lan
            nameserver 127.0.0.53 # systemd-resolved stub
            nameserver 127.0.0.1
            nameserver ::1
            nameserver 0.0.0.0
            nameserver ::
            nameserver 9.9.9.9 ; quad9
            nameserver 1.1.1.1
            nameserver 9.9.9.9
            nameserver 2606:4700:4700::1111
            nameserver invalid-ip
            nameserver
        ";

        let parsed = parse_resolv_conf(input);
        assert_eq!(
            parsed,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                SocketAddr::new(IpAddr::V6("2606:4700:4700::1111".parse().expect("v6")), 53),
            ]
        );
    }

    #[test]
    fn discover_upstreams_always_returns_at_least_one() {
        assert_ne!(discover_upstreams(), [] as [SocketAddr; 0]);
    }

    #[tokio::test]
    async fn bind_pair_ephemeral_returns_matching_addresses() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let (udp, tcp, actual) = bind_pair(addr).await.expect("bind ephemeral pair");
        assert_ne!(actual.port(), 0);
        assert_eq!(udp.local_addr().expect("udp local addr"), actual);
        assert_eq!(tcp.local_addr().expect("tcp local addr"), actual);
    }

    #[tokio::test]
    async fn bind_pair_explicit_port_returns_addr_in_use() {
        let occupied = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind occupying tcp listener");
        let addr = occupied.local_addr().expect("occupied local addr");
        let err = bind_pair(addr).await.expect_err("explicit occupied port must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn start_rejects_empty_upstreams() {
        let config = DnsConfig {
            listen_v4: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            listen_v6: None,
            upstreams: Vec::new(),
            upstream_mark: None,
            blocked_ttl: DEFAULT_BLOCKED_TTL_SECS,
        };
        let policy = Arc::new(RwLock::new(PolicySnapshot::default()));
        let err = DnsForwarder::start(config, policy).await.expect_err("empty upstreams must fail");
        assert!(matches!(err, PlatformError::Dns(_)));
    }

    #[tokio::test]
    async fn forwards_allowed_queries_over_udp_and_tcp_pipelined() {
        let upstream = MockUpstream::start().await;
        let policy = Arc::new(RwLock::new(snapshot(&["reddit.com"], Mode::Blocklist)));
        let forwarder = DnsForwarder::start(test_config(upstream.addr), policy).await.expect("start forwarder");

        let udp_resp = send_udp_query(forwarder.listen_v4(), &build_query("docs.rs.", RecordType::A, 10)).await;
        assert_eq!(udp_resp.response_code, ResponseCode::NoError);
        assert_eq!(udp_resp.answers.len(), 1);
        assert_eq!(udp_resp.answers[0].data, RData::A(A(Ipv4Addr::new(93, 184, 216, 34))));

        // Verify multiple sequential queries on the same TCP connection.
        let mut tcp_stream = TcpStream::connect(forwarder.listen_v4()).await.expect("connect tcp");
        let tcp_a = send_tcp_query_on_stream(&mut tcp_stream, &build_query("docs.rs.", RecordType::A, 11)).await;
        assert_eq!(tcp_a.answers[0].data, RData::A(A(Ipv4Addr::new(93, 184, 216, 34))));
        let tcp_txt = send_tcp_query_on_stream(&mut tcp_stream, &build_query("docs.rs.", RecordType::TXT, 12)).await;
        assert_eq!(
            tcp_txt.answers[0].data,
            RData::TXT(TXT::try_new([b"upstream-ok".as_slice()].into_iter()).expect("valid txt"))
        );

        forwarder.shutdown().await;
        upstream.shutdown().await;
    }

    #[tokio::test]
    async fn blocks_exact_wildcard_keyword_and_allowlist_across_record_types() {
        let upstream = MockUpstream::start().await;
        let policy =
            Arc::new(RwLock::new(snapshot(&["reddit.com", "*.youtube.com", "keyword:casino"], Mode::Blocklist)));
        let forwarder =
            DnsForwarder::start(test_config(upstream.addr), Arc::clone(&policy)).await.expect("start forwarder");
        let addr = forwarder.listen_v4();

        // Exact apex + www alias blocked for A, AAAA, TXT, HTTPS.
        for host in ["reddit.com.", "WWW.Reddit.COM."] {
            let a_resp = send_udp_query(addr, &build_query(host, RecordType::A, 20)).await;
            assert_eq!(a_resp.response_code, ResponseCode::NoError);
            assert!(a_resp.recursion_available);
            assert_eq!(a_resp.answers.len(), 1);
            assert_eq!(a_resp.answers[0].ttl, 7);
            assert_eq!(a_resp.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));

            let aaaa_resp = send_tcp_query(addr, &build_query(host, RecordType::AAAA, 21)).await;
            assert_eq!(aaaa_resp.response_code, ResponseCode::NoError);
            assert_eq!(aaaa_resp.answers.len(), 1);
            assert_eq!(aaaa_resp.answers[0].ttl, 7);
            assert_eq!(aaaa_resp.answers[0].data, RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)));

            for rtype in [RecordType::TXT, RecordType::HTTPS] {
                let nodata = send_udp_query(addr, &build_query(host, rtype, 22)).await;
                assert_eq!(nodata.response_code, ResponseCode::NoError);
                assert_eq!(nodata.answers, [] as [hickory_proto::rr::Record; 0]);
            }
        }

        // Wildcard blocks strict subdomains, allows apex.
        let sub_resp = send_udp_query(addr, &build_query("m.youtube.com.", RecordType::A, 23)).await;
        assert_eq!(sub_resp.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));
        let apex_resp = send_udp_query(addr, &build_query("youtube.com.", RecordType::A, 24)).await;
        assert_eq!(apex_resp.answers[0].data, RData::A(A(Ipv4Addr::new(93, 184, 216, 34))));

        // Keyword blocks matching hostnames.
        let kw_resp = send_udp_query(addr, &build_query("play-casino-online.example.", RecordType::A, 25)).await;
        assert_eq!(kw_resp.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));

        // Dynamic policy swap to Allowlist mode immediately flips behavior.
        *policy.write().expect("write policy") = snapshot(&["docs.rs"], Mode::Allowlist);

        let allowed = send_udp_query(addr, &build_query("docs.rs.", RecordType::A, 26)).await;
        assert_eq!(allowed.answers[0].data, RData::A(A(Ipv4Addr::new(93, 184, 216, 34))));

        let unallowed = send_udp_query(addr, &build_query("example.com.", RecordType::A, 27)).await;
        assert_eq!(unallowed.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));

        forwarder.shutdown().await;
        upstream.shutdown().await;
    }

    #[tokio::test]
    async fn upstream_failure_returns_servfail_and_malformed_header_returns_formerr() {
        // Reserve an unused port so upstream connection immediately fails with ECONNREFUSED.
        let dead_sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await.expect("bind temp");
        let dead_addr = dead_sock.local_addr().expect("temp addr");
        drop(dead_sock);

        let policy = Arc::new(RwLock::new(PolicySnapshot::default()));
        let forwarder = DnsForwarder::start(test_config(dead_addr), policy).await.expect("start forwarder");

        let servfail = send_udp_query(forwarder.listen_v4(), &build_query("example.com.", RecordType::A, 30)).await;
        assert_eq!(servfail.id, 30);
        assert_eq!(servfail.response_code, ResponseCode::ServFail);

        // Truncated packet with a valid 12-byte query header (QDCOUNT = 1, missing question bytes).
        let mut malformed = vec![0u8; 12];
        malformed[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        malformed[5] = 1; // QDCOUNT = 1
        let formerr = send_udp_query(forwarder.listen_v4(), &malformed).await;
        assert_eq!(formerr.id, 0x1234);
        assert_eq!(formerr.response_code, ResponseCode::FormErr);

        forwarder.shutdown().await;
    }

    #[tokio::test]
    async fn stalled_tcp_client_does_not_block_shutdown() {
        let upstream = MockUpstream::start().await;
        let policy = Arc::new(RwLock::new(PolicySnapshot::default()));
        let forwarder = DnsForwarder::start(test_config(upstream.addr), policy).await.expect("start forwarder");

        let mut stalled = TcpStream::connect(forwarder.listen_v4()).await.expect("connect tcp");
        // Send frame length without payload so handle_tcp_connection waits on read_exact(&mut query).
        stalled.write_all(&128u16.to_be_bytes()).await.expect("write partial frame");
        stalled.flush().await.expect("flush partial frame");

        tokio::time::timeout(Duration::from_secs(1), forwarder.shutdown())
            .await
            .expect("shutdown should not wait for stalled TCP client");
        drop(stalled);
        upstream.shutdown().await;
    }
}
