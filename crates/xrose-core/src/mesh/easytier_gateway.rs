//! Authenticated dual-stack loopback SOCKS gateway. Every payload uses the mesh stack;
//! missing peers never fall back to host sockets or host default routes.
use super::MeshSecret;
use crate::{Error, Result};
use easytier_core::{
    packet::{PacketType, ZCPacket},
    peers::{PeerPacketFilter, PeerPacketFilterResult, peer_manager::PeerManagerCore},
};
use parking_lot::Mutex;
use smoltcp::wire::IpProtocol;
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
};
use tokio_smoltcp::{self as stack, smoltcp};

type Ports = Arc<Mutex<HashSet<(IpProtocol, u16)>>>;

const MAX_CLIENTS: usize = 512;
const UDP_IDLE: Duration = Duration::from_secs(120);
const DNS_UDP_IDLE: Duration = Duration::from_secs(15);

/// Allocate per active socket, bounded by each gateway's connection limit.
/// The stack's 8 KiB defaults restrict WAN TCP windows and drop UDP bursts
/// before the relay task can drain the receive queue.
pub(super) fn socket_buffers() -> stack::BufferSize {
    stack::BufferSize {
        tcp_rx_size: 64 * 1024,
        tcp_tx_size: 64 * 1024,
        udp_rx_size: 64 * 1024,
        udp_tx_size: 64 * 1024,
        udp_rx_meta_size: 64,
        udp_tx_meta_size: 64,
        ..Default::default()
    }
}

pub(super) struct ChannelDevice {
    pub(super) incoming: mpsc::Receiver<std::io::Result<Vec<u8>>>,
    pub(super) outgoing: tokio_util::sync::PollSender<Vec<u8>>,
    pub(super) caps: smoltcp::phy::DeviceCapabilities,
}
impl stack::device::AsyncDevice for ChannelDevice {
    fn capabilities(&self) -> &smoltcp::phy::DeviceCapabilities {
        &self.caps
    }
}
impl futures_util::Stream for ChannelDevice {
    type Item = std::io::Result<Vec<u8>>;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.incoming.poll_recv(cx)
    }
}
impl futures_util::Sink<Vec<u8>> for ChannelDevice {
    type Error = std::io::Error;
    fn poll_ready(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.outgoing.poll_reserve(cx).map_err(|_| invalid())
    }
    fn start_send(mut self: std::pin::Pin<&mut Self>, item: Vec<u8>) -> std::io::Result<()> {
        self.outgoing.send_item(item).map_err(|_| invalid())
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_close(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.outgoing.close();
        std::task::Poll::Ready(Ok(()))
    }
}

#[derive(Clone)]
struct StackHandle {
    net: Arc<stack::Net>,
    ports: Ports,
    domain: socket2::Domain,
}

#[derive(Clone, Default)]
struct DualStack {
    v4: Option<StackHandle>,
    v6: Option<StackHandle>,
}

struct PacketSink {
    ports_v4: Ports,
    address_v4: Option<Ipv4Addr>,
    sender_v4: Option<mpsc::Sender<std::io::Result<Vec<u8>>>>,
    ports_v6: Ports,
    address_v6: Option<Ipv6Addr>,
    sender_v6: Option<mpsc::Sender<std::io::Result<Vec<u8>>>>,
}

#[async_trait::async_trait]
impl PeerPacketFilter for PacketSink {
    async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
        self.process_packet(packet).into()
    }
}

impl PacketSink {
    fn process_packet(&self, packet: ZCPacket) -> Option<ZCPacket> {
        if !packet
            .peer_manager_header()
            .is_some_and(|h| h.packet_type == PacketType::Data as u8)
        {
            return Some(packet);
        }
        let data = packet.payload();
        if data.is_empty() {
            return Some(packet);
        }
        match data[0] >> 4 {
            4 => {
                let (Some(address), Some(sender)) = (self.address_v4, self.sender_v4.as_ref())
                else {
                    return Some(packet);
                };
                if data.len() < 20 || data[16..20] != address.octets() {
                    return Some(packet);
                }
                let offset = usize::from(data[0] & 15) * 4;
                let protocol = IpProtocol::from(data[9]);
                // Fragmented UDP is reassembled by smoltcp; also retain the kernel copy
                // since later fragments do not contain a transport port.
                if protocol == IpProtocol::Udp && (data[6] & 0x3f != 0 || data[7] != 0) {
                    if self
                        .ports_v4
                        .lock()
                        .iter()
                        .any(|(p, _)| *p == IpProtocol::Udp)
                    {
                        let _ = sender.try_send(Ok(data.to_vec()));
                    }
                    return Some(packet);
                }
                if matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp)
                    && offset >= 20
                    && data.len() >= offset + 4
                    && self.ports_v4.lock().contains(&(
                        protocol,
                        u16::from_be_bytes([data[offset + 2], data[offset + 3]]),
                    ))
                {
                    let _ = sender.try_send(Ok(data.to_vec()));
                    None
                } else {
                    Some(packet)
                }
            }
            6 => {
                let (Some(address), Some(sender)) = (self.address_v6, self.sender_v6.as_ref())
                else {
                    return Some(packet);
                };
                if data.len() < 40 || data[24..40] != address.octets() {
                    return Some(packet);
                }
                let next_header = data[6];
                let (protocol, offset) = if matches!(next_header, 6 | 17) {
                    (IpProtocol::from(next_header), 40usize)
                } else if next_header == 44 {
                    if data.len() < 48 {
                        return Some(packet);
                    }
                    let inner = IpProtocol::from(data[40]);
                    let frag_field = u16::from_be_bytes([data[42], data[43]]);
                    if inner == IpProtocol::Udp && (frag_field & 0xfff9) != 0 {
                        if self
                            .ports_v6
                            .lock()
                            .iter()
                            .any(|(p, _)| *p == IpProtocol::Udp)
                        {
                            let _ = sender.try_send(Ok(data.to_vec()));
                        }
                        return Some(packet);
                    }
                    if (frag_field & 0xfff8) != 0 {
                        return Some(packet);
                    }
                    (inner, 48usize)
                } else {
                    return Some(packet);
                };
                if matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp)
                    && data.len() >= offset + 4
                    && self.ports_v6.lock().contains(&(
                        protocol,
                        u16::from_be_bytes([data[offset + 2], data[offset + 3]]),
                    ))
                {
                    let _ = sender.try_send(Ok(data.to_vec()));
                    None
                } else {
                    Some(packet)
                }
            }
            _ => Some(packet),
        }
    }
}

struct PortGuard {
    _holder: socket2::Socket,
    port: u16,
    protocol: IpProtocol,
    ports: Ports,
}
impl PortGuard {
    fn new(ports: &Ports, domain: socket2::Domain, protocol: IpProtocol) -> std::io::Result<Self> {
        // Windows can reserve different port ranges for TCP and UDP. Reserve
        // and intercept only the protocol used by this particular flow.
        let kind = match protocol {
            IpProtocol::Tcp => socket2::Type::STREAM,
            IpProtocol::Udp => socket2::Type::DGRAM,
            _ => return Err(invalid()),
        };
        let holder = socket2::Socket::new(domain, kind, None)?;
        let bind_addr: SocketAddr = match domain {
            socket2::Domain::IPV4 => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
            socket2::Domain::IPV6 => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
            _ => return Err(invalid()),
        };
        holder.bind(&bind_addr.into())?;
        let port = holder.local_addr()?.as_socket().ok_or_else(invalid)?.port();
        ports.lock().insert((protocol, port));
        Ok(Self {
            _holder: holder,
            protocol,
            port,
            ports: ports.clone(),
        })
    }
    fn port(&self) -> u16 {
        self.port
    }
}
impl Drop for PortGuard {
    fn drop(&mut self) {
        self.ports.lock().remove(&(self.protocol, self.port));
    }
}

#[derive(Clone, Copy)]
pub(super) enum GatewayRoute {
    SelectedExit,
    Mesh,
}

pub struct Gateway {
    pub(super) listen: SocketAddr,
    address_v4: Option<Ipv4Addr>,
    address_v6: Option<Ipv6Addr>,
    exit_peer: tokio::sync::watch::Sender<Option<u32>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

fn spawn_stack(
    cidr_text: &str,
    gateway_ip: IpAddr,
    domain: socket2::Domain,
    route: GatewayRoute,
    peer: Arc<PeerManagerCore>,
    selected: tokio::sync::watch::Receiver<Option<u32>>,
) -> Result<(
    StackHandle,
    mpsc::Sender<std::io::Result<Vec<u8>>>,
    tokio::task::JoinHandle<()>,
)> {
    let mut caps = smoltcp::phy::DeviceCapabilities::default();
    caps.medium = smoltcp::phy::Medium::Ip;
    caps.max_transmission_unit = 1284;
    let (sender, incoming) = mpsc::channel(1024);
    let (outgoing, mut receiver) = mpsc::channel::<Vec<u8>>(1024);
    let device = ChannelDevice {
        incoming,
        outgoing: tokio_util::sync::PollSender::new(outgoing),
        caps,
    };
    let gw = match gateway_ip {
        IpAddr::V4(v4) => smoltcp::wire::IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => smoltcp::wire::IpAddress::Ipv6(v6),
    };
    let mut config = stack::NetConfig::new(
        smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip),
        cidr_text
            .parse()
            .map_err(|_| Error::config("EasyTier 虚拟地址无效"))?,
        vec![gw],
    );
    config.buffer_size = socket_buffers();
    let net = Arc::new(stack::Net::new(device, config));
    let ports = Ports::default();
    let task = tokio::spawn(async move {
        let _ = selected.borrow();
        while let Some(data) = receiver.recv().await {
            if matches!(route, GatewayRoute::Mesh) {
                let dst = match data.first().map(|b| b >> 4) {
                    Some(4) => smoltcp::wire::Ipv4Packet::new_checked(data.as_slice())
                        .ok()
                        .map(|ip| IpAddr::V4(ip.dst_addr())),
                    Some(6) => smoltcp::wire::Ipv6Packet::new_checked(data.as_slice())
                        .ok()
                        .map(|ip| IpAddr::V6(ip.dst_addr())),
                    _ => None,
                };
                if let Some(dst) = dst {
                    let _ = peer
                        .send_msg_by_ip(ZCPacket::new_with_payload(&data), dst, false)
                        .await;
                }
                continue;
            }
            // An overlapping subnet or default-route announcement must never
            // redirect this gateway's packets to a different exit.
            let Some(id) = *selected.borrow() else {
                continue;
            };
            let mut packet = ZCPacket::new_with_payload(&data);
            packet.fill_peer_manager_hdr(peer.my_peer_id(), id, PacketType::Data as u8);
            packet
                .mut_peer_manager_header()
                .unwrap()
                .set_exit_node(true);
            let _ = peer.send_msg_for_proxy(packet, id).await;
        }
    });
    Ok((StackHandle { net, ports, domain }, sender, task))
}

impl Gateway {
    pub async fn start(
        peer: Arc<PeerManagerCore>,
        address_v4: Option<ipnet::Ipv4Net>,
        address_v6: Option<ipnet::Ipv6Net>,
        port: u16,
        password: MeshSecret,
        route: GatewayRoute,
    ) -> Result<Self> {
        if address_v4.is_none() && address_v6.is_none() {
            return Err(Error::config("EasyTier 虚拟地址未就绪"));
        }
        let (exit_peer, selected) = tokio::sync::watch::channel(None);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .map_err(|_| Error::other("无法监听本地组网网关，请检查端口占用"))?;
        let listen = listener.local_addr()?;

        let mut tasks = Vec::new();
        let mut stacks = DualStack::default();
        let mut sender_v4 = None;
        let mut ports_v4 = Ports::default();
        if let Some(v4) = address_v4 {
            let (handle, tx, task) = spawn_stack(
                &v4.to_string(),
                IpAddr::V4(v4.addr()),
                socket2::Domain::IPV4,
                route,
                peer.clone(),
                selected.clone(),
            )?;
            ports_v4 = handle.ports.clone();
            stacks.v4 = Some(handle);
            sender_v4 = Some(tx);
            tasks.push(task);
        }

        let mut sender_v6 = None;
        let mut ports_v6 = Ports::default();
        if let Some(v6) = address_v6 {
            let (handle, tx, task) = spawn_stack(
                &v6.to_string(),
                IpAddr::V6(v6.addr()),
                socket2::Domain::IPV6,
                route,
                peer.clone(),
                selected.clone(),
            )?;
            ports_v6 = handle.ports.clone();
            stacks.v6 = Some(handle);
            sender_v6 = Some(tx);
            tasks.push(task);
        }

        peer.add_packet_process_pipeline(Box::new(PacketSink {
            ports_v4,
            address_v4: address_v4.map(|n| n.addr()),
            sender_v4,
            ports_v6,
            address_v6: address_v6.map(|n| n.addr()),
            sender_v6,
        }))
        .await;

        let password = password.0;
        tasks.push(tokio::spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((socket, _)) = accepted else { break; };
                        if clients.len() >= MAX_CLIENTS { continue; }
                        let (stacks, password) = (stacks.clone(), password.clone());
                        clients.spawn(async move { let _ = serve(socket, stacks, &password).await; });
                    }
                    _ = clients.join_next(), if !clients.is_empty() => {}
                }
            }
        }));
        Ok(Self {
            listen,
            address_v4: address_v4.map(|n| n.addr()),
            address_v6: address_v6.map(|n| n.addr()),
            exit_peer,
            tasks,
        })
    }
    pub fn set_exit_peer(&self, peer: Option<u32>) {
        self.exit_peer.send_replace(peer);
    }

    pub fn check_addresses(
        &self,
        address_v4: Option<Ipv4Addr>,
        address_v6: Option<Ipv6Addr>,
    ) -> Result<()> {
        if self.address_v4 != address_v4
            || self.address_v6 != address_v6
            || self.tasks.iter().any(|task| task.is_finished())
        {
            return Err(Error::other(
                "EasyTier 虚拟地址已变化或网关已停止，请重新连接组网",
            ));
        }
        Ok(())
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn invalid() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, "SOCKS request rejected")
}

pub(super) async fn authenticate(socket: &mut TcpStream, password: &str) -> std::io::Result<()> {
    if socket.read_u8().await? != 5 {
        return Err(invalid());
    }
    let count = socket.read_u8().await?;
    let mut methods = vec![0; usize::from(count)];
    socket.read_exact(&mut methods).await?;
    if !methods.contains(&2) || password.is_empty() {
        socket.write_all(&[5, 255]).await?;
        return Err(invalid());
    }
    socket.write_all(&[5, 2]).await?;
    if socket.read_u8().await? != 1 {
        return Err(invalid());
    }
    let count = socket.read_u8().await?;
    let mut username = vec![0; usize::from(count)];
    socket.read_exact(&mut username).await?;
    let count = socket.read_u8().await?;
    let mut supplied = vec![0; usize::from(count)];
    socket.read_exact(&mut supplied).await?;
    if username != b"xrose" || supplied != password.as_bytes() {
        socket.write_all(&[1, 1]).await?;
        return Err(invalid());
    }
    socket.write_all(&[1, 0]).await
}

fn is_routable_target(addr: &SocketAddr, has_v4: bool, has_v6: bool) -> bool {
    match addr {
        SocketAddr::V4(v4) => {
            if !has_v4 {
                return false;
            }
            let ip = v4.ip();
            let [a, b, ..] = ip.octets();
            // Reject host TUN FakeIP addresses (198.18.0.0/15) leaked via host DNS.
            !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && !(a == 198 && (b & 0xfe) == 18)
        }
        SocketAddr::V6(v6) => {
            if !has_v6 {
                return false;
            }
            let ip = v6.ip();
            let seg = ip.segments();
            // Reject FakeIPv6 (fc00::/18), link-local (fe80::/10), IPv4-mapped, etc.
            let is_fake_v6 = seg[0] == 0xfc00 && (seg[1] & 0xc000) == 0;
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !is_link_local
                && ip.to_ipv4_mapped().is_none()
                && !is_fake_v6
        }
    }
}

async fn read_raw_target(
    socket: &mut TcpStream,
    has_v4: bool,
    has_v6: bool,
) -> std::io::Result<SocketAddr> {
    let ip = match socket.read_u8().await? {
        1 => {
            let mut bytes = [0; 4];
            socket.read_exact(&mut bytes).await?;
            IpAddr::V4(bytes.into())
        }
        3 => {
            let count = socket.read_u8().await?;
            let mut name = vec![0; usize::from(count)];
            socket.read_exact(&mut name).await?;
            let port = socket.read_u16().await?;
            let name = String::from_utf8(name).map_err(|_| invalid())?;
            // Proxy cores normally resolve destinations according to their DNS
            // policy. Keep SOCKS clients with domain requests interoperable.
            return tokio::net::lookup_host((name.as_str(), port))
                .await?
                .find(|addr| is_routable_target(addr, has_v4, has_v6))
                .ok_or_else(invalid);
        }
        4 => {
            let mut bytes = [0; 16];
            socket.read_exact(&mut bytes).await?;
            IpAddr::V6(bytes.into())
        }
        _ => return Err(invalid()),
    };
    Ok(SocketAddr::new(ip, socket.read_u16().await?))
}

async fn recv_udp_opt(
    sock: Option<&stack::UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn serve(mut socket: TcpStream, stacks: DualStack, password: &str) -> std::io::Result<()> {
    let has_v4 = stacks.v4.is_some();
    let has_v6 = stacks.v6.is_some();
    let (command, target) = tokio::time::timeout(Duration::from_secs(10), async {
        authenticate(&mut socket, password).await?;
        if socket.read_u8().await? != 5 {
            return Err(invalid());
        }
        let command = socket.read_u8().await?;
        if socket.read_u8().await? != 0 {
            return Err(invalid());
        }
        let target = read_raw_target(&mut socket, has_v4, has_v6).await?;
        if command == 1 && !is_routable_target(&target, has_v4, has_v6) {
            return Err(invalid());
        }
        Ok((command, target))
    })
    .await
    .map_err(|_| invalid())??;
    if command == 1 {
        let stack = match target {
            SocketAddr::V4(_) => stacks.v4.as_ref().ok_or_else(invalid)?,
            SocketAddr::V6(_) => stacks.v6.as_ref().ok_or_else(invalid)?,
        };
        let port = PortGuard::new(&stack.ports, stack.domain, IpProtocol::Tcp)?;
        let connected = tokio::time::timeout(
            Duration::from_secs(15),
            stack.net.tcp_connect_with_options(
                target,
                stack::TcpConnectOptions::default().with_source_port(port.port()),
            ),
        )
        .await;
        let mut upstream = match connected {
            Ok(Ok(stream)) => stream,
            _ => {
                socket.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                return Err(invalid());
            }
        };
        socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
        tokio::io::copy_bidirectional(&mut socket, &mut upstream).await?;
    } else if command == 3 {
        let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = relay.local_addr()?.port().to_be_bytes();
        socket
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]])
            .await?;

        let _guard_v4;
        let upstream_v4 = if let Some(s4) = &stacks.v4 {
            let guard = PortGuard::new(&s4.ports, socket2::Domain::IPV4, IpProtocol::Udp)?;
            let sock = s4
                .net
                .udp_bind(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), guard.port()))
                .await?;
            _guard_v4 = Some(guard);
            Some(sock)
        } else {
            _guard_v4 = None;
            None
        };

        let _guard_v6;
        let upstream_v6 = if let Some(s6) = &stacks.v6 {
            let guard = PortGuard::new(&s6.ports, socket2::Domain::IPV6, IpProtocol::Udp)?;
            let sock = s6
                .net
                .udp_bind(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), guard.port()))
                .await?;
            _guard_v6 = Some(guard);
            Some(sock)
        } else {
            _guard_v6 = None;
            None
        };

        let mut client = None;
        let mut sent = HashSet::new();
        let mut input = vec![0u8; 65536];
        let mut output_v4 = vec![0u8; if upstream_v4.is_some() { 65536 } else { 0 }];
        let mut output_v6 = vec![0u8; if upstream_v6.is_some() { 65536 } else { 0 }];
        let mut control = [0; 1];
        loop {
            tokio::select! {
                _ = socket.read(&mut control) => break,
                packet = relay.recv_from(&mut input) => {
                    let (count, source) = packet?;
                    if !source.ip().is_loopback() || client.is_some_and(|old| old != source) { continue; }
                    let Some((destination, body)) = udp_destination(&input[..count], has_v4, has_v6).await else { continue; };
                    if sent.len() >= 256 && !sent.contains(&destination) { continue; }
                    client = Some(source); sent.insert(destination);
                    match destination {
                        SocketAddr::V4(_) => {
                            if let Some(u4) = &upstream_v4 {
                                u4.send_to(body, destination).await?;
                            }
                        }
                        SocketAddr::V6(_) => {
                            if let Some(u6) = &upstream_v6 {
                                u6.send_to(body, destination).await?;
                            }
                        }
                    }
                }
                packet = recv_udp_opt(upstream_v4.as_ref(), if output_v4.len() > 10 { &mut output_v4[10..] } else { &mut [] }) => {
                    let (count, source) = packet?;
                    if let (Some(client), IpAddr::V4(ip)) = (client, source.ip()) {
                        if !sent.contains(&source) { continue; }
                        output_v4[..4].copy_from_slice(&[0, 0, 0, 1]);
                        output_v4[4..8].copy_from_slice(&ip.octets());
                        output_v4[8..10].copy_from_slice(&source.port().to_be_bytes());
                        relay.send_to(&output_v4[..count + 10], client).await?;
                    }
                }
                packet = recv_udp_opt(upstream_v6.as_ref(), if output_v6.len() > 22 { &mut output_v6[22..] } else { &mut [] }) => {
                    let (count, source) = packet?;
                    if let (Some(client), IpAddr::V6(ip)) = (client, source.ip()) {
                        if !sent.contains(&source) { continue; }
                        output_v6[..4].copy_from_slice(&[0, 0, 0, 4]);
                        output_v6[4..20].copy_from_slice(&ip.octets());
                        output_v6[20..22].copy_from_slice(&source.port().to_be_bytes());
                        relay.send_to(&output_v6[..count + 22], client).await?;
                    }
                }
                _ = tokio::time::sleep(udp_relay_idle(&sent)) => break,
            }
        }
    } else {
        socket.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    }
    Ok(())
}

fn udp_relay_idle(sent: &HashSet<SocketAddr>) -> Duration {
    if !sent.is_empty() && sent.iter().all(|destination| destination.port() == 53) {
        DNS_UDP_IDLE
    } else {
        UDP_IDLE
    }
}

fn decode_udp(data: &[u8]) -> Option<(SocketAddr, &[u8])> {
    if data.len() < 4 || data[..3] != [0, 0, 0] {
        return None;
    }
    match data[3] {
        1 => {
            if data.len() < 10 {
                return None;
            }
            Some((
                SocketAddr::new(
                    Ipv4Addr::new(data[4], data[5], data[6], data[7]).into(),
                    u16::from_be_bytes([data[8], data[9]]),
                ),
                &data[10..],
            ))
        }
        4 => {
            if data.len() < 22 {
                return None;
            }
            let octets: [u8; 16] = data[4..20].try_into().ok()?;
            Some((
                SocketAddr::new(
                    Ipv6Addr::from(octets).into(),
                    u16::from_be_bytes([data[20], data[21]]),
                ),
                &data[22..],
            ))
        }
        _ => None,
    }
}

async fn udp_destination(data: &[u8], has_v4: bool, has_v6: bool) -> Option<(SocketAddr, &[u8])> {
    if let Some(destination) = decode_udp(data) {
        return is_routable_target(&destination.0, has_v4, has_v6).then_some(destination);
    }
    if data.len() < 7 || data[..4] != [0, 0, 0, 3] {
        return None;
    }
    let end = 5 + usize::from(data[4]);
    if end == 5 || data.len() < end + 2 {
        return None;
    }
    let name = std::str::from_utf8(&data[5..end]).ok()?;
    let port = u16::from_be_bytes([data[end], data[end + 1]]);
    let mut addresses = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((name, port)),
    )
    .await
    .ok()?
    .ok()?;
    Some((
        addresses.find(|addr| is_routable_target(addr, has_v4, has_v6))?,
        &data[end + 2..],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn gateway_only_intercepts_the_reserved_transport_for_both_families() {
        let ports_v4 = Ports::default();
        let ports_v6 = Ports::default();
        let res_v4 = PortGuard::new(&ports_v4, socket2::Domain::IPV4, IpProtocol::Tcp).unwrap();
        let res_v6 = PortGuard::new(&ports_v6, socket2::Domain::IPV6, IpProtocol::Udp).unwrap();
        let (tx4, mut rx4) = mpsc::channel(2);
        let (tx6, mut rx6) = mpsc::channel(2);
        let addr_v4 = Ipv4Addr::new(192, 0, 2, 1);
        let addr_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let sink = PacketSink {
            ports_v4,
            address_v4: Some(addr_v4),
            sender_v4: Some(tx4),
            ports_v6,
            address_v6: Some(addr_v6),
            sender_v6: Some(tx6),
        };
        let packet_v4 = |protocol: IpProtocol| {
            let mut data = [0; 40];
            data[0] = 0x45;
            data[9] = protocol.into();
            data[16..20].copy_from_slice(&addr_v4.octets());
            data[22..24].copy_from_slice(&res_v4.port().to_be_bytes());
            let mut packet = ZCPacket::new_with_payload(&data);
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet
        };
        assert!(matches!(
            sink.try_process_packet_from_peer(packet_v4(IpProtocol::Udp))
                .await,
            PeerPacketFilterResult::Pass(_)
        ));
        assert!(rx4.try_recv().is_err());
        assert!(matches!(
            sink.try_process_packet_from_peer(packet_v4(IpProtocol::Tcp))
                .await,
            PeerPacketFilterResult::Consumed
        ));
        assert!(rx4.try_recv().unwrap().is_ok());

        let packet_v6 = |protocol: IpProtocol| {
            let mut data = [0; 48];
            data[0] = 0x60;
            data[6] = protocol.into();
            data[24..40].copy_from_slice(&addr_v6.octets());
            data[42..44].copy_from_slice(&res_v6.port().to_be_bytes());
            let mut packet = ZCPacket::new_with_payload(&data);
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet
        };
        assert!(matches!(
            sink.try_process_packet_from_peer(packet_v6(IpProtocol::Tcp))
                .await,
            PeerPacketFilterResult::Pass(_)
        ));
        assert!(rx6.try_recv().is_err());
        assert!(matches!(
            sink.try_process_packet_from_peer(packet_v6(IpProtocol::Udp))
                .await,
            PeerPacketFilterResult::Consumed
        ));
        assert!(rx6.try_recv().unwrap().is_ok());
    }

    fn virtual_pair_raw(ip_a: &str, ip_b: &str) -> (Arc<stack::Net>, Arc<stack::Net>) {
        let (a_tx, a_rx) = mpsc::channel(64);
        let (b_tx, b_rx) = mpsc::channel(64);
        let (a_wire, mut a_wire_rx) = mpsc::channel(64);
        let (b_wire, mut b_wire_rx) = mpsc::channel(64);
        tokio::spawn(async move {
            while let Some(packet) = a_wire_rx.recv().await {
                if b_tx.send(Ok(packet)).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some(packet) = b_wire_rx.recv().await {
                if a_tx.send(Ok(packet)).await.is_err() {
                    break;
                }
            }
        });
        let make = |ip: &str, incoming, outgoing| {
            let mut caps = smoltcp::phy::DeviceCapabilities::default();
            caps.medium = smoltcp::phy::Medium::Ip;
            caps.max_transmission_unit = 1284;
            Arc::new(stack::Net::new(
                ChannelDevice {
                    incoming,
                    outgoing: tokio_util::sync::PollSender::new(outgoing),
                    caps,
                },
                stack::NetConfig::new(
                    smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip),
                    ip.parse().unwrap(),
                    vec![],
                ),
            ))
        };
        (make(ip_a, a_rx, a_wire), make(ip_b, b_rx, b_wire))
    }

    fn virtual_pair() -> (Arc<stack::Net>, Arc<stack::Net>) {
        virtual_pair_raw("192.0.2.1/24", "192.0.2.2/24")
    }

    fn virtual_pair_v6() -> (Arc<stack::Net>, Arc<stack::Net>) {
        virtual_pair_raw("2001:db8::1/64", "2001:db8::2/64")
    }

    async fn authorized_client(
        stacks: DualStack,
        request: &[u8],
    ) -> (
        TcpStream,
        tokio::task::JoinHandle<std::io::Result<()>>,
        [u8; 10],
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await?;
            serve(socket, stacks, "test").await
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(&[5, 1, 2]).await.unwrap();
        let mut reply = [0; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 2]);
        client.write_all(b"\x01\x05xrose\x04test").await.unwrap();
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [1, 0]);
        client.write_all(request).await.unwrap();
        let mut bound = [0; 10];
        client.read_exact(&mut bound).await.unwrap();
        assert_eq!(bound[1], 0);
        (client, task, bound)
    }

    #[tokio::test]
    async fn published_peer_receives_gateway_packets_over_an_in_memory_mesh() {
        use crate::mesh::{MeshProfile, easytier::configuration};
        use easytier::{
            common::config::ConfigLoader,
            instance::factory::{NativeCoreInstance, create_native_instance},
        };
        use easytier_core::tunnel::ring::create_ring_tunnel_pair;

        struct PacketCaptureFilter(tokio::sync::mpsc::UnboundedSender<ZCPacket>);
        #[async_trait::async_trait]
        impl PeerPacketFilter for PacketCaptureFilter {
            async fn try_process_packet_from_peer(
                &self,
                packet: ZCPacket,
            ) -> PeerPacketFilterResult {
                if packet
                    .peer_manager_header()
                    .is_some_and(|h| h.packet_type == PacketType::Data as u8)
                {
                    let _ = self.0.send(packet);
                    PeerPacketFilterResult::Consumed
                } else {
                    PeerPacketFilterResult::Pass(packet)
                }
            }
        }

        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = MeshProfile {
            network_name: "fixture".into(),
            network_secret: MeshSecret("fixture".into()),
            peers: vec!["tcp://192.0.2.254:11010".into()],
            ipv4: "192.0.2.1/24".into(),
            exit_node: "192.0.2.2".into(),
            outbound_port: listener.local_addr().unwrap().port(),
            outbound_secret: MeshSecret("test".into()),
            ..Default::default()
        };
        drop(listener);
        let exit = MeshProfile {
            id: MeshProfile::default().id,
            ipv4: "192.0.2.2/24".into(),
            exit_node: String::new(),
            advertise_exit_node: true,
            outbound_port: 0,
            ..client.clone()
        };
        let instance_for = |profile: &MeshProfile| -> Arc<NativeCoreInstance> {
            let config = configuration(profile).unwrap();
            config.set_peers(vec![]);
            config.set_listeners(vec![]);
            config.set_stun_servers(Some(vec![]));
            config.set_tcp_stun_servers(Some(vec![]));
            config.set_stun_servers_v6(Some(vec![]));
            let mut flags = config.get_flags();
            flags.no_tun = true;
            flags.disable_p2p = true;
            flags.disable_udp_hole_punching = true;
            flags.disable_tcp_hole_punching = true;
            flags.disable_upnp = true;
            config.set_flags(flags);
            create_native_instance(config).unwrap()
        };
        let local = instance_for(&client);
        let remote = instance_for(&exit);
        let (remote_tx, mut remote_packets) = tokio::sync::mpsc::unbounded_channel();
        tokio::time::timeout(Duration::from_secs(15), async {
            local.start().await.unwrap();
            remote.start().await.unwrap();
            remote
                .peer_manager()
                .add_packet_process_pipeline(Box::new(PacketCaptureFilter(remote_tx)))
                .await;
            let (a, b) = create_ring_tunnel_pair();
            let (client_conn, server_conn) = tokio::join!(
                local.peer_manager().add_client_tunnel(a),
                remote.peer_manager().add_tunnel_as_server(b)
            );
            client_conn.unwrap();
            server_conn.unwrap();
            let route = local.peer_manager().get_route();
            while !route
                .get_peer_groups(remote.peer_id())
                .iter()
                .any(|g| g == "xrose-exit-node-v1")
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let gateway = Gateway::start(
                local.peer_manager().clone(),
                Some(client.ipv4.parse().unwrap()),
                None,
                client.outbound_port,
                client.outbound_secret.clone(),
                GatewayRoute::SelectedExit,
            )
            .await
            .unwrap();
            gateway.set_exit_peer(Some(remote.peer_id()));
            let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, client.outbound_port))
                .await
                .unwrap();
            // SOCKS5 password negotiation followed by CONNECT to an off-subnet destination.
            socket
                .write_all(
                    b"\x05\x01\x02\x01\x05xrose\x04test\x05\x01\x00\x01\xcb\x00\x71\x05\x00\x50",
                )
                .await
                .unwrap();
            let packet = remote_packets.recv().await.unwrap();
            assert!(packet.peer_manager_header().unwrap().is_exit_node());
            assert_eq!(&packet.payload()[16..20], &[203, 0, 113, 5]);
            let bridge = Gateway::start(
                local.peer_manager().clone(),
                Some(client.ipv4.parse().unwrap()),
                None,
                0,
                MeshSecret("test".into()),
                GatewayRoute::Mesh,
            )
            .await
            .unwrap();
            let mut forwards =
                crate::mesh::forwards::Forwards::new(bridge.listen, MeshSecret("test".into()));
            let listen = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .unwrap()
                .local_addr()
                .unwrap();
            let rule = crate::mesh::PortForward {
                protocol: crate::mesh::ForwardProtocol::Udp,
                listen,
                target: "192.0.2.2:5353".parse().unwrap(),
                http: None,
            };
            forwards.apply(&[rule]).await.unwrap();
            let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            client.send_to(b"forward", listen).await.unwrap();
            loop {
                let packet = remote_packets.recv().await.unwrap();
                if packet.payload().ends_with(b"forward") {
                    assert_eq!(&packet.payload()[16..20], &[192, 0, 2, 2]);
                    assert!(!packet.peer_manager_header().unwrap().is_exit_node());
                    break;
                }
            }
            drop(socket);
            drop(forwards);
            drop(bridge);
            drop(gateway);
            local.stop().await;
            remote.stop().await;
        })
        .await
        .expect("exit discovery and SOCKS forwarding over the ring tunnel");
    }

    #[tokio::test]
    async fn authenticated_tcp_and_udp_use_the_virtual_network_for_ipv4_and_ipv6() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (target, data) =
                udp_destination(b"\x00\x00\x00\x03\x09192.0.2.2\x14\xe9payload", true, false)
                    .await
                    .unwrap();
            assert_eq!(target.to_string(), "192.0.2.2:5353");
            assert_eq!(data, b"payload");
            let (local, remote) = virtual_pair();
            let (local_v6, remote_v6) = virtual_pair_v6();

            let stacks = DualStack {
                v4: Some(StackHandle {
                    net: local,
                    ports: Ports::default(),
                    domain: socket2::Domain::IPV4,
                }),
                v6: Some(StackHandle {
                    net: local_v6,
                    ports: Ports::default(),
                    domain: socket2::Domain::IPV6,
                }),
            };

            let mut listener = remote
                .tcp_bind("192.0.2.2:8080".parse().unwrap())
                .await
                .unwrap();
            let echo = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut payload = [0; 4];
                stream.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"test");
                stream.write_all(b"done").await.unwrap();
                stream.flush().await.unwrap();
            });
            let (mut client, task, _) =
                authorized_client(stacks.clone(), &[5, 1, 0, 1, 192, 0, 2, 2, 31, 144]).await;
            client.write_all(b"test").await.unwrap();
            let mut payload = [0; 4];
            client.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"done");
            drop(client);
            echo.await.unwrap();
            task.abort();

            let mut listener_v6 = remote_v6
                .tcp_bind("[2001:db8::2]:8080".parse().unwrap())
                .await
                .unwrap();
            let echo_v6 = tokio::spawn(async move {
                let (mut stream, _) = listener_v6.accept().await.unwrap();
                let mut payload = [0; 4];
                stream.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"ipv6");
                stream.write_all(b"okv6").await.unwrap();
                stream.flush().await.unwrap();
            });
            let mut req_v6 = vec![5, 1, 0, 4];
            req_v6.extend_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
            req_v6.extend_from_slice(&8080u16.to_be_bytes());
            let (mut client_v6, task_v6, _) = authorized_client(stacks.clone(), &req_v6).await;
            client_v6.write_all(b"ipv6").await.unwrap();
            client_v6.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"okv6");
            drop(client_v6);
            echo_v6.await.unwrap();
            task_v6.abort();

            let echo_udp4 = remote
                .udp_bind("192.0.2.2:5353".parse().unwrap())
                .await
                .unwrap();
            let echo_udp6 = remote_v6
                .udp_bind("[2001:db8::2]:5353".parse().unwrap())
                .await
                .unwrap();
            let (control, task, bound) =
                authorized_client(stacks, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            let relay = SocketAddr::new(
                Ipv4Addr::LOCALHOST.into(),
                u16::from_be_bytes([bound[8], bound[9]]),
            );
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            udp.send_to(&[0, 0, 0, 1, 192, 0, 2, 2, 20, 233, 42], relay)
                .await
                .unwrap();
            let mut packet = [0; 64];
            let (size, source) = echo_udp4.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[..size], &[42]);
            echo_udp4.send_to(&[43], source).await.unwrap();
            let (size, _) = udp.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[..size], &[0, 0, 0, 1, 192, 0, 2, 2, 20, 233, 43]);

            let dst6: Ipv6Addr = "2001:db8::2".parse().unwrap();
            let mut req_udp6 = vec![0, 0, 0, 4];
            req_udp6.extend_from_slice(&dst6.octets());
            req_udp6.extend_from_slice(&5353u16.to_be_bytes());
            req_udp6.push(77);
            udp.send_to(&req_udp6, relay).await.unwrap();
            let (size, source6) = echo_udp6.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[..size], &[77]);
            echo_udp6.send_to(&[88], source6).await.unwrap();
            let (size, _) = udp.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[..4], &[0, 0, 0, 4]);
            assert_eq!(&packet[4..20], &dst6.octets());
            assert_eq!(&packet[20..22], &5353u16.to_be_bytes());
            assert_eq!(packet[22..size], [88]);

            drop(control);
            task.await.unwrap().unwrap();
        })
        .await
        .expect("virtual gateway timed out");
    }

    #[tokio::test]
    async fn live_forward_edits_keep_existing_streams_and_relay_udp_replies() {
        use crate::mesh::{ForwardProtocol, PortForward, forwards::Forwards};
        tokio::time::timeout(Duration::from_secs(10), async {
            let (local, remote) = virtual_pair();
            let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let mut forwards =
                Forwards::new(proxy.local_addr().unwrap(), MeshSecret("test".into()));
            let bridge = tokio::spawn(async move {
                let mut clients = JoinSet::new();
                while let Ok((socket, _)) = proxy.accept().await {
                    let stacks = DualStack {
                        v4: Some(StackHandle {
                            net: local.clone(),
                            ports: Ports::default(),
                            domain: socket2::Domain::IPV4,
                        }),
                        v6: None,
                    };
                    clients.spawn(serve(socket, stacks, "test"));
                }
            });
            let tcp_target: SocketAddr = "192.0.2.2:8080".parse().unwrap();
            let udp_target: SocketAddr = "192.0.2.2:5353".parse().unwrap();
            let mut remote_tcp = remote.tcp_bind(tcp_target).await.unwrap();
            let remote_udp = remote.udp_bind(udp_target).await.unwrap();
            let listen = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .unwrap()
                .local_addr()
                .unwrap();
            let tcp = PortForward {
                protocol: ForwardProtocol::Tcp,
                listen,
                target: tcp_target,
                http: None,
            };
            let udp = PortForward {
                protocol: ForwardProtocol::Udp,
                listen,
                target: udp_target,
                http: None,
            };
            forwards.apply(std::slice::from_ref(&tcp)).await.unwrap();
            let mut client = TcpStream::connect(listen).await.unwrap();
            let (mut upstream, _) = remote_tcp.accept().await.unwrap();
            forwards.apply(&[tcp.clone(), udp.clone()]).await.unwrap();
            let datagram = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            datagram.send_to(b"one", listen).await.unwrap();
            let mut buf = [0; 16];
            let (n, source) = remote_udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"one");
            remote_udp.send_to(b"two", source).await.unwrap();
            let (n, _) = datagram.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"two");
            let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let bad = PortForward {
                listen: occupied.local_addr().unwrap(),
                ..tcp.clone()
            };
            assert!(forwards.apply(&[bad, udp]).await.is_err());
            let changed = PortForward {
                target: "192.0.2.2:8081".parse().unwrap(),
                ..tcp.clone()
            };
            let mut second = remote.tcp_bind(changed.target).await.unwrap();
            forwards.apply(&[changed]).await.unwrap();
            client.write_all(b"held").await.unwrap();
            upstream.read_exact(&mut buf[..4]).await.unwrap();
            assert_eq!(&buf[..4], b"held");
            let _new_client = TcpStream::connect(listen).await.unwrap();
            let _ = second.accept().await.unwrap();
            forwards.apply(&[]).await.unwrap();
            assert!(TcpStream::connect(listen).await.is_err());
            forwards.apply(&[tcp]).await.unwrap();
            let _again = TcpStream::connect(listen).await.unwrap();
            let _ = remote_tcp.accept().await.unwrap();
            bridge.abort();
        })
        .await
        .expect("local forwarding fixture timed out");
    }

    #[test]
    fn udp_and_routable_targets_decode_v4_v6_and_reject_fake_ips() {
        assert!(decode_udp(&[0, 0, 1, 1, 1, 1, 1, 1, 0, 53]).is_none());
        assert!(decode_udp(&[0; 9]).is_none());
        let (target, payload) = decode_udp(&[0, 0, 0, 1, 10, 0, 0, 1, 0, 53, 42]).unwrap();
        assert_eq!(target.to_string(), "10.0.0.1:53");
        assert_eq!(payload, &[42]);

        let dst6: Ipv6Addr = "2001:db8::5".parse().unwrap();
        let mut raw6 = vec![0, 0, 0, 4];
        raw6.extend_from_slice(&dst6.octets());
        raw6.extend_from_slice(&443u16.to_be_bytes());
        raw6.extend_from_slice(b"hi");
        let (t6, p6) = decode_udp(&raw6).unwrap();
        assert_eq!(t6, SocketAddr::new(IpAddr::V6(dst6), 443));
        assert_eq!(p6, b"hi");

        assert!(!is_routable_target(
            &"198.18.0.5:80".parse().unwrap(),
            true,
            true
        ));
        assert!(!is_routable_target(
            &"[fc00::5]:80".parse().unwrap(),
            true,
            true
        ));
        assert!(!is_routable_target(
            &"[2001:db8::5]:80".parse().unwrap(),
            true,
            false
        ));
        assert!(is_routable_target(
            &"[fd00:126::5]:80".parse().unwrap(),
            false,
            true
        ));
    }

    #[tokio::test]
    async fn socks_rejects_missing_and_wrong_authentication() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                assert!(authenticate(&mut socket, "fake-secret").await.is_err());
            }
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut response = [0; 2];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [5, 255]);
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(&[5, 1, 2]).await.unwrap();
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [5, 2]);
        client.write_all(b"\x01\x05xrose\x03bad").await.unwrap();
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [1, 1]);
        server.await.unwrap();
    }

    #[test]
    fn gateway_udp_relay_idle_shortens_only_for_pure_dns_targets() {
        assert_eq!(MAX_CLIENTS, 512);
        let mut sent = HashSet::new();
        assert_eq!(udp_relay_idle(&sent), UDP_IDLE);

        sent.insert("1.1.1.1:53".parse().unwrap());
        assert_eq!(udp_relay_idle(&sent), DNS_UDP_IDLE);

        sent.insert("198.51.100.1:443".parse().unwrap());
        assert_eq!(udp_relay_idle(&sent), UDP_IDLE);
    }
}
