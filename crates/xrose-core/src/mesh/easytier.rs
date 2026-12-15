//! The statically linked EasyTier backend. Initialized only in mesh-worker.
use super::{MeshPeer, MeshPhase, MeshProfile, MeshProvider, MeshRuntimeView};
use crate::{Error, Result};
use easytier::{
    common::config::{ConfigLoader, NetworkIdentity, PeerConfig, TomlConfigLoader},
    common::global_ctx::GlobalCtxEvent,
    instance::factory::{
        NativeCoreInstance, create_native_instance, subscribe_native_instance_event,
    },
    proto::acl::{Acl, AclV1, Action, Chain, ChainType, GroupIdentity, GroupInfo, Protocol, Rule},
};

pub(crate) const VPN_PORTAL_CLIENT_NAME: &str = "default";
const VPN_PORTAL_HKDF_SALT: &[u8] = b"easytier/wireguard-portal/v1";
const VPN_PORTAL_HKDF_DOMAIN: &[u8] = b"wireguard-client";

pub(crate) struct VpnPortalKeys {
    pub(crate) server_private_b64: String,
    pub(crate) server_public_b64: String,
    pub(crate) client_private_b64: String,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    const BLOCK_LEN: usize = 64;
    let mut block_key = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed = sha2::Sha256::digest(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }
    let mut inner = sha2::Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = sha2::Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) {
    let prk = hmac_sha256(salt, ikm);
    let mut prev: &[u8] = &[];
    let mut prev_buf: [u8; 32];
    let mut offset = 0usize;
    let mut counter = 1u8;
    while offset < okm.len() {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        prev_buf = hmac_sha256(&prk, &msg);
        prev = &prev_buf;
        let take = (okm.len() - offset).min(32);
        okm[offset..offset + take].copy_from_slice(&prev_buf[..take]);
        offset += take;
        counter = counter.wrapping_add(1);
    }
}

fn derive_portal_named_key(master: &[u8; 32], domain: &[u8], name: &str) -> [u8; 32] {
    let mut info = Vec::with_capacity(8 + domain.len() + name.len());
    info.extend_from_slice(&(domain.len() as u32).to_be_bytes());
    info.extend_from_slice(domain);
    info.extend_from_slice(&(name.len() as u32).to_be_bytes());
    info.extend_from_slice(name.as_bytes());
    let mut out = [0u8; 32];
    hkdf_sha256(VPN_PORTAL_HKDF_SALT, master, &info, &mut out);
    out
}

pub(crate) fn derive_vpn_portal_keys(network_name: &str, network_secret: &str) -> VpnPortalKeys {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    let key_seed = format!("{network_name}{network_secret}");
    let wg = easytier::tunnel::wireguard::WgConfig::new_for_portal(&key_seed, &key_seed);
    let mut server_private = [0u8; 32];
    server_private.copy_from_slice(wg.my_secret_key());
    let client_private = derive_portal_named_key(
        &server_private,
        VPN_PORTAL_HKDF_DOMAIN,
        VPN_PORTAL_CLIENT_NAME,
    );
    VpnPortalKeys {
        server_private_b64: BASE64_STANDARD.encode(server_private),
        server_public_b64: BASE64_STANDARD.encode(wg.my_public_key()),
        client_private_b64: BASE64_STANDARD.encode(client_private),
    }
}

// EasyTier 2.6 does not publish enable_exit_node in route capabilities.
// Announce Xrose exits via a network-scoped, signed group membership.
pub(super) const EXIT_GROUP: &str = "xrose-exit-node-v1";

pub fn configuration(p: &MeshProfile) -> Result<TomlConfigLoader> {
    p.validate()?;
    let c = TomlConfigLoader::default();
    c.set_id(uuid::Uuid::parse_str(&p.id).map_err(|_| Error::config("组网 ID 无效"))?);
    c.set_inst_name(p.name.clone());
    c.set_hostname(Some(p.hostname.clone()));
    c.set_network_identity(NetworkIdentity::new(
        p.network_name.clone(),
        p.network_secret.0.clone(),
    ));
    c.set_dhcp(p.ipv4.is_empty());
    if !p.ipv4.is_empty() {
        c.set_ipv4(Some(
            p.ipv4.parse().map_err(|_| Error::config("虚拟地址无效"))?,
        ));
    }
    c.set_peers(
        p.peers
            .iter()
            .map(|peer| {
                let uri = url::Url::parse(peer).map_err(|_| Error::config("入口地址无效"))?;
                let peer_public_key = p
                    .easytier
                    .peer_public_keys
                    .get(peer.trim())
                    .or_else(|| p.easytier.peer_public_keys.get(uri.as_str()))
                    .map(|k| k.trim().to_string())
                    .filter(|k| !k.is_empty());
                Ok(PeerConfig {
                    uri,
                    peer_public_key,
                })
            })
            .collect::<Result<Vec<_>>>()?,
    );
    c.set_listeners(
        p.easytier
            .listeners
            .iter()
            .map(|l| {
                url::Url::parse(l.trim()).map_err(|_| Error::config("EasyTier 监听地址格式无效"))
            })
            .collect::<Result<Vec<_>>>()?,
    );
    if !p.easytier.mapped_listeners.is_empty() {
        let mapped =
            easytier::common::config::parse_mapped_listener_urls(&p.easytier.mapped_listeners)
                .map_err(|_| Error::config("EasyTier 映射监听地址格式无效"))?;
        c.set_mapped_listeners(Some(mapped));
    }
    if !p.ipv6.trim().is_empty() {
        let ipv6 = p
            .ipv6
            .trim()
            .parse()
            .map_err(|_| Error::config("EasyTier 虚拟 IPv6 地址格式无效"))?;
        c.set_ipv6(Some(ipv6));
    } else {
        c.set_ipv6(None);
    }
    if p.easytier.vpn_portal.enabled {
        let client_net: ipnet::Ipv4Net = p
            .easytier
            .vpn_portal
            .client_cidr
            .trim()
            .parse()
            .map_err(|_| Error::config("VPN 门户客户端网段必须是有效 IPv4 CIDR"))?;
        let wireguard_listen = p
            .easytier
            .vpn_portal
            .wireguard_listen
            .trim()
            .parse::<std::net::SocketAddr>()
            .map_err(|_| Error::config("WireGuard VPN 门户监听地址格式无效"))?;
        let client_ip = std::net::Ipv4Addr::from(u32::from(client_net.network()) + 1);
        let virtual_ip = format!("{client_ip}/{}", client_net.prefix_len())
            .parse()
            .map_err(|_| Error::config("VPN 门户客户端网段无效"))?;
        let keys = derive_vpn_portal_keys(&p.network_name, &p.network_secret.0);
        c.set_vpn_portal_config(easytier_core::config::toml::VpnPortalConfig {
            enabled: Some(true),
            wireguard_listen,
            wireguard_private_key: Some(keys.server_private_b64),
            clients: vec![easytier_core::config::toml::VpnPortalClientConfig {
                name: VPN_PORTAL_CLIENT_NAME.to_string(),
                virtual_ip,
                groups: Vec::new(),
            }],
        });
    }
    if p.easytier.secure_mode.enabled {
        let key = p.easytier.secure_mode.private_key.0.trim();
        let processed = easytier_core::config::normalize_secure_mode_config(
            easytier::proto::common::SecureModeConfig {
                enabled: true,
                local_private_key: (!key.is_empty()).then(|| key.to_string()),
                local_public_key: None,
            },
        )
        .map_err(|_| Error::config("EasyTier 安全模式 X25519 密钥配置无效"))?;
        c.set_secure_mode(Some(processed));
    }
    c.set_exit_nodes(if p.exit_node.is_empty() {
        Vec::new()
    } else {
        vec![
            p.exit_node
                .parse()
                .map_err(|_| Error::config("出口节点地址无效"))?,
        ]
    });
    c.clear_proxy_cidrs();
    for subnet in &p.advertised_subnets {
        c.add_proxy_cidr(
            subnet.parse().map_err(|_| Error::config("发布子网无效"))?,
            None,
        )
        .map_err(|_| Error::config("发布子网无效"))?;
    }
    // Some(empty) is intentional: upstream uses it to suppress automatic
    // installation of every remotely advertised subnet, including /0.
    c.set_routes(Some(
        p.remote_subnets
            .iter()
            .filter(|n| n.parse::<ipnet::Ipv4Net>().is_ok())
            .filter_map(|n| n.parse().ok())
            .collect(),
    ));
    let mut flags = c.get_flags();
    flags.dev_name = p.interface_name();
    flags.accept_dns = false;
    flags.enable_exit_node = p.advertise_exit_node;
    let options = &p.easytier;
    let local = &options.device;
    flags.enable_encryption = !options.disable_encryption;
    flags.latency_first = options.latency_first;
    flags.disable_p2p = options.p2p == super::P2pPolicy::Disabled;
    flags.lazy_p2p = options.p2p == super::P2pPolicy::OnDemand;
    flags.need_p2p = options.request_p2p;
    flags.p2p_only = options.p2p_only;
    flags.enable_kcp_proxy = options.tcp_acceleration == super::TcpAcceleration::Kcp;
    flags.enable_quic_proxy = options.tcp_acceleration == super::TcpAcceleration::Quic;
    if let Some(mtu) = options.mtu {
        flags.mtu = u32::from(mtu);
    }
    flags.use_smoltcp = local.userspace_stack;
    flags.disable_kcp_input = !local.accept_kcp;
    flags.disable_quic_input = !local.accept_quic;
    if p.advertise_exit_node && p.exit_routing == super::ExitRoutingMode::Rules {
        // Upstream acceleration destinations create their own host sockets.
        // Advertise these paths as unavailable when all exit traffic must enter policy.
        flags.disable_kcp_input = true;
        flags.disable_quic_input = true;
    }
    flags.disable_tcp_hole_punching = !local.tcp_hole_punching;
    flags.disable_udp_hole_punching = !local.udp_hole_punching;
    flags.disable_sym_hole_punching = !local.symmetric_nat_punching;
    flags.multi_thread = local.multi_thread;
    flags.private_mode = local.private_mode;
    flags.relay_all_peer_rpc = local.relay_peer_rpc;
    flags.proxy_forward_by_system = local.system_forwarding;
    flags.disable_upnp = !local.port_mapping;
    flags.enable_udp_broadcast_relay = local.udp_broadcast_relay;
    flags.enable_ipv6 = options.ipv6_transport;
    flags.accept_dns = false;
    #[allow(deprecated)]
    {
        flags.tld_dns_zone = p.easytier.effective_magic_dns_zone();
    }
    flags.data_compress_algo = match p.easytier.data_compression {
        super::EasyTierCompression::None => easytier::proto::common::CompressionAlgoPb::None as i32,
        super::EasyTierCompression::Zstd => easytier::proto::common::CompressionAlgoPb::Zstd as i32,
    };
    flags.encryption_algorithm = p.easytier.encryption_algorithm.as_str().to_string();
    flags.relay_network_whitelist = p
        .easytier
        .relay_network_whitelist
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    flags.foreign_relay_bps_limit = p.easytier.foreign_relay_bps_limit.unwrap_or(u64::MAX);
    flags.disable_relay_data = local.disable_relay_data;
    flags.bind_device = local.bind_physical;
    c.set_flags(flags);
    c.set_acl(Some(build_acl(p, false)));
    Ok(c)
}

pub fn build_acl(p: &MeshProfile, startup_drop: bool) -> Acl {
    let mut declares = vec![GroupIdentity {
        group_name: EXIT_GROUP.into(),
        group_secret: crate::util::sha256_bytes(
            format!("{EXIT_GROUP}:{}", p.network_secret.0).as_bytes(),
        ),
    }];
    let mut members = if p.advertise_exit_node {
        vec![EXIT_GROUP.into()]
    } else {
        Vec::new()
    };
    for group in &p.easytier.acl.groups {
        let name = group.name.trim();
        if name.is_empty() || name == EXIT_GROUP {
            continue;
        }
        declares.push(GroupIdentity {
            group_name: name.to_string(),
            group_secret: crate::util::sha256_bytes(group.secret.0.as_bytes()),
        });
        if group.member {
            members.push(name.to_string());
        }
    }

    let chains = if startup_drop {
        [ChainType::Inbound, ChainType::Forward]
            .into_iter()
            .map(|kind| Chain {
                name: "xrose-exit-startup".into(),
                chain_type: kind as i32,
                enabled: true,
                default_action: Action::Drop as i32,
                ..Default::default()
            })
            .collect()
    } else {
        let acl = &p.easytier.acl;
        let to_action = |action: super::EasyTierAclAction| match action {
            super::EasyTierAclAction::Allow => Action::Allow as i32,
            super::EasyTierAclAction::Drop => Action::Drop as i32,
        };
        let to_proto = |proto: super::EasyTierAclProtocol| match proto {
            super::EasyTierAclProtocol::Any => Protocol::Any as i32,
            super::EasyTierAclProtocol::Tcp => Protocol::Tcp as i32,
            super::EasyTierAclProtocol::Udp => Protocol::Udp as i32,
            super::EasyTierAclProtocol::Icmp => Protocol::Icmp as i32,
            super::EasyTierAclProtocol::Icmpv6 => Protocol::IcmPv6 as i32,
        };
        let mut built = Vec::new();
        for (kind, chain_name, default_action) in [
            (
                super::EasyTierAclChainType::Inbound,
                "xrose-inbound",
                acl.default_inbound,
            ),
            (
                super::EasyTierAclChainType::Outbound,
                "xrose-outbound",
                acl.default_outbound,
            ),
            (
                super::EasyTierAclChainType::Forward,
                "xrose-forward",
                acl.default_forward,
            ),
        ] {
            let mut rules: Vec<Rule> = acl
                .rules
                .iter()
                .filter(|r| r.chain == kind)
                .map(|r| Rule {
                    name: r.name.clone(),
                    priority: u32::from(r.priority),
                    enabled: r.enabled,
                    stateful: r.stateful,
                    action: to_action(r.action),
                    protocol: to_proto(r.protocol),
                    ports: r.ports.clone(),
                    source_ports: r.source_ports.clone(),
                    source_ips: r.source_ips.clone(),
                    destination_ips: r.destination_ips.clone(),
                    source_groups: r.source_groups.clone(),
                    destination_groups: r.destination_groups.clone(),
                    rate_limit: r.rate_limit,
                    burst_limit: r.burst_limit,
                    ..Default::default()
                })
                .collect();
            rules.sort_by(|a, b| b.priority.cmp(&a.priority));
            if default_action != super::EasyTierAclAction::Allow || !rules.is_empty() {
                let pb_kind = match kind {
                    super::EasyTierAclChainType::Inbound => ChainType::Inbound,
                    super::EasyTierAclChainType::Outbound => ChainType::Outbound,
                    super::EasyTierAclChainType::Forward => ChainType::Forward,
                };
                built.push(Chain {
                    name: chain_name.into(),
                    chain_type: pb_kind as i32,
                    enabled: true,
                    default_action: to_action(default_action),
                    rules,
                    ..Default::default()
                });
            }
        }
        built
    };

    Acl {
        acl_v1: Some(AclV1 {
            chains,
            group: Some(GroupInfo { declares, members }),
            ..Default::default()
        }),
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectionFailure {
    Authentication,
    HandshakeClosed,
    HandshakeTimeout,
    Handshake,
    Resolution,
    Refused,
    Timeout,
    Other,
}
impl ConnectionFailure {
    // Upstream errors can contain credentials and URLs. Retain only a category.
    fn classify(error: &str) -> Self {
        let error = error.to_ascii_lowercase();
        if error.contains("secretkeyerror") || error.contains("authentication failed") {
            Self::Authentication
        } else if error.contains("handshake")
            && (error.contains("closed") || error.contains("reset"))
        {
            Self::HandshakeClosed
        } else if error.contains("handshake")
            && (error.contains("timeout") || error.contains("timed out"))
        {
            Self::HandshakeTimeout
        } else if error.contains("handshake") || error.contains("noiseerror") {
            Self::Handshake
        } else if error.contains("resolve") || error.contains("dns") {
            Self::Resolution
        } else if error.contains("refused") {
            Self::Refused
        } else if error.contains("timeout")
            || error.contains("timed out")
            || error.contains("elapsed")
        {
            Self::Timeout
        } else {
            Self::Other
        }
    }
    fn message(self) -> &'static str {
        match self {
            Self::Authentication => "EasyTier 入口认证失败，请检查网络名称和密钥",
            Self::HandshakeClosed => {
                "EasyTier 入口在握手完成前关闭连接，请核对入口协议、端口、网络名称和对端日志"
            }
            Self::HandshakeTimeout => "EasyTier 入口未响应握手，请核对入口协议、端口及对端版本",
            Self::Handshake => "EasyTier 入口握手未完成，请检查对端版本、网络名称和密钥",
            Self::Resolution => "EasyTier 入口域名解析失败，请检查入口地址和 DNS",
            Self::Refused => "EasyTier 入口拒绝连接，请检查对端监听端口和防火墙",
            Self::Timeout => "EasyTier 入口连接超时，请检查入口地址和网络可达性",
            Self::Other => "EasyTier 入口连接失败，请检查入口地址、对端配置和网络可达性",
        }
    }
}

#[derive(Default, Clone)]
struct StartupObservation {
    interface: String,
    tun_failed: bool,
    broadcast_relay_failed: bool,
    peer_connected: bool,
    connection_failure: Option<ConnectionFailure>,
}
impl StartupObservation {
    fn observe(&mut self, event: GlobalCtxEvent) {
        match event {
            GlobalCtxEvent::TunDeviceReady(name) => {
                self.interface = name;
                self.tun_failed = false;
            }
            GlobalCtxEvent::TunDeviceError(_) => self.tun_failed = true,
            GlobalCtxEvent::UdpBroadcastRelayStartResult { error, .. } => {
                self.broadcast_relay_failed = error.is_some()
            }
            GlobalCtxEvent::PeerConnAdded(_) => {
                self.peer_connected = true;
                self.connection_failure = None;
            }
            GlobalCtxEvent::ConnectError(_, _, error) => {
                self.connection_failure = Some(ConnectionFailure::classify(&error));
            }
            _ => {}
        }
    }
    fn pending_message(&self, has_address: bool) -> &'static str {
        if self.tun_failed {
            "EasyTier 虚拟网卡初始化失败，请检查提权助手与系统网卡权限"
        } else if !has_address {
            if let Some(failure) = self.connection_failure {
                failure.message()
            } else if self.peer_connected {
                "EasyTier 已连接入口，但未分配虚拟 IPv4；请确认同网络设备在线，或填写未占用的静态 IPv4"
            } else {
                "EasyTier 尚未连接入口，无法自动分配虚拟 IPv4；请检查入口地址和对端状态"
            }
        } else {
            "EasyTier 虚拟网卡未就绪，请检查提权助手与系统网卡权限"
        }
    }
}

pub struct Backend {
    instance: std::sync::Arc<NativeCoreInstance>,
    profile: MeshProfile,
    gateway: Option<super::easytier_gateway::Gateway>,
    forward_gateway: Option<(super::easytier_gateway::Gateway, super::forwards::Forwards)>,
    services: super::forwards::Forwards,
    exit_gateway: Option<super::easytier_exit::Gateway>,
    magic_dns: Option<super::easytier_dns::MagicDnsServer>,
    magic_dns_failed: bool,
    ipv6_routes_installed: parking_lot::Mutex<bool>,
    started: std::time::Instant,
    observation: std::sync::Arc<parking_lot::Mutex<StartupObservation>>,
    _events: Option<tokio_util::task::AbortOnDropHandle<()>>,
}
fn to_v4_net(ip: impl std::fmt::Display) -> Option<ipnet::Ipv4Net> {
    ip.to_string().parse().ok()
}

fn to_v6_net(ip: impl std::fmt::Display) -> Option<ipnet::Ipv6Net> {
    ip.to_string().parse().ok()
}

fn route_v4(route: &easytier::proto::api::instance::Route) -> Option<std::net::Ipv4Addr> {
    route
        .ipv4_addr
        .and_then(|a| a.address)
        .map(std::net::Ipv4Addr::from)
}

fn route_v6(route: &easytier::proto::api::instance::Route) -> Option<std::net::Ipv6Addr> {
    route
        .ipv6_addr
        .and_then(|a| a.address)
        .map(std::net::Ipv6Addr::from)
        .filter(|addr| !addr.is_unspecified())
}

impl Backend {
    pub async fn start(profile: MeshProfile) -> Result<Self> {
        Self::start_with_exit(profile, None).await
    }
    pub async fn start_with_exit(
        profile: MeshProfile,
        bridge: Option<super::ExitBridge>,
    ) -> Result<Self> {
        let policy_exit =
            profile.advertise_exit_node && profile.exit_routing == super::ExitRoutingMode::Rules;
        if policy_exit {
            bridge
                .as_ref()
                .ok_or_else(|| Error::config("出口分流服务未就绪，请重新连接组网"))?
                .validate()?;
        }
        let config = configuration(&profile)?;
        let original_acl = config.get_acl();
        if policy_exit {
            // Block data before peers connect; the upstream NAT must not accept a
            // packet until our policy ingress has been installed ahead of it.
            config.set_acl(Some(build_acl(&profile, true)));
        }
        let instance = create_native_instance(config)
            .map_err(|_| Error::other("EasyTier 初始化失败，请检查网络配置"))?;
        let observation =
            std::sync::Arc::new(parking_lot::Mutex::new(StartupObservation::default()));
        let events = subscribe_native_instance_event(&instance).map(|mut receiver| {
            let observed = observation.clone();
            tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                loop {
                    match receiver.recv().await {
                        Ok(event) => observed.lock().observe(event),
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        _ => {}
                    }
                }
            }))
        });
        instance
            .start()
            .await
            .map_err(|_| Error::other("EasyTier 启动失败，请检查虚拟网卡权限和网络配置"))?;
        let mut result = Self {
            instance,
            profile,
            gateway: None,
            forward_gateway: None,
            services: super::forwards::Forwards::direct(),
            exit_gateway: None,
            magic_dns: None,
            magic_dns_failed: false,
            ipv6_routes_installed: parking_lot::Mutex::new(false),
            started: std::time::Instant::now(),
            observation,
            _events: events,
        };
        if result.profile.outbound_port != 0
            || !result.profile.port_forwards.is_empty()
            || !result.profile.service_forwards.is_empty()
            || policy_exit
        {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(40);
            let (v4_inet, v6_inet) = loop {
                let node = result.instance.node_snapshot().await;
                let v4 = node.ipv4_addr;
                let v6 = node.ipv6_addr;
                if v4.is_some() {
                    break (v4, v6);
                }
                if tokio::time::Instant::now() >= deadline {
                    if v6.is_some() {
                        break (None, v6);
                    }
                    return Err(Error::other(
                        result.observation.lock().pending_message(false),
                    ));
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            };
            if policy_exit {
                result.exit_gateway = Some(
                    super::easytier_exit::Gateway::start(
                        result.instance.peer_manager().clone(),
                        v4_inet.map(|ip| ip.address()),
                        v6_inet.map(|ip| ip.address()),
                        bridge.unwrap(),
                    )
                    .await?,
                );
            }
            if result.profile.outbound_port != 0 {
                result.gateway = Some(
                    super::easytier_gateway::Gateway::start(
                        result.instance.peer_manager().clone(),
                        v4_inet.and_then(to_v4_net),
                        v6_inet.and_then(to_v6_net),
                        result.profile.outbound_port,
                        result.profile.outbound_secret.clone(),
                        super::easytier_gateway::GatewayRoute::SelectedExit,
                    )
                    .await?,
                );
            }
            let rules = result.profile.port_forwards.clone();
            result.set_forwards(&rules).await?;
            let services = result.profile.service_forwards.clone();
            // Address allocation can precede OS adapter readiness.
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                match result.set_services(&services).await {
                    Ok(()) => break,
                    Err(error) if tokio::time::Instant::now() >= deadline => return Err(error),
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(200)).await,
                }
            }
        }
        if policy_exit {
            result
                .instance
                .peer_manager()
                .acl_filter()
                .reload_rules(original_acl.as_ref());
        }
        if result.profile.easytier.magic_dns {
            let listen: std::net::SocketAddr = (
                super::EASYTIER_DNS_ADDRESS
                    .parse::<std::net::IpAddr>()
                    .expect("valid loopback DNS address"),
                53,
            )
                .into();
            match super::easytier_dns::MagicDnsServer::start(
                listen,
                result.profile.easytier.effective_magic_dns_zone(),
                result.instance.clone(),
            )
            .await
            {
                Ok(server) => result.magic_dns = Some(server),
                Err(_) => result.magic_dns_failed = true,
            }
        }
        Ok(result)
    }
    pub(super) async fn set_forward_rules(&mut self, rules: &super::ForwardRules) -> Result<()> {
        // A direction change can reuse a port formerly bound on a wildcard address.
        // Release only that rule, including when rolling back a failed update.
        if let Some((_, forwards)) = &mut self.forward_gateway {
            forwards
                .release_ports(
                    &rules
                        .services
                        .iter()
                        .map(|r| (r.protocol, r.port))
                        .collect::<Vec<_>>(),
                )
                .await;
        }
        self.services
            .release_ports(
                &rules
                    .local
                    .iter()
                    .map(|r| (r.protocol, r.listen.port()))
                    .collect::<Vec<_>>(),
            )
            .await;
        self.set_forwards(&rules.local).await?;
        self.set_services(&rules.services).await
    }
    pub(super) async fn set_services(&mut self, services: &[super::ServiceForward]) -> Result<()> {
        if services.is_empty() {
            return self.services.apply(&[]).await;
        }
        let node = self.instance.node_snapshot().await;
        let addresses: Vec<std::net::IpAddr> = [
            node.ipv4_addr.map(|ip| std::net::IpAddr::V4(ip.address())),
            node.ipv6_addr.map(|ip| std::net::IpAddr::V6(ip.address())),
        ]
        .into_iter()
        .flatten()
        .collect();
        if addresses.is_empty() {
            return Err(Error::other("请等待 EasyTier 获得虚拟地址后重试"));
        }
        let mut rules = Vec::with_capacity(services.len() * addresses.len());
        for service in services {
            for &ip in &addresses {
                rules.push(super::PortForward {
                    protocol: service.protocol,
                    listen: (ip, service.port).into(),
                    target: service.target,
                    http: service.http.clone(),
                });
            }
        }
        if rules.iter().any(|r| r.listen == r.target) {
            return Err(Error::config("服务转发不能指向自身监听地址"));
        }
        self.services.apply(&rules).await
    }
    pub(super) async fn set_forwards(&mut self, rules: &[super::PortForward]) -> Result<()> {
        if self.forward_gateway.is_none() && !rules.is_empty() {
            let node = self.instance.node_snapshot().await;
            let v4_net = node.ipv4_addr.and_then(to_v4_net);
            let v6_net = node.ipv6_addr.and_then(to_v6_net);
            if v4_net.is_none() && v6_net.is_none() {
                return Err(Error::other("请等待 EasyTier 获得虚拟地址后重试"));
            }
            let password = super::MeshSecret(uuid::Uuid::new_v4().simple().to_string());
            let gateway = super::easytier_gateway::Gateway::start(
                self.instance.peer_manager().clone(),
                v4_net,
                v6_net,
                0,
                password.clone(),
                super::easytier_gateway::GatewayRoute::Mesh,
            )
            .await?;
            let forwards = super::forwards::Forwards::new(gateway.listen, password);
            self.forward_gateway = Some((gateway, forwards));
        }
        if let Some((_, forwards)) = &mut self.forward_gateway {
            forwards.apply(rules).await?;
        }
        Ok(())
    }
    pub async fn shutdown(&mut self) {
        self.magic_dns.take();
        self.exit_gateway.take();
        self.gateway.take();
        self.forward_gateway.take();
        let _ = self.services.apply(&[]).await;
        // `NativeCoreInstance::stop` tears down components cleanly; bound it here
        // so NIC/firewall teardown completes without stalling worker exit.
        let _ =
            tokio::time::timeout(std::time::Duration::from_millis(250), self.instance.stop()).await;
    }
    pub async fn snapshot(&self) -> Result<MeshRuntimeView> {
        let node = self.instance.node_snapshot().await;
        let v4 = node.ipv4_addr;
        let v6 = node.ipv6_addr;
        let observation = self.observation.lock().clone();
        if observation.tun_failed {
            return Err(Error::other(
                observation.pending_message(v4.is_some() || v6.is_some()),
            ));
        }
        let mut state = MeshRuntimeView {
            profile_id: self.profile.id.clone(),
            provider: MeshProvider::EasyTier,
            phase: MeshPhase::Starting,
            interface: observation.interface.clone(),
            routes: self.profile.remote_subnets.clone(),
            updated_at: crate::util::now_unix(),
            ..Default::default()
        };
        let mut active_ips = Vec::new();
        if let Some(ip) = v4 {
            active_ips.push(std::net::IpAddr::V4(ip.address()));
            state.addresses.push(ip.address().to_string());
            if let Some(net) = to_v4_net(ip) {
                state.routes.push(net.trunc().to_string());
            }
        }
        if let Some(ip) = v6 {
            active_ips.push(std::net::IpAddr::V6(ip.address()));
            state.addresses.push(ip.address().to_string());
            if let Some(net) = to_v6_net(ip) {
                state.routes.push(net.trunc().to_string());
            }
        }
        if !active_ips.is_empty() {
            self.services.check_addresses(&active_ips)?;
            let v4_addr = v4.map(|ip| ip.address());
            let v6_addr = v6.map(|ip| ip.address());
            if let Some(gateway) = &self.exit_gateway {
                gateway.check_addresses(v4_addr, v6_addr)?;
            }
            if let Some(gateway) = &self.gateway {
                gateway.check_addresses(v4_addr, v6_addr)?;
            }
            if let Some((gateway, _)) = &self.forward_gateway {
                gateway.check_addresses(v4_addr, v6_addr)?;
            }
            if !state.interface.is_empty() {
                state.phase = MeshPhase::Connected;
            }
        }
        if state.phase == MeshPhase::Connected && !state.interface.is_empty() {
            let mut installed = self.ipv6_routes_installed.lock();
            if !*installed {
                let ipv6_cidrs: Vec<String> = self
                    .profile
                    .remote_subnets
                    .iter()
                    .filter(|s| s.parse::<ipnet::IpNet>().is_ok_and(|n| n.addr().is_ipv6()))
                    .cloned()
                    .collect();
                if !ipv6_cidrs.is_empty() {
                    super::platform::install_ipv6_routes(&state.interface, &ipv6_cidrs)?;
                }
                *installed = true;
            }
            if self.magic_dns.is_some() {
                state.dns_suffix = Some(self.profile.easytier.effective_magic_dns_zone());
                state.dns_address = Some(super::EASYTIER_DNS_ADDRESS.into());
            }
        }
        if state.phase != MeshPhase::Connected {
            let message = observation.pending_message(!state.addresses.is_empty());
            if self.started.elapsed().as_secs() > 45 {
                return Err(Error::other(message));
            }
            state.warning = Some(message.into());
        } else if observation.broadcast_relay_failed {
            state.warning = Some("UDP 广播中继未启动，请检查物理网卡和提权助手权限".into());
        } else if self.profile.easytier.magic_dns && self.magic_dns_failed {
            state.warning = Some("EasyTier MagicDNS 未能监听 53 端口，域名解析未启用".into());
        }
        let manager = self.instance.peer_manager();
        let route = manager.get_route();
        let routes: Vec<easytier::proto::api::instance::Route> = self
            .instance
            .route_snapshots()
            .await
            .into_iter()
            .map(Into::into)
            .collect();
        let peer_infos = self.instance.peer_snapshots().await;
        let mut peer_info_map: std::collections::HashMap<
            u32,
            easytier::proto::api::instance::PeerInfo,
        > = peer_infos
            .into_iter()
            .map(|s| {
                (
                    s.peer_id,
                    easytier::proto::api::instance::PeerInfo {
                        peer_id: s.peer_id,
                        default_conn_id: s.default_conn_id.map(Into::into),
                        directly_connected_conns: s
                            .directly_connected_conns
                            .into_iter()
                            .map(Into::into)
                            .collect(),
                        conns: s.conns.into_iter().map(Into::into).collect(),
                    },
                )
            })
            .collect();
        let hop_names: std::collections::HashMap<u32, String> = routes
            .iter()
            .map(|r| (r.peer_id, r.hostname.clone()))
            .collect();
        state.local_nat_type = normalize_nat_type(node.stun_info.udp_nat_type);
        if let Some(gateway) = &self.gateway {
            let target = self.profile.exit_node.parse::<std::net::IpAddr>().ok();
            let selected = routes.iter().find(|r| {
                r.cost > 0
                    && r.peer_id != manager.my_peer_id()
                    && target.is_some_and(|ip| {
                        route_v4(r).map(std::net::IpAddr::V4) == Some(ip)
                            || route_v6(r).map(std::net::IpAddr::V6) == Some(ip)
                    })
            });
            gateway.set_exit_peer(selected.map(|r| r.peer_id));
        }
        state.peers = routes
            .iter()
            .filter(|r| r.cost > 0 && r.peer_id != manager.my_peer_id())
            .take(1024)
            .map(|r| {
                let mut addresses = Vec::new();
                if let Some(v4) = route_v4(r) {
                    addresses.push(v4.to_string());
                }
                if let Some(v6) = route_v6(r) {
                    addresses.push(v6.to_string());
                }
                let exit_selected = !self.profile.exit_node.is_empty()
                    && addresses.iter().any(|addr| addr == &self.profile.exit_node);
                let offers_exit = exit_selected
                    || r.proxy_cidrs
                        .iter()
                        .any(|cidr| cidr == "0.0.0.0/0" || cidr == "::/0")
                    || route
                        .get_peer_groups(r.peer_id)
                        .iter()
                        .any(|g| g == EXIT_GROUP);
                let mut peer = MeshPeer {
                    id: r.peer_id.to_string(),
                    name: r.hostname.clone(),
                    addresses,
                    subnets: r
                        .proxy_cidrs
                        .iter()
                        .filter_map(|s| s.parse::<ipnet::IpNet>().ok())
                        .filter(|n| n.prefix_len() != 0)
                        .map(|n| n.trunc().to_string())
                        .collect(),
                    client_version: r.version.clone(),
                    online: true,
                    offers_exit,
                    exit_selected,
                    connection: Some(if r.cost <= 1 { "direct" } else { "relay" }.into()),
                    ..Default::default()
                };
                apply_easytier_telemetry(
                    &mut peer,
                    r,
                    peer_info_map.remove(&r.peer_id),
                    &hop_names,
                    self.profile.easytier.latency_first,
                );
                peer
            })
            .collect();
        state.routes.sort();
        state.routes.dedup();
        Ok(state)
    }
}

fn normalize_nat_type(raw: i32) -> Option<String> {
    use easytier::proto::common::NatType;
    match NatType::try_from(raw).ok()? {
        NatType::Unknown => None,
        NatType::OpenInternet => Some("open_internet".into()),
        NatType::NoPat => Some("no_pat".into()),
        NatType::FullCone => Some("full_cone".into()),
        NatType::Restricted => Some("restricted".into()),
        NatType::PortRestricted => Some("port_restricted".into()),
        NatType::Symmetric => Some("symmetric".into()),
        NatType::SymUdpFirewall => Some("sym_udp_firewall".into()),
        NatType::SymmetricEasyInc => Some("symmetric_easy_inc".into()),
        NatType::SymmetricEasyDec => Some("symmetric_easy_dec".into()),
    }
}

fn extract_tunnel_endpoint(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
        let valid_ip = match addr.ip() {
            std::net::IpAddr::V4(v4) => {
                !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast()
            }
            std::net::IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
        };
        return (addr.port() > 0 && valid_ip).then(|| addr.to_string());
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    let host = parsed.host_str()?.trim();
    if host.is_empty() {
        return None;
    }
    let port = parsed.port().filter(|&p| p > 0)?;
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        let invalid = match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
            }
            std::net::IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
        };
        if invalid {
            return None;
        }
    }
    Some(format!("{host}:{port}"))
}

fn apply_easytier_telemetry(
    peer: &mut MeshPeer,
    route: &easytier::proto::api::instance::Route,
    peer_info: Option<easytier::proto::api::instance::PeerInfo>,
    hop_names: &std::collections::HashMap<u32, String>,
    latency_first: bool,
) {
    let pair = easytier::proto::api::instance::PeerRoutePair {
        route: Some(route.clone()),
        peer: peer_info,
    };
    peer.latency_ms = if route.cost <= 1 {
        pair.get_latency_ms()
            .or_else(|| (route.path_latency > 0).then_some(f64::from(route.path_latency)))
    } else {
        let lf = route.path_latency_latency_first();
        if latency_first && lf > 0 {
            Some(f64::from(lf))
        } else if route.path_latency > 0 {
            Some(f64::from(route.path_latency))
        } else if lf > 0 {
            Some(f64::from(lf))
        } else {
            pair.get_latency_ms()
        }
    };
    peer.loss_rate = pair.get_loss_rate();
    peer.nat_type = route
        .stun_info
        .as_ref()
        .and_then(|s| normalize_nat_type(s.udp_nat_type));
    if let Some(pi) = &pair.peer {
        peer.active = pi.conns.iter().any(|c| !c.is_closed);
        let default_id = pi.default_conn_id.map(|id| id.to_string());
        let selected = default_id
            .as_deref()
            .and_then(|id| pi.conns.iter().find(|c| !c.is_closed && c.conn_id == id))
            .or_else(|| pi.conns.iter().find(|c| !c.is_closed))
            .or_else(|| {
                default_id
                    .as_deref()
                    .and_then(|id| pi.conns.iter().find(|c| c.conn_id == id))
            });
        if let Some(conn) = selected
            && let Some(tunnel) = &conn.tunnel
        {
            let proto = tunnel.tunnel_type.trim();
            peer.tunnel_proto = if !proto.is_empty() {
                Some(proto.to_string())
            } else {
                let disp = tunnel.display_tunnel_type();
                (!disp.trim().is_empty()).then(|| disp.trim().to_string())
            };
            peer.endpoint = tunnel
                .resolved_remote_addr
                .as_ref()
                .and_then(|u| extract_tunnel_endpoint(&u.url))
                .or_else(|| {
                    tunnel
                        .remote_addr
                        .as_ref()
                        .and_then(|u| extract_tunnel_endpoint(&u.url))
                });
        }
        if peer.tunnel_proto.is_none() {
            peer.tunnel_proto = pair
                .get_conn_protos()
                .map(|v| v.join("/"))
                .filter(|s| !s.is_empty());
        }
        let mut rx = 0u64;
        let mut tx = 0u64;
        let mut any_stats = false;
        for conn in &pi.conns {
            if let Some(stats) = &conn.stats {
                any_stats = true;
                rx = rx.saturating_add(stats.rx_bytes);
                tx = tx.saturating_add(stats.tx_bytes);
            }
        }
        if any_stats {
            peer.rx_bytes = Some(rx);
            peer.tx_bytes = Some(tx);
        }
    }
    if route.cost > 1 && route.next_hop_peer_id != 0 && route.next_hop_peer_id != route.peer_id {
        peer.relay_region = hop_names
            .get(&route.next_hop_peer_id)
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn policy_exit_requires_a_ready_bridge_before_starting_the_instance() {
        let profile = MeshProfile {
            advertise_exit_node: true,
            exit_routing: super::super::ExitRoutingMode::Rules,
            ..Default::default()
        };
        let result = Backend::start_with_exit(profile.clone(), None).await;
        assert!(matches!(result, Err(error) if error.to_string().contains("出口分流服务未就绪")));
        let result = Backend::start_with_exit(
            profile,
            Some(super::super::ExitBridge {
                port: 0,
                password: super::super::MeshSecret("fixture".into()),
            }),
        )
        .await;
        assert!(matches!(result, Err(error) if error.to_string().contains("出口分流服务未就绪")));
    }

    #[test]
    fn policy_exit_disables_acceleration_paths_that_bypass_the_policy_router() {
        let mut profile = MeshProfile {
            network_name: "fixture".into(),
            network_secret: super::super::MeshSecret("fixture".into()),
            peers: vec!["udp://192.0.2.1:11010".into()],
            advertise_exit_node: true,
            exit_routing: super::super::ExitRoutingMode::Rules,
            ..Default::default()
        };
        profile.easytier.device.accept_kcp = true;
        profile.easytier.device.accept_quic = true;
        let flags = configuration(&profile).unwrap().get_flags();
        assert!(flags.enable_exit_node && flags.disable_kcp_input && flags.disable_quic_input);
        profile.exit_routing = super::super::ExitRoutingMode::Direct;
        let flags = configuration(&profile).unwrap().get_flags();
        assert!(flags.enable_exit_node && !flags.disable_kcp_input && !flags.disable_quic_input);
    }

    #[test]
    fn startup_diagnostics_distinguish_connection_allocation_and_tun() {
        let mut observation = StartupObservation::default();
        observation.observe(GlobalCtxEvent::ConnectError(
            "tcp://private.example:11010".into(),
            "V4".into(),
            "SecretKeyError(fake-private-key)".into(),
        ));
        assert_eq!(
            observation.connection_failure,
            Some(ConnectionFailure::Authentication)
        );
        assert!(observation.pending_message(false).contains("认证失败"));
        assert!(
            !observation
                .pending_message(false)
                .contains("fake-private-key")
        );
        assert!(
            !observation
                .pending_message(false)
                .contains("private.example")
        );
        observation.observe(GlobalCtxEvent::PeerConnAdded(Default::default()));
        assert!(
            observation
                .pending_message(false)
                .contains("未分配虚拟 IPv4")
        );
        assert!(observation.connection_failure.is_none());
        observation.observe(GlobalCtxEvent::TunDeviceError("private error".into()));
        assert!(
            observation
                .pending_message(false)
                .contains("网卡初始化失败")
        );
        observation.observe(GlobalCtxEvent::TunDeviceReady("utun42".into()));
        assert!(!observation.tun_failed);
        assert_eq!(observation.interface, "utun42");
    }
    #[test]
    fn connection_errors_are_categorized_without_raw_output() {
        for (input, expected) in [
            (
                "wait handshake timeout",
                ConnectionFailure::HandshakeTimeout,
            ),
            (
                "conn closed during wait handshake response",
                ConnectionFailure::HandshakeClosed,
            ),
            ("failed to resolve domain", ConnectionFailure::Resolution),
            ("ConnectionRefused", ConnectionFailure::Refused),
            ("connect timeout after 10s", ConnectionFailure::Timeout),
            ("private upstream data", ConnectionFailure::Other),
        ] {
            assert_eq!(ConnectionFailure::classify(input), expected);
        }
    }
    #[test]
    fn no_exit_dns_or_unsolicited_remote_routes() {
        let p = MeshProfile {
            network_name: "test".into(),
            network_secret: super::super::MeshSecret("fake-test-key".into()),
            peers: vec!["tcp://127.0.0.1:11010".into()],
            ..Default::default()
        };
        let c = configuration(&p).unwrap();
        assert_eq!(c.get_routes(), Some(vec![]));
        assert!(c.get_exit_nodes().is_empty());
        assert!(c.get_proxy_cidrs().is_empty());
        assert!(!c.get_flags().accept_dns);
        assert!(!c.get_flags().enable_exit_node);
        assert!(c.get_flags().disable_upnp);
        assert!(c.get_secure_mode().is_none());
        assert!(c.get_flags().enable_encryption);
        let group = c.get_acl().unwrap().acl_v1.unwrap().group.unwrap();
        assert!(group.members.is_empty());
        assert_eq!(group.declares[0].group_name, EXIT_GROUP);
    }

    #[test]
    fn advanced_options_reach_the_embedded_instance_without_changing_route_policy() {
        use super::super::{EasyTierDeviceOptions, EasyTierOptions, P2pPolicy, TcpAcceleration};
        let mut p = MeshProfile {
            network_name: "fixture".into(),
            network_secret: super::super::MeshSecret("fixture".into()),
            peers: vec!["udp://192.0.2.1:11010".into()],
            easytier: EasyTierOptions {
                p2p: P2pPolicy::OnDemand,
                p2p_only: true,
                request_p2p: true,
                latency_first: true,
                ipv6_transport: true,
                tcp_acceleration: TcpAcceleration::Kcp,
                disable_encryption: true,
                mtu: Some(1240),
                device: EasyTierDeviceOptions {
                    bind_physical: false,
                    multi_thread: false,
                    userspace_stack: true,
                    accept_kcp: false,
                    accept_quic: false,
                    tcp_hole_punching: false,
                    udp_hole_punching: false,
                    symmetric_nat_punching: false,
                    port_mapping: true,
                    relay_peer_rpc: true,
                    private_mode: true,
                    system_forwarding: true,
                    udp_broadcast_relay: cfg!(windows),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let config = configuration(&p).unwrap();
        let flags = config.get_flags();
        assert!(flags.lazy_p2p && !flags.disable_p2p && flags.p2p_only && flags.need_p2p);
        assert!(flags.latency_first && flags.enable_ipv6 && !flags.enable_encryption);
        assert_eq!(flags.mtu, 1240);
        assert!(flags.enable_kcp_proxy && !flags.enable_quic_proxy);
        assert!(flags.disable_kcp_input && flags.disable_quic_input);
        assert!(flags.use_smoltcp && !flags.bind_device && !flags.multi_thread);
        assert!(
            flags.disable_tcp_hole_punching
                && flags.disable_udp_hole_punching
                && flags.disable_sym_hole_punching
        );
        assert!(
            !flags.disable_upnp
                && flags.private_mode
                && flags.relay_all_peer_rpc
                && flags.proxy_forward_by_system
        );
        assert_eq!(flags.enable_udp_broadcast_relay, cfg!(windows));
        assert!(!flags.no_tun && !flags.accept_dns && flags.relay_network_whitelist.is_empty());
        assert!(config.get_routes().unwrap().is_empty());
        p.easytier.p2p = P2pPolicy::Disabled;
        p.easytier.tcp_acceleration = TcpAcceleration::Quic;
        let flags = configuration(&p).unwrap().get_flags();
        assert!(
            flags.disable_p2p
                && !flags.lazy_p2p
                && flags.enable_quic_proxy
                && !flags.enable_kcp_proxy
        );
        for (mtu, ok) in [(399, false), (400, true), (1380, true), (1381, false)] {
            p.easytier.mtu = Some(mtu);
            assert_eq!(configuration(&p).is_ok(), ok);
        }
    }

    #[test]
    fn exit_and_subnets_are_explicit_without_default_host_routes() {
        let mut p = MeshProfile {
            network_name: "fixture".into(),
            network_secret: super::super::MeshSecret("fake".into()),
            peers: vec!["tcp://192.0.2.1:11010".into()],
            remote_subnets: vec!["192.168.50.0/24".into()],
            advertised_subnets: vec!["192.168.60.0/24".into()],
            exit_node: "10.126.126.1".into(),
            port_forwards: vec![
                super::super::PortForward::parse("tcp://127.0.0.1:8080/10.126.126.2:80").unwrap(),
            ],
            ..Default::default()
        };
        let c = configuration(&p).unwrap();
        assert_eq!(
            c.get_exit_nodes(),
            vec!["10.126.126.1".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(
            c.get_routes()
                .unwrap()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            p.remote_subnets
        );
        assert_eq!(c.get_proxy_cidrs()[0].cidr.to_string(), "192.168.60.0/24");
        assert!(c.get_port_forwards().is_empty());
        p.exit_node.clear();
        p.advertise_exit_node = true;
        let c = configuration(&p).unwrap();
        assert!(c.get_flags().enable_exit_node);
        assert!(!c.get_flags().proxy_forward_by_system);
        assert_eq!(
            c.get_acl().unwrap().acl_v1.unwrap().group.unwrap().members,
            [EXIT_GROUP]
        );
    }

    #[test]
    fn easytier_telemetry_maps_direct_and_relayed_peers() {
        use easytier::proto::api::instance::{PeerConnInfo, PeerConnStats, PeerInfo, Route};
        use easytier::proto::common::{NatType, StunInfo, TunnelInfo, Url};

        assert_eq!(
            normalize_nat_type(NatType::PortRestricted as i32).as_deref(),
            Some("port_restricted")
        );
        assert_eq!(normalize_nat_type(NatType::Unknown as i32), None);
        assert_eq!(
            extract_tunnel_endpoint("udp://203.0.113.20:11010").as_deref(),
            Some("203.0.113.20:11010")
        );
        assert_eq!(
            extract_tunnel_endpoint("tcp://[2001:db8::5]:11010").as_deref(),
            Some("[2001:db8::5]:11010")
        );
        assert_eq!(extract_tunnel_endpoint("udp://0.0.0.0:11010"), None);

        let mut hops = std::collections::HashMap::new();
        hops.insert(99_u32, "relay-tokyo".to_string());

        let direct_route = Route {
            peer_id: 10,
            cost: 1,
            stun_info: Some(StunInfo {
                udp_nat_type: NatType::FullCone as i32,
                ..Default::default()
            }),
            ..Default::default()
        };
        let peer_info = PeerInfo {
            peer_id: 10,
            conns: vec![PeerConnInfo {
                conn_id: "c1".into(),
                tunnel: Some(TunnelInfo {
                    tunnel_type: "udp".into(),
                    remote_addr: Some(Url {
                        url: "udp://203.0.113.20:11010".into(),
                    }),
                    resolved_remote_addr: Some(Url {
                        url: "udp://198.51.100.4:11010".into(),
                    }),
                    ..Default::default()
                }),
                stats: Some(PeerConnStats {
                    rx_bytes: 2048,
                    tx_bytes: 1024,
                    latency_us: 14500,
                    ..Default::default()
                }),
                loss_rate: 0.025,
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut peer = MeshPeer {
            id: "10".into(),
            connection: Some("direct".into()),
            ..Default::default()
        };
        apply_easytier_telemetry(&mut peer, &direct_route, Some(peer_info), &hops, false);
        assert!(peer.active);
        assert_eq!(peer.latency_ms, Some(14.5));
        assert!((peer.loss_rate.unwrap() - 0.025).abs() < 1e-6);
        assert_eq!(peer.nat_type.as_deref(), Some("full_cone"));
        assert_eq!(peer.tunnel_proto.as_deref(), Some("udp"));
        assert_eq!(peer.endpoint.as_deref(), Some("198.51.100.4:11010"));
        assert_eq!(peer.rx_bytes, Some(2048));
        assert_eq!(peer.tx_bytes, Some(1024));
        assert!(peer.relay_region.is_none());

        let relayed_route = Route {
            peer_id: 11,
            next_hop_peer_id: 99,
            cost: 2,
            path_latency: 46,
            path_latency_latency_first: Some(39),
            stun_info: Some(StunInfo {
                udp_nat_type: NatType::Symmetric as i32,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut relayed = MeshPeer {
            id: "11".into(),
            connection: Some("relay".into()),
            ..Default::default()
        };
        apply_easytier_telemetry(&mut relayed, &relayed_route, None, &hops, true);
        assert_eq!(relayed.latency_ms, Some(39.0));
        assert_eq!(relayed.nat_type.as_deref(), Some("symmetric"));
        assert_eq!(relayed.relay_region.as_deref(), Some("relay-tokyo"));
    }

    #[test]
    fn phase4_options_wire_listeners_portal_dns_crypto_relay_ipv6_and_secure_mode() {
        use super::super::{
            EasyTierCompression, EasyTierDeviceOptions, EasyTierEncryption, EasyTierOptions,
            EasyTierSecureMode, EasyTierVpnPortal, MeshSecret,
        };
        let priv_key = super::super::easytier_options::generate_x25519_private_key().unwrap();
        let peer_priv = super::super::easytier_options::generate_x25519_private_key().unwrap();
        let peer_pub =
            super::super::easytier_options::derive_x25519_public_key(&peer_priv).unwrap();
        let expected_pub =
            super::super::easytier_options::derive_x25519_public_key(&priv_key).unwrap();

        let mut peer_public_keys = std::collections::BTreeMap::new();
        peer_public_keys.insert("tcp://192.0.2.1:11010".into(), peer_pub.clone());

        let p = MeshProfile {
            network_name: "phase4-net".into(),
            network_secret: MeshSecret("phase4-secret".into()),
            peers: vec!["tcp://192.0.2.1:11010".into()],
            ipv4: "10.126.126.1/24".into(),
            ipv6: "fd00:126::1/64".into(),
            remote_subnets: vec!["192.0.2.0/24".into(), "2001:db8::/48".into()],
            easytier: EasyTierOptions {
                data_compression: EasyTierCompression::Zstd,
                encryption_algorithm: EasyTierEncryption::ChaCha20,
                listeners: vec![
                    "tcp://0.0.0.0:11010".into(),
                    "faketcp://0.0.0.0:11015".into(),
                ],
                mapped_listeners: vec!["tcp://203.0.113.10:11010".into()],
                relay_network_whitelist: vec!["corp-*".into(), "lab-net".into()],
                foreign_relay_bps_limit: Some(524_288),
                magic_dns: true,
                magic_dns_zone: "Mesh.Example".into(),
                vpn_portal: EasyTierVpnPortal {
                    enabled: true,
                    wireguard_listen: "0.0.0.0:22022".into(),
                    client_cidr: "10.14.14.0/24".into(),
                },
                secure_mode: EasyTierSecureMode {
                    enabled: true,
                    private_key: MeshSecret(priv_key),
                    clear_private_key: false,
                },
                peer_public_keys,
                device: EasyTierDeviceOptions {
                    disable_relay_data: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let c = configuration(&p).unwrap();
        assert_eq!(c.get_ipv6().unwrap().to_string(), "fd00:126::1/64");
        assert_eq!(
            c.get_listeners()
                .into_iter()
                .flatten()
                .map(|u| u.to_string())
                .collect::<Vec<_>>(),
            vec!["tcp://0.0.0.0:11010", "faketcp://0.0.0.0:11015"]
        );
        assert_eq!(
            c.get_mapped_listeners()
                .into_iter()
                .map(|u| u.to_string())
                .collect::<Vec<_>>(),
            vec!["tcp://203.0.113.10:11010"]
        );
        let portal = c.get_vpn_portal_config().unwrap();
        let keys = derive_vpn_portal_keys(&p.network_name, &p.network_secret.0);
        assert_eq!(portal.enabled, Some(true));
        assert_eq!(portal.wireguard_listen.to_string(), "0.0.0.0:22022");
        assert_eq!(
            portal.wireguard_private_key.as_deref(),
            Some(keys.server_private_b64.as_str())
        );
        assert_eq!(portal.clients.len(), 1);
        assert_eq!(portal.clients[0].name, VPN_PORTAL_CLIENT_NAME);
        assert_eq!(portal.clients[0].virtual_ip.to_string(), "10.14.14.1/24");
        assert_eq!(
            c.get_peers()[0].peer_public_key.as_deref(),
            Some(peer_pub.as_str())
        );
        let sec = c.get_secure_mode().unwrap();
        assert!(sec.enabled);
        assert_eq!(sec.local_public_key.as_deref(), Some(expected_pub.as_str()));
        assert_eq!(
            c.get_routes()
                .unwrap()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["192.0.2.0/24"]
        );
        let flags = c.get_flags();
        assert!(!flags.accept_dns);
        #[allow(deprecated)]
        let tld_dns_zone = flags.tld_dns_zone.as_str();
        assert_eq!(tld_dns_zone, "mesh.example");
        assert_eq!(
            flags.data_compress_algo,
            easytier::proto::common::CompressionAlgoPb::Zstd as i32
        );
        assert_eq!(flags.encryption_algorithm, "chacha20");
        assert_eq!(flags.relay_network_whitelist, "corp-* lab-net");
        assert_eq!(flags.foreign_relay_bps_limit, 524_288);
        assert!(flags.disable_relay_data);
    }

    #[test]
    fn build_acl_maps_groups_chains_rules_and_startup_drop() {
        use super::super::{
            EasyTierAcl, EasyTierAclAction, EasyTierAclChainType, EasyTierAclGroup,
            EasyTierAclProtocol, EasyTierAclRule, MeshSecret,
        };
        let p = MeshProfile {
            network_name: "acl-net".into(),
            network_secret: MeshSecret("net-sec".into()),
            peers: vec!["tcp://192.0.2.1:11010".into()],
            advertise_exit_node: true,
            easytier: super::super::EasyTierOptions {
                acl: EasyTierAcl {
                    default_inbound: EasyTierAclAction::Drop,
                    default_outbound: EasyTierAclAction::Allow,
                    default_forward: EasyTierAclAction::Drop,
                    groups: vec![EasyTierAclGroup {
                        name: "admins".into(),
                        secret: MeshSecret("group-secret".into()),
                        member: true,
                    }],
                    rules: vec![
                        EasyTierAclRule {
                            name: "allow-ssh".into(),
                            chain: EasyTierAclChainType::Inbound,
                            action: EasyTierAclAction::Allow,
                            priority: 200,
                            enabled: true,
                            stateful: true,
                            protocol: EasyTierAclProtocol::Tcp,
                            ports: vec!["22".into()],
                            source_groups: vec!["admins".into()],
                            ..Default::default()
                        },
                        EasyTierAclRule {
                            name: "deny-icmpv6".into(),
                            chain: EasyTierAclChainType::Forward,
                            action: EasyTierAclAction::Drop,
                            priority: 50,
                            enabled: true,
                            protocol: EasyTierAclProtocol::Icmpv6,
                            destination_ips: vec!["2001:db8::/32".into()],
                            ..Default::default()
                        },
                    ],
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let normal = build_acl(&p, false).acl_v1.unwrap();
        let group = normal.group.unwrap();
        assert_eq!(group.members, vec![EXIT_GROUP.to_string(), "admins".into()]);
        assert_eq!(group.declares.len(), 2);
        assert_eq!(normal.chains.len(), 2);
        assert_eq!(normal.chains[0].chain_type, ChainType::Inbound as i32);
        assert_eq!(normal.chains[0].default_action, Action::Drop as i32);
        assert_eq!(normal.chains[0].rules[0].name, "allow-ssh");
        assert_eq!(normal.chains[0].rules[0].ports, vec!["22"]);
        assert_eq!(normal.chains[1].chain_type, ChainType::Forward as i32);
        assert_eq!(normal.chains[1].rules[0].protocol, Protocol::IcmPv6 as i32);

        let startup = build_acl(&p, true).acl_v1.unwrap();
        assert_eq!(startup.chains.len(), 2);
        assert!(
            startup
                .chains
                .iter()
                .all(|c| c.name == "xrose-exit-startup" && c.default_action == Action::Drop as i32)
        );
        assert_eq!(startup.group.unwrap().members.len(), 2);
    }

    #[test]
    fn hkdf_sha256_matches_rfc5869_test_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = [
            0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info = [0xf0u8, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let mut okm = [0u8; 42];
        hkdf_sha256(&salt, &ikm, &info, &mut okm);
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn derive_portal_named_key_matches_easytier_vector() {
        let master = [7u8; 32];
        let derived = derive_portal_named_key(&master, b"wireguard-client", "laptop");
        assert_eq!(
            derived,
            [
                5, 98, 244, 32, 245, 111, 41, 24, 163, 149, 201, 218, 22, 228, 8, 224, 134, 16,
                173, 29, 62, 138, 202, 41, 172, 230, 189, 237, 207, 100, 51, 236,
            ]
        );
    }
}
