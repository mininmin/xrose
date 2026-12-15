//! Mesh networking intent and redacted UI state, independent of proxy profiles.

pub mod coexist;
pub mod controller;
pub mod driver;
pub mod easytier;
mod easytier_dns;
mod easytier_exit;
mod easytier_gateway;
mod easytier_options;
pub use easytier_options::{
    EasyTierAcl, EasyTierAclAction, EasyTierAclChainType, EasyTierAclGroup, EasyTierAclGroupView,
    EasyTierAclProtocol, EasyTierAclRule, EasyTierAclView, EasyTierCompression,
    EasyTierDeviceOptions, EasyTierEncryption, EasyTierOptions, EasyTierOptionsView,
    EasyTierSecureMode, EasyTierSecureModeView, EasyTierVpnPortal, P2pPolicy, TcpAcceleration,
    derive_x25519_public_key, generate_x25519_private_key, validate_x25519_public_key,
};
mod forwards;
pub(crate) mod http_rewrite;
pub mod ipc;
pub mod platform;
mod service_gateway;
pub mod sync;
pub mod tailscale;
mod tailscale_options;
pub use tailscale_options::{TailscaleOptions, TailscaleOptionsView, TailscaleSshServerOptions};
pub mod worker;

use crate::{Error, Result};
use serde::{Deserialize, Serialize};

/// IPC protocol version between the client and the privileged mesh helper.
pub const PROTOCOL_VERSION: u32 = 3;
pub const DNS_ADDRESS: &str = if cfg!(target_os = "macos") {
    "127.0.0.1"
} else {
    "127.0.0.153"
};
pub const EASYTIER_DNS_ADDRESS: &str = if cfg!(target_os = "macos") {
    "127.0.0.1"
} else {
    "127.0.0.154"
};
pub const EASYTIER_VERSION: &str = "2.7.1";
pub const TAILSCALE_CORE_VERSION: &str = "1.14.9";
pub const TAILSCALE_TUN_ADDRESS: &str = "10.255.253.1/30";
pub const TAILSCALE_TUN_NETWORK: &str = "10.255.253.0/30";
pub const TAILSCALE_TUN_IPV6_ADDRESS: &str = "fdfe:dcba:9877::1/126";
pub const TAILSCALE_TUN_IPV6_NETWORK: &str = "fdfe:dcba:9877::/126";

/// One editor operation can move a rule between directions atomically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardRule {
    ToMesh(PortForward),
    ToHost(ServiceForward),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardRules {
    pub local: Vec<PortForward>,
    pub services: Vec<ServiceForward>,
}
impl ForwardRules {
    pub fn from_profile(profile: &MeshProfile) -> Self {
        Self {
            local: profile.port_forwards.clone(),
            services: profile.service_forwards.clone(),
        }
    }
    pub fn assign(&self, profile: &mut MeshProfile) {
        profile.port_forwards.clone_from(&self.local);
        profile.service_forwards.clone_from(&self.services);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshProvider {
    #[default]
    EasyTier,
    Tailscale,
}
impl MeshProvider {
    pub fn key(self) -> &'static str {
        match self {
            Self::EasyTier => "easytier",
            Self::Tailscale => "tailscale",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::EasyTier => "EasyTier",
            Self::Tailscale => "Tailscale",
        }
    }
}

/// Deliberately has no Display implementation. Serialization is only for the
/// encrypted store and authenticated IPC; never include this in a snapshot.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MeshSecret(pub String);
impl std::fmt::Debug for MeshSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Policy for traffic received from peers using this device as an exit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitRoutingMode {
    #[default]
    Direct,
    Rules,
}

/// Runtime-only authenticated loopback ingress for the independent exit router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitBridge {
    pub port: u16,
    pub password: MeshSecret,
}
impl ExitBridge {
    pub fn validate(&self) -> Result<()> {
        if self.port < 1024 || self.password.0.len() < 16 || self.password.0.len() > 255 {
            return Err(Error::config("出口分流服务未就绪，请重新启动出口服务"));
        }
        Ok(())
    }
    pub fn address(&self) -> std::net::SocketAddr {
        (std::net::Ipv4Addr::LOCALHOST, self.port).into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MeshProfile {
    pub id: String,
    pub name: String,
    pub provider: MeshProvider,
    pub hostname: String,
    pub auto_connect: bool,
    pub auto_reconnect: bool,
    #[serde(default)]
    pub easytier: EasyTierOptions,
    #[serde(default)]
    pub tailscale: TailscaleOptions,
    pub network_name: String,
    pub network_secret: MeshSecret,
    pub peers: Vec<String>,
    /// Empty selects automatic allocation. Otherwise an IPv4 host/prefix.
    pub ipv4: String,
    /// Optional static virtual IPv6 host/prefix for EasyTier.
    #[serde(default)]
    pub ipv6: String,
    /// Explicit remote subnet allowlist. Never accepts a default route.
    pub remote_subnets: Vec<String>,
    pub control_url: String,
    pub exit_node: String,
    pub advertise_exit_node: bool,
    #[serde(default)]
    pub exit_routing: ExitRoutingMode,
    pub advertised_subnets: Vec<String>,
    pub port_forwards: Vec<PortForward>,
    pub service_forwards: Vec<ServiceForward>,
    /// Zero disables the loopback gateway and its generated outbound node.
    pub outbound_port: u16,
    pub outbound_secret: MeshSecret,
}
/// Mesh backends accept a single ASCII DNS label of at most 63 bytes.
fn device_name(hostname: &str) -> String {
    const PREFIX: &str = "xrose-";
    let short = hostname.split('.').next().unwrap_or_default().trim();
    let label: String = short
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect();
    let label = label.trim_matches('-');
    let encoded;
    let ascii = if label.is_ascii() {
        label
    } else if let Ok(url::Host::Domain(name)) = url::Host::parse(label) {
        encoded = name;
        &encoded
    } else {
        ""
    };
    let suffix = ascii[..ascii.len().min(63 - PREFIX.len())].trim_end_matches('-');
    format!(
        "{PREFIX}{}",
        if suffix.is_empty() { "device" } else { suffix }
    )
}

fn local_device_name() -> String {
    device_name(&gethostname::gethostname().to_string_lossy())
}

impl Default for MeshProfile {
    fn default() -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: "异地组网".into(),
            provider: MeshProvider::EasyTier,
            hostname: local_device_name(),
            auto_connect: false,
            auto_reconnect: true,
            easytier: Default::default(),
            tailscale: Default::default(),
            network_name: String::new(),
            network_secret: MeshSecret::default(),
            peers: Vec::new(),
            ipv4: String::new(),
            ipv6: String::new(),
            remote_subnets: Vec::new(),
            control_url: String::new(),
            exit_node: String::new(),
            advertise_exit_node: false,
            exit_routing: ExitRoutingMode::Direct,
            advertised_subnets: Vec::new(),
            port_forwards: Vec::new(),
            service_forwards: Vec::new(),
            outbound_port: 0,
            outbound_secret: MeshSecret::default(),
        }
    }
}
impl MeshProfile {
    pub fn interface_name(&self) -> String {
        if cfg!(target_os = "macos") {
            let id = uuid::Uuid::parse_str(&self.id)
                .map(|v| v.as_u128())
                .unwrap_or(0);
            format!("utun{}", 100 + id % 10000)
        } else if cfg!(target_os = "linux") {
            format!(
                "xm{}{}",
                if self.provider == MeshProvider::EasyTier {
                    "et"
                } else {
                    "ts"
                },
                &self.id[..8]
            )
        } else {
            format!(
                "xrose-mesh-{}-{}",
                if self.provider == MeshProvider::EasyTier {
                    "et"
                } else {
                    "ts"
                },
                &self.id[..8]
            )
        }
    }
    pub fn validate(&self) -> Result<()> {
        if self.auto_connect {
            return Err(Error::config(
                "请关闭 auto_connect，并在应用启动设置中选择组网配置",
            ));
        }
        uuid::Uuid::parse_str(&self.id).map_err(|_| Error::config("组网配置 ID 无效"))?;
        if self.name.trim().is_empty() || self.name.len() > 256 {
            return Err(Error::config("请填写有效的组网名称（最多 256 字节）"));
        }
        if self.hostname.is_empty()
            || self.hostname.len() > 63
            || self.hostname.starts_with('-')
            || self.hostname.ends_with('-')
            || !self
                .hostname
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(Error::config(
                "设备名称只能包含字母、数字和连字符，长度为 1–63",
            ));
        }
        if self.provider == MeshProvider::EasyTier {
            self.easytier.validate()?;
            if self.network_name.trim().is_empty() || self.network_secret.0.is_empty() {
                return Err(Error::config("请填写 EasyTier 网络名称和密钥"));
            }
            if self.peers.is_empty() {
                return Err(Error::config("请填写至少一个 EasyTier 入口节点"));
            }
            for peer in &self.peers {
                let u =
                    url::Url::parse(peer).map_err(|_| Error::config("EasyTier 入口地址无效"))?;
                if !["tcp", "udp", "quic", "ws", "wss", "wg", "faketcp"].contains(&u.scheme())
                    || u.host_str().is_none()
                    || !u.username().is_empty()
                    || u.password().is_some()
                    || u.query().is_some()
                    || u.fragment().is_some()
                {
                    return Err(Error::config(
                        "EasyTier 入口必须是 tcp/udp/quic/ws/wss/wg/faketcp 地址，且不能包含用户凭据",
                    ));
                }
            }
            let mut reserved_ports = Vec::new();
            for listener in &self.easytier.listeners {
                let (u, is_tcp_based) = easytier_options::valid_listener_url(listener)?;
                let port = u.port().unwrap_or(0);
                let protocol = if is_tcp_based {
                    ForwardProtocol::Tcp
                } else {
                    ForwardProtocol::Udp
                };
                reserved_ports.push((protocol, port));
            }
            if self.easytier.vpn_portal.enabled {
                if let Ok(listen) = self
                    .easytier
                    .vpn_portal
                    .wireguard_listen
                    .trim()
                    .parse::<std::net::SocketAddr>()
                {
                    reserved_ports.push((ForwardProtocol::Udp, listen.port()));
                }
            }
            for (protocol, port) in reserved_ports {
                if (protocol == ForwardProtocol::Tcp
                    && self.outbound_port != 0
                    && port == self.outbound_port)
                    || self
                        .port_forwards
                        .iter()
                        .any(|rule| rule.protocol == protocol && rule.listen.port() == port)
                    || self
                        .service_forwards
                        .iter()
                        .any(|rule| rule.protocol == protocol && rule.port == port)
                {
                    return Err(Error::config(
                        "EasyTier 监听或 VPN 门户端口与转发/出口端口冲突",
                    ));
                }
            }
        } else if self.provider == MeshProvider::Tailscale {
            self.tailscale.validate()?;
            for port in [
                (self.tailscale.listen_port != 0).then_some(self.tailscale.listen_port),
                self.tailscale.relay_server_port,
            ]
            .into_iter()
            .flatten()
            {
                if self
                    .port_forwards
                    .iter()
                    .any(|rule| rule.protocol == ForwardProtocol::Udp && rule.listen.port() == port)
                    || self
                        .service_forwards
                        .iter()
                        .any(|rule| rule.protocol == ForwardProtocol::Udp && rule.port == port)
                {
                    return Err(Error::config("Tailscale 监听或中继端口与 UDP 转发冲突"));
                }
            }
        }
        if !self.ipv4.is_empty() {
            let ip = self
                .ipv4
                .parse::<ipnet::Ipv4Net>()
                .map_err(|_| Error::config("虚拟 IPv4 格式应为地址/前缀"))?;
            if ip.prefix_len() < 8
                || ip.addr().is_loopback()
                || ip.addr().is_unspecified()
                || ip.addr().is_multicast()
                || ip.addr().is_broadcast()
            {
                return Err(Error::config("虚拟 IPv4 必须是有效单播地址"));
            }
        }
        if !self.ipv6.is_empty() {
            if self.provider == MeshProvider::Tailscale {
                return Err(Error::config(
                    "Tailscale 虚拟 IPv6 由控制服务器自动分配，请留空",
                ));
            }
            let ip = self
                .ipv6
                .parse::<ipnet::Ipv6Net>()
                .map_err(|_| Error::config("虚拟 IPv6 格式应为地址/前缀"))?;
            let v6 = ip.addr();
            if ip.prefix_len() < 32
                || v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6.to_ipv4_mapped().is_some()
            {
                return Err(Error::config(
                    "虚拟 IPv6 必须是有效单播地址（前缀不少于 /32）",
                ));
            }
        }
        for net in &self.remote_subnets {
            let _ = coexist::safe_network(net)?;
        }
        for net in &self.advertised_subnets {
            let net = coexist::safe_network(net)?;
            if self.provider == MeshProvider::EasyTier && net.addr().is_ipv6() {
                return Err(Error::config("EasyTier 子网发布仅支持 IPv4"));
            }
        }
        if self.advertise_exit_node
            && self.exit_routing == ExitRoutingMode::Rules
            && self.service_forwards.iter().any(|rule| rule.port == 53)
        {
            return Err(Error::config(
                "出口分流使用组网 DNS 端口 53，请移除冲突的服务转发",
            ));
        }
        if !self.exit_node.is_empty() {
            if self.advertise_exit_node {
                return Err(Error::config("使用远端出口与发布本机出口不能同时启用"));
            }
            if self.provider == MeshProvider::EasyTier {
                let ip = self
                    .exit_node
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| Error::config("EasyTier 出口节点必须是虚拟 IPv4 或 IPv6 地址"))?;
                let invalid = match ip {
                    std::net::IpAddr::V4(v4) => {
                        v4.is_unspecified()
                            || v4.is_loopback()
                            || v4.is_multicast()
                            || v4.is_broadcast()
                    }
                    std::net::IpAddr::V6(v6) => {
                        v6.is_unspecified()
                            || v6.is_loopback()
                            || v6.is_multicast()
                            || (v6.segments()[0] & 0xffc0) == 0xfe80
                            || v6.to_ipv4_mapped().is_some()
                    }
                };
                if invalid {
                    return Err(Error::config("出口节点地址无效"));
                }
            } else if self.exit_node.len() > 253
                || !self
                    .exit_node
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".:-".contains(c))
            {
                return Err(Error::config("Tailscale 出口节点必须是设备名或 IP 地址"));
            }
        }
        if self.outbound_port != 0 && (self.exit_node.is_empty() || self.outbound_port < 1024) {
            return Err(Error::config(
                "出口出站需要指定出口节点和 1024–65535 之间的本地端口",
            ));
        }
        if self.outbound_port != 0
            && (self.outbound_secret.0.is_empty() || self.outbound_secret.0.len() > 255)
        {
            return Err(Error::config("出口出站凭据无效，请重新保存组网配置"));
        }
        if self.advertised_subnets.len() > 128
            || self.port_forwards.len() > 64
            || self.service_forwards.len() > 64
        {
            return Err(Error::config("子网或转发规则数量过多"));
        }
        for (index, rule) in self.service_forwards.iter().enumerate() {
            rule.validate()?;
            if self.service_forwards[..index]
                .iter()
                .any(|other| other.protocol == rule.protocol && other.port == rule.port)
            {
                return Err(Error::config("同一网络的服务转发协议和端口不能重复"));
            }
            if self
                .port_forwards
                .iter()
                .any(|other| other.protocol == rule.protocol && other.listen.port() == rule.port)
                || rule.port == self.outbound_port
            {
                return Err(Error::config("服务转发端口与端口转发或出口端口冲突"));
            }
            if let Ok(address) = self.ipv4.parse::<ipnet::Ipv4Net>() {
                if rule.target.ip() == std::net::IpAddr::V4(address.addr())
                    && rule.target.port() == rule.port
                {
                    return Err(Error::config("服务转发不能指向自身监听地址"));
                }
            }
            if let Ok(address) = self.ipv6.parse::<ipnet::Ipv6Net>() {
                if rule.target.ip() == std::net::IpAddr::V6(address.addr())
                    && rule.target.port() == rule.port
                {
                    return Err(Error::config("服务转发不能指向自身监听地址"));
                }
            }
        }
        for (index, rule) in self.port_forwards.iter().enumerate() {
            rule.validate()?;
            if (rule.listen.port() == self.outbound_port
                && (rule.listen.ip().is_loopback() || rule.listen.ip().is_unspecified()))
                || self.port_forwards[..index].iter().any(|other| {
                    other.protocol == rule.protocol
                        && other.listen.port() == rule.listen.port()
                        && (other.listen.ip() == rule.listen.ip()
                            || other.listen.ip().is_unspecified()
                            || rule.listen.ip().is_unspecified())
                })
            {
                return Err(Error::config("端口转发监听地址重复或与出口出站冲突"));
            }
        }
        if self.peers.len() > 32
            || self.remote_subnets.len() > 128
            || self.network_name.len() > 256
            || self.network_secret.0.len() > 4096
        {
            return Err(Error::config("组网配置过大，请减少入口或网段数量"));
        }
        if !self.control_url.is_empty() {
            let u = url::Url::parse(&self.control_url)
                .map_err(|_| Error::config("控制服务器地址无效"))?;
            if u.scheme() != "https"
                || u.host_str().is_none()
                || !u.username().is_empty()
                || u.password().is_some()
                || u.query().is_some()
                || u.fragment().is_some()
            {
                return Err(Error::config("控制服务器必须使用不含凭据的 HTTPS 地址"));
            }
        }
        Ok(())
    }
    pub fn summary(&self) -> MeshProfileView {
        MeshProfileView {
            id: self.id.clone(),
            name: self.name.clone(),
            provider: self.provider,
            hostname: self.hostname.clone(),
            auto_connect: self.auto_connect,
            auto_reconnect: self.auto_reconnect,
            easytier: self.easytier.summary(),
            tailscale: self.tailscale.summary(),
            network_name: self.network_name.clone(),
            has_secret: !self.network_secret.0.is_empty(),
            peers: self.peers.clone(),
            ipv4: self.ipv4.clone(),
            ipv6: self.ipv6.clone(),
            remote_subnets: self.remote_subnets.clone(),
            control_url: self.control_url.clone(),
            exit_node: self.exit_node.clone(),
            advertise_exit_node: self.advertise_exit_node,
            exit_routing: self.exit_routing,
            advertised_subnets: self.advertised_subnets.clone(),
            port_forwards: self.port_forwards.clone(),
            service_forwards: self.service_forwards.clone(),
            outbound_port: self.outbound_port,
        }
    }
}

/// One HTTP header mutation (`value: Some` sets/replaces, `None` removes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHeaderEntry {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Optional HTTP/1.1 reverse-proxy and header-rewriting rules for TCP forwarding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpRewrite {
    pub upstream_tls: bool,
    pub tls_insecure: bool,
    pub host: String,
    pub rewrite_origin: bool,
    pub isolate_cookies: bool,
    pub request_headers: Vec<HttpHeaderEntry>,
    pub response_headers: Vec<HttpHeaderEntry>,
}

fn is_valid_http_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn is_disallowed_framing_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "content-length" | "transfer-encoding" | "te" | "trailer"
    )
}

impl HttpRewrite {
    pub fn validate(&self) -> Result<()> {
        let host = self.host.trim();
        if host.len() > 255
            || host.chars().any(|c| {
                c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '@' | '\\')
            })
        {
            return Err(Error::config("HTTP 重写 Host 格式无效"));
        }
        if self.request_headers.len() > 32 || self.response_headers.len() > 32 {
            return Err(Error::config(
                "自定义 HTTP 请求头或响应头数量过多（最多 32 条）",
            ));
        }
        for entry in self.request_headers.iter().chain(&self.response_headers) {
            let name = entry.name.trim();
            if !is_valid_http_token(name) {
                return Err(Error::config(format!("HTTP Header 名称无效：{name}")));
            }
            if is_disallowed_framing_header(name) {
                return Err(Error::config(format!("不允许覆盖 HTTP 传输帧头：{name}")));
            }
            if let Some(value) = &entry.value {
                if value.len() > 4096 || value.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
                    return Err(Error::config(format!(
                        "HTTP Header 值无效或包含非法换行符：{name}"
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn parse_headers_text(raw: &str) -> Result<Vec<HttpHeaderEntry>> {
        let mut out = Vec::new();
        for raw_line in raw.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix('-') {
                let name = rest.trim();
                if name.is_empty() {
                    return Err(Error::config("移除 Header 格式应为：-Header-Name"));
                }
                out.push(HttpHeaderEntry {
                    name: name.to_owned(),
                    value: None,
                });
            } else {
                let Some((name, val)) = line.split_once(':') else {
                    return Err(Error::config(
                        "HTTP Header 格式应为「Name: Value」或「-Name」",
                    ));
                };
                out.push(HttpHeaderEntry {
                    name: name.trim().to_owned(),
                    value: Some(val.trim().to_owned()),
                });
            }
        }
        let check = Self {
            request_headers: out.clone(),
            ..Default::default()
        };
        check.validate()?;
        Ok(out)
    }

    pub fn format_headers_text(entries: &[HttpHeaderEntry]) -> String {
        entries
            .iter()
            .map(|entry| match &entry.value {
                Some(val) => format!("{}: {val}", entry.name.trim()),
                None => format!("-{}", entry.name.trim()),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn effective_host(&self, target: std::net::SocketAddr) -> String {
        let trimmed = self.host.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
        let default_port = if self.upstream_tls { 443 } else { 80 };
        if target.port() == default_port {
            match target.ip() {
                std::net::IpAddr::V4(v4) => v4.to_string(),
                std::net::IpAddr::V6(v6) => format!("[{v6}]"),
            }
        } else {
            target.to_string()
        }
    }

    pub fn sni_host(&self, target: std::net::SocketAddr) -> String {
        let host = self.effective_host(target);
        if let Some(rest) = host.strip_prefix('[') {
            if let Some((ip, _)) = rest.split_once(']') {
                return ip.to_owned();
            }
        }
        if let Some((name, port)) = host.rsplit_once(':')
            && !name.is_empty()
            && !name.contains(':')
            && !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
        {
            return name.to_owned();
        }
        host
    }

    pub fn effective_origin(&self, target: std::net::SocketAddr) -> String {
        let scheme = if self.upstream_tls { "https" } else { "http" };
        format!("{scheme}://{}", self.effective_host(target))
    }
}

/// A port on this device's mesh address forwards to a host-reachable service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceForward {
    pub protocol: ForwardProtocol,
    pub port: u16,
    pub target: std::net::SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpRewrite>,
}
impl ServiceForward {
    pub fn validate(&self) -> Result<()> {
        PortForward {
            protocol: self.protocol,
            listen: ([127, 0, 0, 1], self.port).into(),
            target: self.target,
            http: self.http.clone(),
        }
        .validate()?;
        if self.port == sync::PORT {
            return Err(Error::config(
                "服务端口与组网配置同步端口冲突，请使用其他端口",
            ));
        }
        if self.target.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST) {
            return Err(Error::config("服务转发目标不能是广播地址"));
        }
        Ok(())
    }
}

/// Local listener forwarding to a literal mesh destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForward {
    pub protocol: ForwardProtocol,
    pub listen: std::net::SocketAddr,
    pub target: std::net::SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpRewrite>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardProtocol {
    Tcp,
    Udp,
}
impl ForwardProtocol {
    pub fn key(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}
impl PortForward {
    pub fn validate(&self) -> Result<()> {
        if self.listen.port() == 0
            || self.target.port() == 0
            || self.target.ip().is_unspecified()
            || self.target.ip().is_multicast()
            || self.listen.ip().is_multicast()
        {
            return Err(Error::config("转发端口必须大于 0，目标必须是有效单播 IP"));
        }
        if let Some(http) = &self.http {
            if self.protocol != ForwardProtocol::Tcp {
                return Err(Error::config("HTTP 重写仅支持 TCP 协议"));
            }
            http.validate()?;
        }
        Ok(())
    }
    pub fn parse(value: &str) -> Result<Self> {
        let (scheme, rest) = value
            .trim()
            .split_once("://")
            .ok_or_else(|| Error::config("转发格式：tcp://127.0.0.1:8080/10.126.126.2:80"))?;
        let protocol = match scheme {
            "tcp" => ForwardProtocol::Tcp,
            "udp" => ForwardProtocol::Udp,
            _ => return Err(Error::config("转发协议仅支持 tcp 和 udp")),
        };
        let (listen, target) = rest
            .split_once('/')
            .ok_or_else(|| Error::config("请填写转发监听地址和目标地址"))?;
        let result = Self {
            protocol,
            listen: listen
                .parse()
                .map_err(|_| Error::config("转发监听地址无效"))?,
            target: target
                .parse()
                .map_err(|_| Error::config("转发目标地址无效"))?,
            http: None,
        };
        result.validate()?;
        Ok(result)
    }
    pub fn text(&self) -> String {
        format!("{}://{}/{}", self.protocol.key(), self.listen, self.target)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshProfileView {
    pub id: String,
    pub name: String,
    pub provider: MeshProvider,
    pub hostname: String,
    pub auto_connect: bool,
    #[serde(default = "crate::model::default_true")]
    pub auto_reconnect: bool,
    #[serde(default)]
    pub easytier: EasyTierOptionsView,
    #[serde(default)]
    pub tailscale: TailscaleOptionsView,
    pub network_name: String,
    pub has_secret: bool,
    pub peers: Vec<String>,
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
    pub remote_subnets: Vec<String>,
    pub control_url: String,
    pub exit_node: String,
    pub advertise_exit_node: bool,
    #[serde(default)]
    pub exit_routing: ExitRoutingMode,
    pub advertised_subnets: Vec<String>,
    pub port_forwards: Vec<PortForward>,
    #[serde(default)]
    pub service_forwards: Vec<ServiceForward>,
    /// Zero disables the loopback gateway and its generated outbound node.
    pub outbound_port: u16,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshPhase {
    #[default]
    Disconnected,
    Starting,
    NeedsLogin,
    NeedsApproval,
    Connected,
    Stopping,
    Failed,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeshPeer {
    pub id: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub online: bool,
    #[serde(default)]
    pub offers_exit: bool,
    #[serde(default)]
    pub subnets: Vec<String>,
    #[serde(default)]
    pub client_version: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub tailscale_ssh: bool,
    #[serde(default)]
    pub xrose: Option<sync::Hello>,
    #[serde(default)]
    pub exit_selected: bool,
    pub latency_ms: Option<f64>,
    pub connection: Option<String>,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub loss_rate: Option<f64>,
    #[serde(default)]
    pub nat_type: Option<String>,
    #[serde(default)]
    pub tunnel_proto: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub relay_region: Option<String>,
    #[serde(default)]
    pub rx_bytes: Option<u64>,
    #[serde(default)]
    pub tx_bytes: Option<u64>,
    #[serde(default)]
    pub last_seen: Option<i64>,
    #[serde(default)]
    pub key_expiry: Option<i64>,
    #[serde(default)]
    pub can_receive_files: bool,
}

impl MeshPeer {
    pub fn ssh_host(&self, provider: MeshProvider, dns_suffix: Option<&str>) -> Option<String> {
        if provider == MeshProvider::Tailscale
            && dns_suffix.is_some()
            && is_valid_host_token(&self.name)
        {
            return Some(self.name.clone());
        }
        self.dial_address(provider)
            .map(|ip| ip.to_string())
            .or_else(|| is_valid_host_token(&self.name).then(|| self.name.clone()))
    }

    pub fn remote_desktop_host(
        &self,
        provider: MeshProvider,
        dns_suffix: Option<&str>,
    ) -> Option<String> {
        let host = self.ssh_host(provider, dns_suffix)?;
        if let Ok(ip) = host.parse::<std::net::IpAddr>()
            && ip.is_ipv6()
        {
            return Some(format!("[{ip}]"));
        }
        Some(host)
    }
}

fn is_valid_host_token(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with('-')
        && trimmed.len() <= 253
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MeshPeerPrefs {
    pub ssh_user: String,
    pub ssh_port: u16,
    pub tailremote_url: String,
}

pub fn peer_pref_key(profile_id: &str, peer_id: &str) -> String {
    format!("{profile_id}:{peer_id}")
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TaildropInboxFile {
    pub name: String,
    pub size: u64,
    pub sender_name: String,
    pub modified_at: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TaildropReceivingItem {
    pub name: String,
    pub size: Option<u64>,
    pub received_bytes: u64,
    pub sender_id: String,
    pub sender_name: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaildropSendPhase {
    #[default]
    Sending,
    Completed,
    Canceled,
    Failed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TaildropSendStatus {
    pub transfer_id: String,
    pub peer_id: String,
    pub peer_name: String,
    pub file_names: Vec<String>,
    pub current_file_index: u32,
    pub current_file_name: String,
    pub sent_bytes: u64,
    pub total_bytes: u64,
    pub phase: TaildropSendPhase,
    pub error: Option<String>,
    pub updated_at: i64,
}

pub fn format_nat_type(code: &str, zh: bool) -> &'static str {
    match code {
        "open_internet" => {
            if zh {
                "开放网络"
            } else {
                "Open internet"
            }
        }
        "no_pat" => {
            if zh {
                "无 PAT 公网"
            } else {
                "Public (no PAT)"
            }
        }
        "full_cone" => {
            if zh {
                "全锥型"
            } else {
                "Full cone"
            }
        }
        "restricted" => {
            if zh {
                "受限锥型"
            } else {
                "Restricted cone"
            }
        }
        "port_restricted" => {
            if zh {
                "端口受限锥型"
            } else {
                "Port-restricted"
            }
        }
        "symmetric" => {
            if zh {
                "对称型"
            } else {
                "Symmetric"
            }
        }
        "sym_udp_firewall" => {
            if zh {
                "对称 UDP 防火墙"
            } else {
                "Symmetric UDP firewall"
            }
        }
        "symmetric_easy_inc" => {
            if zh {
                "递增对称型"
            } else {
                "Symmetric (increasing)"
            }
        }
        "symmetric_easy_dec" => {
            if zh {
                "递减对称型"
            } else {
                "Symmetric (decreasing)"
            }
        }
        _ => {
            if zh {
                "未知"
            } else {
                "Unknown"
            }
        }
    }
}

impl MeshPeer {
    /// A mesh address for a confirmed exit, suitable for the provider's dialer.
    pub fn exit_address(&self, provider: MeshProvider) -> Option<std::net::IpAddr> {
        if !self.offers_exit || self.id.is_empty() {
            return None;
        }
        self.dial_address(provider)
    }

    /// First usable device address supported by the provider's dialer.
    pub fn dial_address(&self, provider: MeshProvider) -> Option<std::net::IpAddr> {
        let valid = |ip: &std::net::IpAddr| {
            let v6_invalid = match ip {
                std::net::IpAddr::V4(_) => false,
                std::net::IpAddr::V6(v6) => {
                    (v6.segments()[0] & 0xffc0) == 0xfe80 || v6.to_ipv4_mapped().is_some()
                }
            };
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && *ip != std::net::Ipv4Addr::BROADCAST
                && !v6_invalid
        };
        let mut addrs = self
            .addresses
            .iter()
            .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
            .filter(valid);
        match provider {
            MeshProvider::Tailscale => addrs.next(),
            MeshProvider::EasyTier => {
                let list: Vec<_> = addrs.collect();
                list.iter()
                    .copied()
                    .find(|ip| ip.is_ipv4())
                    .or_else(|| list.into_iter().next())
            }
        }
    }
}

/// Acknowledges a specific listener update after it has completed in the worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardUpdate {
    pub id: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeshRuntimeView {
    /// Set when another client explicitly disconnects or logs out this session.
    #[serde(default)]
    pub user_stopped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_update: Option<ForwardUpdate>,
    #[serde(default)]
    pub probe: Option<MeshProbe>,
    pub profile_id: String,
    pub provider: MeshProvider,
    pub phase: MeshPhase,
    pub interface: String,
    #[serde(default)]
    pub local_hostname: String,
    pub addresses: Vec<String>,
    pub routes: Vec<String>,
    pub peers: Vec<MeshPeer>,
    pub dns_suffix: Option<String>,
    pub dns_address: Option<String>,
    #[serde(default)]
    pub local_nat_type: Option<String>,
    #[serde(default)]
    pub can_share_files: bool,
    #[serde(default)]
    pub taildrop_waiting: u32,
    #[serde(default)]
    pub taildrop_receiving: u32,
    #[serde(default)]
    pub taildrop_unread: u32,
    #[serde(default)]
    pub taildrop_dir: Option<String>,
    #[serde(default)]
    pub taildrop_files: Vec<TaildropInboxFile>,
    #[serde(default)]
    pub taildrop_receiving_files: Vec<TaildropReceivingItem>,
    #[serde(default)]
    pub taildrop_sends: Vec<TaildropSendStatus>,
    /// Ephemeral UI-only login action, never written to the database or log.
    pub login_url: Option<String>,
    pub error: Option<String>,
    pub warning: Option<String>,
    pub updated_at: i64,
}

impl MeshRuntimeView {
    /// Prefer a connected session when a provider has multiple profiles.
    pub fn for_provider(networks: &[Self], provider: MeshProvider) -> Option<&Self> {
        let mut matches = networks.iter().filter(|net| net.provider == provider);
        let first = matches.next()?;
        if first.phase == MeshPhase::Connected {
            Some(first)
        } else {
            matches
                .find(|net| net.phase == MeshPhase::Connected)
                .or(Some(first))
        }
    }

    /// Discard live network data once the worker has exited or become unreachable.
    pub(super) fn finish(&mut self, error: Option<String>) {
        *self = Self {
            profile_id: std::mem::take(&mut self.profile_id),
            provider: self.provider,
            phase: if error.is_some() {
                MeshPhase::Failed
            } else {
                MeshPhase::Disconnected
            },
            error,
            updated_at: crate::util::now_unix(),
            ..Default::default()
        };
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeshProbe {
    pub ip: String,
    pub success: bool,
    pub latency_ms: Option<f64>,
    pub detail: String,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeshSnapshot {
    pub profiles: Vec<MeshProfileView>,
    pub networks: Vec<MeshRuntimeView>,
    pub tailscale_installed: bool,
    pub supported: bool,
}

impl MeshSnapshot {
    pub fn magic_dns_suffixes(&self) -> Vec<&str> {
        self.networks
            .iter()
            .filter_map(|n| n.dns_suffix.as_deref())
            .filter(|s| !s.is_empty())
            .collect()
    }

    pub fn exits(&self) -> impl Iterator<Item = (&MeshProfileView, &MeshPeer, std::net::IpAddr)> {
        self.networks
            .iter()
            .filter(|n| n.phase == MeshPhase::Connected)
            .flat_map(|n| {
                let profile = self.profiles.iter().find(|p| {
                    p.id == n.profile_id && p.provider == n.provider && !p.advertise_exit_node
                });
                let local_has_v6 = profile.is_some_and(|p| !p.ipv6.trim().is_empty())
                    || n.addresses
                        .iter()
                        .any(|a| a.parse::<std::net::Ipv6Addr>().is_ok());
                n.peers.iter().filter_map(move |peer| {
                    let profile = profile?;
                    let addr = peer.exit_address(n.provider)?;
                    if n.provider == MeshProvider::EasyTier && addr.is_ipv6() && !local_has_v6 {
                        return None;
                    }
                    Some((profile, peer, addr))
                })
            })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn policy_exit_reserves_dns_and_keeps_legacy_profiles_direct() {
        use super::*;
        let mut profile = MeshProfile {
            provider: MeshProvider::Tailscale,
            advertise_exit_node: true,
            exit_routing: ExitRoutingMode::Rules,
            service_forwards: vec![ServiceForward {
                protocol: ForwardProtocol::Udp,
                port: 53,
                target: "127.0.0.1:5353".parse().unwrap(),
                http: None,
            }],
            ..Default::default()
        };
        assert!(
            profile
                .validate()
                .unwrap_err()
                .to_string()
                .contains("DNS 端口 53")
        );
        profile.exit_routing = ExitRoutingMode::Direct;
        assert!(profile.validate().is_ok());
        let mut legacy = serde_json::to_value(profile).unwrap();
        legacy.as_object_mut().unwrap().remove("exit_routing");
        assert_eq!(
            serde_json::from_value::<MeshProfile>(legacy)
                .unwrap()
                .exit_routing,
            ExitRoutingMode::Direct
        );
        let bridge = ExitBridge {
            port: 19080,
            password: MeshSecret("fixture-secret-value".into()),
        };
        assert!(bridge.validate().is_ok());
        assert_eq!(bridge.address().ip(), std::net::Ipv4Addr::LOCALHOST);
        assert!(!format!("{bridge:?}").contains("fixture-secret-value"));
    }

    #[test]
    fn provider_status_finds_a_connected_profile_after_a_disconnected_one() {
        use super::*;
        let networks = [
            MeshRuntimeView {
                provider: MeshProvider::EasyTier,
                ..Default::default()
            },
            MeshRuntimeView {
                provider: MeshProvider::EasyTier,
                phase: MeshPhase::Connected,
                ..Default::default()
            },
        ];
        assert_eq!(
            MeshRuntimeView::for_provider(&networks, MeshProvider::EasyTier)
                .unwrap()
                .phase,
            MeshPhase::Connected
        );
        assert!(MeshRuntimeView::for_provider(&networks, MeshProvider::Tailscale).is_none());
    }

    #[test]
    fn device_names_use_the_short_hostname_and_fit_a_dns_label() {
        assert_eq!(device_name("demo-laptop.local"), "xrose-demo-laptop");
        assert_eq!(device_name("Lab--PC"), "xrose-Lab--PC");
        assert_eq!(device_name(" Lab PC_01 "), "xrose-Lab-PC-01");
        assert_eq!(device_name("büro.local"), "xrose-xn--bro-hoa");
        assert_eq!(device_name("---"), "xrose-device");
        assert_eq!(device_name(""), "xrose-device");
        let long = device_name(&format!("{}-suffix", "a".repeat(56)));
        assert_eq!(long, format!("xrose-{}", "a".repeat(56)));
        assert_eq!(device_name(&"b".repeat(80)).len(), 63);
    }

    #[test]
    fn service_forward_validation_and_legacy_defaults() {
        use super::*;
        let mut profile = MeshProfile {
            provider: MeshProvider::Tailscale,
            ..Default::default()
        };
        let tcp = ServiceForward {
            protocol: ForwardProtocol::Tcp,
            port: 18080,
            target: "127.0.0.1:8080".parse().unwrap(),
            http: None,
        };
        profile.service_forwards = vec![
            tcp.clone(),
            ServiceForward {
                protocol: ForwardProtocol::Udp,
                ..tcp.clone()
            },
        ];
        assert!(profile.validate().is_ok());
        profile.service_forwards.push(tcp.clone());
        assert!(profile.validate().is_err());
        profile.service_forwards = vec![tcp.clone()];
        profile.port_forwards = vec![PortForward {
            protocol: ForwardProtocol::Tcp,
            listen: "0.0.0.0:18080".parse().unwrap(),
            target: tcp.target,
            http: None,
        }];
        assert!(profile.validate().is_err());
        for target in [
            "0.0.0.0:80",
            "224.0.0.1:80",
            "255.255.255.255:80",
            "127.0.0.1:0",
        ] {
            assert!(
                ServiceForward {
                    target: target.parse().unwrap(),
                    ..tcp.clone()
                }
                .validate()
                .is_err()
            );
        }
        assert!(
            ServiceForward {
                port: sync::PORT,
                ..tcp
            }
            .validate()
            .is_err()
        );
        let mut legacy = serde_json::to_value(MeshProfile::default()).unwrap();
        legacy.as_object_mut().unwrap().remove("service_forwards");
        assert!(
            serde_json::from_value::<MeshProfile>(legacy)
                .unwrap()
                .service_forwards
                .is_empty()
        );
    }
    use super::*;
    #[test]
    fn ordinary_peer_forwarding_uses_the_first_address_supported_by_the_provider() {
        let peer = MeshPeer {
            addresses: vec!["invalid".into(), "2001:db8::5".into(), "192.0.2.5".into()],
            ..Default::default()
        };
        assert_eq!(
            peer.dial_address(MeshProvider::Tailscale),
            Some("2001:db8::5".parse().unwrap())
        );
        assert_eq!(
            peer.dial_address(MeshProvider::EasyTier),
            Some("192.0.2.5".parse().unwrap())
        );
        assert!(
            MeshPeer::default()
                .dial_address(MeshProvider::Tailscale)
                .is_none()
        );
    }

    #[test]
    fn exit_list_requires_connected_profile_capability_and_usable_address() {
        let profile = MeshProfile::default().summary();
        let exit = MeshPeer {
            id: "exit-a".into(),
            addresses: vec!["192.0.2.2".into()],
            offers_exit: true,
            online: true,
            ..Default::default()
        };
        let ordinary: MeshPeer = serde_json::from_str(
            r#"{"id":"ordinary","name":"test","addresses":["192.0.2.3"],"online":true}"#,
        )
        .unwrap();
        let ipv6 = MeshPeer {
            addresses: vec!["2001:db8::2".into()],
            ..exit.clone()
        };
        assert!(ipv6.exit_address(MeshProvider::Tailscale).is_some());
        let mut mesh = MeshSnapshot {
            profiles: vec![profile.clone()],
            networks: vec![MeshRuntimeView {
                phase: MeshPhase::Connected,
                profile_id: profile.id.clone(),
                peers: vec![ordinary, ipv6, exit],
                ..Default::default()
            }],
            ..Default::default()
        };
        let ids: Vec<_> = mesh.exits().map(|(_, peer, _)| peer.id.as_str()).collect();
        assert_eq!(ids, ["exit-a"]);
        mesh.profiles[0].advertise_exit_node = true;
        assert_eq!(mesh.exits().count(), 0);
        mesh.profiles[0].advertise_exit_node = false;
        mesh.networks[0].phase = MeshPhase::Disconnected;
        assert_eq!(mesh.exits().count(), 0);
    }

    #[test]
    fn secrets_never_enter_debug_or_view() {
        let p = MeshProfile {
            network_secret: MeshSecret("fake-test-secret".into()),
            outbound_secret: MeshSecret("fake-outbound-secret".into()),
            ..Default::default()
        };
        assert!(!format!("{p:?}").contains("fake-test-secret"));
        assert!(!format!("{p:?}").contains("fake-outbound-secret"));
        assert!(
            !serde_json::to_string(&p.summary())
                .unwrap()
                .contains("fake-outbound-secret")
        );
        assert!(
            !serde_json::to_string(&p.summary())
                .unwrap()
                .contains("fake-test-secret")
        );
    }
    #[test]
    fn rejects_default_routes_and_url_credentials() {
        let mut p = MeshProfile {
            provider: MeshProvider::Tailscale,
            remote_subnets: vec!["0.0.0.0/0".into()],
            ..Default::default()
        };
        assert!(p.validate().is_err());
        p.remote_subnets.clear();
        p.control_url = "https://user:secret@example.com".into();
        assert!(p.validate().is_err());
    }

    #[test]
    fn publication_exit_and_forward_validation() {
        let mut p = MeshProfile {
            provider: MeshProvider::Tailscale,
            exit_node: "exit.example.ts.net".into(),
            outbound_port: 19081,
            outbound_secret: MeshSecret("fixture".into()),
            advertised_subnets: vec!["192.168.50.0/24".into()],
            port_forwards: vec![PortForward::parse("udp://127.0.0.1:5533/100.64.1.2:53").unwrap()],
            ..Default::default()
        };
        assert!(p.validate().is_ok());
        p.advertise_exit_node = true;
        assert!(p.validate().is_err());
        p.advertise_exit_node = false;
        p.advertised_subnets.push("::/0".into());
        assert!(p.validate().is_err());
        p.advertised_subnets.pop();
        p.port_forwards
            .push(PortForward::parse("tcp://0.0.0.0:19081/100.64.1.2:80").unwrap());
        assert!(p.validate().is_err());
        assert!(PortForward::parse("tcp://127.0.0.1:0/192.0.2.1:80").is_err());
        assert!(PortForward::parse("http://127.0.0.1:8888/192.0.2.1:80").is_err());
        let v6 = PortForward::parse("tcp://[::1]:8080/[fd00::2]:80").unwrap();
        assert_eq!(PortForward::parse(&v6.text()).unwrap(), v6);
        let old: MeshProfile = serde_json::from_str(r#"{"provider":"tailscale"}"#).unwrap();
        assert_eq!(old.outbound_port, 0);
        assert!(!old.advertise_exit_node);
        assert!(old.validate().is_ok());
    }

    #[test]
    fn tailscale_options_validation_protocol_v3_and_redacted_view() {
        assert_eq!(PROTOCOL_VERSION, 3);
        let mut p = MeshProfile {
            provider: MeshProvider::Tailscale,
            tailscale: TailscaleOptions {
                auth_key: MeshSecret("tskey-auth-fixture-secret".into()),
                ephemeral: true,
                advertise_tags: vec!["tag:server".into(), "tag:exit-01".into()],
                ssh_server: TailscaleSshServerOptions {
                    enabled: true,
                    disable_pty: true,
                    disable_sftp: false,
                    disable_forwarding: true,
                },
                taildrop_directory: if cfg!(windows) {
                    r"C:\Temp\taildrop".into()
                } else {
                    "/var/tmp/taildrop".into()
                },
                listen_port: 41641,
                relay_server_port: Some(40000),
                relay_server_static_endpoints: vec!["203.0.113.10:40000".into()],
                control_proxy: MeshSecret(
                    "https://demo:proxy-secret@proxy.example.com:8443".into(),
                ),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(p.validate().is_ok());
        let view = p.summary();
        assert!(view.tailscale.has_auth_key && view.tailscale.has_control_proxy);
        let serialized = serde_json::to_string(&view).unwrap();
        assert!(!serialized.contains("tskey-auth-fixture-secret"));
        assert!(!serialized.contains("proxy-secret"));
        assert!(!format!("{p:?}").contains("tskey-auth-fixture-secret"));
        assert!(!format!("{p:?}").contains("proxy-secret"));

        p.tailscale.auth_key = MeshSecret("tskey bad whitespace".into());
        assert!(p.validate().is_err());
        p.tailscale.auth_key = MeshSecret::default();

        for bad_tag in ["server", "tag:", "tag:123", "tag:bad_underscore"] {
            p.tailscale.advertise_tags = vec![bad_tag.into()];
            assert!(p.validate().is_err(), "tag {bad_tag} should be rejected");
        }
        p.tailscale.advertise_tags = vec!["tag:server".into()];

        for bad_dir in [
            "relative/taildrop",
            "/var/tmp/$HOME",
            "/var/../etc",
            "/etc/taildrop",
        ] {
            p.tailscale.taildrop_directory = bad_dir.into();
            assert!(p.validate().is_err(), "dir {bad_dir} should be rejected");
        }
        p.tailscale.taildrop_directory.clear();

        p.tailscale.listen_port = 53;
        assert!(p.validate().is_err());
        p.tailscale.listen_port = 40000;
        assert!(p.validate().is_err());
        p.tailscale.listen_port = 41641;

        p.port_forwards =
            vec![PortForward::parse("udp://127.0.0.1:41641/100.64.0.2:41641").unwrap()];
        assert!(p.validate().is_err());
        p.port_forwards.clear();

        p.tailscale.relay_server_port = None;
        assert!(p.validate().is_err());
        p.tailscale.relay_server_port = Some(40000);
        p.tailscale.relay_server_static_endpoints = vec!["127.0.0.1:40000".into()];
        assert!(p.validate().is_err());
        p.tailscale.relay_server_static_endpoints.clear();

        for bad_proxy in [
            "ftp://proxy.example.com:21",
            "https://proxy.example.com/path",
            "socks5://0.0.0.0:1080",
        ] {
            p.tailscale.control_proxy = MeshSecret(bad_proxy.into());
            assert!(
                p.validate().is_err(),
                "proxy {bad_proxy} should be rejected"
            );
        }
        p.tailscale.control_proxy = MeshSecret("socks5://127.0.0.1:1080".into());
        assert!(p.validate().is_ok());
    }

    #[test]
    fn easytier_ipv6_portal_secure_mode_and_acl_validation_and_redaction() {
        let priv_key = easytier_options::generate_x25519_private_key().unwrap();
        let pub_key = easytier_options::derive_x25519_public_key(&priv_key).unwrap();
        let peer_pub = easytier_options::derive_x25519_public_key(
            &easytier_options::generate_x25519_private_key().unwrap(),
        )
        .unwrap();

        let mut peer_public_keys = std::collections::BTreeMap::new();
        peer_public_keys.insert("tcp://192.0.2.1:11010".into(), peer_pub);

        let mut p = MeshProfile {
            provider: MeshProvider::EasyTier,
            network_name: "fixture-v6".into(),
            network_secret: MeshSecret("fixture-net-secret".into()),
            peers: vec!["faketcp://192.0.2.1:11010".into()],
            ipv4: "10.126.126.2/24".into(),
            ipv6: "fd00:126::2/64".into(),
            remote_subnets: vec!["2001:db8:2::/48".into(), "192.168.50.0/24".into()],
            exit_node: "fd00:126::1".into(),
            port_forwards: vec![PortForward::parse("tcp://[::1]:8080/[fd00:126::3]:80").unwrap()],
            easytier: EasyTierOptions {
                data_compression: EasyTierCompression::Zstd,
                encryption_algorithm: EasyTierEncryption::ChaCha20,
                listeners: vec![
                    "tcp://0.0.0.0:11010".into(),
                    "udp://[::]:11010".into(),
                    "faketcp://0.0.0.0:11012".into(),
                ],
                mapped_listeners: vec!["tcp://203.0.113.9:11010".into()],
                relay_network_whitelist: vec!["office-*".into(), "branch".into()],
                foreign_relay_bps_limit: Some(1024 * 1024),
                magic_dns: true,
                magic_dns_zone: "corp.et.net".into(),
                vpn_portal: EasyTierVpnPortal {
                    enabled: true,
                    wireguard_listen: "0.0.0.0:22022".into(),
                    client_cidr: "10.14.14.0/24".into(),
                },
                secure_mode: EasyTierSecureMode {
                    enabled: true,
                    private_key: MeshSecret(priv_key.clone()),
                    clear_private_key: false,
                },
                peer_public_keys,
                acl: EasyTierAcl {
                    default_inbound: EasyTierAclAction::Drop,
                    default_outbound: EasyTierAclAction::Allow,
                    default_forward: EasyTierAclAction::Drop,
                    groups: vec![EasyTierAclGroup {
                        name: "ops".into(),
                        secret: MeshSecret("group-secret-fixture".into()),
                        member: true,
                    }],
                    rules: vec![EasyTierAclRule {
                        name: "allow-ssh".into(),
                        chain: EasyTierAclChainType::Inbound,
                        action: EasyTierAclAction::Allow,
                        priority: 500,
                        enabled: true,
                        stateful: true,
                        protocol: EasyTierAclProtocol::Tcp,
                        ports: vec!["22".into(), "8000-8080".into()],
                        source_ports: vec![],
                        source_ips: vec!["fd00:126::/64".into()],
                        destination_ips: vec![],
                        source_groups: vec!["ops".into()],
                        destination_groups: vec![],
                        rate_limit: 0,
                        burst_limit: 0,
                    }],
                },
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(p.validate().is_ok());

        let view = p.summary();
        assert!(view.easytier.secure_mode.has_private_key);
        assert_eq!(
            view.easytier.secure_mode.public_key.as_deref(),
            Some(pub_key.as_str())
        );
        assert!(view.easytier.acl.groups[0].has_secret);
        let view_json = serde_json::to_string(&view).unwrap();
        assert!(!view_json.contains(&priv_key));
        assert!(!view_json.contains("group-secret-fixture"));
        assert!(!format!("{p:?}").contains(&priv_key));
        assert!(!format!("{p:?}").contains("group-secret-fixture"));

        // IPv6 exit is exposed only when local profile/runtime has IPv6.
        let ipv6_peer = MeshPeer {
            id: "v6-exit".into(),
            addresses: vec!["fd00:126::1".into()],
            offers_exit: true,
            online: true,
            ..Default::default()
        };
        assert_eq!(
            ipv6_peer.exit_address(MeshProvider::EasyTier),
            Some("fd00:126::1".parse().unwrap())
        );
        let mesh = MeshSnapshot {
            profiles: vec![
                MeshProfile {
                    id: p.id.clone(),
                    advertise_exit_node: false,
                    ..Default::default()
                }
                .summary(),
            ],
            networks: vec![MeshRuntimeView {
                profile_id: p.id.clone(),
                provider: MeshProvider::EasyTier,
                phase: MeshPhase::Connected,
                peers: vec![ipv6_peer.clone()],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(mesh.exits().count(), 0);
        let mesh_v6 = MeshSnapshot {
            profiles: vec![
                MeshProfile {
                    id: p.id.clone(),
                    ipv6: "fd00:126::2/64".into(),
                    advertise_exit_node: false,
                    ..Default::default()
                }
                .summary(),
            ],
            ..mesh
        };
        assert_eq!(mesh_v6.exits().count(), 1);

        // Rejection cases: reserved group name, bad IPv6, port conflict with VPN portal, Tailscale ipv6.
        p.easytier.acl.groups[0].name = easytier::EXIT_GROUP.into();
        assert!(p.validate().is_err());
        p.easytier.acl.groups[0].name = "ops".into();

        p.port_forwards
            .push(PortForward::parse("udp://127.0.0.1:22022/10.126.126.9:53").unwrap());
        assert!(p.validate().is_err());
        p.port_forwards.pop();

        p.ipv6 = "fe80::1/64".into();
        assert!(p.validate().is_err());
        p.ipv6 = "fd00:126::2/64".into();

        p.advertised_subnets = vec!["2001:db8:3::/48".into()];
        assert!(p.validate().is_err());
        p.advertised_subnets.clear();
        assert!(p.validate().is_ok());

        let ts_v6 = MeshProfile {
            provider: MeshProvider::Tailscale,
            ipv6: "fd7a:115c:a1e0::1/128".into(),
            ..Default::default()
        };
        assert!(ts_v6.validate().is_err());
    }

    #[test]
    fn http_rewrite_validation_headers_and_host_resolution() {
        use super::*;

        let target: std::net::SocketAddr = "192.0.2.10:8443".parse().unwrap();
        let default_https: std::net::SocketAddr = "192.0.2.10:443".parse().unwrap();
        let ipv6_http: std::net::SocketAddr = "[fd00::10]:80".parse().unwrap();

        let rewrite = HttpRewrite {
            upstream_tls: true,
            tls_insecure: true,
            host: "app.internal:8443".into(),
            rewrite_origin: true,
            isolate_cookies: true,
            request_headers: HttpRewrite::parse_headers_text(
                "# comment\nX-Forwarded-Proto: https\n-X-Remove-Me",
            )
            .unwrap(),
            response_headers: HttpRewrite::parse_headers_text("X-Frame-Options: SAMEORIGIN")
                .unwrap(),
        };
        assert!(rewrite.validate().is_ok());
        assert_eq!(rewrite.effective_host(target), "app.internal:8443");
        assert_eq!(rewrite.sni_host(target), "app.internal");
        assert_eq!(
            rewrite.effective_origin(target),
            "https://app.internal:8443"
        );
        assert_eq!(
            HttpRewrite::format_headers_text(&rewrite.request_headers),
            "X-Forwarded-Proto: https\n-X-Remove-Me"
        );

        let fallback = HttpRewrite {
            upstream_tls: true,
            ..Default::default()
        };
        assert_eq!(fallback.effective_host(default_https), "192.0.2.10");
        assert_eq!(
            fallback.effective_origin(default_https),
            "https://192.0.2.10"
        );

        let fallback_v6 = HttpRewrite::default();
        assert_eq!(fallback_v6.effective_host(ipv6_http), "[fd00::10]");
        assert_eq!(fallback_v6.sni_host(ipv6_http), "fd00::10");

        // UDP cannot attach HttpRewrite.
        let udp_invalid = PortForward {
            protocol: ForwardProtocol::Udp,
            listen: "127.0.0.1:8080".parse().unwrap(),
            target,
            http: Some(rewrite.clone()),
        };
        assert!(udp_invalid.validate().is_err());

        // Reject CRLF and framing headers.
        assert!(HttpRewrite::parse_headers_text("X-Test: a\nb").is_err());
        assert!(HttpRewrite::parse_headers_text("Content-Length: 10").is_err());
        assert!(HttpRewrite::parse_headers_text("Transfer-Encoding: chunked").is_err());
        assert!(HttpRewrite::parse_headers_text("Invalid Name: x").is_err());

        let bad_host = HttpRewrite {
            host: "bad/path".into(),
            ..Default::default()
        };
        assert!(bad_host.validate().is_err());

        // Legacy JSON without `http` deserializes cleanly.
        let legacy = serde_json::json!({
            "protocol": "tcp",
            "listen": "127.0.0.1:8080",
            "target": "192.0.2.10:80"
        });
        let decoded: PortForward = serde_json::from_value(legacy).unwrap();
        assert_eq!(decoded.http, None);
    }
}
