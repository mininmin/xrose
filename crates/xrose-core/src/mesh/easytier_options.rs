//! EasyTier connection preferences, listeners, VPN portal, MagicDNS, secure mode, and ACL options.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum P2pPolicy {
    #[default]
    Automatic,
    OnDemand,
    Disabled,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpAcceleration {
    #[default]
    Off,
    Kcp,
    Quic,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EasyTierCompression {
    #[default]
    None,
    Zstd,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EasyTierEncryption {
    #[default]
    AesGcm,
    Aes256Gcm,
    ChaCha20,
    Xor,
}

impl EasyTierEncryption {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AesGcm => "aes-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20 => "chacha20",
            Self::Xor => "xor",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EasyTierVpnPortal {
    pub enabled: bool,
    pub wireguard_listen: String,
    pub client_cidr: String,
}

impl EasyTierVpnPortal {
    pub fn validate(&self) -> crate::Result<()> {
        if !self.enabled {
            if self.wireguard_listen.len() > 128 || self.client_cidr.len() > 64 {
                return Err(crate::Error::config("EasyTier VPN 门户配置过长"));
            }
            return Ok(());
        }
        let listen = self
            .wireguard_listen
            .trim()
            .parse::<std::net::SocketAddr>()
            .map_err(|_| {
                crate::Error::config("WireGuard VPN 门户监听地址格式无效（例如 0.0.0.0:22022）")
            })?;
        if listen.port() == 0 || listen.port() == 53 || listen.port() == super::sync::PORT {
            return Err(crate::Error::config(
                "WireGuard VPN 门户监听端口不能为 0、53 或组网同步端口",
            ));
        }
        let bad_ip = match listen.ip() {
            std::net::IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast(),
            std::net::IpAddr::V6(v6) => v6.is_multicast(),
        };
        if bad_ip {
            return Err(crate::Error::config(
                "WireGuard VPN 门户监听地址不能为组播或广播地址",
            ));
        }
        let client_net = super::coexist::safe_network(self.client_cidr.trim())
            .map_err(|_| crate::Error::config("VPN 门户客户端网段必须是有效 IPv4 CIDR"))?;
        let ipnet::IpNet::V4(v4_net) = client_net else {
            return Err(crate::Error::config(
                "EasyTier WireGuard VPN 门户客户端网段仅支持 IPv4 CIDR（例如 10.14.14.0/24）",
            ));
        };
        if !(8..=30).contains(&v4_net.prefix_len()) || v4_net.addr().is_broadcast() {
            return Err(crate::Error::config(
                "WireGuard VPN 门户客户端网段掩码须为 /8–/30",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EasyTierSecureMode {
    pub enabled: bool,
    pub private_key: super::MeshSecret,
    #[serde(default, skip_serializing)]
    pub clear_private_key: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EasyTierSecureModeView {
    pub enabled: bool,
    pub has_private_key: bool,
    pub public_key: Option<String>,
}

pub fn derive_x25519_public_key(private_key_b64: &str) -> crate::Result<String> {
    let trimmed = private_key_b64.trim();
    if trimmed.is_empty() {
        return Err(crate::Error::config("安全模式 X25519 私钥不能为空"));
    }
    let processed = easytier_core::config::normalize_secure_mode_config(
        easytier::proto::common::SecureModeConfig {
            enabled: true,
            local_private_key: Some(trimmed.to_string()),
            local_public_key: None,
        },
    )
    .map_err(|_| crate::Error::config("安全模式 X25519 私钥无效，应为 32 字节 Base64 密钥"))?;
    processed
        .local_public_key
        .ok_or_else(|| crate::Error::config("无法从安全模式私钥派生公钥"))
}

pub fn generate_x25519_private_key() -> crate::Result<String> {
    let processed = easytier_core::config::normalize_secure_mode_config(
        easytier::proto::common::SecureModeConfig {
            enabled: true,
            local_private_key: None,
            local_public_key: None,
        },
    )
    .map_err(|_| crate::Error::other("生成安全模式 X25519 密钥对失败"))?;
    processed
        .local_private_key
        .ok_or_else(|| crate::Error::other("生成安全模式 X25519 私钥失败"))
}

pub fn validate_x25519_public_key(public_key_b64: &str) -> crate::Result<()> {
    let trimmed = public_key_b64.trim();
    if trimmed.is_empty() {
        return Err(crate::Error::config("对端公钥不能为空"));
    }
    easytier::proto::common::SecureModeConfig {
        enabled: true,
        local_private_key: None,
        local_public_key: Some(trimmed.to_string()),
    }
    .public_key()
    .map(|_| ())
    .map_err(|_| crate::Error::config("对端 X25519 公钥无效，应为 32 字节 Base64 公钥"))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EasyTierAclAction {
    #[default]
    Allow,
    Drop,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EasyTierAclChainType {
    #[default]
    Inbound,
    Outbound,
    Forward,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EasyTierAclProtocol {
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EasyTierAclGroup {
    pub name: String,
    pub secret: super::MeshSecret,
    pub member: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EasyTierAclGroupView {
    pub name: String,
    pub has_secret: bool,
    pub member: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EasyTierAclRule {
    pub name: String,
    pub chain: EasyTierAclChainType,
    pub action: EasyTierAclAction,
    pub priority: u16,
    pub enabled: bool,
    pub stateful: bool,
    pub protocol: EasyTierAclProtocol,
    pub ports: Vec<String>,
    pub source_ports: Vec<String>,
    pub source_ips: Vec<String>,
    pub destination_ips: Vec<String>,
    pub source_groups: Vec<String>,
    pub destination_groups: Vec<String>,
    pub rate_limit: u32,
    pub burst_limit: u32,
}

impl Default for EasyTierAclRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            chain: EasyTierAclChainType::Inbound,
            action: EasyTierAclAction::Allow,
            priority: 100,
            enabled: true,
            stateful: false,
            protocol: EasyTierAclProtocol::Any,
            ports: Vec::new(),
            source_ports: Vec::new(),
            source_ips: Vec::new(),
            destination_ips: Vec::new(),
            source_groups: Vec::new(),
            destination_groups: Vec::new(),
            rate_limit: 0,
            burst_limit: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EasyTierAcl {
    pub default_inbound: EasyTierAclAction,
    pub default_outbound: EasyTierAclAction,
    pub default_forward: EasyTierAclAction,
    pub groups: Vec<EasyTierAclGroup>,
    pub rules: Vec<EasyTierAclRule>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EasyTierAclView {
    pub default_inbound: EasyTierAclAction,
    pub default_outbound: EasyTierAclAction,
    pub default_forward: EasyTierAclAction,
    pub groups: Vec<EasyTierAclGroupView>,
    pub rules: Vec<EasyTierAclRule>,
}

impl EasyTierAcl {
    pub fn summary(&self) -> EasyTierAclView {
        EasyTierAclView {
            default_inbound: self.default_inbound,
            default_outbound: self.default_outbound,
            default_forward: self.default_forward,
            groups: self
                .groups
                .iter()
                .map(|g| EasyTierAclGroupView {
                    name: g.name.clone(),
                    has_secret: !g.secret.0.is_empty(),
                    member: g.member,
                })
                .collect(),
            rules: self.rules.clone(),
        }
    }

    pub fn validate(&self) -> crate::Result<()> {
        if self.groups.len() > 32 || self.rules.len() > 128 {
            return Err(crate::Error::config("ACL 规则或分组数量过多"));
        }
        let mut group_names = BTreeSet::new();
        for group in &self.groups {
            let name = group.name.trim();
            if !valid_acl_group_name(name) || name == super::easytier::EXIT_GROUP {
                return Err(crate::Error::config(
                    "ACL 分组名称须为 1–64 位字母、数字、连字符或下划线，且不能使用保留名称",
                ));
            }
            if !group_names.insert(name.to_owned()) {
                return Err(crate::Error::config("ACL 分组名称不能重复"));
            }
            if group.secret.0.is_empty()
                || group.secret.0.len() > 256
                || group.secret.0.chars().any(char::is_control)
            {
                return Err(crate::Error::config(
                    "ACL 分组密钥不能为空且长度不得超过 256 字节",
                ));
            }
        }
        for rule in &self.rules {
            if rule.name.len() > 128 || rule.name.chars().any(char::is_control) {
                return Err(crate::Error::config("ACL 规则名称无效或过长"));
            }
            if rule.ports.len() > 32
                || rule.source_ports.len() > 32
                || rule.source_ips.len() > 64
                || rule.destination_ips.len() > 64
                || rule.source_groups.len() > 32
                || rule.destination_groups.len() > 32
            {
                return Err(crate::Error::config("ACL 规则包含过多端口、网段或分组条件"));
            }
            for port in rule.ports.iter().chain(&rule.source_ports) {
                if !valid_port_spec(port) {
                    return Err(crate::Error::config(
                        "ACL 端口条件须为单个端口（1–65535）或范围（例如 8000-8080）",
                    ));
                }
            }
            for ip in rule.source_ips.iter().chain(&rule.destination_ips) {
                let trimmed = ip.trim();
                if trimmed.parse::<std::net::IpAddr>().is_err()
                    && trimmed.parse::<ipnet::IpNet>().is_err()
                {
                    return Err(crate::Error::config("ACL IP 条件须为有效 IP 或 CIDR"));
                }
            }
            for group in rule.source_groups.iter().chain(&rule.destination_groups) {
                if !valid_acl_group_name(group.trim()) {
                    return Err(crate::Error::config("ACL 规则引用的分组名称格式无效"));
                }
            }
        }
        Ok(())
    }
}

fn valid_acl_group_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn valid_port_spec(spec: &str) -> bool {
    let trimmed = spec.trim();
    if let Some((start, end)) = trimmed.split_once('-') {
        let Ok(start) = start.trim().parse::<u16>() else {
            return false;
        };
        let Ok(end) = end.trim().parse::<u16>() else {
            return false;
        };
        start > 0 && start <= end
    } else {
        trimmed.parse::<u16>().is_ok_and(|p| p > 0)
    }
}

pub(crate) fn valid_listener_url(raw: &str) -> crate::Result<(url::Url, bool)> {
    let u = url::Url::parse(raw.trim())
        .map_err(|_| crate::Error::config("EasyTier 监听地址格式无效"))?;
    let scheme = u.scheme();
    if !["tcp", "udp", "quic", "ws", "wss", "wg", "faketcp"].contains(&scheme)
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(crate::Error::config(
            "EasyTier 监听地址必须是 tcp/udp/quic/ws/wss/wg/faketcp URL，且不能包含用户凭据",
        ));
    }
    let Some(port) = u.port().filter(|&p| p > 0) else {
        return Err(crate::Error::config("EasyTier 本地监听地址必须指定端口"));
    };
    let is_tcp_based = matches!(scheme, "tcp" | "ws" | "wss" | "faketcp");
    if port == 53 || (is_tcp_based && port == super::sync::PORT) {
        return Err(crate::Error::config(
            "EasyTier 监听端口不能占用 DNS 端口 53 或组网同步端口",
        ));
    }
    Ok((u, is_tcp_based))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EasyTierOptions {
    pub p2p: P2pPolicy,
    pub p2p_only: bool,
    pub request_p2p: bool,
    pub latency_first: bool,
    pub ipv6_transport: bool,
    pub tcp_acceleration: TcpAcceleration,
    pub data_compression: EasyTierCompression,
    pub encryption_algorithm: EasyTierEncryption,
    pub disable_encryption: bool,
    /// None uses the built-in EasyTier MTU; the backend accounts for encryption overhead.
    pub mtu: Option<u16>,
    pub listeners: Vec<String>,
    pub mapped_listeners: Vec<String>,
    pub relay_network_whitelist: Vec<String>,
    pub foreign_relay_bps_limit: Option<u64>,
    pub magic_dns: bool,
    pub magic_dns_zone: String,
    pub vpn_portal: EasyTierVpnPortal,
    pub secure_mode: EasyTierSecureMode,
    pub peer_public_keys: BTreeMap<String, String>,
    pub acl: EasyTierAcl,
    pub device: EasyTierDeviceOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EasyTierOptionsView {
    pub p2p: P2pPolicy,
    pub p2p_only: bool,
    pub request_p2p: bool,
    pub latency_first: bool,
    pub ipv6_transport: bool,
    pub tcp_acceleration: TcpAcceleration,
    pub data_compression: EasyTierCompression,
    pub encryption_algorithm: EasyTierEncryption,
    pub disable_encryption: bool,
    pub mtu: Option<u16>,
    pub listeners: Vec<String>,
    pub mapped_listeners: Vec<String>,
    pub relay_network_whitelist: Vec<String>,
    pub foreign_relay_bps_limit: Option<u64>,
    pub magic_dns: bool,
    pub magic_dns_zone: String,
    pub vpn_portal: EasyTierVpnPortal,
    pub secure_mode: EasyTierSecureModeView,
    pub peer_public_keys: BTreeMap<String, String>,
    pub acl: EasyTierAclView,
    pub device: EasyTierDeviceOptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EasyTierDeviceOptions {
    pub bind_physical: bool,
    pub multi_thread: bool,
    pub userspace_stack: bool,
    pub accept_kcp: bool,
    pub accept_quic: bool,
    pub tcp_hole_punching: bool,
    pub udp_hole_punching: bool,
    pub symmetric_nat_punching: bool,
    pub port_mapping: bool,
    pub relay_peer_rpc: bool,
    pub private_mode: bool,
    pub system_forwarding: bool,
    pub udp_broadcast_relay: bool,
    pub disable_relay_data: bool,
}

impl Default for EasyTierDeviceOptions {
    fn default() -> Self {
        Self {
            bind_physical: true,
            multi_thread: true,
            userspace_stack: false,
            accept_kcp: true,
            accept_quic: true,
            tcp_hole_punching: true,
            udp_hole_punching: true,
            symmetric_nat_punching: true,
            port_mapping: false,
            relay_peer_rpc: false,
            private_mode: false,
            system_forwarding: false,
            udp_broadcast_relay: false,
            disable_relay_data: false,
        }
    }
}

impl EasyTierOptions {
    pub fn effective_magic_dns_zone(&self) -> String {
        let trimmed = self
            .magic_dns_zone
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if trimmed.is_empty() {
            "et.net".to_string()
        } else {
            trimmed
        }
    }

    pub fn summary(&self) -> EasyTierOptionsView {
        let has_private_key = !self.secure_mode.private_key.0.trim().is_empty();
        let public_key = if has_private_key {
            derive_x25519_public_key(&self.secure_mode.private_key.0).ok()
        } else {
            None
        };
        EasyTierOptionsView {
            p2p: self.p2p,
            p2p_only: self.p2p_only,
            request_p2p: self.request_p2p,
            latency_first: self.latency_first,
            ipv6_transport: self.ipv6_transport,
            tcp_acceleration: self.tcp_acceleration,
            data_compression: self.data_compression,
            encryption_algorithm: self.encryption_algorithm,
            disable_encryption: self.disable_encryption,
            mtu: self.mtu,
            listeners: self.listeners.clone(),
            mapped_listeners: self.mapped_listeners.clone(),
            relay_network_whitelist: self.relay_network_whitelist.clone(),
            foreign_relay_bps_limit: self.foreign_relay_bps_limit,
            magic_dns: self.magic_dns,
            magic_dns_zone: self.magic_dns_zone.clone(),
            vpn_portal: self.vpn_portal.clone(),
            secure_mode: EasyTierSecureModeView {
                enabled: self.secure_mode.enabled,
                has_private_key,
                public_key,
            },
            peer_public_keys: self.peer_public_keys.clone(),
            acl: self.acl.summary(),
            device: self.device.clone(),
        }
    }

    pub(super) fn validate(&self) -> crate::Result<()> {
        if self.mtu.is_some_and(|mtu| !(400..=1380).contains(&mtu)) {
            return Err(crate::Error::config(
                "EasyTier MTU 必须为 400–1380，或留空使用默认值",
            ));
        }
        if !cfg!(windows) && self.device.udp_broadcast_relay {
            return Err(crate::Error::config(
                "EasyTier UDP 广播转发仅支持 Windows，请关闭此选项",
            ));
        }
        if self.listeners.len() > 32 || self.mapped_listeners.len() > 32 {
            return Err(crate::Error::config("EasyTier 监听地址数量过多"));
        }
        for listener in &self.listeners {
            valid_listener_url(listener)?;
        }
        if !self.mapped_listeners.is_empty() {
            if self.listeners.is_empty() {
                return Err(crate::Error::config(
                    "配置公网映射监听地址前，请先配置至少一个本地监听地址",
                ));
            }
            for mapped in &self.mapped_listeners {
                let u = url::Url::parse(mapped.trim())
                    .map_err(|_| crate::Error::config("EasyTier 映射监听地址格式无效"))?;
                if !["tcp", "udp", "quic", "ws", "wss", "wg", "faketcp"].contains(&u.scheme())
                    || u.host_str().is_none()
                    || !u.username().is_empty()
                    || u.password().is_some()
                    || u.query().is_some()
                    || u.fragment().is_some()
                {
                    return Err(crate::Error::config(
                        "EasyTier 映射监听地址必须是 tcp/udp/quic/ws/wss/wg/faketcp URL",
                    ));
                }
            }
            easytier::common::config::parse_mapped_listener_urls(&self.mapped_listeners)
                .map_err(|_| crate::Error::config("EasyTier 映射监听地址包含无效端口或格式"))?;
        }
        if self.relay_network_whitelist.len() > 64 {
            return Err(crate::Error::config("中继网络白名单条目过多"));
        }
        let mut whitelist_len = 0usize;
        for pattern in &self.relay_network_whitelist {
            if pattern.is_empty() || pattern.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(crate::Error::config("中继网络白名单不能包含空白或控制字符"));
            }
            whitelist_len += pattern.len() + 1;
        }
        if whitelist_len > 1024 {
            return Err(crate::Error::config("中继网络白名单总长度过长"));
        }
        if self.foreign_relay_bps_limit == Some(0) {
            return Err(crate::Error::config(
                "EasyTier 跨网中继限速必须大于 0，或留空不限速",
            ));
        }
        if !self.magic_dns_zone.trim().is_empty() || self.magic_dns {
            let zone = self.effective_magic_dns_zone();
            if !super::coexist::valid_suffix(&zone) {
                return Err(crate::Error::config(
                    "EasyTier MagicDNS 域名后缀格式无效（例如 et.net）",
                ));
            }
        }
        self.vpn_portal.validate()?;
        if !self.secure_mode.private_key.0.trim().is_empty() {
            derive_x25519_public_key(&self.secure_mode.private_key.0)?;
        }
        if self.peer_public_keys.len() > 32 {
            return Err(crate::Error::config("入口节点公钥绑定数量过多"));
        }
        for (peer_uri, pubkey) in &self.peer_public_keys {
            let u = url::Url::parse(peer_uri.trim())
                .map_err(|_| crate::Error::config("公钥绑定中的入口地址无效"))?;
            if !["tcp", "udp", "quic", "ws", "wss", "wg", "faketcp"].contains(&u.scheme())
                || u.host_str().is_none()
                || !u.username().is_empty()
                || u.password().is_some()
                || u.query().is_some()
                || u.fragment().is_some()
            {
                return Err(crate::Error::config("公钥绑定中的入口地址格式无效"));
            }
            validate_x25519_public_key(pubkey)?;
        }
        self.acl.validate()?;
        Ok(())
    }
}
