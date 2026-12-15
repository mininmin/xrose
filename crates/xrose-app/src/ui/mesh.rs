//! Mesh configuration and cached runtime state. All work goes through AppService.
mod advanced;
mod forwards;
mod peer_actions;
mod peer_detail;
use super::{
    AppView,
    menus::{self, MenuTarget},
    theme::{Palette, SEMANTIC_ALPHA, palette},
    tr,
    widgets::*,
};
pub(super) use forwards::ForwardEditor;
use gpui_base::{Disableable, SelectableText};
use gpui_kit::assets::IconName;
use gpui_kit::component::WindowExt;
use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants};
use gpui_kit::component::dialog::Dialog;
use gpui_kit::component::input::InputState;
use gpui_kit::component::menu::{ContextMenuExt, DropdownMenu};
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{ActiveTheme, Icon, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
pub(crate) use peer_actions::{RemoteDesktopDialogState, SshConnectDialogState};
use xrose_core::mesh::{
    EasyTierAcl, EasyTierAclAction, EasyTierAclChainType, EasyTierAclGroup, EasyTierAclGroupView,
    EasyTierAclProtocol, EasyTierAclRule, EasyTierOptions, EasyTierSecureMode, EasyTierVpnPortal,
    ExitRoutingMode, MeshPhase, MeshProfile, MeshProfileView, MeshProvider, MeshRuntimeView,
    MeshSecret, TailscaleOptions, TailscaleSshServerOptions,
};
use xrose_core::service::ToastLevel;
use xrose_core::settings::Language;

const PROBE_FEEDBACK_DURATION: std::time::Duration = std::time::Duration::from_secs(6);

#[derive(Default)]
pub(super) struct ProbeFeedback {
    results: std::collections::HashMap<String, (xrose_core::mesh::MeshProbe, std::time::Instant)>,
}

impl ProbeFeedback {
    pub fn clear(&mut self, profile: &str) {
        self.results.remove(profile);
    }

    pub fn observe(&mut self, mesh: &xrose_core::mesh::MeshSnapshot, now: std::time::Instant) {
        self.results.retain(|id, _| {
            mesh.networks.iter().any(|network| {
                network.profile_id == *id
                    && network.phase == MeshPhase::Connected
                    && network.probe.is_some()
            })
        });
        for network in mesh
            .networks
            .iter()
            .filter(|network| network.phase == MeshPhase::Connected)
        {
            if let Some(probe) = &network.probe {
                let entry = self
                    .results
                    .entry(network.profile_id.clone())
                    .or_insert_with(|| (probe.clone(), now));
                if entry.0 != *probe {
                    *entry = (probe.clone(), now);
                }
            }
        }
    }

    fn for_peer(
        &self,
        profile: &str,
        peer: &xrose_core::mesh::MeshPeer,
        now: std::time::Instant,
    ) -> Option<&xrose_core::mesh::MeshProbe> {
        let (probe, observed) = self.results.get(profile)?;
        (now.saturating_duration_since(*observed) < PROBE_FEEDBACK_DURATION
            && peer.addresses.contains(&probe.ip))
        .then_some(probe)
    }
}

pub(crate) struct MeshForm {
    editing: bool,
    advanced_open: bool,
    easytier: EasyTierOptions,
    mtu: Entity<InputState>,
    et_listeners: Entity<InputState>,
    et_mapped_listeners: Entity<InputState>,
    et_relay_whitelist: Entity<InputState>,
    et_relay_bps_limit: Entity<InputState>,
    et_magic_dns_zone: Entity<InputState>,
    et_portal_listen: Entity<InputState>,
    et_portal_cidr: Entity<InputState>,
    et_secure_has_key: bool,
    et_secure_clear_key: bool,
    et_secure_public_key: Option<String>,
    et_secure_private_key: Entity<InputState>,
    et_peer_pubkeys: Entity<InputState>,
    et_acl_groups: Entity<InputState>,
    et_saved_acl_groups: Vec<EasyTierAclGroupView>,
    et_acl_rules: Vec<EasyTierAclRule>,
    et_rule_name: Entity<InputState>,
    et_rule_chain: EasyTierAclChainType,
    et_rule_action: EasyTierAclAction,
    et_rule_proto: EasyTierAclProtocol,
    et_rule_stateful: bool,
    et_rule_priority: Entity<InputState>,
    et_rule_ports: Entity<InputState>,
    et_rule_src_ips: Entity<InputState>,
    et_rule_dst_ips: Entity<InputState>,
    et_rule_src_groups: Entity<InputState>,
    et_rule_dst_groups: Entity<InputState>,
    tailscale: TailscaleSshServerOptions,
    ts_ephemeral: bool,
    has_saved_auth_key: bool,
    clear_auth_key: bool,
    has_saved_control_proxy: bool,
    clear_control_proxy: bool,
    ts_auth_key: Entity<InputState>,
    ts_tags: Entity<InputState>,
    ts_taildrop_dir: Entity<InputState>,
    ts_listen_port: Entity<InputState>,
    ts_relay_port: Entity<InputState>,
    ts_relay_endpoints: Entity<InputState>,
    ts_control_proxy: Entity<InputState>,
    error: Option<String>,
    id: String,
    provider: MeshProvider,
    name: Entity<InputState>,
    hostname: Entity<InputState>,
    network: Entity<InputState>,
    secret: Entity<InputState>,
    peers: Entity<InputState>,
    address: Entity<InputState>,
    ipv6: Entity<InputState>,
    subnets: Entity<InputState>,
    control: Entity<InputState>,
    exit_node: Entity<InputState>,
    advertised: Entity<InputState>,
    forwards: Entity<InputState>,
    existing_port_forwards: Vec<xrose_core::mesh::PortForward>,
    service_forwards: Vec<xrose_core::mesh::ServiceForward>,
    outbound_port: Entity<InputState>,
    advertise_exit: bool,
    exit_routing: ExitRoutingMode,
    connect_on_startup: bool,
    auto_reconnect: bool,
}

impl MeshForm {
    pub fn new(window: &mut Window, cx: &mut Context<AppView>) -> Self {
        Self {
            editing: false,
            advanced_open: false,
            easytier: Default::default(),
            mtu: super::text_input(window, cx, "400–1380"),
            et_listeners: super::text_input(window, cx, "tcp://0.0.0.0:11010, wg://0.0.0.0:11011"),
            et_mapped_listeners: super::text_input(window, cx, "tcp://203.0.113.10:11010"),
            et_relay_whitelist: super::text_input(window, cx, "office-* homelab"),
            et_relay_bps_limit: super::text_input(window, cx, "留空不限速 (KiB/s)"),
            et_magic_dns_zone: super::text_input(window, cx, "et.net"),
            et_portal_listen: super::text_input(window, cx, "0.0.0.0:22022"),
            et_portal_cidr: super::text_input(window, cx, "10.14.14.0/24"),
            et_secure_has_key: false,
            et_secure_clear_key: false,
            et_secure_public_key: None,
            et_secure_private_key: cx.new(|cx| InputState::new(window, cx).masked(true)),
            et_peer_pubkeys: super::text_input(window, cx, "tcp://192.0.2.1:11010=<Base64公钥>"),
            et_acl_groups: super::text_input(window, cx, "*admins:secret, guests:secret"),
            et_saved_acl_groups: Vec::new(),
            et_acl_rules: Vec::new(),
            et_rule_name: super::text_input(window, cx, "allow-ssh"),
            et_rule_chain: EasyTierAclChainType::Inbound,
            et_rule_action: EasyTierAclAction::Allow,
            et_rule_proto: EasyTierAclProtocol::Any,
            et_rule_stateful: false,
            et_rule_priority: super::text_input(window, cx, "100"),
            et_rule_ports: super::text_input(window, cx, "22, 8000-8080"),
            et_rule_src_ips: super::text_input(window, cx, "10.126.126.0/24"),
            et_rule_dst_ips: super::text_input(window, cx, "192.168.50.0/24"),
            et_rule_src_groups: super::text_input(window, cx, "admins"),
            et_rule_dst_groups: super::text_input(window, cx, "servers"),
            tailscale: Default::default(),
            ts_ephemeral: false,
            has_saved_auth_key: false,
            clear_auth_key: false,
            has_saved_control_proxy: false,
            clear_control_proxy: false,
            ts_auth_key: cx.new(|cx| InputState::new(window, cx).masked(true)),
            ts_tags: super::text_input(window, cx, "tag:server"),
            ts_taildrop_dir: super::text_input(window, cx, "/var/tmp/taildrop"),
            ts_listen_port: super::text_input(window, cx, "41641"),
            ts_relay_port: super::text_input(window, cx, "40000"),
            ts_relay_endpoints: super::text_input(window, cx, "203.0.113.10:40000"),
            ts_control_proxy: cx.new(|cx| InputState::new(window, cx).masked(true)),
            error: None,
            id: MeshProfile::default().id,
            provider: MeshProvider::EasyTier,
            name: super::text_input(window, cx, ""),
            hostname: super::text_input(window, cx, ""),
            network: super::text_input(window, cx, ""),
            secret: cx.new(|cx| InputState::new(window, cx).masked(true)),
            peers: super::text_input(window, cx, "tcp://192.0.2.1:11010"),
            address: super::text_input(window, cx, "10.126.126.2/24"),
            ipv6: super::text_input(window, cx, "fd00:126::2/64"),
            subnets: super::text_input(window, cx, "192.168.50.0/24"),
            control: super::text_input(window, cx, "https://controlplane.tailscale.com"),
            exit_node: super::text_input(window, cx, "peer-host / 10.126.126.1"),
            advertised: super::text_input(window, cx, "192.168.10.0/24"),
            forwards: super::text_input(window, cx, "tcp://127.0.0.1:8080/10.126.126.2:80"),
            existing_port_forwards: Vec::new(),
            service_forwards: Vec::new(),
            outbound_port: super::text_input(window, cx, "1024–65535"),
            advertise_exit: false,
            exit_routing: ExitRoutingMode::Direct,
            connect_on_startup: false,
            auto_reconnect: true,
        }
    }

    pub(super) fn clear_sensitive(&mut self, window: &mut Window, cx: &mut Context<AppView>) {
        for input in [
            &self.secret,
            &self.ts_auth_key,
            &self.ts_control_proxy,
            &self.et_secure_private_key,
            &self.et_acl_groups,
            &self.et_rule_name,
            &self.et_rule_priority,
            &self.et_rule_ports,
            &self.et_rule_src_ips,
            &self.et_rule_dst_ips,
            &self.et_rule_src_groups,
            &self.et_rule_dst_groups,
        ] {
            input.update(cx, |s, cx| s.set_value("", window, cx));
        }
        self.et_secure_public_key = None;
        self.et_saved_acl_groups.clear();
        self.error = None;
    }

    pub(super) fn append_acl_rule(&mut self, window: &mut Window, cx: &mut Context<AppView>) {
        let value = |input: &Entity<InputState>| input.read(cx).value().trim().to_string();
        let priority_raw = value(&self.et_rule_priority);
        let priority = if priority_raw.is_empty() {
            100
        } else {
            match priority_raw.parse::<u16>() {
                Ok(p) => p,
                Err(_) => {
                    self.error = Some("ACL 规则优先级须为 0–65535 整数".into());
                    return;
                }
            }
        };
        let rule = EasyTierAclRule {
            name: value(&self.et_rule_name),
            chain: self.et_rule_chain,
            action: self.et_rule_action,
            priority,
            enabled: true,
            stateful: self.et_rule_stateful,
            protocol: self.et_rule_proto,
            ports: parse_list_tokens(&value(&self.et_rule_ports)),
            source_ports: Vec::new(),
            source_ips: parse_list_tokens(&value(&self.et_rule_src_ips)),
            destination_ips: parse_list_tokens(&value(&self.et_rule_dst_ips)),
            source_groups: parse_list_tokens(&value(&self.et_rule_src_groups)),
            destination_groups: parse_list_tokens(&value(&self.et_rule_dst_groups)),
            rate_limit: 0,
            burst_limit: 0,
        };
        let preview = EasyTierAcl {
            rules: vec![rule.clone()],
            ..Default::default()
        };
        if let Err(err) = preview.validate() {
            self.error = Some(err.to_string());
            return;
        }
        self.et_acl_rules.push(rule);
        for input in [
            &self.et_rule_name,
            &self.et_rule_ports,
            &self.et_rule_src_ips,
            &self.et_rule_dst_ips,
            &self.et_rule_src_groups,
            &self.et_rule_dst_groups,
        ] {
            input.update(cx, |s, cx| s.set_value("", window, cx));
        }
        self.et_rule_priority
            .update(cx, |s, cx| s.set_value("100", window, cx));
        self.error = None;
    }

    fn load(&mut self, profile: MeshProfileView, window: &mut Window, cx: &mut Context<AppView>) {
        self.existing_port_forwards = profile.port_forwards.clone();
        self.service_forwards = profile.service_forwards.clone();
        self.advanced_open = false;
        self.et_secure_has_key = profile.easytier.secure_mode.has_private_key;
        self.et_secure_clear_key = false;
        self.et_secure_public_key = profile.easytier.secure_mode.public_key.clone();
        self.et_saved_acl_groups = profile.easytier.acl.groups.clone();
        self.et_acl_rules = profile.easytier.acl.rules.clone();
        self.easytier = EasyTierOptions {
            p2p: profile.easytier.p2p,
            p2p_only: profile.easytier.p2p_only,
            request_p2p: profile.easytier.request_p2p,
            latency_first: profile.easytier.latency_first,
            ipv6_transport: profile.easytier.ipv6_transport,
            tcp_acceleration: profile.easytier.tcp_acceleration,
            data_compression: profile.easytier.data_compression,
            encryption_algorithm: profile.easytier.encryption_algorithm,
            disable_encryption: profile.easytier.disable_encryption,
            mtu: profile.easytier.mtu,
            listeners: profile.easytier.listeners.clone(),
            mapped_listeners: profile.easytier.mapped_listeners.clone(),
            relay_network_whitelist: profile.easytier.relay_network_whitelist.clone(),
            foreign_relay_bps_limit: profile.easytier.foreign_relay_bps_limit,
            magic_dns: profile.easytier.magic_dns,
            magic_dns_zone: profile.easytier.magic_dns_zone.clone(),
            vpn_portal: profile.easytier.vpn_portal.clone(),
            secure_mode: EasyTierSecureMode {
                enabled: profile.easytier.secure_mode.enabled,
                private_key: MeshSecret::default(),
                clear_private_key: false,
            },
            peer_public_keys: profile.easytier.peer_public_keys.clone(),
            acl: EasyTierAcl {
                default_inbound: profile.easytier.acl.default_inbound,
                default_outbound: profile.easytier.acl.default_outbound,
                default_forward: profile.easytier.acl.default_forward,
                groups: Vec::new(),
                rules: profile.easytier.acl.rules.clone(),
            },
            device: profile.easytier.device.clone(),
        };
        self.et_rule_name
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.et_rule_chain = EasyTierAclChainType::Inbound;
        self.et_rule_action = EasyTierAclAction::Allow;
        self.et_rule_proto = EasyTierAclProtocol::Any;
        self.et_rule_stateful = false;

        self.tailscale = profile.tailscale.ssh_server.clone();
        self.ts_ephemeral = profile.tailscale.ephemeral;
        self.has_saved_auth_key = profile.tailscale.has_auth_key;
        self.clear_auth_key = false;
        self.has_saved_control_proxy = profile.tailscale.has_control_proxy;
        self.clear_control_proxy = false;
        self.id = profile.id;
        self.provider = profile.provider;
        self.advertise_exit = profile.advertise_exit_node;
        self.exit_routing = profile.exit_routing;
        self.auto_reconnect = profile.auto_reconnect;
        self.error = None;
        for (input, value) in [
            (
                &self.mtu,
                self.easytier.mtu.map(|n| n.to_string()).unwrap_or_default(),
            ),
            (&self.et_listeners, self.easytier.listeners.join(", ")),
            (
                &self.et_mapped_listeners,
                self.easytier.mapped_listeners.join(", "),
            ),
            (
                &self.et_relay_whitelist,
                self.easytier.relay_network_whitelist.join(", "),
            ),
            (
                &self.et_relay_bps_limit,
                self.easytier
                    .foreign_relay_bps_limit
                    .map(|bps| bps.div_ceil(1024).to_string())
                    .unwrap_or_default(),
            ),
            (
                &self.et_magic_dns_zone,
                self.easytier.magic_dns_zone.clone(),
            ),
            (
                &self.et_portal_listen,
                self.easytier.vpn_portal.wireguard_listen.clone(),
            ),
            (
                &self.et_portal_cidr,
                self.easytier.vpn_portal.client_cidr.clone(),
            ),
            (&self.et_secure_private_key, String::new()),
            (
                &self.et_peer_pubkeys,
                format_peer_public_keys(&self.easytier.peer_public_keys),
            ),
            (
                &self.et_acl_groups,
                format_acl_groups(&self.et_saved_acl_groups),
            ),
            (&self.et_rule_priority, "100".into()),
            (&self.et_rule_ports, String::new()),
            (&self.et_rule_src_ips, String::new()),
            (&self.et_rule_dst_ips, String::new()),
            (&self.et_rule_src_groups, String::new()),
            (&self.et_rule_dst_groups, String::new()),
            (&self.ts_auth_key, String::new()),
            (&self.ts_tags, profile.tailscale.advertise_tags.join(", ")),
            (&self.ts_taildrop_dir, profile.tailscale.taildrop_directory),
            (
                &self.ts_listen_port,
                if profile.tailscale.listen_port == 0 {
                    String::new()
                } else {
                    profile.tailscale.listen_port.to_string()
                },
            ),
            (
                &self.ts_relay_port,
                profile
                    .tailscale
                    .relay_server_port
                    .map(|p| p.to_string())
                    .unwrap_or_default(),
            ),
            (
                &self.ts_relay_endpoints,
                profile.tailscale.relay_server_static_endpoints.join(", "),
            ),
            (&self.ts_control_proxy, String::new()),
            (&self.name, profile.name),
            (&self.hostname, profile.hostname),
            (&self.network, profile.network_name),
            (&self.secret, String::new()),
            (&self.peers, profile.peers.join(", ")),
            (&self.address, profile.ipv4),
            (&self.ipv6, profile.ipv6),
            (&self.subnets, profile.remote_subnets.join(", ")),
            (&self.control, profile.control_url),
            (&self.exit_node, profile.exit_node),
            (&self.advertised, profile.advertised_subnets.join(", ")),
            (
                &self.forwards,
                profile
                    .port_forwards
                    .iter()
                    .map(|f| f.text())
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            (
                &self.outbound_port,
                if profile.outbound_port == 0 {
                    String::new()
                } else {
                    profile.outbound_port.to_string()
                },
            ),
        ] {
            input.update(cx, |state, cx| state.set_value(value, window, cx));
        }
    }

    fn profile(&self, cx: &Context<AppView>) -> xrose_core::Result<MeshProfile> {
        let value = |input: &Entity<InputState>| input.read(cx).value().trim().to_string();
        let list = |input: &Entity<InputState>| parse_list_tokens(&value(input));
        let easytier = if self.provider == MeshProvider::EasyTier {
            let mut options = self.easytier.clone();
            let mtu = value(&self.mtu);
            options.mtu = if mtu.is_empty() {
                None
            } else {
                Some(mtu.parse().map_err(|_| {
                    xrose_core::Error::config("EasyTier MTU 必须为 400–1380，或留空使用默认值")
                })?)
            };
            options.listeners = list(&self.et_listeners);
            options.mapped_listeners = list(&self.et_mapped_listeners);
            options.relay_network_whitelist = list(&self.et_relay_whitelist);
            options.foreign_relay_bps_limit =
                parse_relay_kib_limit(&value(&self.et_relay_bps_limit))?;
            options.magic_dns_zone = value(&self.et_magic_dns_zone);
            options.vpn_portal = EasyTierVpnPortal {
                enabled: self.easytier.vpn_portal.enabled,
                wireguard_listen: value(&self.et_portal_listen),
                client_cidr: value(&self.et_portal_cidr),
            };
            let priv_raw = self
                .et_secure_private_key
                .read(cx)
                .value()
                .trim()
                .to_string();
            options.secure_mode = EasyTierSecureMode {
                enabled: self.easytier.secure_mode.enabled,
                private_key: MeshSecret(priv_raw.clone()),
                clear_private_key: self.et_secure_clear_key && priv_raw.is_empty(),
            };
            options.peer_public_keys = parse_peer_public_keys(&value(&self.et_peer_pubkeys))?;
            options.acl = EasyTierAcl {
                default_inbound: self.easytier.acl.default_inbound,
                default_outbound: self.easytier.acl.default_outbound,
                default_forward: self.easytier.acl.default_forward,
                groups: parse_acl_groups(
                    &self.et_acl_groups.read(cx).value(),
                    &self.et_saved_acl_groups,
                )?,
                rules: self.et_acl_rules.clone(),
            };
            options
        } else {
            EasyTierOptions::default()
        };
        let tailscale = if self.provider == MeshProvider::Tailscale {
            let listen_raw = value(&self.ts_listen_port);
            let listen_port = if listen_raw.is_empty() {
                0
            } else {
                listen_raw.parse::<u16>().map_err(|_| {
                    xrose_core::Error::config("Tailscale WireGuard 监听端口必须为 0–65535")
                })?
            };
            let relay_raw = value(&self.ts_relay_port);
            let relay_server_port =
                if relay_raw.is_empty() {
                    None
                } else {
                    Some(relay_raw.parse::<u16>().map_err(|_| {
                        xrose_core::Error::config("Peer Relay 监听端口必须为 1–65535")
                    })?)
                };
            let auth_key_raw = self.ts_auth_key.read(cx).value().to_string();
            let control_proxy_raw = self.ts_control_proxy.read(cx).value().to_string();
            TailscaleOptions {
                auth_key: MeshSecret(auth_key_raw.clone()),
                ephemeral: self.ts_ephemeral,
                advertise_tags: list(&self.ts_tags),
                ssh_server: self.tailscale.clone(),
                taildrop_directory: value(&self.ts_taildrop_dir),
                listen_port,
                relay_server_port,
                relay_server_static_endpoints: list(&self.ts_relay_endpoints),
                control_proxy: MeshSecret(control_proxy_raw.clone()),
                clear_auth_key: self.clear_auth_key && auth_key_raw.is_empty(),
                clear_control_proxy: self.clear_control_proxy && control_proxy_raw.is_empty(),
            }
        } else {
            TailscaleOptions::default()
        };
        Ok(MeshProfile {
            easytier,
            tailscale,
            id: self.id.clone(),
            name: value(&self.name),
            provider: self.provider,
            hostname: value(&self.hostname),
            network_name: value(&self.network),
            network_secret: MeshSecret(self.secret.read(cx).value().to_string()),
            peers: list(&self.peers),
            ipv4: value(&self.address),
            ipv6: if self.provider == MeshProvider::EasyTier {
                value(&self.ipv6)
            } else {
                String::new()
            },
            remote_subnets: list(&self.subnets),
            control_url: value(&self.control),
            auto_connect: false,
            auto_reconnect: self.auto_reconnect,
            exit_node: value(&self.exit_node),
            advertise_exit_node: self.advertise_exit,
            exit_routing: self.exit_routing,
            advertised_subnets: list(&self.advertised),
            port_forwards: list(&self.forwards)
                .iter()
                .map(|v| {
                    let mut parsed = xrose_core::mesh::PortForward::parse(v)?;
                    if parsed.protocol == xrose_core::mesh::ForwardProtocol::Tcp
                        && let Some(prev) = self.existing_port_forwards.iter().find(|old| {
                            old.protocol == parsed.protocol
                                && old.listen == parsed.listen
                                && old.target == parsed.target
                        })
                    {
                        parsed.http = prev.http.clone();
                    }
                    Ok(parsed)
                })
                .collect::<xrose_core::Result<Vec<_>>>()?,
            outbound_port: if value(&self.outbound_port).is_empty() {
                0
            } else {
                value(&self.outbound_port)
                    .parse::<u16>()
                    .map_err(|_| xrose_core::Error::config("出口出站端口必须为 1024–65535"))?
            },
            outbound_secret: MeshSecret::default(),
            service_forwards: self.service_forwards.clone(),
        })
    }
}

pub(super) fn parse_list_tokens(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub(super) fn parse_relay_kib_limit(raw: &str) -> xrose_core::Result<Option<u64>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let kib = trimmed
        .parse::<u64>()
        .ok()
        .and_then(|v| (v > 0).then(|| v.checked_mul(1024)).flatten())
        .ok_or_else(|| {
            xrose_core::Error::config("EasyTier 跨网中继限速必须是大于 0 的整数（KiB/s）")
        })?;
    Ok(Some(kib))
}

pub(super) fn format_peer_public_keys(map: &std::collections::BTreeMap<String, String>) -> String {
    map.iter()
        .map(|(uri, key)| format!("{uri}={key}"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) fn parse_peer_public_keys(
    raw: &str,
) -> xrose_core::Result<std::collections::BTreeMap<String, String>> {
    let mut map = std::collections::BTreeMap::new();
    for token in parse_list_tokens(raw) {
        let Some((uri, key)) = token.split_once('=') else {
            return Err(xrose_core::Error::config(
                "对端公钥格式应为 入口地址=Base64公钥",
            ));
        };
        let uri = uri.trim();
        let key = key.trim();
        if uri.is_empty() || key.is_empty() {
            return Err(xrose_core::Error::config(
                "对端公钥中的入口地址与公钥均不能为空",
            ));
        }
        map.insert(uri.to_string(), key.to_string());
    }
    Ok(map)
}

pub(super) fn format_acl_groups(groups: &[EasyTierAclGroupView]) -> String {
    groups
        .iter()
        .map(|g| {
            let prefix = if g.member { "*" } else { "" };
            format!("{prefix}{}", g.name)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) fn parse_acl_groups(
    raw: &str,
    saved: &[EasyTierAclGroupView],
) -> xrose_core::Result<Vec<EasyTierAclGroup>> {
    let mut groups = Vec::new();
    for token in parse_list_tokens(raw) {
        let (member, rest) = match token.strip_prefix('*') {
            Some(r) => (true, r),
            None => (false, token.as_str()),
        };
        let (name, secret) = match rest.split_once(':') {
            Some((n, s)) => (n.trim(), s),
            None => (rest.trim(), ""),
        };
        if name.is_empty() {
            return Err(xrose_core::Error::config(
                "ACL 分组格式无效，应为 *分组名:密钥 或 分组名:密钥",
            ));
        }
        let has_saved_secret = saved.iter().any(|g| g.name == name && g.has_secret);
        if secret.is_empty() && !has_saved_secret {
            return Err(xrose_core::Error::config(
                "新 ACL 分组必须填写密钥，格式为 *分组名:密钥 或 分组名:密钥",
            ));
        }
        groups.push(EasyTierAclGroup {
            name: name.to_string(),
            secret: MeshSecret(secret.to_string()),
            member,
        });
    }
    Ok(groups)
}

pub(super) fn mask_wireguard_config_preview(cfg: &str, hide_ips: bool) -> String {
    cfg.lines()
        .map(|line| {
            let trimmed = line.trim();
            if let Some((_, _)) = trimmed.split_once("PrivateKey = ") {
                return "PrivateKey = ••••••••".to_string();
            }
            if !hide_ips {
                return line.to_string();
            }
            if let Some(addr) = trimmed.strip_prefix("Address = ") {
                return format!("Address = {}", xrose_core::privacy::mask_ip_or_cidr(addr));
            }
            if let Some(allowed) = trimmed.strip_prefix("AllowedIPs = ") {
                let masked = allowed
                    .split(',')
                    .map(|item| xrose_core::privacy::mask_ip_or_cidr(item.trim()))
                    .collect::<Vec<_>>()
                    .join(", ");
                return format!("AllowedIPs = {masked}");
            }
            if let Some(rest) = trimmed.strip_prefix("Endpoint = ") {
                let (endpoint, comment) = match rest.split_once('#') {
                    Some((ep, c)) => (ep.trim(), format!(" #{c}")),
                    None => (rest.trim(), String::new()),
                };
                return format!(
                    "Endpoint = {}{comment}",
                    xrose_core::privacy::mask_mesh_endpoint(endpoint, &[], true)
                );
            }
            line.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum MeshCardTab {
    #[default]
    Devices,
    Forwards,
}

fn select_mesh_card_tab(
    tabs: &mut std::collections::HashMap<String, MeshCardTab>,
    collapsed: &mut std::collections::HashSet<String>,
    profile_id: &str,
    target: MeshCardTab,
) {
    let current = tabs.get(profile_id).copied().unwrap_or_default();
    if !collapsed.contains(profile_id) && current == target {
        collapsed.insert(profile_id.to_owned());
    } else {
        collapsed.remove(profile_id);
        tabs.insert(profile_id.to_owned(), target);
    }
}

pub(super) fn activate_mesh_forwards_tab(
    tabs: &mut std::collections::HashMap<String, MeshCardTab>,
    collapsed: &mut std::collections::HashSet<String>,
    profile_id: &str,
) {
    collapsed.remove(profile_id);
    tabs.insert(profile_id.to_owned(), MeshCardTab::Forwards);
}

fn toggle_mesh_section(collapsed: &mut std::collections::HashSet<String>, profile_id: &str) {
    if !collapsed.remove(profile_id) {
        collapsed.insert(profile_id.to_owned());
    }
}

fn toggle_peer_accordion(current: &mut Option<String>, key: String) {
    if current.as_deref() == Some(key.as_str()) {
        *current = None;
    } else {
        *current = Some(key);
    }
}

fn is_compact_mesh_width(width: Pixels) -> bool {
    width < px(super::theme::HEADER_COMPACT_WINDOW_WIDTH)
}

fn secondary_tile_columns(count: usize, compact: bool) -> usize {
    if count == 0 {
        0
    } else if compact {
        1
    } else {
        count.min(3)
    }
}

fn mesh_metric_tile(
    icon: IconName,
    label: SharedString,
    content: impl IntoElement,
    p: &Palette,
) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .min_w(px(0.))
        .px_3()
        .py_2()
        .rounded_lg()
        .bg(p.row_bg())
        .child(
            div()
                .flex()
                .items_center()
                .gap_1p5()
                .text_xs()
                .text_color(p.muted_fg)
                .child(Icon::new(icon).size(px(13.)))
                .child(label),
        )
        .child(content)
}

fn empty_tile_value(p: &Palette) -> Div {
    div().text_sm().text_color(p.muted_fg).py_1().child("—")
}

fn peer_capability_badge(
    id: SharedString,
    icon: IconName,
    label: SharedString,
    compact: bool,
    p: &Palette,
) -> AnyElement {
    if compact {
        div()
            .id(id)
            .w(px(22.))
            .h(px(22.))
            .rounded_full()
            .bg(p.info.opacity(0.1))
            .text_color(p.info)
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_center()
            .tooltip(move |window, cx| Tooltip::new(label.clone()).build(window, cx))
            .child(Icon::new(icon).size(px(12.)))
            .into_any_element()
    } else {
        pill(label, p.info, p.info.opacity(0.1)).into_any_element()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MeshTextKind {
    Plain,
    MagicDns,
    Address,
    Routes,
}

impl AppView {
    fn mesh_text(
        &self,
        id: String,
        values: Vec<String>,
        kind: MeshTextKind,
        p: &Palette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let overflow = self.mesh_overflow.get(&id).copied().unwrap_or(false);
        let expanded = overflow && self.mesh_expanded.contains(&id);
        let text_sample = overflow.then(|| {
            self.expand_motion.sample_variant(
                &format!("mesh-text-{id}"),
                true,
                u8::from(expanded),
                window,
                cx,
            )
        });
        let chevron_progress = overflow
            .then(|| {
                self.expand_motion
                    .sample(&format!("mesh-text-chevron-{id}"), expanded, window, cx)
                    .progress
            })
            .unwrap_or(0.0);
        let copy_value = values.join(", ");
        let display_values: Vec<String> = if self.hide_ips {
            match kind {
                MeshTextKind::Address | MeshTextKind::Routes => values
                    .iter()
                    .map(|v| xrose_core::privacy::mask_ip_or_cidr(v))
                    .collect(),
                MeshTextKind::MagicDns => values
                    .iter()
                    .map(|v| xrose_core::privacy::mask_magic_dns_suffix(v))
                    .collect(),
                MeshTextKind::Plain => {
                    let suffixes = self.snapshot.mesh.magic_dns_suffixes();
                    values
                        .iter()
                        .map(|v| xrose_core::privacy::mask_magic_dns_name(v, &suffixes))
                        .collect()
                }
            }
        } else {
            values
        };
        let summary = display_values.join(", ");
        let group = SharedString::from(format!("{id}-hover"));
        let measure_id = id.clone();
        let measure_text = SharedString::from(summary.replace(['\r', '\n'], " "));
        let view = cx.entity().downgrade();
        let measure = canvas(
            move |bounds, window, cx| {
                let style = window.text_style();
                let line = window.text_system().shape_line(
                    measure_text.clone(),
                    style.font_size.to_pixels(window.rem_size()),
                    &[style.to_run(measure_text.len())],
                    None,
                );
                // Reserve the copy control in both states; expansion must not change this threshold.
                let next = line.width > (bounds.size.width - px(30.)).max(px(0.));
                if next != overflow {
                    let view = view.clone();
                    let id = measure_id.clone();
                    cx.defer(move |cx| {
                        let _ = view.update(cx, |this, cx| {
                            if this.mesh_overflow.insert(id, next) != Some(next) {
                                cx.notify();
                            }
                        });
                    });
                }
            },
            |_, _, _, _| {},
        )
        .absolute()
        .size_full();
        let mut disclosure = overflow.then(|| {
            let id = id.clone();
            let label = if expanded {
                self.tr("收起", "Collapse")
            } else {
                self.tr("展开", "Expand")
            };
            Button::new(SharedString::from(format!("{id}-expand")))
                .compact()
                .custom(icon_button_style(p, false, cx))
                .w(px(26.))
                .h(px(26.))
                .icon(Icon::new(IconName::ChevronRight).rotate(percentage(0.25 * chevron_progress)))
                .text_color(p.muted_fg)
                .flex_shrink_0()
                .accessibility_label(label.clone())
                .tooltip(label)
                .on_click(cx.listener(move |this, _, _, cx| {
                    if !this.mesh_expanded.remove(&id) {
                        this.mesh_expanded.insert(id.clone());
                    }
                    cx.notify();
                }))
        });
        // Keep the trailing disclosure aligned for addresses and routes so leading values stay flush.
        let trailing_disclosure = matches!(kind, MeshTextKind::Address | MeshTextKind::Routes);
        let fill_width = expanded || (trailing_disclosure && overflow);
        let value_body =
            div()
                .min_w(px(0.))
                .py_1()
                .when(!expanded, |d| d.truncate().child(summary))
                .when(expanded, |d| {
                    d.flex().flex_col().gap_1().children(
                        display_values
                            .into_iter()
                            .enumerate()
                            .map(|(index, value)| {
                                div()
                                    .min_w(px(0.))
                                    .whitespace_normal()
                                    .child(SelectableText::new(
                                        SharedString::from(format!("{id}-value-{index}")),
                                        value,
                                    ))
                            }),
                    )
                });
        let value_slot = if let Some(sample) = text_sample {
            div().min_w(px(0.)).flex_1().child(sample.wrap(
                SharedString::from(format!("mesh-text-reveal-{id}")),
                value_body,
            ))
        } else {
            value_body.when(fill_width, |d| d.flex_1())
        };
        let content = div()
            .id(SharedString::from(format!("{id}-content")))
            .group(group.clone())
            .flex()
            .when(!expanded, |d| d.items_center())
            .when(expanded, |d| d.items_start())
            .gap_1()
            .max_w_full()
            .min_w(px(0.))
            .when(fill_width, |d| d.w_full())
            .children(disclosure.take_if(|_| !trailing_disclosure))
            .child(value_slot)
            .children(disclosure)
            .child(
                Button::new(SharedString::from(format!("{id}-copy")))
                    .compact()
                    .h(px(crate::ui::theme::CONTROL_HEIGHT))
                    .custom(icon_button_style(p, false, cx))
                    .w(px(26.))
                    .h(px(26.))
                    .icon(IconName::Copy)
                    .text_color(p.muted_fg)
                    .flex_shrink_0()
                    .opacity(0.)
                    .group_hover(group, |s| s.opacity(1.))
                    .tooltip(self.tr("复制", "Copy"))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(copy_value.clone()));
                        this.service
                            .toast(ToastLevel::Success, this.tr("已复制", "Copied"));
                    })),
            );
        div()
            .relative()
            .flex()
            .flex_1()
            .w_full()
            .min_w(px(0.))
            .text_sm()
            .font_weight(FontWeight::MEDIUM)
            .text_color(p.fg)
            .when(
                matches!(
                    kind,
                    MeshTextKind::Address | MeshTextKind::Routes | MeshTextKind::MagicDns
                ),
                |d| d.font_family(cx.theme().mono_font_family.clone()),
            )
            .child(measure)
            .child(content)
    }

    pub(crate) fn open_mesh_dialog(
        &mut self,
        profile: Option<MeshProfileView>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.mesh_form.editing = profile.is_some();
        self.mesh_form.load(
            profile.unwrap_or_else(|| MeshProfile::default().summary()),
            window,
            cx,
        );
        self.mesh_form.connect_on_startup = self
            .snapshot
            .settings
            .mesh_startup_profile(self.mesh_form.provider)
            == Some(self.mesh_form.id.as_str());
        let view = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, window, cx| {
            if let Some(view) = view.upgrade() {
                view.update(cx, |this, cx| this.mesh_dialog(dialog, window, cx))
            } else {
                dialog
            }
        });
        cx.notify();
    }

    pub(super) fn open_vpn_portal_dialog(
        &mut self,
        id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let profile_name = self
            .snapshot
            .mesh
            .profiles
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "EasyTier".into());
        let config = match self.service.mesh_vpn_portal_client_config(id) {
            Ok(cfg) => cfg,
            Err(err) => {
                self.service.toast(ToastLevel::Error, err.to_string());
                return;
            }
        };
        self.vpn_portal_modal = Some((profile_name, config));
        let view = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, window, cx| {
            let Some(view) = view.upgrade() else {
                return dialog;
            };
            view.update(cx, |this, cx| {
                let p = palette(cx);
                let close_view = cx.entity().downgrade();
                let close_btn_view = cx.entity().downgrade();
                let (name, raw_cfg) = this.vpn_portal_modal.clone().unwrap_or_default();
                let preview = mask_wireguard_config_preview(&raw_cfg, this.hide_ips);
                let wildcard_endpoint = raw_cfg.lines().any(|line| {
                    line.contains("Endpoint = 0.0.0.0:") || line.contains("Endpoint = [::]:")
                });
                let body = if raw_cfg.is_empty() {
                    div().text_sm().text_color(p.muted_fg).child(this.tr(
                        "未加载到门户配置。",
                        "WireGuard portal configuration is unavailable.",
                    ))
                } else {
                    div()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .min_w(px(0.))
                        .pb_1()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(p.fg)
                                .child(name),
                        )
                        .child(
                            div()
                                .flex()
                                .items_start()
                                .gap_2()
                                .p_2p5()
                                .rounded_md()
                                .bg(p.warning.opacity(0.1))
                                .text_xs()
                                .text_color(p.warn_text)
                                .child(Icon::new(IconName::Info).size(px(14.)).flex_shrink_0())
                                .child(div().flex_1().min_w(px(0.)).whitespace_normal().child(
                                    this.tr(
                                        "配置包含客户端 WireGuard 私钥，请仅提供给受信任设备；下方预览已隐藏私钥。",
                                        "This config contains the client WireGuard private key. Share only with trusted devices; the private key is masked below.",
                                    ),
                                )),
                        )
                        .when(wildcard_endpoint, |d| {
                            d.child(
                                div()
                                    .text_xs()
                                    .text_color(p.warn_text)
                                    .whitespace_normal()
                                    .child(this.tr(
                                        "当前门户监听地址为通配符，导入客户端前请将 Endpoint 替换为服务端可达 IP 或域名。",
                                        "Portal listen address uses a wildcard; replace Endpoint with a reachable server IP or domain before importing.",
                                    )),
                            )
                        })
                        .child(
                            div()
                                .p_3()
                                .rounded_md()
                                .border_1()
                                .border_color(p.border)
                                .bg(p.detail_surface(false))
                                .font_family(cx.theme().mono_font_family.clone())
                                .text_xs()
                                .text_color(p.fg)
                                .whitespace_normal()
                                .child(SelectableText::new("wg-portal-config-preview", preview)),
                        )
                };
                let copy_cfg = raw_cfg;
                let copy_msg = this.tr(
                    "已复制 WireGuard 客户端配置",
                    "WireGuard client config copied",
                );
                let service = this.service.clone();
                super::dialogs::dialog_shell(
                    dialog,
                    this.tr("WireGuard 门户客户端配置", "WireGuard portal client config"),
                    super::theme::DIALOG_WIDE,
                    &p,
                )
                .on_close(move |_, _, cx| {
                    let _ = close_view.update(cx, |this, _| {
                        this.vpn_portal_modal = None;
                    });
                })
                .child(super::dialogs::dialog_scroll_body(
                    "wg-portal-config-scroll",
                    px(480.).min(window.viewport_size().height * 0.62),
                    body,
                ))
                .footer(super::dialogs::dialog_footer(
                    &p,
                    None,
                    div()
                        .flex()
                        .flex_wrap()
                        .justify_end()
                        .gap_2()
                        .child(
                            Button::new("wg-portal-copy")
                                .primary()
                                .label(this.tr("复制配置", "Copy configuration"))
                                .disabled(copy_cfg.is_empty())
                                .on_click(move |_, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        copy_cfg.clone(),
                                    ));
                                    service.toast(ToastLevel::Success, copy_msg.clone());
                                }),
                        )
                        .child(
                            Button::new("wg-portal-close")
                                .label(this.tr("关闭", "Close"))
                                .on_click(move |_, window, cx| {
                                    let _ = close_btn_view.update(cx, |this, _| {
                                        this.vpn_portal_modal = None;
                                    });
                                    window.close_dialog(cx);
                                }),
                        ),
                ))
            })
        });
    }

    fn mesh_dialog(&mut self, dialog: Dialog, window: &Window, cx: &mut Context<Self>) -> Dialog {
        let p = palette(cx);
        let busy = self.snapshot.busy.iter().any(|key| key == "mesh");
        let toolbar = div()
            .w_full()
            .min_w(px(0.))
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                ChoiceGroup::new(
                    "mesh-provider",
                    vec!["EasyTier".into(), "Tailscale".into()],
                    usize::from(self.mesh_form.provider == MeshProvider::Tailscale),
                )
                .disabled(self.mesh_form.editing || busy)
                .on_change(cx.listener(|this, index: &usize, _, cx| {
                    if this.mesh_form.editing || this.snapshot.busy.iter().any(|key| key == "mesh")
                    {
                        return;
                    }
                    this.mesh_form.advanced_open = false;
                    this.mesh_form.provider = if *index == 0 {
                        MeshProvider::EasyTier
                    } else {
                        MeshProvider::Tailscale
                    };
                    cx.notify();
                })),
            )
            .child(
                Button::new("mesh-advanced")
                    .compact()
                    .ghost()
                    .disabled(busy)
                    .icon(if self.mesh_form.advanced_open {
                        IconName::ChevronLeft
                    } else {
                        IconName::Settings
                    })
                    .label(if self.mesh_form.advanced_open {
                        self.tr("基本设置", "Basic settings")
                    } else {
                        self.tr("高级设置", "Advanced settings")
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.mesh_form.advanced_open = !this.mesh_form.advanced_open;
                        cx.notify();
                    })),
            );
        let body = if self.mesh_form.advanced_open {
            match self.mesh_form.provider {
                MeshProvider::EasyTier => self.easytier_advanced_settings(&p, cx),
                MeshProvider::Tailscale => self.tailscale_advanced_settings(&p, cx),
            }
        } else {
            let startup = toggle(
                "mesh-connect-on-startup",
                self.tr("随应用启动连接", "Connect when app starts"),
                self.mesh_form.connect_on_startup,
            )
            .on_change(cx.listener(|this, checked, _, cx| {
                this.mesh_form.connect_on_startup = *checked;
                cx.notify();
            }));
            let reconnect = toggle(
                "mesh-auto-reconnect",
                self.tr(
                    "意外断开后自动重连",
                    "Reconnect after an unexpected disconnect",
                ),
                self.mesh_form.auto_reconnect,
            )
            .on_change(cx.listener(|this, checked, _, cx| {
                this.mesh_form.auto_reconnect = *checked;
                cx.notify();
            }));
            let advertise_exit = toggle(
                "mesh-advertise-exit",
                self.tr(
                    "发布本机为出口节点",
                    "Advertise this device as an exit node",
                ),
                self.mesh_form.advertise_exit,
            )
            .on_change(cx.listener(|this, checked, _, cx| {
                this.mesh_form.advertise_exit = *checked;
                cx.notify();
            }));

            let mut form = div()
                .flex()
                .flex_col()
                .gap_2()
                .min_w(px(0.))
                .pb_1()
                .child(dialog_section_heading(&p, self.tr("基础", "Basics")))
                .child(dialog_field(
                    &p,
                    self.tr("配置名称", "Profile name"),
                    &self.mesh_form.name,
                    FieldWidth::Medium,
                ))
                .child(dialog_field(
                    &p,
                    self.tr("设备名称", "Device hostname"),
                    &self.mesh_form.hostname,
                    FieldWidth::Medium,
                ))
                .child(dialog_control_row(
                    &p,
                    self.tr("启动连接", "Startup"),
                    self.tr(
                        "每种组网类型可选择一个启动连接配置。",
                        "Select one startup profile for each network type.",
                    ),
                    startup,
                ))
                .child(dialog_control_row(
                    &p,
                    self.tr("自动重连", "Auto reconnect"),
                    "",
                    reconnect,
                ))
                .child(divider(&p))
                .child(dialog_section_heading(
                    &p,
                    self.tr("网络参数", "Network settings"),
                ));

            if self.mesh_form.provider == MeshProvider::EasyTier {
                form = form
                    .child(dialog_field(
                        &p,
                        self.tr("网络名称", "Network name"),
                        &self.mesh_form.network,
                        FieldWidth::Medium,
                    ))
                    .child(dialog_field(
                        &p,
                        if self.mesh_form.editing {
                            self.tr("网络密钥（留空保留）", "Network secret (blank to keep)")
                        } else {
                            self.tr("网络密钥", "Network secret")
                        },
                        &self.mesh_form.secret,
                        FieldWidth::Full,
                    ))
                    .child(dialog_field_with_desc(
                        &p,
                        self.tr("入口节点", "Entry peers"),
                        self.tr(
                            "多个地址用逗号分隔。",
                            "Separate multiple peers with commas.",
                        ),
                        &self.mesh_form.peers,
                        FieldWidth::Full,
                    ))
                    .child(dialog_field_with_desc(
                        &p,
                        self.tr("虚拟 IPv4（可选）", "Virtual IPv4 (optional)"),
                        self.tr("留空自动分配。", "Leave blank for automatic assignment."),
                        &self.mesh_form.address,
                        FieldWidth::Medium,
                    ))
                    .child(dialog_field_with_desc(
                        &p,
                        self.tr("虚拟 IPv6（可选）", "Virtual IPv6 (optional)"),
                        self.tr(
                            "仅支持静态 IPv6 CIDR（例如 fd00:126::2/64）。",
                            "Static IPv6 CIDR (for example, fd00:126::2/64).",
                        ),
                        &self.mesh_form.ipv6,
                        FieldWidth::Medium,
                    ));
            } else {
                form = form.child(dialog_field_with_desc(
                    &p,
                    self.tr("控制服务器（可选）", "Control server (optional)"),
                    self.tr(
                        "留空使用 Tailscale 官方控制端；保存后连接并在浏览器中完成授权，断开连接保留登录状态。",
                        "Leave blank for Tailscale. Connect after saving to authorize in your browser; disconnecting preserves sign-in.",
                    ),
                    &self.mesh_form.control,
                    FieldWidth::Full,
                ));
            }

            let advertised_desc = if self.mesh_form.provider == MeshProvider::Tailscale {
                self.tr(
                    "多个网段用逗号分隔；发布子网与出口需在控制端批准。",
                    "Comma-separated CIDRs; advertised subnets and exit nodes require control-plane approval.",
                )
            } else {
                self.tr(
                    "多个网段用逗号分隔。",
                    "Separate multiple CIDRs with commas.",
                )
            };

            form = form
                .child(divider(&p))
                .child(dialog_section_heading(
                    &p,
                    self.tr("路由与转发", "Routing & forwarding"),
                ))
                .child(dialog_field_with_desc(
                    &p,
                    self.tr("远端网段（可选）", "Remote subnets (optional)"),
                    self.tr(
                        "允许访问的远端网段，多个用逗号分隔。",
                        "Allowed remote CIDRs, comma-separated.",
                    ),
                    &self.mesh_form.subnets,
                    FieldWidth::Full,
                ))
                .child(dialog_field_with_desc(
                    &p,
                    self.tr("本机发布子网（可选）", "Advertised subnets (optional)"),
                    advertised_desc,
                    &self.mesh_form.advertised,
                    FieldWidth::Full,
                ))
                .child(dialog_field_with_desc(
                    &p,
                    self.tr("出口节点（可选）", "Exit node (optional)"),
                    self.tr("填写对端设备名或虚拟 IP。", "Peer device name or virtual IP."),
                    &self.mesh_form.exit_node,
                    FieldWidth::Medium,
                ))
                .child(dialog_field_with_desc(
                    &p,
                    self.tr("出口出站端口（可选）", "Exit outbound port (optional)"),
                    self.tr(
                        "留空禁用；填写后在节点列表生成可用于出站组和分流规则的出口节点。",
                        "Leave blank to disable. Setting a port adds an exit node for outbound groups and routing rules.",
                    ),
                    &self.mesh_form.outbound_port,
                    FieldWidth::Compact,
                ))
                .child(dialog_field_with_desc(
                    &p,
                    self.tr("端口转发（可选）", "Port forwards (optional)"),
                    self.tr(
                        "多个用逗号分隔，格式：tcp://监听IP:端口/目标IP:端口（支持 udp）。",
                        "Comma-separated: tcp://listen-IP:port/target-IP:port (udp supported).",
                    ),
                    &self.mesh_form.forwards,
                    FieldWidth::Full,
                ))
                .child(dialog_control_row(
                    &p,
                    self.tr("发布本机出口", "Advertise exit"),
                    "",
                    advertise_exit,
                ))
                .when(self.mesh_form.advertise_exit, |d| {
                    d.child(dialog_control_row(
                        &p,
                        self.tr("出口流量处理", "Exit traffic"),
                        self.tr(
                            "按规则分流使用当前配置的路由与 DNS，独立于本机工作模式。",
                            "Routing uses this profile's rules and DNS independently of the local work mode.",
                        ),
                        ChoiceGroup::new(
                            "mesh-exit-routing",
                            vec![
                                self.tr("直接转发", "Forward directly"),
                                self.tr("按规则分流", "Apply routing rules"),
                            ],
                            usize::from(self.mesh_form.exit_routing != ExitRoutingMode::Direct),
                        )
                        .small()
                        .on_change(cx.listener(|this, index, _, cx| {
                            this.mesh_form.exit_routing = if *index == 0 {
                                ExitRoutingMode::Direct
                            } else {
                                ExitRoutingMode::Rules
                            };
                            cx.notify();
                        })),
                    ))
                });
            form
        };
        let view = cx.entity().downgrade();
        let title = if self.mesh_form.editing {
            self.tr("编辑网络", "Edit network")
        } else {
            self.tr("添加网络", "Add network")
        };
        super::dialogs::dialog_shell(dialog, title, super::theme::DIALOG_WIDE, &p)
            .overlay_closable(false)
            .on_close(move |_, window, cx| {
                let _ = view.update(cx, |this, cx| {
                    this.mesh_form.clear_sensitive(window, cx);
                    cx.notify();
                });
            })
            .child(super::dialogs::dialog_toolbar(&p, toolbar))
            .child(super::dialogs::dialog_scroll_body(
                if self.mesh_form.advanced_open {
                    "mesh-advanced-scroll"
                } else {
                    "mesh-editor-scroll"
                },
                px(520.).min(window.viewport_size().height * 0.60),
                body,
            ))
            .footer(super::dialogs::dialog_footer(
                &p,
                self.mesh_form.error.clone(),
                div()
                    .flex()
                    .flex_wrap()
                    .justify_end()
                    .gap_2()
                    .child(
                        Button::new("mesh-cancel")
                            .label(self.tr("取消", "Cancel"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.mesh_form.clear_sensitive(window, cx);
                                window.close_dialog(cx);
                            })),
                    )
                    .child(
                        Button::new("mesh-save")
                            .primary()
                            .label(self.tr("保存配置", "Save profile"))
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                match this.mesh_form.profile(cx).and_then(|profile| {
                                    this.service.save_mesh_profile_with_startup(
                                        profile,
                                        this.mesh_form.connect_on_startup,
                                    )
                                }) {
                                    Ok(_) => {
                                        this.mesh_form.clear_sensitive(window, cx);
                                        window.close_dialog(cx);
                                        this.sync(cx);
                                    }
                                    Err(err) => {
                                        this.mesh_form.error = Some(err.to_string());
                                        cx.notify();
                                    }
                                }
                            })),
                    ),
            ))
    }

    fn mesh_basic_info_grid(
        &self,
        profile: &MeshProfileView,
        state: &MeshRuntimeView,
        active: bool,
        p: &Palette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Div> {
        let local_name = if state.local_hostname.trim().is_empty() {
            profile.hostname.as_str()
        } else {
            state.local_hostname.as_str()
        };
        let show_full_grid = active
            && (state.phase == MeshPhase::Connected
                || !state.addresses.is_empty()
                || !state.routes.is_empty()
                || state.dns_suffix.is_some());
        if !show_full_grid && local_name.is_empty() {
            return None;
        }
        let compact = is_compact_mesh_width(window.viewport_size().width);
        let local_name_tile = mesh_metric_tile(
            IconName::Server,
            self.tr("本机设备", "Local device"),
            if local_name.is_empty() {
                empty_tile_value(p).into_any_element()
            } else {
                self.mesh_text(
                    format!("mesh-{}-local-name", profile.id),
                    vec![local_name.to_owned()],
                    MeshTextKind::Plain,
                    p,
                    window,
                    cx,
                )
                .into_any_element()
            },
            p,
        );
        if !show_full_grid {
            return Some(div().w_full().min_w(px(0.)).child(local_name_tile));
        }

        let addresses_tile = mesh_metric_tile(
            IconName::Network,
            self.tr("虚拟地址", "Addresses"),
            if state.addresses.is_empty() {
                empty_tile_value(p).into_any_element()
            } else {
                self.mesh_text(
                    format!("mesh-{}-addresses", profile.id),
                    state.addresses.clone(),
                    MeshTextKind::Address,
                    p,
                    window,
                    cx,
                )
                .into_any_element()
            },
            p,
        );
        let routes_tile = mesh_metric_tile(
            IconName::Route,
            self.tr("网段与路由", "Networks and routes"),
            if state.routes.is_empty() {
                empty_tile_value(p).into_any_element()
            } else {
                self.mesh_text(
                    format!("mesh-{}-routes", profile.id),
                    state.routes.clone(),
                    MeshTextKind::Routes,
                    p,
                    window,
                    cx,
                )
                .into_any_element()
            },
            p,
        );
        let primary_row = if compact {
            div()
                .grid()
                .grid_cols(2)
                .gap_2()
                .w_full()
                .min_w(px(0.))
                .child(local_name_tile)
                .child(addresses_tile)
                .child(div().col_span(2).min_w(px(0.)).child(routes_tile))
        } else {
            div()
                .grid()
                .grid_cols(3)
                .gap_2()
                .w_full()
                .min_w(px(0.))
                .child(local_name_tile)
                .child(addresses_tile)
                .child(routes_tile)
        };

        let mut secondary_tiles: Vec<Div> = Vec::new();
        if let Some(suffix) = &state.dns_suffix {
            secondary_tiles.push(mesh_metric_tile(
                IconName::Globe,
                SharedString::from("MagicDNS"),
                self.mesh_text(
                    format!("mesh-{}-dns", profile.id),
                    vec![format!("*.{suffix}")],
                    MeshTextKind::MagicDns,
                    p,
                    window,
                    cx,
                ),
                p,
            ));
        }
        if let Some(nat) = &state.local_nat_type {
            let lang = self.lang();
            secondary_tiles.push(mesh_metric_tile(
                IconName::Shield,
                self.tr("本机 NAT", "Local NAT"),
                div()
                    .text_sm()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.fg)
                    .py_1()
                    .child(xrose_core::mesh::format_nat_type(nat, lang == Language::Zh)),
                p,
            ));
        }
        let taildrop_total =
            state.taildrop_waiting + state.taildrop_receiving + state.taildrop_unread;
        let taildrop_dir = state.taildrop_dir.clone();
        if taildrop_total > 0 || taildrop_dir.is_some() {
            let summary = if taildrop_total > 0 {
                if self.lang() == Language::Zh {
                    format!(
                        "待收 {} · 接收中 {} · 未读 {}",
                        state.taildrop_waiting, state.taildrop_receiving, state.taildrop_unread
                    )
                } else {
                    format!(
                        "Waiting {} · Receiving {} · Unread {}",
                        state.taildrop_waiting, state.taildrop_receiving, state.taildrop_unread
                    )
                }
            } else {
                self.tr("已就绪 · 暂无待收文件", "Ready · No incoming files")
                    .to_string()
            };
            let open_dir_profile = taildrop_dir.clone();
            let mark_profile_id = profile.id.clone();
            let taildrop_actions = div()
                .flex()
                .items_center()
                .gap_1()
                .flex_shrink_0()
                .when_some(open_dir_profile, |d, dir| {
                    d.child(
                        Button::new(SharedString::from(format!("taildrop-open-{}", profile.id)))
                            .compact()
                            .small()
                            .ghost()
                            .icon(IconName::FolderOpen)
                            .label(self.tr("打开目录", "Open folder"))
                            .on_click(cx.listener(move |this, _, _, _| {
                                this.service.open_path(&dir);
                            })),
                    )
                })
                .when(state.taildrop_unread > 0, |d| {
                    d.child(
                        Button::new(SharedString::from(format!("taildrop-read-{}", profile.id)))
                            .compact()
                            .small()
                            .ghost()
                            .label(self.tr("标为已读", "Mark read"))
                            .on_click(cx.listener(move |this, _, _, _| {
                                this.service.mesh_mark_taildrop_read(&mark_profile_id);
                            })),
                    )
                });
            secondary_tiles.push(mesh_metric_tile(
                IconName::Download,
                SharedString::from("Taildrop"),
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .py_0p5()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.fg)
                            .child(summary),
                    )
                    .child(taildrop_actions),
                p,
            ));
        }

        let mut container = div()
            .flex()
            .flex_col()
            .gap_2()
            .w_full()
            .min_w(px(0.))
            .child(primary_row);
        if !secondary_tiles.is_empty() {
            let cols = secondary_tile_columns(secondary_tiles.len(), compact) as u16;
            container = container.child(
                div()
                    .grid()
                    .grid_cols(cols)
                    .gap_2()
                    .w_full()
                    .min_w(px(0.))
                    .children(secondary_tiles),
            );
        }
        Some(container)
    }

    fn toggle_expanded_mesh_peer(&mut self, key: String, cx: &mut Context<Self>) {
        toggle_peer_accordion(&mut self.expanded_mesh_peer, key);
        cx.notify();
    }

    fn mesh_peers_list(
        &self,
        profile_id: &str,
        provider: MeshProvider,
        active: bool,
        mesh_busy: bool,
        forward_busy: bool,
        state: &MeshRuntimeView,
        p: &Palette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let peers = &state.peers;
        let dns_suffix = state.dns_suffix.as_deref();
        let lang = self.lang();
        if peers.is_empty() {
            return div()
                .py_2()
                .text_xs()
                .text_color(p.muted_fg)
                .child(if active {
                    self.tr(
                        "当前网络暂无已连接设备",
                        "No connected devices in this network",
                    )
                } else {
                    self.tr(
                        "连接网络后可查看成员设备",
                        "Connect to view network devices",
                    )
                });
        }
        let compact = is_compact_mesh_width(window.viewport_size().width);
        let suffixes = self.snapshot.mesh.magic_dns_suffixes();
        let mono = cx.theme().mono_font_family.clone();
        let now = std::time::Instant::now();
        let mut members = div().flex().flex_col().gap_2().w_full().min_w(px(0.));
        for peer in peers {
            let row_key = format!("{profile_id}:{}", peer.id);
            let dom_id = format!("mesh-peer-{profile_id}-{}", peer.id);
            let expanded = self.expanded_mesh_peer.as_deref() == Some(row_key.as_str());
            let expand_sample = self.expand_motion.sample(
                &format!("mesh-peer-detail-{row_key}"),
                expanded,
                window,
                cx,
            );
            let probe = self.mesh_probe_feedback.for_peer(profile_id, peer, now);
            let mut subnets = peer.subnets.clone();
            if let Some(x) = &peer.xrose {
                subnets.extend(x.subnets.clone());
            }
            subnets.sort();
            subnets.dedup();

            let menu = menus::builder(
                cx.entity().downgrade(),
                MenuTarget::MeshPeer(profile_id.to_owned(), peer.id.clone()),
            );
            let hover_bg = p.row_hover();
            let chevron_hover = p.neutral_hover();
            let hover_group: SharedString = SharedString::from(format!("hover-{dom_id}"));
            let can_ssh = active && peer.online && peer.ssh_host(provider, dns_suffix).is_some();
            let can_taildrop = provider == MeshProvider::Tailscale && active && peer.online;
            let can_remote_desktop =
                active && peer.online && peer.remote_desktop_host(provider, dns_suffix).is_some();
            let has_ssh_prefs = self
                .snapshot
                .mesh_peer_prefs
                .contains_key(&xrose_core::mesh::peer_pref_key(profile_id, &peer.id));
            let ssh_label = if has_ssh_prefs {
                tr(lang, "快捷 SSH 连接", "Quick SSH connect")
            } else {
                tr(lang, "终端 SSH 连接…", "Open SSH in terminal…")
            };
            let pid_ssh = profile_id.to_owned();
            let peer_ssh = peer.id.clone();
            let pid_send = profile_id.to_owned();
            let peer_send = peer.id.clone();
            let pid_rd = profile_id.to_owned();
            let peer_rd = peer.id.clone();
            let quick_actions = div()
                .flex()
                .items_center()
                .gap_1()
                .opacity(0.)
                .group_hover(hover_group.clone(), |s| s.opacity(1.))
                .when(can_ssh, |d| {
                    d.child(
                        icon_button(
                            SharedString::from(format!("{dom_id}-ssh")),
                            IconName::Terminal,
                            ssh_label,
                            cx,
                        )
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
                                this.trigger_peer_ssh(
                                    pid_ssh.clone(),
                                    peer_ssh.clone(),
                                    window,
                                    cx,
                                );
                            },
                        )),
                    )
                })
                .when(can_taildrop, |d| {
                    d.child(
                        icon_button(
                            SharedString::from(format!("{dom_id}-taildrop")),
                            IconName::Send,
                            tr(lang, "发送文件 (Taildrop)", "Send files (Taildrop)"),
                            cx,
                        )
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
                                this.prompt_send_taildrop_files(
                                    pid_send.clone(),
                                    peer_send.clone(),
                                    window,
                                    cx,
                                );
                            },
                        )),
                    )
                })
                .when(can_remote_desktop, |d| {
                    d.child(
                        icon_button(
                            SharedString::from(format!("{dom_id}-desktop")),
                            IconName::Monitor,
                            tr(lang, "打开远程桌面", "Open remote desktop"),
                            cx,
                        )
                        .on_click(cx.listener(move |this, _, _, _| {
                            this.service.mesh_open_remote_desktop(&pid_rd, &peer_rd);
                        })),
                    )
                });

            let display_name = if self.hide_ips {
                xrose_core::privacy::mask_magic_dns_name(&peer.name, &suffixes)
            } else {
                peer.name.clone()
            };
            let conn_badge =
                super::mesh_sync::peer_connection_badge(peer, lang, self.hide_ips, &suffixes);
            let os_label = peer_detail::display_os(peer_detail::peer_os(peer)).to_owned();
            let client_version = peer.client_version.trim();
            let client_label = (!client_version.is_empty())
                .then(|| format!("{} {client_version}", provider.label()));
            let address_summary =
                peer_detail::peer_primary_address_summary(peer, self.hide_ips, lang);

            let row_tip = if expanded {
                self.tr(
                    "点击收起设备详情；右键查看更多操作",
                    "Click to collapse device details; right-click for more actions",
                )
            } else {
                self.tr(
                    "点击展开设备详情；右键查看更多操作",
                    "Click to expand device details; right-click for more actions",
                )
            };
            let chevron_tip = if expanded {
                self.tr("收起设备详情", "Collapse device details")
            } else {
                self.tr("展开设备详情", "Expand device details")
            };
            let expand_key = row_key.clone();
            let chevron_key = row_key.clone();

            let detail_panel = expand_sample.mounted.then(|| {
                let panel = peer_detail::render_peer_detail_panel(
                    peer_detail::PeerDetailProps {
                        profile_id,
                        peer,
                        provider,
                        row_key: &row_key,
                        subnets: &subnets,
                        active,
                        mesh_busy,
                        forward_busy,
                        tailremote_installed: self.snapshot.tailremote.installed,
                        dns_suffix,
                        magic_dns_suffixes: &suffixes,
                        probe,
                        hide_ips: self.hide_ips,
                        lang,
                    },
                    p,
                    cx,
                );
                expand_sample.wrap(
                    SharedString::from(format!("mesh-peer-detail-reveal-{row_key}")),
                    panel,
                )
            });

            members = members.child(
                div()
                    .id(SharedString::from(format!("mesh-peer-card-{row_key}")))
                    .group(hover_group.clone())
                    .relative()
                    .flex()
                    .flex_col()
                    .rounded_lg()
                    .border_1()
                    .border_color(p.border.opacity(0.))
                    .bg(p.row_bg())
                    .overflow_hidden()
                    .when(!expanded, |d| d.hover(move |s| s.bg(hover_bg)))
                    .child(
                        div()
                            .id(SharedString::from(dom_id.clone()))
                            .flex()
                            .items_center()
                            .gap_3()
                            .pl_4()
                            .pr_3()
                            .h(px(super::theme::NODE_ROW_HEIGHT))
                            .cursor_pointer()
                            .tooltip(move |window, cx| {
                                Tooltip::new(row_tip.clone()).build(window, cx)
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.toggle_expanded_mesh_peer(expand_key.clone(), cx);
                            }))
                            .child(dot(if peer.online { p.success } else { p.muted_fg }))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_2()
                                            .min_w(px(0.))
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(p.fg)
                                                    .min_w(px(0.))
                                                    .truncate()
                                                    .child(display_name),
                                            )
                                            .when_some(peer.xrose.as_ref(), |d, x| {
                                                d.child(pill(
                                                    format!("Xrose {}", x.version),
                                                    p.primary,
                                                    p.panel,
                                                ))
                                            })
                                            .when(peer.offers_exit, |d| {
                                                d.child(peer_capability_badge(
                                                    SharedString::from(format!(
                                                        "{dom_id}-cap-exit"
                                                    )),
                                                    IconName::Globe,
                                                    tr(lang, "出口节点", "Exit node"),
                                                    compact,
                                                    p,
                                                ))
                                            })
                                            .when(!subnets.is_empty(), |d| {
                                                d.child(peer_capability_badge(
                                                    SharedString::from(format!(
                                                        "{dom_id}-cap-subnet"
                                                    )),
                                                    IconName::Route,
                                                    tr(lang, "子网路由", "Subnets"),
                                                    compact,
                                                    p,
                                                ))
                                            })
                                            .when(
                                                provider == MeshProvider::Tailscale
                                                    && peer.tailscale_ssh,
                                                |d| {
                                                    d.child(peer_capability_badge(
                                                        SharedString::from(format!(
                                                            "{dom_id}-cap-ssh"
                                                        )),
                                                        IconName::Terminal,
                                                        SharedString::from("Tailscale SSH"),
                                                        compact,
                                                        p,
                                                    ))
                                                },
                                            )
                                            .when(
                                                peer.xrose
                                                    .as_ref()
                                                    .and_then(|x| x.tailremote_port)
                                                    .is_some(),
                                                |d| {
                                                    d.child(peer_capability_badge(
                                                        SharedString::from(format!(
                                                            "{dom_id}-cap-rd"
                                                        )),
                                                        IconName::Monitor,
                                                        tr(lang, "远程桌面", "Remote Desktop"),
                                                        compact,
                                                        p,
                                                    ))
                                                },
                                            )
                                            .when_some(probe, |d, probe| {
                                                let color = if probe.success {
                                                    p.ok_text
                                                } else {
                                                    p.danger_text
                                                };
                                                let label = if probe.success {
                                                    match probe.latency_ms {
                                                        Some(ms) => format!(
                                                            "{} {ms:.1} ms",
                                                            tr(lang, "设备延迟", "Device latency")
                                                        ),
                                                        None => {
                                                            tr(lang, "设备可达", "Device reachable")
                                                                .to_string()
                                                        }
                                                    }
                                                } else {
                                                    tr(lang, "探测失败", "Probe failed").to_string()
                                                };
                                                let detail = if self.hide_ips {
                                                    label.clone()
                                                } else {
                                                    probe.detail.clone()
                                                };
                                                d.child(
                                                    div()
                                                        .id(SharedString::from(format!(
                                                            "{dom_id}-probe"
                                                        )))
                                                        .flex_shrink_0()
                                                        .child(pill(
                                                            label,
                                                            color,
                                                            color.opacity(SEMANTIC_ALPHA),
                                                        ))
                                                        .tooltip(move |window, cx| {
                                                            Tooltip::new(detail.clone())
                                                                .build(window, cx)
                                                        }),
                                                )
                                            }),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_2()
                                            .min_w(px(0.))
                                            .text_xs()
                                            .text_color(p.muted_fg)
                                            .child(
                                                div()
                                                    .min_w(px(0.))
                                                    .truncate()
                                                    .font_family(mono.clone())
                                                    .child(address_summary),
                                            )
                                            .when(!os_label.is_empty(), |d| {
                                                d.child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_color(p.muted_fg.opacity(0.6))
                                                        .child("·"),
                                                )
                                                .child(
                                                    div().flex_shrink_0().child(os_label.clone()),
                                                )
                                            })
                                            .when_some(client_label, |d, label| {
                                                d.child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_color(p.muted_fg.opacity(0.6))
                                                        .child("·"),
                                                )
                                                .child(div().min_w(px(0.)).truncate().child(label))
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("mesh-peer-controls-{row_key}")))
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .flex_shrink_0()
                                    .on_click(|_, _, cx| cx.stop_propagation())
                                    .child(quick_actions)
                                    .when_some(conn_badge, |d, (path_label, direct)| {
                                        let color = if direct { p.ok_text } else { p.warn_text };
                                        d.child(pill(path_label, color, color.opacity(0.1)))
                                    })
                                    .child(
                                        div()
                                            .w(px(64.))
                                            .flex_shrink_0()
                                            .flex()
                                            .items_center()
                                            .justify_end()
                                            .text_xs()
                                            .font_family(mono.clone())
                                            .child(match peer.latency_ms {
                                                Some(ms) => {
                                                    let rtt_color = super::theme::latency_color_ms(
                                                        p,
                                                        Some(ms.round().max(0.0) as u32),
                                                    );
                                                    div()
                                                        .text_color(rtt_color)
                                                        .child(format!("{ms:.1} ms"))
                                                }
                                                None => div().text_color(p.muted_fg).child("—"),
                                            }),
                                    )
                                    .child(
                                        div()
                                            .w(px(48.))
                                            .flex_shrink_0()
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .child(pill(
                                                if peer.online {
                                                    tr(lang, "在线", "Online")
                                                } else {
                                                    tr(lang, "离线", "Offline")
                                                },
                                                if peer.online { p.ok_text } else { p.muted_fg },
                                                if peer.online {
                                                    p.ok_text.opacity(0.1)
                                                } else {
                                                    p.panel_alt
                                                },
                                            )),
                                    )
                                    .child(
                                        more_button(
                                            SharedString::from(format!("{dom_id}-menu")),
                                            tr(lang, "设备操作", "Device actions"),
                                            cx,
                                        )
                                        .dropdown_menu(menu.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("mesh-peer-chevron-{row_key}")))
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .w(px(24.))
                                    .h(px(24.))
                                    .rounded_md()
                                    .cursor_pointer()
                                    .hover(move |s| s.bg(chevron_hover))
                                    .tooltip(move |window, cx| {
                                        Tooltip::new(chevron_tip.clone()).build(window, cx)
                                    })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.toggle_expanded_mesh_peer(chevron_key.clone(), cx);
                                    }))
                                    .text_color(if expanded { p.primary } else { p.muted_fg })
                                    .child(
                                        Icon::new(IconName::ChevronDown)
                                            .size(px(14.))
                                            .rotate(percentage(0.5 * expand_sample.progress)),
                                    ),
                            ),
                    )
                    .children(detail_panel)
                    .context_menu(menu),
            );
        }
        members
    }

    #[allow(clippy::too_many_arguments)]
    fn mesh_card_subsection(
        &self,
        profile: &MeshProfileView,
        provider: MeshProvider,
        active: bool,
        mesh_busy: bool,
        forward_busy: bool,
        state: &MeshRuntimeView,
        p: &Palette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Div> {
        let peer_count = state.peers.len();
        let forward_count = profile.port_forwards.len() + profile.service_forwards.len();
        let connected = state.phase == MeshPhase::Connected;
        if !connected && peer_count == 0 && forward_count == 0 {
            return None;
        }
        let active_tab = self
            .mesh_card_tabs
            .get(&profile.id)
            .copied()
            .unwrap_or_default();
        let collapsed = self.collapsed_mesh_sections.contains(&profile.id);
        let tab_variant = match active_tab {
            MeshCardTab::Devices => 0,
            MeshCardTab::Forwards => 1,
        };
        let section_sample = self.expand_motion.sample_variant(
            &format!("mesh-section-{}", profile.id),
            !collapsed,
            tab_variant,
            window,
            cx,
        );
        let profile_id = profile.id.clone();
        let selected_tab = (!collapsed).then_some(match active_tab {
            MeshCardTab::Devices => 0,
            MeshCardTab::Forwards => 1,
        });
        let toggle_profile_id = profile.id.clone();
        let toggle_label = if collapsed {
            self.tr("展开", "Expand")
        } else {
            self.tr("收起", "Collapse")
        };
        let toggle_tip = if collapsed {
            match active_tab {
                MeshCardTab::Devices => self.tr("展开设备列表", "Expand device list"),
                MeshCardTab::Forwards => self.tr("展开端口转发", "Expand port forwards"),
            }
        } else {
            match active_tab {
                MeshCardTab::Devices => self.tr("收起设备列表", "Collapse device list"),
                MeshCardTab::Forwards => self.tr("收起端口转发", "Collapse port forwards"),
            }
        };
        let right_actions = div()
            .flex()
            .items_center()
            .gap_2()
            .flex_shrink_0()
            .pl_2()
            .child(
                Button::new(SharedString::from(format!(
                    "mesh-section-toggle-{}",
                    profile.id
                )))
                .compact()
                .ghost()
                .h(px(28.))
                .accessibility_label(toggle_tip.clone())
                .tooltip(toggle_tip)
                .label(toggle_label)
                .child(
                    Icon::new(IconName::ChevronDown)
                        .size(px(14.))
                        .rotate(percentage(0.5 * section_sample.progress)),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    toggle_mesh_section(&mut this.collapsed_mesh_sections, &toggle_profile_id);
                    cx.notify();
                })),
            );
        let devices_label = self.tr("设备列表", "Devices");
        let forwards_label = self.tr("端口转发", "Port forwarding");
        // Keep device list on the left and port forwarding on the right.
        let tabs = TabBar::new(SharedString::from(format!("mesh-card-tabs-{profile_id}")))
            .underline()
            .small()
            .w_full()
            .when_some(selected_tab, |bar, idx| bar.selected_index(idx))
            .children([
                Tab::new().aria_label(devices_label.clone()).child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1p5()
                        .child(devices_label)
                        .child(tab_count_badge(
                            peer_count.to_string(),
                            selected_tab == Some(0),
                            p,
                            cx,
                        )),
                ),
                Tab::new().aria_label(forwards_label.clone()).child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1p5()
                        .child(forwards_label)
                        .child(tab_count_badge(
                            forward_count.to_string(),
                            selected_tab == Some(1),
                            p,
                            cx,
                        )),
                ),
            ])
            .suffix(right_actions)
            .on_click(cx.listener(move |this, index: &usize, _, cx| {
                let Some(tab) = [MeshCardTab::Devices, MeshCardTab::Forwards]
                    .get(*index)
                    .copied()
                else {
                    return;
                };
                select_mesh_card_tab(
                    &mut this.mesh_card_tabs,
                    &mut this.collapsed_mesh_sections,
                    &profile_id,
                    tab,
                );
                cx.notify();
            }));
        let mut section = div().flex().flex_col().pt_1().child(tabs);
        if section_sample.mounted {
            let content = match active_tab {
                MeshCardTab::Devices => self.mesh_peers_list(
                    &profile.id,
                    provider,
                    active,
                    mesh_busy,
                    forward_busy,
                    state,
                    p,
                    window,
                    cx,
                ),
                MeshCardTab::Forwards => {
                    self.mesh_profile_forwards(profile, mesh_busy || forward_busy, p, cx)
                }
            };
            section = section.child(section_sample.wrap(
                SharedString::from(format!("mesh-section-reveal-{}", profile.id)),
                div().pt_3().w_full().child(content),
            ));
        }
        Some(section)
    }

    pub(crate) fn page_mesh(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let p = palette(cx);
        let lang = self.lang();
        let busy = self.snapshot.busy.iter().any(|key| key == "mesh");
        let forward_busy = self.snapshot.busy.iter().any(|key| key == "mesh-forward");
        let mut body = div().flex().flex_col().gap_4().w_full().min_w(px(0.));
        body = body.child(
            card(&p)
                .child(
                    div()
                        .flex()
                        .items_start()
                        .flex_wrap()
                        .gap_3()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .child(section_title(
                                    &p,
                                    self.tr("异地组网", "Mesh networks"),
                                    self.tr(
                                        "管理 EasyTier 与 Tailscale 虚拟局域网连接",
                                        "Manage EasyTier and Tailscale virtual network connections",
                                    ),
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .justify_end()
                                .gap_2()
                                .when(!self.snapshot.mesh.tailscale_installed, |d| {
                                    d.child(
                                        Button::new("mesh-install")
                                            .compact().h(px(crate::ui::theme::CONTROL_HEIGHT))
                                            .label(self.tr("安装 Tailscale 组件", "Install Tailscale component"))
                                            .disabled(busy)
                                            .on_click(cx.listener(|this, _, _, _| {
                                                this.service.mesh_install_tailscale();
                                            })),
                                    )
                                })
                                .when(!self.snapshot.platform.helper_available, |d| {
                                    d.child(
                                        Button::new("mesh-helper")
                                            .compact().h(px(crate::ui::theme::CONTROL_HEIGHT))
                                            .label(self.tr("启用提权助手", "Enable privilege helper"))
                                            .on_click(cx.listener(|this, _, _, _| {
                                                if this.snapshot.platform.helper_installed {
                                                    this.service.start_helper();
                                                } else {
                                                    this.service.install_helper();
                                                }
                                            })),
                                    )
                                })
                                .when_some(self.mesh_tailremote_header_popover(cx), |d, pop| {
                                    d.child(pop)
                                })
                                .child(
                                    Button::new("mesh-new")
                                        .compact().h(px(crate::ui::theme::CONTROL_HEIGHT))
                                        .primary()
                                        .icon(IconName::Plus)
                                        .label(self.tr("添加网络", "Add network"))
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.open_mesh_dialog(None, window, cx);
                                        })),
                                ),
                        ),
                )
                .child(
                    div()
                        .text_sm()
                        .text_color(p.muted_fg)
                        .child(if cfg!(target_os = "macos") {
                            self.tr(
                                "支持多网并存与代理分流联动；主窗口关闭至菜单栏时保持连接，退出应用时自动断开。",
                                "Supports concurrent connections and proxy bypass integration. Connections stay active in the menu bar and disconnect on exit.",
                            )
                        } else {
                            self.tr(
                                "支持多网并存与代理分流联动；主窗口关闭至托盘时保持连接，退出应用时自动断开。",
                                "Supports concurrent connections and proxy bypass integration. Connections stay active in the tray and disconnect on exit.",
                            )
                        }),
                )
                .when(forward_busy, |d| {
                    d.child(
                        div()
                            .text_sm()
                            .text_color(p.muted_fg)
                            .child(self.tr("正在更新转发…", "Updating port forwards…")),
                    )
                })
                .when(!self.snapshot.mesh.supported, |d| {
                    d.child(empty_hint(
                        &p,
                        tr(
                            lang,
                            "当前平台不支持组网连接。",
                            "Mesh connections are unavailable on this platform.",
                        ),
                    ))
                }),
        );

        for profile in self.snapshot.mesh.profiles.clone() {
            let provider = profile.provider;
            let id = profile.id.clone();
            let state = self
                .snapshot
                .mesh
                .networks
                .iter()
                .find(|n| n.profile_id == profile.id)
                .cloned()
                .unwrap_or_default();
            let active = matches!(
                state.phase,
                MeshPhase::Starting
                    | MeshPhase::NeedsLogin
                    | MeshPhase::NeedsApproval
                    | MeshPhase::Connected
                    | MeshPhase::Stopping
            );
            let connection_error = self
                .snapshot
                .mesh_connection_errors
                .get(&id)
                .cloned()
                .or_else(|| state.error.clone());
            let display_phase = if !active && connection_error.is_some() {
                MeshPhase::Failed
            } else {
                state.phase
            };
            let retrying = self.snapshot.mesh_reconnecting.contains(&id);
            let label = match display_phase {
                _ if retrying => tr(lang, "等待重连", "Waiting to reconnect"),
                MeshPhase::Disconnected => tr(lang, "未连接", "Disconnected"),
                MeshPhase::Starting => tr(lang, "正在连接", "Connecting"),
                MeshPhase::NeedsApproval => tr(lang, "等待管理员批准", "Awaiting device approval"),
                MeshPhase::NeedsLogin if state.login_url.is_some() => {
                    tr(lang, "等待登录", "Sign-in required")
                }
                MeshPhase::NeedsLogin => tr(lang, "正在获取登录链接", "Waiting for sign-in link"),
                MeshPhase::Connected => tr(lang, "已连接", "Connected"),
                MeshPhase::Stopping => tr(lang, "正在断开", "Disconnecting"),
                MeshPhase::Failed => tr(lang, "连接失败", "Failed"),
            };
            let status_color = match display_phase {
                _ if retrying => p.warn_text,
                MeshPhase::Connected => p.ok_text,
                MeshPhase::Failed => p.danger_text,
                MeshPhase::Starting
                | MeshPhase::NeedsLogin
                | MeshPhase::NeedsApproval
                | MeshPhase::Stopping => p.warn_text,
                MeshPhase::Disconnected => p.muted_fg,
            };
            let has_notice = active
                && cfg!(windows)
                && self.snapshot.settings.effective_tun()
                && self.snapshot.settings.tun_strict_route;
            let mut status_tips: Vec<String> = Vec::new();
            for message in [state.error.as_deref(), state.warning.as_deref()]
                .into_iter()
                .flatten()
            {
                let trimmed = message.trim();
                if !trimmed.is_empty() {
                    status_tips.push(trimmed.to_string());
                }
            }
            if has_notice {
                status_tips.push(
                    tr(
                        lang,
                        "TUN 严格路由可能影响组网 DNS；出现解析失败时可在设置中关闭。",
                        "TUN strict routing may affect mesh DNS. Disable it in settings if name resolution fails.",
                    )
                    .to_string(),
                );
            }
            let status_tip = (!status_tips.is_empty()).then(|| status_tips.join("\n"));
            let needs_auth = display_phase == MeshPhase::NeedsLogin;
            let needs_approval = display_phase == MeshPhase::NeedsApproval;
            let official_control = profile.control_url.is_empty()
                || profile.control_url.trim_end_matches('/')
                    == "https://controlplane.tailscale.com";
            let auth_action = if needs_approval && official_control {
                Some((
                    tr(lang, "打开设备列表", "Open Machines"),
                    "https://login.tailscale.com/admin/machines".to_owned(),
                ))
            } else if needs_auth {
                state
                    .login_url
                    .clone()
                    .map(|url| (tr(lang, "在浏览器登录", "Sign in with browser"), url))
            } else {
                None
            };
            let mut network = card(&p).child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .gap_2()
                            .child(div().min_w(px(0.)).truncate().child(profile.name.clone()))
                            .child(div().flex_shrink_0().child(pill(
                                provider.label(),
                                p.info,
                                p.info.opacity(0.1),
                            )))
                            .child(
                                div()
                                    .id(SharedString::from(format!("mesh-status-{}", profile.id)))
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .px_2()
                                    .py_0p5()
                                    .rounded_full()
                                    .text_xs()
                                    .text_color(status_color)
                                    .bg(status_color.opacity(0.1))
                                    .child(label)
                                    .when(has_notice, |d| {
                                        d.child(Icon::new(IconName::Info).size(px(13.)))
                                    })
                                    .when_some(status_tip, |d, tip| {
                                        d.tooltip(move |window, cx| {
                                            let tip = tip.clone();
                                            Tooltip::element(move |_, _| {
                                                div()
                                                    .max_w(px(320.))
                                                    .min_w(px(0.))
                                                    .whitespace_normal()
                                                    .child(tip.clone())
                                            })
                                            .build(window, cx)
                                        })
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .justify_end()
                            .gap_2()
                            .flex_shrink_0()
                            .when_some(auth_action, |d, (label, url)| {
                                d.child(
                                    Button::new(SharedString::from(format!("mesh-auth-{id}")))
                                        .label(label)
                                        .on_click(cx.listener(move |this, _, _, _| {
                                            this.service.open_url(&url)
                                        })),
                                )
                            })
                            .when_some(
                                (provider == MeshProvider::EasyTier
                                    && profile.easytier.vpn_portal.enabled)
                                    .then(|| id.clone()),
                                |d, portal_id| {
                                    d.child(
                                        Button::new(SharedString::from(format!(
                                            "mesh-portal-{portal_id}"
                                        )))
                                        .compact()
                                        .outline()
                                        .label(tr(lang, "WG 门户", "WG Portal"))
                                        .on_click(
                                            cx.listener(move |this, _, window, cx| {
                                                this.open_vpn_portal_dialog(&portal_id, window, cx);
                                            }),
                                        ),
                                    )
                                },
                            )
                            .child(
                                more_button(
                                    SharedString::from(format!("mesh-menu-{id}")),
                                    tr(lang, "组网操作", "Network actions"),
                                    cx,
                                )
                                .dropdown_menu(menus::builder(
                                    cx.entity().downgrade(),
                                    MenuTarget::Mesh(id.clone()),
                                )),
                            )
                            .child(
                                Button::new(SharedString::from(format!("mesh-connect-{id}")))
                                    .map(|button| {
                                        if active {
                                            button
                                                .custom(
                                                    ButtonCustomVariant::new(cx)
                                                        .color(p.warning.opacity(0.1))
                                                        .foreground(p.warn_text)
                                                        .hover(p.warning.opacity(SEMANTIC_ALPHA))
                                                        .active(p.warning.opacity(SEMANTIC_ALPHA)),
                                                )
                                                .outline()
                                                .border_color(p.warn_text)
                                                .label(tr(lang, "断开", "Disconnect"))
                                        } else if retrying {
                                            button.outline().label(tr(
                                                lang,
                                                "取消重连",
                                                "Cancel reconnect",
                                            ))
                                        } else {
                                            button.primary().label(tr(lang, "连接", "Connect"))
                                        }
                                    })
                                    .disabled((busy && !retrying) || !self.snapshot.mesh.supported)
                                    .on_click(cx.listener(move |this, _, _, _| {
                                        if active {
                                            this.service.mesh_disconnect(provider);
                                        } else if retrying {
                                            this.service.cancel_mesh_reconnect(&id);
                                        } else {
                                            this.service.mesh_connect(&id);
                                        }
                                    })),
                            ),
                    ),
            );
            let detail = if retrying && self.snapshot.platform.helper_needs_update {
                Some(tr(
                    lang,
                    "更新提权助手后将自动重连。",
                    "Reconnection will resume after the helper is updated.",
                ))
            } else if retrying && !self.snapshot.platform.helper_available {
                Some(tr(
                    lang,
                    "提权助手就绪后将自动重连。",
                    "Reconnection will resume when the helper is ready.",
                ))
            } else {
                connection_error.map(Into::into)
            };
            if let Some(reason) = detail {
                network = network.child(
                    div()
                        .text_sm()
                        .text_color(if retrying { p.warn_text } else { p.danger_text })
                        .whitespace_normal()
                        .child(reason),
                );
            }
            if active {
                let auth_hint = if needs_approval && official_control {
                    Some(tr(
                        lang,
                        "请管理员在 Machines 页面找到标有 Needs approval 的设备，选择 Approve。",
                        "Ask an administrator to open Machines and select Approve for the device marked Needs approval.",
                    ))
                } else if needs_approval {
                    Some(tr(
                        lang,
                        "请联系此控制服务器的管理员批准设备。",
                        "Ask the administrator of this control server to approve the device.",
                    ))
                } else if needs_auth && state.login_url.is_none() {
                    Some(tr(
                        lang,
                        "如果迟迟没有登录链接，请检查控制服务器地址和网络连接，然后断开并重新连接。",
                        "If the sign-in link does not appear, check the control server address and connectivity, then disconnect and reconnect.",
                    ))
                } else {
                    None
                };
                if let Some(hint) = auth_hint {
                    network = network.child(div().text_sm().text_color(p.muted_fg).child(hint));
                }
            }
            if let Some(info_grid) =
                self.mesh_basic_info_grid(&profile, &state, active, &p, window, cx)
            {
                network = network.child(info_grid);
            }
            if let Some(subsection) = self.mesh_card_subsection(
                &profile,
                provider,
                active,
                busy,
                forward_busy,
                &state,
                &p,
                window,
                cx,
            ) {
                network = network.child(subsection);
            }
            body = body.child(network);
        }
        if self.snapshot.mesh.profiles.is_empty() {
            body = body.child(empty_hint(
                &p,
                self.tr(
                    "暂无组网配置，点击「添加网络」创建",
                    "No mesh networks configured",
                ),
            ));
        }
        body
    }
}

#[cfg(test)]
mod probe_feedback_tests {
    use super::{PROBE_FEEDBACK_DURATION, ProbeFeedback};
    use std::time::{Duration, Instant};
    use xrose_core::mesh::{MeshPeer, MeshPhase, MeshProbe, MeshRuntimeView, MeshSnapshot};

    #[test]
    fn polling_does_not_extend_feedback_and_results_stay_on_the_target_device() {
        let now = Instant::now();
        let peer = MeshPeer {
            addresses: vec!["192.0.2.2".into()],
            ..Default::default()
        };
        let other_peer = MeshPeer {
            addresses: vec!["192.0.2.3".into()],
            ..Default::default()
        };
        let mesh = MeshSnapshot {
            networks: vec![MeshRuntimeView {
                profile_id: "test-network".into(),
                phase: MeshPhase::Connected,
                probe: Some(MeshProbe {
                    ip: "192.0.2.2".into(),
                    success: true,
                    latency_ms: Some(12.0),
                    detail: "设备可达".into(),
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut feedback = ProbeFeedback::default();
        feedback.observe(&mesh, now);
        assert!(feedback.for_peer("test-network", &peer, now).is_some());
        assert!(
            feedback
                .for_peer("test-network", &other_peer, now)
                .is_none()
        );
        assert!(feedback.for_peer("other-network", &peer, now).is_none());
        feedback.observe(&mesh, now + Duration::from_secs(5));
        assert!(
            feedback
                .for_peer("test-network", &peer, now + PROBE_FEEDBACK_DURATION)
                .is_none()
        );

        feedback.clear("test-network");
        feedback.observe(&mesh, now + Duration::from_secs(10));
        assert!(
            feedback
                .for_peer("test-network", &peer, now + Duration::from_secs(10))
                .is_some()
        );
    }

    #[test]
    fn changed_or_cleared_results_restart_feedback_and_disconnect_removes_it() {
        let now = Instant::now();
        let peer = MeshPeer {
            addresses: vec!["192.0.2.2".into()],
            ..Default::default()
        };
        let mut mesh = MeshSnapshot {
            networks: vec![MeshRuntimeView {
                profile_id: "test-network".into(),
                phase: MeshPhase::Connected,
                probe: Some(MeshProbe {
                    ip: "192.0.2.2".into(),
                    success: false,
                    latency_ms: None,
                    detail: "探测失败".into(),
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut feedback = ProbeFeedback::default();
        feedback.observe(&mesh, now);
        assert!(
            !feedback
                .for_peer("test-network", &peer, now)
                .unwrap()
                .success
        );
        mesh.networks[0].probe.as_mut().unwrap().success = true;
        feedback.observe(&mesh, now + Duration::from_secs(8));
        assert!(
            feedback
                .for_peer("test-network", &peer, now + Duration::from_secs(8))
                .unwrap()
                .success
        );
        let completed = mesh.networks[0].probe.take();
        feedback.observe(&mesh, now + Duration::from_secs(9));
        assert!(
            feedback
                .for_peer("test-network", &peer, now + Duration::from_secs(9))
                .is_none()
        );
        mesh.networks[0].probe = completed;
        feedback.observe(&mesh, now + Duration::from_secs(10));
        assert!(
            feedback
                .for_peer("test-network", &peer, now + Duration::from_secs(10))
                .is_some()
        );
        mesh.networks[0].phase = MeshPhase::Disconnected;
        feedback.observe(&mesh, now + Duration::from_secs(11));
        assert!(feedback.results.is_empty());
    }
}

#[cfg(test)]
mod card_tab_tests {
    use super::{
        MeshCardTab, activate_mesh_forwards_tab, select_mesh_card_tab, toggle_mesh_section,
    };
    use std::collections::{HashMap, HashSet};

    #[test]
    fn default_tab_is_always_devices() {
        assert_eq!(MeshCardTab::default(), MeshCardTab::Devices);
    }

    #[test]
    fn clicking_tabs_and_toggle_controls_collapse_and_expand() {
        let mut tabs = HashMap::new();
        let mut collapsed = HashSet::new();
        let id = "net-1";

        // Clicking the currently active expanded tab collapses the section.
        select_mesh_card_tab(&mut tabs, &mut collapsed, id, MeshCardTab::Devices);
        assert!(collapsed.contains(id));

        // Clicking another tab expands the section and switches to that tab.
        select_mesh_card_tab(&mut tabs, &mut collapsed, id, MeshCardTab::Forwards);
        assert!(!collapsed.contains(id));
        assert_eq!(tabs.get(id), Some(&MeshCardTab::Forwards));

        // Toggling collapses while keeping the active tab selected.
        toggle_mesh_section(&mut collapsed, id);
        assert!(collapsed.contains(id));
        assert_eq!(tabs.get(id), Some(&MeshCardTab::Forwards));

        // Toggling again restores expansion on the remembered tab.
        toggle_mesh_section(&mut collapsed, id);
        assert!(!collapsed.contains(id));
        assert_eq!(tabs.get(id), Some(&MeshCardTab::Forwards));

        // Saving a forward expands and selects the forwards tab.
        collapsed.insert(id.to_owned());
        tabs.insert(id.to_owned(), MeshCardTab::Devices);
        activate_mesh_forwards_tab(&mut tabs, &mut collapsed, id);
        assert!(!collapsed.contains(id));
        assert_eq!(tabs.get(id), Some(&MeshCardTab::Forwards));
    }

    #[test]
    fn peer_accordion_is_single_open_and_badges_respect_privacy() {
        use super::super::mesh_sync::peer_connection_badge;
        use super::toggle_peer_accordion;
        use xrose_core::mesh::MeshPeer;
        use xrose_core::settings::Language;

        let mut expanded = None;
        toggle_peer_accordion(&mut expanded, "net-1:p1".into());
        assert_eq!(expanded.as_deref(), Some("net-1:p1"));
        toggle_peer_accordion(&mut expanded, "net-1:p2".into());
        assert_eq!(expanded.as_deref(), Some("net-1:p2"));
        toggle_peer_accordion(&mut expanded, "net-1:p2".into());
        assert_eq!(expanded, None);

        let direct_peer = MeshPeer {
            id: "p1".into(),
            connection: Some("direct".into()),
            tunnel_proto: Some("udp".into()),
            ..Default::default()
        };
        assert_eq!(
            peer_connection_badge(&direct_peer, Language::Zh, false, &[]),
            Some(("直连 · UDP".into(), true))
        );

        let relay_peer = MeshPeer {
            id: "p2".into(),
            connection: Some("relay".into()),
            tunnel_proto: Some("derp".into()),
            relay_region: Some("hkg".into()),
            ..Default::default()
        };
        assert_eq!(
            peer_connection_badge(&relay_peer, Language::Zh, true, &[]),
            Some(("中继 · hkg".into(), false))
        );
    }

    #[test]
    fn compact_mesh_width_and_secondary_tile_columns_adapt_cleanly() {
        use super::{is_compact_mesh_width, secondary_tile_columns};
        use crate::ui::theme::HEADER_COMPACT_WINDOW_WIDTH;
        use gpui_kit::px;

        assert!(is_compact_mesh_width(px(HEADER_COMPACT_WINDOW_WIDTH - 1.)));
        assert!(!is_compact_mesh_width(px(HEADER_COMPACT_WINDOW_WIDTH)));

        assert_eq!(secondary_tile_columns(0, false), 0);
        assert_eq!(secondary_tile_columns(1, false), 1);
        assert_eq!(secondary_tile_columns(2, false), 2);
        assert_eq!(secondary_tile_columns(3, false), 3);
        assert_eq!(secondary_tile_columns(4, false), 3);
        assert_eq!(secondary_tile_columns(2, true), 1);
        assert_eq!(secondary_tile_columns(3, true), 1);
    }

    #[test]
    fn easytier_peer_pubkey_map_and_acl_group_secret_preserving_parsing() {
        use super::{
            format_acl_groups, format_peer_public_keys, parse_acl_groups, parse_peer_public_keys,
        };
        use xrose_core::mesh::EasyTierAclGroupView;

        let mut map = std::collections::BTreeMap::new();
        map.insert(
            "tcp://192.0.2.1:11010".into(),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        );
        let formatted = format_peer_public_keys(&map);
        assert_eq!(
            formatted,
            "tcp://192.0.2.1:11010=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
        assert_eq!(parse_peer_public_keys(&formatted).unwrap(), map);
        assert!(parse_peer_public_keys("tcp://192.0.2.1:11010").is_err());

        let saved = vec![
            EasyTierAclGroupView {
                name: "admins".into(),
                has_secret: true,
                member: true,
            },
            EasyTierAclGroupView {
                name: "guests".into(),
                has_secret: true,
                member: false,
            },
        ];
        assert_eq!(format_acl_groups(&saved), "*admins, guests");

        let edited = parse_acl_groups("*admins, guests, ops:new-group-secret", &saved).unwrap();
        assert_eq!(edited.len(), 3);
        assert!(edited[0].member && edited[0].name == "admins" && edited[0].secret.0.is_empty());
        assert!(!edited[1].member && edited[1].name == "guests" && edited[1].secret.0.is_empty());
        assert!(
            !edited[2].member
                && edited[2].name == "ops"
                && edited[2].secret.0 == "new-group-secret"
        );

        assert!(parse_acl_groups("*brandnew", &saved).is_err());
    }

    #[test]
    fn wireguard_portal_preview_always_masks_private_key_and_respects_hide_ips() {
        use super::mask_wireguard_config_preview;

        let sample = "[Interface]\nPrivateKey = fake-wg-client-secret-key\nAddress = 10.14.14.2/32\n\n[Peer]\nPublicKey = fake-wg-server-pubkey\nAllowedIPs = 10.14.14.0/24, 10.126.126.0/24\nEndpoint = 203.0.113.15:22022\nPersistentKeepalive = 25\n";

        let normal = mask_wireguard_config_preview(sample, false);
        assert!(normal.contains("PrivateKey = ••••••••"));
        assert!(!normal.contains("fake-wg-client-secret-key"));
        assert!(normal.contains("Address = 10.14.14.2/32"));
        assert!(normal.contains("Endpoint = 203.0.113.15:22022"));
        assert!(normal.contains("PublicKey = fake-wg-server-pubkey"));

        let masked = mask_wireguard_config_preview(sample, true);
        assert!(masked.contains("PrivateKey = ••••••••"));
        assert!(!masked.contains("10.14.14.2"));
        assert!(masked.contains("10.*.*.*/32"));
        assert!(!masked.contains("203.0.113.15"));
        assert!(masked.contains("203.*.*.*:22022"));
        assert!(masked.contains("AllowedIPs = 10.*.*.*/24, 10.*.*.*/24"));
    }
}
