use std::path::Path;

use serde_json::{Map, Value, json};

use super::{
    CompileContext, CompiledConfig, CompiledInbound, CoreAdapter, action_tag, dns_server_rule,
    network_str, proxy_group_tag, resolve_rule_set, split_dns_domains,
};
use crate::error::{Error, Result};
use crate::model::{
    AppModel, ChainHop, CoreKind, DomainStrategy, GroupKind, Inbound, InboundKind, Node, Protocol,
    RuleSet, Transport,
};
use crate::settings::Settings;

pub(crate) mod vpn;

pub struct SingBoxAdapter;

/// Use the adapter's resolved defaults, including any fallback for unsupported nodes.
pub(crate) fn mesh_selector_defaults(
    config: &CompiledConfig,
) -> impl Iterator<Item = (&str, &str)> {
    config.json["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|outbound| {
            let members = outbound["outbounds"].as_array()?;
            if outbound["type"] != "selector"
                || !members
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|tag| tag.starts_with("node-mesh-exit-"))
            {
                return None;
            }
            Some((outbound["tag"].as_str()?, outbound["default"].as_str()?))
        })
}

/// Standalone mesh configuration; does not require a proxy profile or nodes.
pub fn compile_mesh(
    profile: &crate::mesh::MeshProfile,
    directory: &Path,
    api_port: u16,
    secret: &str,
    forward_bridge: (u16, &str),
) -> crate::Result<Value> {
    profile.validate()?;
    let mut routes = vec!["100.64.0.0/10".to_string(), "fd7a:115c:a1e0::/48".into()];
    routes.extend(profile.remote_subnets.clone());
    // This TUN only captures mesh prefixes. On Windows, let the OS route
    // control-plane connections through an existing VPN when necessary.
    // Exit sessions must bind their uplink before the host enables a full TUN.
    // Otherwise control-plane traffic can be captured by its own exit route.
    let ts = &profile.tailscale;
    let control_proxy = ts.parse_control_proxy()?;
    let mut endpoint = json!({
        "type": "tailscale",
        "tag": "mesh-ts",
        "state_directory": directory.join("identity"),
        "hostname": profile.hostname,
        "control_url": profile.control_url,
        "system_interface": false,
        "accept_routes": !profile.remote_subnets.is_empty(),
        "advertise_routes": profile.advertised_subnets,
        "advertise_exit_node": profile.advertise_exit_node,
        "exit_node": profile.exit_node,
        "exit_node_allow_lan_access": false
    });
    if !ts.auth_key.0.is_empty() {
        endpoint["auth_key"] = json!(ts.auth_key.0);
    }
    if ts.ephemeral {
        endpoint["ephemeral"] = json!(true);
    }
    if !ts.advertise_tags.is_empty() {
        endpoint["advertise_tags"] = json!(ts.advertise_tags);
    }
    if ts.listen_port != 0 {
        endpoint["listen_port"] = json!(ts.listen_port);
    }
    if let Some(port) = ts.relay_server_port {
        endpoint["relay_server_port"] = json!(port);
    }
    if !ts.relay_server_static_endpoints.is_empty() {
        endpoint["relay_server_static_endpoints"] = json!(ts.relay_server_static_endpoints);
    }
    if ts.ssh_server.enabled {
        endpoint["ssh_server"] = json!({
            "enabled": true,
            "disable_pty": ts.ssh_server.disable_pty,
            "disable_sftp": ts.ssh_server.disable_sftp,
            "disable_forwarding": ts.ssh_server.disable_forwarding,
        });
    }
    if !ts.taildrop_directory.trim().is_empty() {
        endpoint["taildrop_directory"] = json!(ts.taildrop_directory.trim());
    }
    let mut outbounds = vec![json!({"type": "direct", "tag": "direct"})];
    if let Some(proxy) = control_proxy {
        let mut outbound = if matches!(proxy.scheme.as_str(), "socks" | "socks5" | "socks5h") {
            json!({
                "type": "socks",
                "tag": "mesh-control-proxy",
                "server": proxy.host,
                "server_port": proxy.port,
                "version": "5",
            })
        } else {
            let mut ob = json!({
                "type": "http",
                "tag": "mesh-control-proxy",
                "server": proxy.host,
                "server_port": proxy.port,
            });
            if proxy.scheme == "https" {
                ob["tls"] = json!({
                    "enabled": true,
                    "server_name": proxy.host,
                });
            }
            ob
        };
        if !proxy.username.is_empty() {
            outbound["username"] = json!(proxy.username);
        }
        if !proxy.password.is_empty() {
            outbound["password"] = json!(proxy.password);
        }
        outbounds.push(outbound);
        endpoint["detour"] = json!("mesh-control-proxy");
    }
    let mut config = json!({
        "log":{"level":"error"},
        "endpoints":[endpoint],
        "services":[{"type":"api","listen":"127.0.0.1","listen_port":api_port,"secret":secret,"dashboard":false}],
        "inbounds":[{"type":"direct","tag":"mesh-dns","listen":crate::mesh::DNS_ADDRESS,"listen_port":53},
            {"type":"tun","tag":"mesh-tun","interface_name":profile.interface_name(),"address":[crate::mesh::TAILSCALE_TUN_ADDRESS,crate::mesh::TAILSCALE_TUN_IPV6_ADDRESS],"mtu":1280,"stack":"gvisor","auto_route":true,"strict_route":false,"route_address":routes}],
        "outbounds": outbounds,
        "route":{"auto_detect_interface":!cfg!(windows) || !profile.exit_node.is_empty(),"default_domain_resolver":"local","rules":[{"inbound":"mesh-dns","action":"hijack-dns"},{"inbound":"mesh-tun","action":"route","outbound":"mesh-ts"},{"inbound":"mesh-ts","action":"reject"}],"final":"direct"},
        "dns":{"servers":[{"type":"local","tag":"local"},{"type":"tailscale","tag":"mesh-dns","endpoint":"mesh-ts","accept_default_resolvers":!profile.exit_node.is_empty()}],
            "rules":[{"inbound":"mesh-dns","action":"route","server":"mesh-dns"}],"final":"local"}
    });
    let mut incoming = profile.advertised_subnets.clone();
    if profile.advertise_exit_node {
        incoming.extend(["0.0.0.0/0".into(), "::/0".into()]);
    }
    if !incoming.is_empty() {
        config["route"]["rules"].as_array_mut().unwrap().insert(
            2,
            json!({"inbound":"mesh-ts","ip_cidr":incoming,"action":"route","outbound":"direct"}),
        );
    }
    if profile.outbound_port != 0 {
        config["inbounds"].as_array_mut().unwrap().push(json!({"type":"socks","tag":"mesh-exit","listen":"127.0.0.1","listen_port":profile.outbound_port,"users":[{"username":"xrose","password":profile.outbound_secret.0}]}));
        config["route"]["rules"].as_array_mut().unwrap().insert(
            0,
            json!({"inbound":"mesh-exit","action":"route","outbound":"mesh-ts"}),
        );
        if !profile.exit_node.is_empty() {
            config["dns"]["rules"]
                .as_array_mut()
                .unwrap()
                .push(json!({"inbound":"mesh-exit","action":"route","server":"mesh-dns"}));
        }
    }
    config["inbounds"].as_array_mut().unwrap().push(json!({
        "type":"socks", "tag":"mesh-forwards", "listen":"127.0.0.1", "listen_port":forward_bridge.0,
        "users":[{"username":"xrose","password":forward_bridge.1}]
    }));
    config["route"]["rules"].as_array_mut().unwrap().insert(
        0,
        json!({
            "inbound":"mesh-forwards", "action":"route", "outbound":"mesh-ts"
        }),
    );
    Ok(config)
}

/// Forward exit traffic and Tailscale peer DNS to the independent local policy router.
pub(crate) fn route_mesh_exit(config: &mut Value, bridge: &crate::mesh::ExitBridge) {
    config["outbounds"].as_array_mut().unwrap().push(json!({
        "type":"socks", "tag":"mesh-exit-policy", "server":"127.0.0.1",
        "server_port":bridge.port, "version":"5", "username":"xrose", "password":bridge.password.0
    }));
    let rules = config["route"]["rules"].as_array_mut().unwrap();
    for rule in rules
        .iter_mut()
        .filter(|rule| rule["inbound"] == "mesh-ts" && rule["outbound"] == "direct")
    {
        if let Some(prefixes) = rule["ip_cidr"].as_array_mut() {
            prefixes.retain(|prefix| prefix != "0.0.0.0/0" && prefix != "::/0");
        }
    }
    rules.retain(|rule| {
        !(rule["inbound"] == "mesh-ts"
            && rule["outbound"] == "direct"
            && rule["ip_cidr"].as_array().is_some_and(Vec::is_empty))
    });
    let position = rules
        .iter()
        .position(|rule| rule["inbound"] == "mesh-ts" && rule["action"] == "reject")
        .unwrap_or(rules.len());
    rules.insert(position, json!({"inbound":"mesh-ts","network":["tcp","udp"],"action":"route","outbound":"mesh-exit-policy"}));
    config["dns"]["servers"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "type":"udp", "tag":"mesh-exit-policy-dns", "server":"1.1.1.1", "server_port":53,
            "detour":"mesh-exit-policy"
        }));
    config["dns"]["rules"].as_array_mut().unwrap().insert(
        0,
        json!({"inbound":"mesh-ts","action":"route","server":"mesh-exit-policy-dns"}),
    );
}

pub(super) fn authenticate_exit_gateway(
    config: &mut CompiledConfig,
    model: &AppModel,
    password: &str,
    ctx: &CompileContext,
) -> Result<()> {
    for group in super::mesh::policy_groups(model, CoreKind::SingBox)? {
        if !config.json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|outbound| outbound["tag"] == group.tag())
        {
            return Err(Error::config("出口出站组无法编译，请检查节点配置后重试"));
        }
    }
    config.json["dns"]["reverse_mapping"] = json!(true);
    config.json["experimental"]["cache_file"]["path"] =
        json!(ctx.runtime_dir.join("exit-cache.db"));
    for inbound in config.json["inbounds"].as_array_mut().unwrap() {
        if inbound["tag"] == super::mesh::EXIT_INBOUND {
            inbound["users"] = json!([{"username":"xrose","password":password}]);
        }
    }
    Ok(())
}

/// A fixed authenticated bridge applies service rules without restarting the endpoint.
pub(crate) fn allow_mesh_services(
    config: &mut Value,
    address: std::net::SocketAddr,
    password: &str,
) {
    config["outbounds"].as_array_mut().unwrap().push(json!({
        "type":"socks", "tag":"mesh-services", "server":address.ip().to_string(),
        "server_port":address.port(), "version":"5", "username":"xrose", "password":password
    }));
    config["route"]["rules"].as_array_mut().unwrap().insert(
        0,
        json!({
            "inbound":"mesh-ts", "ip_cidr":["127.0.0.1/32","::1/128"],
            "source_ip_cidr":["100.64.0.0/10","fd7a:115c:a1e0::/48"],
            "action":"route", "outbound":"mesh-services"
        }),
    );
}

/// Incoming connections to the endpoint's own addresses are mapped to loopback by sing-box.
pub(crate) fn allow_mesh_discovery(config: &mut Value, (port, password): (u16, &str)) {
    if port >= 1024 && !password.is_empty() {
        config["outbounds"].as_array_mut().unwrap().push(json!({
            "type":"socks", "tag":"mesh-discovery", "server":"127.0.0.1",
            "server_port":port, "version":"5", "username":"xrose", "password":password
        }));
        config["route"]["rules"].as_array_mut().unwrap().insert(
            0,
            json!({
                "inbound":"mesh-ts", "network":"tcp", "ip_cidr":["127.0.0.1/32","::1/128"],
                "source_ip_cidr":["100.64.0.0/10","fd7a:115c:a1e0::/48"],
                "port":crate::mesh::sync::PORT, "action":"route","outbound":"mesh-discovery"
            }),
        );
    }
}

impl CoreAdapter for SingBoxAdapter {
    fn kind(&self) -> CoreKind {
        CoreKind::SingBox
    }

    fn check_args(&self, config_path: &Path) -> Vec<String> {
        vec![
            "check".into(),
            "-c".into(),
            config_path.display().to_string(),
        ]
    }

    fn compile(
        &self,
        model: &AppModel,
        settings: &Settings,
        ctx: &CompileContext,
    ) -> Result<CompiledConfig> {
        if model.work_mode == crate::model::WorkMode::Mesh {
            return super::mesh::compile_client(CoreKind::SingBox, model, settings, ctx);
        }
        let mut warnings = Vec::new();
        let mut effective = super::compilation_model(model, &mut warnings);
        let model = &effective;
        let direct = model.work_mode == crate::model::WorkMode::Direct;
        let mut inbounds = Vec::new();
        let mut compiled_inbounds = Vec::new();

        let listeners = crate::model::inbound::effective_inbounds(model, settings);
        crate::model::inbound::validate_listeners(&listeners, CoreKind::SingBox, settings)?;
        for inbound in &listeners {
            let account = (inbound.allow_lan && settings.lan_auth).then_some(&settings.lan_account);
            match inbound.kind {
                InboundKind::Tun => {
                    let mut tun = tun_inbound(inbound, ctx.core_version.as_ref());
                    if ctx.mesh.active {
                        let mut excludes = inbound.tun.route_exclude_addresses.clone();
                        excludes.extend(ctx.mesh.routes.iter().map(|r| r.cidr.clone()));
                        excludes.push("127.0.0.153/32".into());
                        excludes.push("127.0.0.154/32".into());
                        for resolver in &ctx.mesh.dns {
                            if let Ok(ip) = resolver.address.parse::<std::net::IpAddr>()
                                && ip.is_loopback()
                                && ip != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                                && ip != std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                            {
                                excludes
                                    .push(format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }));
                            }
                        }
                        excludes.sort();
                        excludes.dedup();
                        tun["route_exclude_address"] = json!(excludes);
                        if cfg!(windows) && inbound.tun.strict_route {
                            warnings.push("TUN strict_route 已启用，Windows 严格 DNS 过滤可能影响组网 DNS；出现解析失败时可在设置中关闭严格路由".into());
                        }
                    }
                    inbounds.push(tun);
                    compiled_inbounds.push(CompiledInbound {
                        listen: inbound.listen_address().into(),
                        tag: inbound.tag.clone(),
                        kind: "tun".into(),
                        port: 0,
                        allow_lan: false,
                    });
                }
                InboundKind::Tproxy | InboundKind::Redirect => {
                    if !cfg!(target_os = "linux") {
                        warnings.push(format!(
                            "{} 入站仅支持 Linux，已跳过",
                            inbound.kind.as_str()
                        ));
                        continue;
                    }
                    inbounds.push(json!({
                        "type": inbound.kind.as_str(),
                        "tag": inbound.tag,
                        "listen": inbound.listen_address(),
                        "listen_port": inbound.port,
                        "network": if inbound.udp { "tcp,udp" } else { "tcp" }
                    }));
                    compiled_inbounds.push(CompiledInbound {
                        listen: inbound.listen_address().into(),
                        tag: inbound.tag.clone(),
                        kind: inbound.kind.as_str().into(),
                        port: inbound.port,
                        allow_lan: false,
                    });
                }
                kind => {
                    if inbound.port == 0 {
                        return Err(Error::config(format!("入站 {} 端口不能为 0", inbound.tag)));
                    }
                    let inbound_type = match kind {
                        InboundKind::Mixed => "mixed",
                        InboundKind::Socks => "socks",
                        InboundKind::Http => "http",
                        _ => unreachable!(),
                    };
                    let mut value = json!({
                        "type": inbound_type,
                        "tag": inbound.tag,
                        "listen": inbound.listen_address(),
                        "listen_port": inbound.port
                    });
                    if let Some(a) = account {
                        value["users"] = json!([{"username":a.username, "password":a.password}]);
                    }
                    inbounds.push(value);
                    compiled_inbounds.push(CompiledInbound {
                        listen: inbound.listen_address().into(),
                        tag: inbound.tag.clone(),
                        kind: inbound_type.into(),
                        port: inbound.port,
                        allow_lan: inbound.allow_lan,
                    });
                }
            }
        }
        if compiled_inbounds.is_empty() {
            return Err(Error::config(
                "没有可用的入站（至少启用一个 mixed/socks/http/tun）",
            ));
        }

        // --- outbounds ---------------------------------------------------
        let mut outbounds = Vec::new();
        let mut endpoints = Vec::new();
        let mut bare_shadowtls_ids = std::collections::HashSet::new();
        for node in &model.nodes {
            if !node.enabled || node.is_chain() {
                continue;
            }
            if !node.protocol.supported_by(CoreKind::SingBox) {
                warnings.push(format!(
                    "节点“{}”使用 {}，sing-box 编译器暂不支持，已跳过",
                    node.name,
                    node.protocol.display_name()
                ));
                continue;
            }
            if node.protocol.is_vpn()
                && ctx
                    .core_version
                    .as_ref()
                    .is_some_and(|v| v < &semver::Version::new(1, 14, 0))
            {
                warnings.push(format!(
                    "节点“{}”需要 sing-box 1.14.0 或更新版本，已跳过，请更新内核",
                    node.name
                ));
                continue;
            }
            if node.protocol == Protocol::Naive
                && ctx
                    .core_version
                    .as_ref()
                    .is_some_and(|v| v < &semver::Version::new(1, 13, 0))
            {
                warnings.push(format!(
                    "节点“{}”使用 NaiveProxy，需要 sing-box 1.13.0 或更新版本，已跳过，请更新内核",
                    node.name
                ));
                continue;
            }
            if node.protocol == Protocol::Masque
                && ctx
                    .core_version
                    .as_ref()
                    .is_some_and(|v| v < &semver::Version::new(1, 15, 0))
            {
                warnings.push(format!(
                    "节点“{}”使用 MASQUE Client，需要 sing-box 1.15.0 或更新版本，已跳过，请更新内核",
                    node.name
                ));
                continue;
            }
            let is_bare_shadowtls = node.protocol == Protocol::Shadowtls
                && node
                    .credentials
                    .shadowtls
                    .as_ref()
                    .is_none_or(|s| s.inner_protocol.is_none());
            match compile_node_entries(node, None, None, &mut warnings) {
                Ok(entries) => {
                    for (is_endpoint, value) in entries {
                        if is_endpoint {
                            endpoints.push(value);
                        } else {
                            outbounds.push(value);
                        }
                    }
                    if is_bare_shadowtls {
                        bare_shadowtls_ids.insert(node.id.clone());
                    }
                }
                Err(err) => warnings.push(format!("节点“{}”编译失败：{err}", node.name)),
            }
        }

        // Compile proxy chains in topological passes using cloned per-chain outbounds
        // so standalone hops remain untouched.
        let mut valid_tags: std::collections::HashSet<String> = outbounds
            .iter()
            .chain(endpoints.iter())
            .filter_map(|o| o["tag"].as_str().map(str::to_owned))
            .collect();
        let filtered_entries = compile_singbox_chains(
            model,
            &mut outbounds,
            &mut endpoints,
            &mut valid_tags,
            &mut warnings,
        );

        if !direct
            && outbounds.is_empty()
            && endpoints.is_empty()
            && super::mesh::requires_proxy(model)
        {
            return Err(Error::config(
                if model.nodes.iter().any(|n| n.enabled && n.protocol.is_vpn()) {
                    "没有可编译的出站节点；请检查 VPN 凭据并使用 sing-box 1.14.0 或更新版本"
                } else {
                    "没有可编译的出站节点"
                },
            ));
        }
        if model.nodes.iter().any(|n| n.enabled && n.protocol.is_vpn()) {
            warnings.push("OpenVPN / OpenConnect 需要 sing-box 1.14.0 或更新版本".into());
        }
        if ctx.core_version.is_none()
            && model
                .nodes
                .iter()
                .any(|n| n.enabled && n.protocol == Protocol::Masque)
        {
            warnings.push("MASQUE Client 需要 sing-box 1.15.0 或更新版本".into());
        }
        // `block` is a legacy special outbound; reject is expressed as a rule action.
        outbounds.push(json!({"type": "direct", "tag": "direct"}));

        // Resolve group selections against successfully compiled nodes and chains only.
        let nodes = &effective.nodes;
        for group in &mut effective.groups {
            for id in &bare_shadowtls_ids {
                if group.members.contains(id)
                    && let Some(node) = nodes.iter().find(|n| &n.id == id)
                {
                    warnings.push(format!(
                        "节点“{}”为未配置内层协议的 ShadowTLS 握手跳点，仅可作为代理链前置跳点使用，已从出站组移除",
                        node.name
                    ));
                }
            }
            group.members.retain(|id| {
                !bare_shadowtls_ids.contains(id)
                    && nodes
                        .iter()
                        .find(|n| &n.id == id)
                        .is_some_and(|n| valid_tags.contains(&n.outbound_tag()))
            });
            group.repair();
        }
        effective.groups.retain(|g| !g.members.is_empty());
        if effective
            .default_group
            .as_ref()
            .is_some_and(|id| effective.group(id).is_none())
        {
            effective.default_group = effective.groups.first().map(|g| g.id.clone());
        }
        let model = &effective;

        let default_group =
            proxy_group_tag(model, &model.routing.final_action).unwrap_or_else(|| "direct".into());

        // Build restricted entry groups after all eligible chain members have compiled.
        let mut entry_groups = Vec::new();
        for chain in model
            .nodes
            .iter()
            .filter(|n| filtered_entries.contains(&n.id))
        {
            if let Some(ChainHop::Group(id)) = chain.chain_hops.first()
                && let Some(group) = model.group(id)
            {
                let mut filtered = group.clone();
                filtered
                    .members
                    .retain(|id| model.chain_entry_allows(&chain.chain_hops, id));
                filtered.repair();
                entry_groups.push((chain_entry_tag(chain), filtered));
            }
        }
        let groups = model
            .groups
            .iter()
            .filter(|g| g.enabled)
            .map(|g| (g.tag(), g, false))
            .chain(entry_groups.iter().map(|(tag, g)| (tag.clone(), g, true)));
        for (tag, group, restricted) in groups {
            let members: Vec<String> = group
                .members
                .iter()
                .filter_map(|id| model.node(id))
                .map(|n| n.outbound_tag())
                .filter(|tag| valid_tags.contains(tag))
                .collect();
            if members.is_empty() {
                if tag == default_group {
                    return Err(Error::config(format!(
                        "默认出站组“{}”没有可用成员",
                        group.name
                    )));
                }
                warnings.push(format!("出站组“{}”没有可用成员，已跳过", group.name));
                continue;
            }
            let interval = format!("{}s", group.interval_secs.max(30));
            let value = if group.managed() || group.manually_selectable() {
                let selected = group
                    .active_node()
                    .and_then(|id| model.node(id))
                    .map(Node::outbound_tag)
                    .unwrap_or_else(|| members[0].clone());
                // A pinned group must not restore a different choice from the Clash cache.
                let choices = if group.managed() || restricted {
                    vec![selected.clone()]
                } else {
                    members
                };
                json!({"type": "selector", "tag": tag, "outbounds": choices,
                           "default": selected, "interrupt_exist_connections": true})
            } else if group.kind == GroupKind::UrlTest {
                json!({
                    "type": "urltest",
                    "tag": tag,
                    "outbounds": members,
                    "url": group.url.clone().unwrap_or_else(|| ctx.urltest_url.clone()),
                    "interval": interval,
                    "tolerance": group.tolerance_ms
                })
            } else {
                warnings.push(format!(
                    "sing-box 没有 loadbalance 出站，“{}”已编译为 selector",
                    group.name
                ));
                json!({
                    "type": "selector",
                    "tag": tag,
                    "outbounds": members,
                    "interrupt_exist_connections": true
                })
            };
            outbounds.push(value);
        }

        // --- rule sets ---------------------------------------------------
        let rule_set_tags = super::rule_set_tags(model, model.work_mode);
        let rule_sets_json =
            build_rule_sets(model, &rule_set_tags, ctx, &default_group, &mut warnings);
        let compiled_rule_sets: std::collections::BTreeSet<String> = rule_sets_json
            .iter()
            .filter_map(|v| v.get("tag").and_then(Value::as_str).map(str::to_string))
            .collect();
        let compiled_outbounds: std::collections::BTreeSet<String> = outbounds
            .iter()
            .chain(endpoints.iter())
            .filter_map(|v| v.get("tag").and_then(Value::as_str).map(str::to_string))
            .collect();

        // --- route -------------------------------------------------------
        let mut rules: Vec<Value> = Vec::new();
        if ctx.mesh_transport {
            if let Some(process) = ctx
                .mesh_exit
                .as_ref()
                .and_then(|exit| exit.transport_process.as_ref())
            {
                let process = super::mesh::transport_process_path(CoreKind::SingBox, process);
                rules.push(json!({"inbound":["mesh-system-tun"],"process_path":[process],"action":"route","outbound":"direct"}));
            }
        }
        for inbound in listeners.iter().filter(|inbound| {
            !inbound.udp && matches!(inbound.kind, InboundKind::Socks | InboundKind::Mixed)
        }) {
            rules.push(json!({"inbound":inbound.tag,"network":"udp","action":"reject"}));
        }
        let mesh_dns: Vec<_> = ctx
            .mesh
            .dns
            .iter()
            .enumerate()
            .map(|(index, resolver)| {
                let mut tag = format!("xrose-mesh-dns-{index}");
                while model.dns.servers.iter().any(|s| s.tag == tag) {
                    tag.push('-');
                }
                (resolver, tag)
            })
            .collect();
        if !mesh_dns.is_empty() {
            // Each mesh resolves its own suffix before ordinary fake-IP rules.
            let mut dns_cidrs = Vec::new();
            for (resolver, tag) in &mesh_dns {
                rules.push(
                    json!({"domain_suffix":[resolver.suffix],"action":"resolve","server":tag}),
                );
                if let Ok(ip) = resolver.address.parse::<std::net::IpAddr>()
                    && ip.is_loopback()
                    && ip != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                    && ip != std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                {
                    let cidr = format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 });
                    if !dns_cidrs.contains(&cidr) {
                        dns_cidrs.push(cidr);
                    }
                }
            }
            if dns_cidrs.is_empty() {
                dns_cidrs.push("127.0.0.153/32".into());
            }
            rules.push(json!({"ip_cidr":dns_cidrs,"action":"route","outbound":"direct"}));
        }
        for (index, route) in ctx.mesh.routes.iter().enumerate() {
            let tag = format!("xrose-mesh-{index}");
            outbounds.push(json!({"type":"direct","tag":tag,"bind_interface":route.interface}));
            rules.push(json!({"ip_cidr":[route.cidr],"action":"route","outbound":tag}));
        }
        rules.push(json!({"action": "sniff"}));
        if model.dns.enabled {
            rules.push(json!({"protocol": "dns", "action": "hijack-dns"}));
        }
        let mut resolve_direct = direct && model.dns.enabled;
        for rule in model.routing.rules_for_mode(model.work_mode) {
            if let Some(value) = singbox_rule(
                model,
                rule,
                &default_group,
                &compiled_outbounds,
                &compiled_rule_sets,
                &mut warnings,
            ) {
                if resolve_direct {
                    let m = &rule.matchers;
                    if !m.ip_cidrs.is_empty()
                        || !m.geoips.is_empty()
                        || m.rule_sets.iter().any(|tag| !tag.starts_with("geosite-"))
                    {
                        // IP firewall rules need real destination addresses even on Mixed.
                        rules.push(json!({"action": "resolve"}));
                        resolve_direct = false;
                    } else if rule.action.kind != crate::model::RouteActionKind::Block {
                        // Resolve only a flow about to be forwarded. Later process/domain
                        // blocks can still reject other flows before any resolver sees them.
                        let mut resolve = value.clone();
                        resolve.as_object_mut().unwrap().remove("outbound");
                        resolve["action"] = json!("resolve");
                        rules.push(resolve);
                    }
                }
                rules.push(value);
            }
        }

        let mut final_tag = action_tag(CoreKind::SingBox, model, &model.routing.final_action)
            .unwrap_or_else(|| "direct".into());
        if resolve_direct && final_tag != "block" {
            // Outbound bootstrap DNS bypasses the ordinary DNS policy. Resolve
            // client destinations through the configured Hosts and split rules first.
            rules.push(json!({"action": "resolve"}));
        }
        if final_tag == "block" {
            rules.push(json!({"action": "reject"}));
            final_tag = "direct".into();
        }
        let mut route = json!({
            "rules": rules,
            "final": final_tag,
            "auto_detect_interface": true,
            // Populate connection process metadata even without process rules.
            "find_process": cfg!(any(target_os = "linux", target_os = "windows", target_os = "macos"))
        });
        if !rule_sets_json.is_empty() {
            route["rule_set"] = json!(rule_sets_json);
        }

        // --- DNS ---------------------------------------------------------
        let mut dns_section = Value::Null;
        if model.dns.enabled {
            let ipv4_only =
                ctx.mesh_transport && ctx.mesh_exit.as_ref().is_some_and(|exit| !exit.ipv6);
            let (dns, bootstrap_tag) = build_dns(
                model,
                &default_group,
                &compiled_outbounds,
                &compiled_rule_sets,
                &mut warnings,
                ctx.mesh_transport,
                ipv4_only,
                ctx.core_version.as_ref(),
            );
            dns_section = dns;
            route["default_domain_resolver"] = json!(bootstrap_tag);
            let mut vpn_rules = Vec::new();
            for node in model.nodes.iter().filter(|n| {
                n.enabled && n.protocol.is_vpn() && valid_tags.contains(&n.outbound_tag())
            }) {
                let use_dns = match node.protocol {
                    Protocol::Openvpn => node
                        .credentials
                        .openvpn
                        .as_ref()
                        .is_some_and(|o| o.use_pushed_dns),
                    Protocol::Openconnect => node
                        .credentials
                        .openconnect
                        .as_ref()
                        .is_some_and(|o| o.use_pushed_dns),
                    _ => false,
                };
                if !use_dns {
                    continue;
                }
                let tag = format!("vpn-dns-{}", node.id);
                dns_section["servers"].as_array_mut().unwrap().push(json!({
                    "type":node.protocol.as_str(),"tag":tag,"endpoint":node.outbound_tag(),
                    "accept_default_resolvers":false,"accept_search_domain":true
                }));
                vpn_rules.push(json!({"preferred_by":tag,"action":"route","server":tag}));
            }
            vpn_rules.append(dns_section["rules"].as_array_mut().unwrap());
            dns_section["rules"] = json!(vpn_rules);
        } else if !ctx.mesh.dns.is_empty() {
            route["default_domain_resolver"] = json!("local");
        }

        // --- assemble ----------------------------------------------------
        let mut root = Map::new();
        root.insert(
            "log".into(),
            json!({"level": ctx.log_level.singbox(), "timestamp": true}),
        );
        if model.dns.enabled {
            root.insert("dns".into(), dns_section);
        }
        if !ctx.mesh.dns.is_empty() {
            let dns = root.entry("dns").or_insert_with(
                || json!({"servers":[{"type":"local","tag":"local"}],"final":"local"}),
            );
            let mut mesh_rules = Vec::new();
            for (resolver, tag) in &mesh_dns {
                dns["servers"].as_array_mut().unwrap().push(
                    json!({"type":"udp","tag":tag,"server":resolver.address,"server_port":53}),
                );
                mesh_rules
                    .push(json!({"domain_suffix":[resolver.suffix],"action":"route","server":tag}));
            }
            if let Some(existing) = dns["rules"].as_array() {
                mesh_rules.extend(existing.iter().cloned());
            }
            dns["rules"] = json!(mesh_rules);
        }
        root.insert("inbounds".into(), json!(inbounds));
        root.insert("outbounds".into(), json!(outbounds));
        if !endpoints.is_empty() {
            root.insert("endpoints".into(), json!(endpoints));
        }
        root.insert("route".into(), route);
        root.insert(
            "experimental".into(),
            json!({
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{}", ctx.api_port),
                    "default_mode": "rule"
                },
                "cache_file": {
                    "enabled": true,
                    "path": ctx.data_dir.join("cache.db").to_string_lossy()
                }
            }),
        );

        Ok(CompiledConfig {
            core: CoreKind::SingBox,
            json: Value::Object(root),
            warnings,
            inbounds: compiled_inbounds,
            default_proxy: super::CompiledProxySelection::from_model(model, CoreKind::SingBox),
            managed_groups: model.managed_route_groups(),
            core_version: ctx.core_version.clone(),
            rule_sets: model.routing.rule_sets.clone(),
            default_outbound: final_tag,
        })
    }
}

fn tun_inbound(inbound: &Inbound, core_version: Option<&semver::Version>) -> Value {
    let mut value = json!({
        "type": "tun",
        "tag": inbound.tag,
        "address": [inbound.tun.inet4_address, inbound.tun.inet6_address],
        "mtu": inbound.tun.mtu,
        "auto_route": inbound.tun.auto_route,
        "strict_route": inbound.tun.strict_route
    });
    if !is_singbox_at_least(core_version, 1, 15) {
        value["stack"] = json!(inbound.tun.stack.as_str());
    }
    if let Some(name) = &inbound.tun.interface_name {
        if !name.is_empty() {
            value["interface_name"] = json!(name);
        }
    }
    if !inbound.tun.route_exclude_addresses.is_empty() {
        value["route_exclude_address"] = json!(inbound.tun.route_exclude_addresses);
    }
    value
}

/// Minimal configuration used only by private per-node or chain probes.
#[cfg(test)]
pub(super) fn compile_probe(node: &Node, port: u16) -> Result<Value> {
    compile_probe_hops(std::slice::from_ref(node), port)
}

pub(super) fn compile_probe_hops(hops: &[Node], port: u16) -> Result<Value> {
    compile_probe_with_inbounds(
        hops,
        vec![json!({"type": "socks", "tag": "probe", "listen": "127.0.0.1", "listen_port": port})],
    )
}

pub(super) fn compile_direct_probe(port: u16) -> Value {
    compile_probe_with_inbounds(
        &[],
        vec![json!({"type": "socks", "tag": "probe", "listen": "127.0.0.1", "listen_port": port})],
    )
    .expect("direct probe compiles")
}

fn compile_probe_with_inbounds(hops: &[Node], inbounds: Vec<Value>) -> Result<Value> {
    let mut endpoints = Vec::new();
    let mut outbounds = Vec::new();
    let is_mesh_exit = hops.last().is_some_and(Node::is_mesh_gateway);
    let final_tag = if hops.is_empty() {
        outbounds.push(json!({"type": "direct", "tag": "direct"}));
        "direct".to_owned()
    } else {
        let last_idx = hops.len() - 1;
        let mut prev_tag: Option<String> = None;
        let mut final_tag = String::new();
        for (idx, node) in hops.iter().enumerate() {
            let tag = if idx == last_idx {
                node.outbound_tag()
            } else {
                format!("probe-hop-{idx}")
            };
            let entries =
                compile_node_entries(node, Some(&tag), prev_tag.as_deref(), &mut Vec::new())?;
            for (is_endpoint, outbound) in entries {
                if is_endpoint {
                    endpoints.push(outbound);
                } else {
                    outbounds.push(outbound);
                }
            }
            if idx == last_idx {
                final_tag = tag.clone();
            }
            prev_tag = Some(tag);
        }
        final_tag
    };
    let (dns, route) = if is_mesh_exit {
        (
            json!({
                "servers": [
                    {"type": "local", "tag": "local"},
                    {"type": "udp", "tag": "exit-dns", "server": "1.1.1.1", "server_port": 53, "detour": final_tag}
                ],
                "final": "exit-dns",
                "strategy": "ipv4_only"
            }),
            json!({
                "auto_detect_interface": true,
                "default_domain_resolver": "local",
                "rules": [{"action": "resolve", "server": "exit-dns", "strategy": "ipv4_only"}],
                "final": final_tag
            }),
        )
    } else {
        (
            json!({"servers": [{"type": "local", "tag": "local"}]}),
            json!({"auto_detect_interface": true, "default_domain_resolver": "local", "final": final_tag}),
        )
    };
    Ok(json!({
        "endpoints": endpoints,
        "log": {"level": "error"},
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route
    }))
}

pub(crate) fn bind_probe_interface(config: &mut Value, interface: &str, is_direct: bool) {
    // Only bind the entry hop (the one without `detour`); sing-box rejects dial
    // fields combined with `detour`.
    let bound_outbound = config["outbounds"]
        .as_array_mut()
        .and_then(|arr| arr.iter_mut().find(|entry| entry.get("detour").is_none()));
    if let Some(entry) = bound_outbound {
        entry["bind_interface"] = json!(interface);
    } else if let Some(entry) = config["endpoints"]
        .as_array_mut()
        .and_then(|arr| arr.iter_mut().find(|entry| entry.get("detour").is_none()))
    {
        entry["bind_interface"] = json!(interface);
    }
    if is_direct {
        config["dns"] = json!({
            "servers": [{
                "type": "udp",
                "tag": "local",
                "server": "223.5.5.5",
                "server_port": 53,
                "bind_interface": interface
            }],
            "final": "local"
        });
        config["route"]["rules"] = json!([{"action": "resolve", "server": "local"}]);
    } else if let Some(servers) = config["dns"]["servers"].as_array_mut() {
        for server in servers {
            if server["type"] == "local" {
                *server = json!({
                    "type": "udp",
                    "tag": "local",
                    "server": "223.5.5.5",
                    "server_port": 53,
                    "bind_interface": interface
                });
            }
        }
    }
}

fn chain_entry_tag(chain: &Node) -> String {
    format!("chain-entry-{}", chain.id)
}

fn compile_singbox_chains(
    model: &AppModel,
    outbounds: &mut Vec<Value>,
    endpoints: &mut Vec<Value>,
    valid_tags: &mut std::collections::HashSet<String>,
    warnings: &mut Vec<String>,
) -> std::collections::HashSet<String> {
    let mut filtered_entries = std::collections::HashSet::new();
    let chains: Vec<&Node> = model
        .nodes
        .iter()
        .filter(|n| n.enabled && n.is_chain())
        .collect();
    if chains.is_empty() {
        return filtered_entries;
    }
    let mut compiled = std::collections::HashSet::new();
    let mut failed: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    loop {
        let mut progress = false;
        for &chain in &chains {
            if compiled.contains(&chain.id) || failed.contains_key(&chain.id) {
                continue;
            }
            if model.node_in_cycle(&chain.id) {
                failed.insert(
                    chain.id.clone(),
                    format!("代理链“{}”存在循环引用，已跳过", chain.name),
                );
                continue;
            }
            if chain.chain_hops.len() < 2 {
                failed.insert(
                    chain.id.clone(),
                    format!("代理链“{}”跳点不足，已跳过", chain.name),
                );
                continue;
            }
            if let Err(err) = model.validate_chain_transports(&chain.chain_hops) {
                failed.insert(
                    chain.id.clone(),
                    format!("代理链“{}”已跳过：{err}", chain.name),
                );
                continue;
            }
            let entry_tag = match &chain.chain_hops[0] {
                ChainHop::Node(id) => model
                    .node(id)
                    .filter(|n| !n.is_chain() && valid_tags.contains(&n.outbound_tag()))
                    .map(Node::outbound_tag),
                ChainHop::Group(gid) => model
                    .group(gid)
                    .filter(|g| {
                        g.enabled
                            && g.members.iter().any(|mid| {
                                model.chain_entry_allows(&chain.chain_hops, mid)
                                    && model
                                        .node(mid)
                                        .is_some_and(|n| valid_tags.contains(&n.outbound_tag()))
                            })
                    })
                    .map(|g| {
                        if model.needs_filtered_chain_entry(chain, g) {
                            chain_entry_tag(chain)
                        } else {
                            g.tag()
                        }
                    }),
            };
            let Some(mut prev_tag) = entry_tag else {
                continue;
            };
            let filtered_entry = prev_tag == chain_entry_tag(chain);
            let mut trailing_nodes = Vec::with_capacity(chain.chain_hops.len() - 1);
            let mut trailing_ok = true;
            for hop in &chain.chain_hops[1..] {
                match hop {
                    ChainHop::Node(id) => {
                        if let Some(node) = model
                            .node(id)
                            .filter(|n| !n.is_chain() && valid_tags.contains(&n.outbound_tag()))
                        {
                            if node.is_mesh_gateway() {
                                failed.insert(
                                    chain.id.clone(),
                                    format!(
                                        "代理链“{}”的后续跳点包含组网出口网关，已跳过",
                                        chain.name
                                    ),
                                );
                                trailing_ok = false;
                                break;
                            }
                            trailing_nodes.push(node);
                        } else {
                            trailing_ok = false;
                            break;
                        }
                    }
                    ChainHop::Group(_) => {
                        failed.insert(
                            chain.id.clone(),
                            format!("代理链“{}”仅第 1 跳支持出站组，已跳过", chain.name),
                        );
                        trailing_ok = false;
                        break;
                    }
                }
            }
            if !trailing_ok {
                continue;
            }
            let mut staged_outbounds = Vec::new();
            let mut staged_endpoints = Vec::new();
            let mut compile_err = None;
            let last_idx = trailing_nodes.len() - 1;
            for (idx, hop_node) in trailing_nodes.iter().enumerate() {
                let tag = if idx == last_idx {
                    chain.outbound_tag()
                } else {
                    format!("chain-hop-{}-{}", chain.id, idx + 1)
                };
                match compile_node_entries(hop_node, Some(&tag), Some(&prev_tag), warnings) {
                    Ok(entries) => {
                        for (is_endpoint, cloned) in entries {
                            if is_endpoint {
                                staged_endpoints.push(cloned);
                            } else {
                                staged_outbounds.push(cloned);
                            }
                        }
                        prev_tag = tag;
                    }
                    Err(err) => {
                        compile_err = Some(format!(
                            "代理链“{}”跳点“{}”编译失败：{err}",
                            chain.name, hop_node.name
                        ));
                        break;
                    }
                }
            }
            if let Some(message) = compile_err {
                failed.insert(chain.id.clone(), message);
                continue;
            }
            outbounds.extend(staged_outbounds);
            endpoints.extend(staged_endpoints);
            if filtered_entry {
                filtered_entries.insert(chain.id.clone());
            }
            valid_tags.insert(chain.outbound_tag());
            compiled.insert(chain.id.clone());
            progress = true;
        }
        if !progress {
            break;
        }
    }
    for chain in chains {
        if !compiled.contains(&chain.id) {
            warnings.push(failed.remove(&chain.id).unwrap_or_else(|| {
                format!(
                    "代理链“{}”包含不可用或当前内核不支持的跳点，已跳过",
                    chain.name
                )
            }));
        }
    }
    filtered_entries
}

fn compile_node_entries(
    node: &Node,
    tag_override: Option<&str>,
    upstream_detour: Option<&str>,
    warnings: &mut Vec<String>,
) -> Result<Vec<(bool, Value)>> {
    let public_tag = tag_override
        .map(str::to_owned)
        .unwrap_or_else(|| node.outbound_tag());
    if node.protocol == Protocol::Shadowtls {
        let password = node
            .credentials
            .password
            .as_ref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::config("ShadowTLS 缺少握手密码"))?;
        let st = node.credentials.shadowtls.as_ref();
        let inner_proto = st.and_then(|s| s.inner_protocol);
        let outer_tag = if inner_proto.is_some() {
            format!("shadowtls-outer-{public_tag}")
        } else {
            public_tag.clone()
        };
        let mut tls_val = tls_json(node, warnings).unwrap_or_else(|| json!({"enabled": true}));
        if tls_val
            .get("server_name")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            tls_val["server_name"] = json!(node.server);
        }
        let mut outer = json!({
            "type": "shadowtls",
            "tag": outer_tag,
            "server": node.server,
            "server_port": node.port,
            "version": 3,
            "password": password,
            "tls": tls_val
        });
        if let Some(detour) = upstream_detour {
            outer["detour"] = json!(detour);
        } else {
            apply_dialer_fields(&mut outer, node, warnings);
        }
        let Some(inner) = inner_proto else {
            return Ok(vec![(false, outer)]);
        };
        let st = st.expect("shadowtls options present");
        let mut inner_out = match inner {
            crate::model::ShadowtlsInnerProtocol::Shadowsocks => {
                let method = st
                    .inner_method
                    .as_ref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| Error::config("ShadowTLS 内层 Shadowsocks 缺少加密方式"))?;
                let inner_pw = st
                    .inner_password
                    .as_ref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| Error::config("ShadowTLS 内层 Shadowsocks 缺少密码"))?;
                let mut val = json!({
                    "type": "shadowsocks",
                    "tag": public_tag,
                    "server": node.server,
                    "server_port": node.port,
                    "method": method,
                    "password": inner_pw,
                    "detour": outer_tag
                });
                if node.udp_over_tcp {
                    val["udp_over_tcp"] = json!({"enabled": true, "version": 2});
                }
                val
            }
            crate::model::ShadowtlsInnerProtocol::Vmess => {
                let uuid = st
                    .inner_uuid
                    .as_ref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| Error::config("ShadowTLS 内层 VMess 缺少 uuid"))?;
                json!({
                    "type": "vmess",
                    "tag": public_tag,
                    "server": node.server,
                    "server_port": node.port,
                    "uuid": uuid,
                    "security": st.inner_method.as_deref().unwrap_or("auto"),
                    "packet_encoding": "xudp",
                    "detour": outer_tag
                })
            }
        };
        let inner_proto_kind = match inner {
            crate::model::ShadowtlsInnerProtocol::Shadowsocks => Protocol::Shadowsocks,
            crate::model::ShadowtlsInnerProtocol::Vmess => Protocol::Vmess,
        };
        if let Some(mux) = multiplex_json_for(inner_proto_kind, node, warnings) {
            inner_out["multiplex"] = mux;
        }
        return Ok(vec![(false, outer), (false, inner_out)]);
    }

    let mut value = node_outbound(node, warnings)?;
    value["tag"] = json!(public_tag);
    if let Some(detour) = upstream_detour {
        value["detour"] = json!(detour);
        strip_detour_dialer_conflicts(&mut value);
    }
    Ok(vec![(node.protocol.is_singbox_endpoint(), value)])
}

fn strip_detour_dialer_conflicts(value: &mut Value) {
    if let Some(obj) = value.as_object_mut() {
        obj.remove("tls_fragment");
        obj.remove("tls_fragment_fallback_delay");
        obj.remove("tls_record_fragment");
    }
}

fn apply_dialer_fields(value: &mut Value, node: &Node, warnings: &mut Vec<String>) {
    if value.get("detour").is_some() {
        return;
    }
    if node.fragment.udp_noise {
        warnings.push(format!(
            "节点“{}”开启了 UDP Noise 干扰包，sing-box 暂不支持，已忽略",
            node.name
        ));
    }
    if node.fragment.enabled {
        value["tls_fragment"] = json!(true);
    }
    if node.fragment.record_fragment {
        value["tls_record_fragment"] = json!(true);
    }
}

fn node_outbound(node: &Node, warnings: &mut Vec<String>) -> Result<Value> {
    match &node.transport {
        Transport::Xhttp { .. } => {
            return Err(Error::config(
                "sing-box 不支持 XHTTP 传输，请切换至 Xray 内核",
            ));
        }
        Transport::Kcp { .. } => {
            return Err(Error::config(
                "sing-box 不支持 mKCP 传输，请切换至 Xray 内核",
            ));
        }
        _ => {}
    }
    if node.protocol == Protocol::Vless && node.credentials.has_vless_encryption() {
        return Err(Error::config(
            "sing-box 不支持 VLESS Encryption，请切换至 Xray 内核",
        ));
    }
    let mut outbound = match node.protocol {
        Protocol::Vmess => {
            let uuid = node
                .credentials
                .uuid
                .as_ref()
                .ok_or_else(|| Error::config("缺少 uuid"))?;
            json!({
                "type": "vmess",
                "tag": node.outbound_tag(),
                "server": node.server,
                "server_port": node.port,
                "uuid": uuid,
                "security": node.credentials.method.as_deref().unwrap_or("auto"),
                "alter_id": node.credentials.alter_id,
                "packet_encoding": "xudp"
            })
        }
        Protocol::Vless => {
            let uuid = node
                .credentials
                .uuid
                .as_ref()
                .ok_or_else(|| Error::config("缺少 uuid"))?;
            let mut value = json!({
                "type": "vless",
                "tag": node.outbound_tag(),
                "server": node.server,
                "server_port": node.port,
                "uuid": uuid,
                "packet_encoding": "xudp"
            });
            if let Some(flow) = &node.credentials.flow {
                if !flow.is_empty() {
                    value["flow"] = json!(flow);
                }
            }
            value
        }
        Protocol::Trojan | Protocol::Anytls => {
            let password = node
                .credentials
                .password
                .as_ref()
                .filter(|password| !password.is_empty())
                .ok_or_else(|| Error::config("缺少密码"))?;
            json!({
                "type": node.protocol.as_str(),
                "tag": node.outbound_tag(),
                "server": node.server,
                "server_port": node.port,
                "password": password
            })
        }
        Protocol::Shadowsocks => {
            let method = node
                .credentials
                .method
                .as_ref()
                .ok_or_else(|| Error::config("缺少加密方式"))?;
            let password = node
                .credentials
                .password
                .as_ref()
                .ok_or_else(|| Error::config("缺少密码"))?;
            let mut value = json!({
                "type": "shadowsocks",
                "tag": node.outbound_tag(),
                "server": node.server,
                "server_port": node.port,
                "method": method,
                "password": password
            });
            if let Some(plugin) = &node.credentials.plugin {
                if !plugin.is_empty() {
                    value["plugin"] = json!(plugin);
                    if let Some(opts) = &node.credentials.plugin_opts {
                        value["plugin_opts"] = json!(opts);
                    }
                }
            }
            if node.udp_over_tcp {
                if node
                    .credentials
                    .plugin
                    .as_deref()
                    .is_some_and(|p| !p.trim().is_empty())
                {
                    warnings.push(format!(
                        "节点“{}”同时启用了 SIP003 plugin 与 udp_over_tcp，sing-box 不允许混用，已忽略 udp_over_tcp",
                        node.name
                    ));
                } else {
                    value["udp_over_tcp"] = json!({"enabled": true, "version": 2});
                }
            }
            value
        }
        Protocol::Hysteria2 => {
            let password = node
                .credentials
                .password
                .as_ref()
                .ok_or_else(|| Error::config("缺少密码"))?;
            let mut value = json!({
                "type": "hysteria2",
                "tag": node.outbound_tag(),
                "server": node.server,
                "server_port": node.port,
                "password": password
            });
            if let Some(obfs) = &node.credentials.obfs {
                if !obfs.is_empty() {
                    value["obfs"] = json!({
                        "type": obfs,
                        "password": node.credentials.obfs_password.clone().unwrap_or_default()
                    });
                }
            }
            let server_ports: Vec<String> = node
                .credentials
                .server_ports
                .iter()
                .filter_map(|p| crate::model::Credentials::normalize_port_hop(p))
                .map(|p| {
                    if p.contains(':') {
                        p
                    } else {
                        format!("{p}:{p}")
                    }
                })
                .collect();
            if !server_ports.is_empty() {
                value["server_ports"] = json!(server_ports);
                if let Some(hop) = node.credentials.hop_interval_secs.filter(|v| *v > 0) {
                    value["hop_interval"] = json!(format!("{hop}s"));
                }
            }
            if let Some(up) = node.credentials.up_mbps.filter(|v| *v > 0) {
                value["up_mbps"] = json!(up);
            }
            if let Some(down) = node.credentials.down_mbps.filter(|v| *v > 0) {
                value["down_mbps"] = json!(down);
            }
            value
        }
        Protocol::Hysteria => {
            let mut value = json!({
                "type": "hysteria",
                "tag": node.outbound_tag(),
                "server": node.server,
                "server_port": node.port,
                "up_mbps": node.credentials.up_mbps.unwrap_or(100),
                "down_mbps": node.credentials.down_mbps.unwrap_or(100),
            });
            if let Some(auth) = node
                .credentials
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                value["auth_str"] = json!(auth);
            }
            if let Some(obfs) = node
                .credentials
                .obfs
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    node.credentials
                        .obfs_password
                        .as_deref()
                        .filter(|s| !s.is_empty())
                })
            {
                value["obfs"] = json!(obfs);
            }
            let server_ports: Vec<String> = node
                .credentials
                .server_ports
                .iter()
                .filter_map(|p| crate::model::Credentials::normalize_port_hop(p))
                .map(|p| {
                    if p.contains(':') {
                        p
                    } else {
                        format!("{p}:{p}")
                    }
                })
                .collect();
            if !server_ports.is_empty() {
                value["server_ports"] = json!(server_ports);
                if let Some(hop) = node.credentials.hop_interval_secs.filter(|v| *v > 0) {
                    value["hop_interval"] = json!(format!("{hop}s"));
                }
            }
            value
        }
        Protocol::Tuic => {
            let uuid = node
                .credentials
                .uuid
                .as_ref()
                .ok_or_else(|| Error::config("缺少 uuid"))?;
            let password = node
                .credentials
                .password
                .as_ref()
                .ok_or_else(|| Error::config("缺少密码"))?;
            json!({
                "type": "tuic",
                "tag": node.outbound_tag(),
                "server": node.server,
                "server_port": node.port,
                "uuid": uuid,
                "password": password,
                "congestion_control": node.credentials.congestion_control.clone().unwrap_or_else(|| "bbr".into()),
                "udp_relay_mode": node.credentials.udp_relay_mode.clone().unwrap_or_else(|| "native".into())
            })
        }
        Protocol::Shadowtls => {
            let entries = compile_node_entries(node, None, None, warnings)?;
            return Ok(entries.into_iter().last().expect("shadowtls outbound").1);
        }
        Protocol::Naive => {
            let mut value = json!({
                "type": "naive",
                "tag": node.outbound_tag(),
                "server": node.server,
                "server_port": node.port
            });
            if let Some(user) = node
                .credentials
                .username
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                value["username"] = json!(user);
            }
            if let Some(pass) = node
                .credentials
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                value["password"] = json!(pass);
            }
            if let Some(naive) = &node.credentials.naive {
                if let Some(concurrency) = naive.insecure_concurrency.filter(|v| *v > 0) {
                    value["insecure_concurrency"] = json!(concurrency);
                }
                if !naive.extra_headers.is_empty() {
                    value["extra_headers"] = json!(naive.extra_headers);
                }
                if naive.quic {
                    value["quic"] = json!(true);
                    if let Some(cc) = naive
                        .quic_congestion_control
                        .as_deref()
                        .filter(|s| !s.is_empty())
                    {
                        value["quic_congestion_control"] = json!(cc);
                    }
                }
            }
            if node.udp_over_tcp {
                value["udp_over_tcp"] = json!({"enabled": true, "version": 2});
            }
            value
        }
        Protocol::Ssh => {
            let ssh = node.credentials.ssh.as_ref();
            let user = node
                .credentials
                .username
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("root");
            let mut value = json!({
                "type": "ssh",
                "tag": node.outbound_tag(),
                "server": node.server,
                "server_port": node.port,
                "user": user
            });
            if let Some(pass) = node
                .credentials
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                value["password"] = json!(pass);
            }
            if let Some(ssh) = ssh {
                if let Some(key) = ssh.private_key.as_deref().filter(|s| !s.trim().is_empty()) {
                    value["private_key"] = json!(key.lines().collect::<Vec<_>>());
                }
                if let Some(pass) = ssh
                    .private_key_passphrase
                    .as_deref()
                    .filter(|s| !s.is_empty())
                {
                    value["private_key_passphrase"] = json!(pass);
                }
                if !ssh.host_key.is_empty() {
                    value["host_key"] = json!(ssh.host_key);
                }
                if !ssh.host_key_algorithms.is_empty() {
                    value["host_key_algorithms"] = json!(ssh.host_key_algorithms);
                }
                if let Some(cv) = ssh
                    .client_version
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                {
                    value["client_version"] = json!(cv);
                }
            }
            return Ok(value);
        }
        Protocol::Snell => {
            let psk = node
                .credentials
                .password
                .as_ref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| Error::config("Snell 缺少 PSK"))?;
            let snell = node.credentials.snell.clone().unwrap_or_default();
            let mut value = json!({
                "type": "snell",
                "tag": node.outbound_tag(),
                "server": node.server,
                "server_port": node.port,
                "psk": psk,
                "version": snell.version
            });
            if snell.version <= 4 {
                if let Some(mode) = snell
                    .obfs_mode
                    .as_deref()
                    .filter(|m| matches!(*m, "http" | "tls"))
                {
                    let mut obfs = json!({"type": mode});
                    if let Some(host) = snell.obfs_host.as_deref().filter(|s| !s.trim().is_empty())
                    {
                        obfs["host"] = json!(host);
                    }
                    value["obfs"] = obfs;
                }
            } else if let Some(mode) = snell
                .mode
                .as_deref()
                .filter(|m| !m.trim().is_empty() && !m.eq_ignore_ascii_case("default"))
            {
                value["mode"] = json!(mode);
            }
            if !node.udp {
                value["network"] = json!("tcp");
            }
            return Ok(value);
        }
        Protocol::Masque => {
            let masque = node.credentials.masque.clone().unwrap_or_default();
            let mut value = json!({
                "type": "masque-client",
                "tag": node.outbound_tag(),
                "server": node.server,
                "server_port": node.port,
                "mtu": masque.mtu
            });
            if let Some(user) = node
                .credentials
                .username
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                value["username"] = json!(user);
            }
            if let Some(pass) = node
                .credentials
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                value["password"] = json!(pass);
            }
            if let Some(path) = masque.path.as_deref().filter(|s| !s.trim().is_empty()) {
                value["path"] = json!(path);
            }
            if let Some(version) = masque.version {
                value["version"] = json!(version);
            }
            if masque.disable_version_fallback {
                value["disable_version_fallback"] = json!(true);
            }
            if !masque.headers.is_empty() {
                value["headers"] = json!(masque.headers);
            }
            if let Some(tls) = tls_json(node, warnings) {
                value["tls"] = tls;
            }
            apply_dialer_fields(&mut value, node, warnings);
            return Ok(value);
        }
        Protocol::Socks => {
            let mut value = json!({
                "type": "socks",
                "tag": node.outbound_tag(),
                "server": node.server,
                "server_port": node.port,
                "version": "5"
            });
            if let Some(user) = &node.credentials.username {
                value["username"] = json!(user);
            }
            if let Some(pass) = &node.credentials.password {
                value["password"] = json!(pass);
            }
            if node.udp_over_tcp {
                value["udp_over_tcp"] = json!({"enabled": true, "version": 2});
            }
            value
        }
        Protocol::Http => {
            let mut value = json!({
                "type": "http",
                "tag": node.outbound_tag(),
                "server": node.server,
                "server_port": node.port
            });
            if let Some(user) = &node.credentials.username {
                value["username"] = json!(user);
            }
            if let Some(pass) = &node.credentials.password {
                value["password"] = json!(pass);
            }
            value
        }
        Protocol::Openvpn | Protocol::Openconnect => return vpn::compile(node),
        Protocol::Wireguard => {
            let wg = node
                .credentials
                .wireguard
                .as_ref()
                .ok_or_else(|| Error::config("WireGuard 缺少密钥和地址配置"))?;
            wg.validate()?;
            return Ok(
                json!({"type":"wireguard", "tag":node.outbound_tag(), "system":false,
                "address":wg.addresses,"private_key":wg.private_key,"mtu":wg.mtu,
                "peers":[{"address":node.server,"port":node.port,"public_key":wg.public_key,
                    "pre_shared_key":wg.pre_shared_key,"allowed_ips":wg.allowed_ips,"reserved":wg.reserved}]}),
            );
        }
        Protocol::Chain => return Err(Error::config("代理链不能直接作为单跳出站编译")),
    };

    if node.protocol == Protocol::Anytls {
        if let Some(options) = &node.credentials.anytls {
            if let Some(value) = &options.idle_session_check_interval {
                outbound["idle_session_check_interval"] = json!(value);
            }
            if let Some(value) = &options.idle_session_timeout {
                outbound["idle_session_timeout"] = json!(value);
            }
            if let Some(value) = options.min_idle_session {
                outbound["min_idle_session"] = json!(value);
            }
        }
    }
    if let Some(tls) = tls_json(node, warnings) {
        outbound["tls"] = tls;
    }
    if node.protocol == Protocol::Anytls && !matches!(node.transport, Transport::Tcp) {
        return Err(Error::config(
            "AnyTLS 不支持叠加 WebSocket / gRPC 等传输，请使用 TCP",
        ));
    }
    if let Some(mux) = multiplex_json_for(node.protocol, node, warnings) {
        outbound["multiplex"] = mux;
    }
    if let Some(transport) = transport_json(node) {
        outbound["transport"] = transport;
    }
    apply_dialer_fields(&mut outbound, node, warnings);
    Ok(outbound)
}

fn multiplex_json_for(
    protocol: Protocol,
    node: &Node,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    let mux = &node.multiplex;
    if !mux.enabled {
        return None;
    }
    if !matches!(
        protocol,
        Protocol::Vmess | Protocol::Vless | Protocol::Trojan | Protocol::Shadowsocks
    ) {
        warnings.push(format!(
            "节点“{}”开启了多路复用 (Mux)，协议 {} 不支持，已忽略",
            node.name,
            protocol.display_name()
        ));
        return None;
    }
    if protocol == Protocol::Vless
        && node
            .credentials
            .flow
            .as_deref()
            .is_some_and(|f| !f.trim().is_empty())
    {
        warnings.push(format!(
            "节点“{}”启用了 VLESS Flow，sing-box 不支持同时开启多路复用 (Mux)，已忽略",
            node.name
        ));
        return None;
    }
    if mux.xudp_concurrency.is_some() {
        warnings.push(format!(
            "节点“{}”的 XUDP 并发数为 Xray 专属选项，sing-box 已改用 packet_encoding: xudp",
            node.name
        ));
    }
    let mut obj = Map::new();
    obj.insert("enabled".into(), json!(true));
    obj.insert("protocol".into(), json!(mux.protocol.as_str()));
    obj.insert("padding".into(), json!(mux.padding));
    if let Some(ms) = mux.max_streams.filter(|v| *v > 0) {
        if mux.max_connections.is_some() || mux.min_streams.is_some() {
            warnings.push(format!(
                "节点“{}”的 Mux 同时设置了 max_streams 与连接/流下限，sing-box 要求互斥，已保留 max_streams",
                node.name
            ));
        }
        obj.insert("max_streams".into(), json!(ms));
    } else {
        if let Some(mc) = mux.max_connections.filter(|v| *v > 0) {
            obj.insert("max_connections".into(), json!(mc));
        }
        if let Some(mins) = mux.min_streams.filter(|v| *v > 0) {
            obj.insert("min_streams".into(), json!(mins));
        }
    }
    if let (Some(up), Some(down)) = (
        mux.brutal_up_mbps.filter(|v| *v > 0),
        mux.brutal_down_mbps.filter(|v| *v > 0),
    ) {
        obj.insert(
            "brutal".into(),
            json!({
                "enabled": true,
                "up_mbps": up,
                "down_mbps": down
            }),
        );
    } else if mux.brutal_up_mbps.is_some() || mux.brutal_down_mbps.is_some() {
        warnings.push(format!(
            "节点“{}”开启 TCP Brutal 需要同时填写上下行带宽 (Mbps)，已忽略",
            node.name
        ));
    }
    Some(Value::Object(obj))
}

fn normalize_singbox_cert_sha256(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let hex_candidate: String = trimmed
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if hex_candidate.len() == 64 && hex_candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(bytes) = hex::decode(&hex_candidate) {
            return Some(crate::util::encode_base64(&bytes));
        }
    }
    Some(trimmed.to_string())
}

fn tls_json(node: &Node, warnings: &mut Vec<String>) -> Option<Value> {
    let tls = &node.tls;
    let required = matches!(
        node.protocol,
        Protocol::Hysteria2
            | Protocol::Hysteria
            | Protocol::Tuic
            | Protocol::Anytls
            | Protocol::Shadowtls
            | Protocol::Naive
            | Protocol::Masque
    );
    if !tls.enabled && !required && tls.reality.is_none() {
        return None;
    }
    let mut value = json!({"enabled": true, "insecure": tls.insecure});
    if let Some(sni) = &tls.server_name {
        value["server_name"] = json!(sni);
    }
    if !tls.alpn.is_empty() {
        value["alpn"] = json!(tls.alpn);
    } else if matches!(node.protocol, Protocol::Hysteria2 | Protocol::Hysteria) {
        value["alpn"] = json!(["h3"]);
    }
    let masque_is_h3 = node.protocol == Protocol::Masque
        && !matches!(
            node.credentials.masque.as_ref().and_then(|m| m.version),
            Some(1 | 2)
        );
    let forbids_utls = matches!(
        node.protocol,
        Protocol::Hysteria2 | Protocol::Hysteria | Protocol::Tuic | Protocol::Naive
    ) || masque_is_h3;
    if let Some(fp) = tls.fingerprint.as_deref().filter(|s| !s.trim().is_empty()) {
        if forbids_utls {
            warnings.push(format!(
                "节点“{}”使用的 {} 不支持 uTLS 指纹，已忽略",
                node.name,
                node.protocol.display_name()
            ));
        } else {
            value["utls"] = json!({"enabled": true, "fingerprint": fp});
        }
    }
    if let Some(ech) = tls.ech_config.as_deref().filter(|s| !s.trim().is_empty()) {
        let trimmed = ech.trim();
        if matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "dns" | "auto" | "query" | "enabled" | "true"
        ) {
            value["ech"] = json!({"enabled": true});
        } else if trimmed.contains("-----BEGIN") {
            value["ech"] = json!({
                "enabled": true,
                "config": trimmed.lines().collect::<Vec<_>>()
            });
        } else {
            value["ech"] = json!({
                "enabled": true,
                "config": [
                    "-----BEGIN ECH CONFIGS-----",
                    trimmed,
                    "-----END ECH CONFIGS-----"
                ]
            });
        }
    }
    if let Some(ca) = tls.ca_pem.as_deref().filter(|s| !s.trim().is_empty()) {
        value["certificate"] = json!(ca.trim().lines().collect::<Vec<_>>());
    }
    let sha256_pins: Vec<String> = tls
        .cert_sha256
        .iter()
        .filter_map(|v| normalize_singbox_cert_sha256(v))
        .collect();
    if !sha256_pins.is_empty() {
        value["certificate_public_key_sha256"] = json!(sha256_pins);
    }
    if let Some(reality) = &tls.reality {
        if forbids_utls {
            warnings.push(format!(
                "节点“{}”的 {} 不支持 Reality，已忽略",
                node.name,
                node.protocol.display_name()
            ));
        } else {
            if reality
                .spider_x
                .as_deref()
                .is_some_and(|s| !s.is_empty() && s != "/")
                || reality
                    .mldsa65_verify
                    .as_deref()
                    .is_some_and(|s| !s.is_empty())
            {
                warnings.push(format!(
                    "节点“{}”包含 Reality spiderX / mldsa65Verify 参数，sing-box 不支持，已忽略",
                    node.name
                ));
            }
            if value.get("utls").is_none() {
                value["utls"] = json!({"enabled": true, "fingerprint": "chrome"});
            }
            value["reality"] = json!({
                "enabled": true,
                "public_key": reality.public_key,
                "short_id": reality.short_id
            });
        }
    }
    Some(value)
}

pub(crate) fn extract_ws_early_data(path: &str) -> (String, Option<u32>) {
    let Some((base, query)) = path.split_once('?') else {
        return (path.to_string(), None);
    };
    let mut kept = Vec::new();
    let mut ed_value = None;
    for part in query.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = part.split_once('=')
            && k.eq_ignore_ascii_case("ed")
            && let Ok(parsed) = v.trim().parse::<u32>()
            && parsed > 0
        {
            ed_value = Some(parsed);
            continue;
        }
        kept.push(part);
    }
    let cleaned = if kept.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept.join("&"))
    };
    (cleaned, ed_value)
}

fn transport_json(node: &Node) -> Option<Value> {
    match &node.transport {
        Transport::Tcp => None,
        Transport::WebSocket {
            path,
            host,
            headers,
            max_early_data,
            early_data_header_name,
        } => {
            let (clean_path, extracted_ed) = extract_ws_early_data(path);
            let mut value = json!({"type": "ws", "path": clean_path});
            let mut map = Map::new();
            let has_explicit_host = host.as_deref().is_some_and(|h| !h.is_empty());
            if let Some(host) = host.as_deref().filter(|h| !h.is_empty()) {
                map.insert("Host".into(), json!(host));
            }
            for (k, v) in headers {
                if has_explicit_host && k.eq_ignore_ascii_case("host") {
                    continue;
                }
                map.insert(k.clone(), json!(v));
            }
            if !map.is_empty() {
                value["headers"] = Value::Object(map);
            }
            if let Some(ed) = max_early_data.or(extracted_ed).filter(|v| *v > 0) {
                value["max_early_data"] = json!(ed);
                value["early_data_header_name"] = json!(
                    early_data_header_name
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("Sec-WebSocket-Protocol")
                );
            }
            Some(value)
        }
        Transport::Grpc { service_name } => {
            Some(json!({"type": "grpc", "service_name": service_name}))
        }
        Transport::Http2 { path, host } => {
            let mut value = json!({"type": "http", "path": path});
            if let Some(host) = host {
                value["host"] = json!([host]);
            }
            Some(value)
        }
        Transport::HttpUpgrade { path, host } => {
            let mut value = json!({"type": "httpupgrade", "path": path});
            if let Some(host) = host {
                value["host"] = json!(host);
            }
            Some(value)
        }
        Transport::Quic => Some(json!({"type": "quic"})),
        Transport::Xhttp { .. } | Transport::Kcp { .. } => None,
    }
}

fn build_rule_sets(
    model: &AppModel,
    tags: &std::collections::BTreeSet<String>,
    ctx: &CompileContext,
    default_group: &str,
    warnings: &mut Vec<String>,
) -> Vec<Value> {
    let mut result = Vec::new();
    for tag in tags {
        if let Some(set) = resolve_rule_set(model, tag) {
            result.push(rule_set_json(&set, ctx, default_group));
        } else {
            warnings.push(format!(
                "未知 rule-set“{tag}”，已忽略（请先在规则集中添加）"
            ));
        }
    }
    result
}

fn rule_set_json(set: &RuleSet, ctx: &CompileContext, default_group: &str) -> Value {
    let local_path = ctx.rule_set_path(&set.tag);
    if local_path.exists() {
        return json!({
            "type": "local",
            "tag": set.tag,
            "format": set.format.as_str(),
            "path": local_path.to_string_lossy()
        });
    }
    let detour = if set.download_detour {
        default_group
    } else {
        "direct"
    };
    let mut value = json!({
        "type": "remote",
        "tag": set.tag,
        "format": set.format.as_str(),
        "url": set.url,
        "update_interval": format!("{}h", set.update_interval_hours.max(1))
    });
    if use_http_client_rule_set(ctx.core_version.as_ref()) {
        value["http_client"] = json!({ "detour": detour });
    } else {
        value["download_detour"] = json!(detour);
    }
    value
}

fn singbox_rule(
    model: &AppModel,
    rule: &crate::model::RouteRule,
    default_group: &str,
    compiled_outbounds: &std::collections::BTreeSet<String>,
    compiled_rule_sets: &std::collections::BTreeSet<String>,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    let m = &rule.matchers;
    let mut object = Map::new();
    if !m.domains.is_empty() {
        object.insert("domain".into(), json!(m.domains));
    }
    if !m.domain_suffixes.is_empty() {
        object.insert("domain_suffix".into(), json!(m.domain_suffixes));
    }
    if !m.domain_keywords.is_empty() {
        object.insert("domain_keyword".into(), json!(m.domain_keywords));
    }
    if !m.domain_regexes.is_empty() {
        object.insert("domain_regex".into(), json!(m.domain_regexes));
    }
    if !m.ip_cidrs.is_empty() {
        object.insert("ip_cidr".into(), json!(m.ip_cidrs));
    }
    if !m.source_ip_cidrs.is_empty() {
        object.insert("source_ip_cidr".into(), json!(m.source_ip_cidrs));
    }
    let (ports, ranges) = super::parse_port_specs(&m.ports);
    if !ports.is_empty() {
        object.insert("port".into(), json!(ports));
    }
    if !ranges.is_empty() {
        object.insert("port_range".into(), json!(ranges));
    }
    let (source_ports, source_ranges) = super::parse_port_specs(&m.source_ports);
    if !source_ports.is_empty() {
        object.insert("source_port".into(), json!(source_ports));
    }
    if !source_ranges.is_empty() {
        object.insert("source_port_range".into(), json!(source_ranges));
    }
    if let Some(network) = network_str(m) {
        object.insert(
            "network".into(),
            json!(network.split(',').collect::<Vec<_>>()),
        );
    }
    if !m.process_names.is_empty() {
        object.insert("process_name".into(), json!(m.process_names));
    }
    if !m.process_paths.is_empty() {
        object.insert("process_path".into(), json!(m.process_paths));
    }
    if !m.inbound_tags.is_empty() {
        object.insert("inbound".into(), json!(m.inbound_tags));
    }
    if !m.protocols.is_empty() {
        object.insert("protocol".into(), json!(m.protocols));
    }
    let mut rule_sets: Vec<String> = m.rule_sets.clone();
    for geosite in &m.geosites {
        rule_sets.push(format!("geosite-{geosite}"));
    }
    for geoip in &m.geoips {
        rule_sets.push(format!("geoip-{geoip}"));
    }
    rule_sets.retain(|tag| compiled_rule_sets.contains(tag));
    if !rule_sets.is_empty() {
        object.insert("rule_set".into(), json!(rule_sets));
    }
    if object.is_empty() {
        return None;
    }
    let mut target = action_tag(CoreKind::SingBox, model, &rule.action)?;
    if target != "direct" && target != "block" && !compiled_outbounds.contains(&target) {
        warnings.push(format!(
            "规则“{}”引用的出站组不可用，已回退到默认代理出站",
            rule.name
        ));
        target = default_group.to_string();
    }
    if target == "block" {
        object.insert("action".into(), json!("reject"));
    } else {
        object.insert("outbound".into(), json!(target));
    }
    Some(Value::Object(object))
}

fn resolve_detour(model: &AppModel, raw: &str, default_group: &str) -> Option<String> {
    match raw.trim() {
        "proxy" | "default" => Some(default_group.to_string()),
        "direct" => Some("direct".into()),
        other => {
            if let Some(group) = model.group(other) {
                Some(group.tag())
            } else if let Some(node) = model.node(other) {
                Some(node.outbound_tag())
            } else if other.is_empty() {
                None
            } else {
                Some(other.to_string())
            }
        }
    }
}

fn split_server_address(address: &str, default_port: u16) -> (String, u16) {
    let address = address.trim();
    if let Some(rest) = address.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']')
    {
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return (host.to_string(), port);
    }
    if address.matches(':').count() == 1 {
        if let Some((host, port)) = address.rsplit_once(':') {
            if let Ok(port) = port.parse() {
                return (host.to_string(), port);
            }
        }
    }
    (address.to_string(), default_port)
}

fn dns_server_object(server: &crate::model::DnsServer, local_tag: &str) -> Option<Value> {
    use crate::model::DnsServerType;
    let mut object = Map::new();
    object.insert("tag".into(), json!(server.tag));
    match server.server_type {
        DnsServerType::FakeIp => return None,
        DnsServerType::Udp | DnsServerType::Tcp => {
            let address = server.address.trim();
            if address.is_empty() || matches!(address, "system" | "local") {
                object.insert("type".into(), json!("local"));
            } else {
                object.insert(
                    "type".into(),
                    json!(if server.server_type == DnsServerType::Tcp {
                        "tcp"
                    } else {
                        "udp"
                    }),
                );
                let (host, port) = split_server_address(address, 53);
                object.insert("server".into(), json!(host));
                if port != 53 {
                    object.insert("server_port".into(), json!(port));
                }
            }
        }
        DnsServerType::Tls => {
            let (host, port) = split_server_address(&server.address, 853);
            object.insert("type".into(), json!("tls"));
            object.insert("server".into(), json!(host));
            if port != 853 {
                object.insert("server_port".into(), json!(port));
            }
        }
        DnsServerType::Https | DnsServerType::Quic | DnsServerType::H3 => {
            let raw = server.display_address();
            let parsed = url::Url::parse(&raw).ok();
            let (host, port, path) = if let Some(url) = &parsed {
                (
                    url.host_str().unwrap_or_default().to_string(),
                    url.port_or_known_default()
                        .unwrap_or(match server.server_type {
                            DnsServerType::Https => 443,
                            _ => 853,
                        }),
                    url.path().to_string(),
                )
            } else {
                let (host, port) = split_server_address(&server.address, 443);
                (host, port, "/dns-query".to_string())
            };
            let kind = match server.server_type {
                DnsServerType::Https => "https",
                DnsServerType::Quic => "quic",
                _ => "h3",
            };
            let default_port = if server.server_type == DnsServerType::Https {
                443
            } else {
                853
            };
            object.insert("type".into(), json!(kind));
            object.insert("server".into(), json!(host));
            if port != default_port {
                object.insert("server_port".into(), json!(port));
            }
            if server.server_type == DnsServerType::Https && !path.is_empty() {
                object.insert("path".into(), json!(path));
            }
        }
    }
    if !object.contains_key("server") {
        // local server has no address; nothing else to add
    } else if let Some(host) = object.get("server").and_then(|v| v.as_str()) {
        if host.parse::<std::net::IpAddr>().is_err() {
            object.insert("domain_resolver".into(), json!(local_tag));
        }
    }
    Some(Value::Object(object))
}

fn dns_domain_matcher(sets: &super::DnsDomainSets) -> Option<Value> {
    let mut parts = Vec::new();
    if !sets.domains.is_empty() {
        parts.push(json!({"domain": sets.domains}));
    }
    if !sets.suffixes.is_empty() {
        parts.push(json!({"domain_suffix": sets.suffixes}));
    }
    if !sets.keywords.is_empty() {
        parts.push(json!({"domain_keyword": sets.keywords}));
    }
    if !sets.regexes.is_empty() {
        parts.push(json!({"domain_regex": sets.regexes}));
    }
    let mut rule_sets = sets.rule_sets.clone();
    for geosite in &sets.geosites {
        rule_sets.push(format!("geosite-{geosite}"));
    }
    if !rule_sets.is_empty() {
        parts.push(json!({"rule_set": rule_sets}));
    }
    match parts.len() {
        0 => None,
        1 => parts.into_iter().next(),
        _ => Some(json!({"type": "logical", "mode": "or", "rules": parts})),
    }
}

fn fake_ip_filter_matchers(
    filters: &[String],
    compiled_rule_sets: &std::collections::BTreeSet<String>,
    warnings: &mut Vec<String>,
) -> Vec<Value> {
    use crate::dns::{FakeIpFilterPattern, parse_fake_ip_filter_entry};

    let mut domains = Vec::new();
    let mut suffixes = Vec::new();
    let mut keywords = Vec::new();
    let mut regexes = Vec::new();
    let mut rule_sets = Vec::new();

    for raw in filters {
        match parse_fake_ip_filter_entry(raw) {
            Ok(FakeIpFilterPattern::Domain(v)) => domains.push(v),
            Ok(FakeIpFilterPattern::DomainSuffix(v)) => suffixes.push(v),
            Ok(FakeIpFilterPattern::DomainKeyword(v)) => keywords.push(v),
            Ok(FakeIpFilterPattern::DomainRegex(v)) => regexes.push(v),
            Ok(FakeIpFilterPattern::Geosite(name)) => rule_sets.push(format!("geosite-{name}")),
            Ok(FakeIpFilterPattern::RuleSet(tag)) => rule_sets.push(tag),
            Err(err) => warnings.push(format!("已跳过无效的 Fake-IP 过滤规则：{err}")),
        }
    }

    let mut matchers = Vec::new();
    if !domains.is_empty() {
        matchers.push(json!({"domain": domains}));
    }
    if !suffixes.is_empty() {
        matchers.push(json!({"domain_suffix": suffixes}));
    }
    if !keywords.is_empty() {
        matchers.push(json!({"domain_keyword": keywords}));
    }
    if !regexes.is_empty() {
        matchers.push(json!({"domain_regex": regexes}));
    }
    rule_sets.retain(|tag| compiled_rule_sets.contains(tag));
    if !rule_sets.is_empty() {
        matchers.push(json!({"rule_set": rule_sets}));
    }
    matchers
}

fn is_singbox_at_least(version: Option<&semver::Version>, major: u64, minor: u64) -> bool {
    version.is_some_and(|v| (v.major, v.minor) >= (major, minor))
}

fn use_http_client_rule_set(version: Option<&semver::Version>) -> bool {
    version.is_none_or(|v| (v.major, v.minor) >= (1, 14))
}

fn singbox_dns_strategy(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "prefer_ipv4" | "useipv4" | "use_ipv4" => Some("prefer_ipv4"),
        "prefer_ipv6" | "useipv6" | "use_ipv6" => Some("prefer_ipv6"),
        "ipv4_only" | "ipv4" => Some("ipv4_only"),
        "ipv6_only" | "ipv6" => Some("ipv6_only"),
        "auto" | "useip" => Some("prefer_ipv4"),
        _ => None,
    }
}

fn apply_singbox_dns_rule_extras(
    rule: &mut Value,
    server: &crate::model::DnsServer,
    compiled_rule_sets: &std::collections::BTreeSet<String>,
    direct_fakeip: bool,
    core_version: Option<&semver::Version>,
    warnings: &mut Vec<String>,
) {
    let legacy_allowed = !direct_fakeip && !is_singbox_at_least(core_version, 1, 15);
    if let Some(strategy) = server.strategy.as_deref().and_then(singbox_dns_strategy) {
        if legacy_allowed {
            if let Some(obj) = rule.as_object_mut() {
                obj.insert("action".into(), json!("route"));
                obj.insert("strategy".into(), json!(strategy));
            }
        } else {
            warnings.push(format!(
                "DNS 服务器“{}”的解析策略在当前 sing-box DNS 规则模式下已忽略",
                server.tag
            ));
        }
    }
    if !server.expect_ips.is_empty() {
        if !legacy_allowed {
            warnings.push(format!(
                "DNS 服务器“{}”的 expect_ips 在当前 sing-box DNS 模式下无法安全生效，已忽略",
                server.tag
            ));
            return;
        }
        let mut ip_cidrs = Vec::new();
        let mut geoip_sets = Vec::new();
        let mut ip_is_private = false;
        for entry in &server.expect_ips {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(code) = trimmed
                .strip_prefix("geoip:")
                .or_else(|| trimmed.strip_prefix("GEOIP:"))
            {
                let code = code.trim().to_ascii_lowercase();
                if code == "private" {
                    ip_is_private = true;
                } else if !code.is_empty() {
                    let tag = format!("geoip-{code}");
                    if compiled_rule_sets.contains(&tag) {
                        geoip_sets.push(tag);
                    }
                }
            } else if trimmed.parse::<ipnet::IpNet>().is_ok() {
                ip_cidrs.push(trimmed.to_string());
            } else if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
                let prefix = if ip.is_ipv4() { 32 } else { 128 };
                ip_cidrs.push(format!("{ip}/{prefix}"));
            }
        }
        if let Some(obj) = rule.as_object_mut() {
            if !ip_cidrs.is_empty() {
                obj.insert("ip_cidr".into(), json!(ip_cidrs));
            }
            if ip_is_private {
                obj.insert("ip_is_private".into(), json!(true));
            }
            if !geoip_sets.is_empty() {
                let mut sets: Vec<String> = obj
                    .get("rule_set")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                for tag in geoip_sets {
                    if !sets.contains(&tag) {
                        sets.push(tag);
                    }
                }
                obj.insert("rule_set".into(), json!(sets));
            }
        }
    }
}

fn build_dns(
    model: &AppModel,
    default_group: &str,
    compiled_outbounds: &std::collections::BTreeSet<String>,
    compiled_rule_sets: &std::collections::BTreeSet<String>,
    warnings: &mut Vec<String>,
    mesh_transport: bool,
    ipv4_only: bool,
    core_version: Option<&semver::Version>,
) -> (Value, String) {
    let mut servers: Vec<Value> = Vec::new();
    let mut rules: Vec<Value> = Vec::new();
    let fake_enabled = model.dns.fake_ip;
    let direct_fakeip = fake_enabled && model.work_mode == crate::model::WorkMode::Direct;

    // Bootstrap proxy endpoints and encrypted resolver hostnames without cycles.
    let local = model.dns.servers.iter().find(|s| {
        if mesh_transport {
            return s.tag == super::mesh::BOOTSTRAP_DNS;
        }
        !s.requires_proxy()
            && matches!(
                s.server_type,
                crate::model::DnsServerType::Udp | crate::model::DnsServerType::Tcp
            )
            && (matches!(s.address.trim(), "system" | "local")
                || s.tag == "local"
                    && split_server_address(&s.address, 53)
                        .0
                        .parse::<std::net::IpAddr>()
                        .is_ok())
    });
    let local_tag = local.map(|s| s.tag.clone()).unwrap_or_else(|| {
        let mut tag = String::from("local");
        while model.dns.servers.iter().any(|s| s.tag == tag) {
            tag.push('-');
        }
        tag
    });

    let mut fake_tag = String::from("fakeip");
    if fake_enabled {
        while model
            .dns
            .servers
            .iter()
            .any(|s| !s.is_fakeip() && s.tag == fake_tag)
        {
            fake_tag.push('-');
        }
        let range = if model.dns.fake_ip_range.trim().is_empty() {
            "198.18.0.0/15"
        } else {
            model.dns.fake_ip_range.trim()
        };
        servers.push(json!({
            "type": "fakeip",
            "tag": fake_tag,
            "inet4_range": range,
            "inet6_range": "fc00::/18"
        }));
    }

    for server in &model.dns.servers {
        if server.is_fakeip() {
            continue;
        }
        let Some(mut entry) = dns_server_object(server, &local_tag) else {
            continue;
        };
        if let Some(target) = &server.detour {
            if let Some(detour) = resolve_detour(model, target, default_group) {
                if detour != "direct" {
                    let effective = if compiled_outbounds.contains(&detour) {
                        detour
                    } else {
                        warnings.push(format!(
                            "DNS 服务器“{}”引用的出站组不可用，已回退到默认代理出站",
                            server.tag
                        ));
                        default_group.to_string()
                    };
                    if effective != "direct" && compiled_outbounds.contains(&effective) {
                        entry["detour"] = json!(effective);
                    }
                }
            }
        }
        if let Some(subnet) = &server.client_subnet {
            entry["client_subnet"] = json!(subnet);
        }
        servers.push(entry);
    }

    if local.is_none() {
        servers.push(json!({"type": "local", "tag": local_tag}));
    }

    // Node server domains must resolve without the proxy, otherwise a
    // proxy-detoured remote DNS creates a bootstrap loop.
    for node in model
        .nodes
        .iter()
        .filter(|n| n.enabled && !n.is_chain() && !n.server.trim().is_empty())
    {
        if node.server.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        rules.push(json!({
            "domain": [node.server.clone()],
            "server": local_tag
        }));
    }

    // A hosts resolver handles A and AAAA independently, including NODATA.
    if !model.dns.hosts.is_empty() {
        let mut tag = "xrose-hosts".to_string();
        while servers.iter().any(|server| server["tag"] == tag) {
            tag.push('-');
        }
        let mut hosts = std::collections::BTreeMap::new();
        for (domain, addresses) in &model.dns.hosts {
            let valid: Vec<std::net::IpAddr> =
                addresses.iter().filter_map(|v| v.parse().ok()).collect();
            if valid.len() != addresses.len() {
                warnings.push(format!(
                    "Hosts 中「{domain}」的无效 IP 地址已跳过，请检查地址"
                ));
            }
            if !valid.is_empty() && !domain.is_empty() {
                hosts.insert(domain, valid);
            }
        }
        if !hosts.is_empty() {
            rules.insert(0, json!({"domain": hosts.keys().collect::<Vec<_>>(), "action":"route", "server": tag}));
            servers.push(json!({"type": "hosts", "tag": tag, "predefined": hosts}));
        }
    }

    let final_tag = model
        .dns
        .final_server
        .as_ref()
        .filter(|tag| !tag.is_empty())
        .filter(|tag| {
            model
                .dns
                .servers
                .iter()
                .any(|s| &s.tag == *tag && !s.is_fakeip())
                || **tag == local_tag
        })
        .cloned()
        .unwrap_or_else(|| local_tag.clone());

    let final_server_strategy = model
        .dns
        .servers
        .iter()
        .find(|s| s.tag == final_tag && !s.is_fakeip())
        .and_then(|s| s.strategy.as_deref())
        .and_then(singbox_dns_strategy);
    let strategy = if ipv4_only {
        "ipv4_only"
    } else {
        match model.routing.domain_strategy {
            DomainStrategy::PreferIpv4
            | DomainStrategy::IpIfNonMatch
            | DomainStrategy::IpOnDemand => "prefer_ipv4",
            DomainStrategy::PreferIpv6 => "prefer_ipv6",
            DomainStrategy::AsIs => final_server_strategy.unwrap_or("prefer_ipv4"),
        }
    };

    let filter_matchers = if fake_enabled {
        fake_ip_filter_matchers(&model.dns.fake_ip_filter, compiled_rule_sets, warnings)
    } else {
        Vec::new()
    };

    for server in &model.dns.servers {
        if server.is_fakeip() {
            continue;
        }
        if server.domains.is_empty() {
            if !server.expect_ips.is_empty() {
                warnings.push(format!(
                    "DNS 服务器“{}”未限定域名，sing-box 不支持对其单独过滤 expect_ips，已忽略",
                    server.tag
                ));
            }
            continue;
        }
        let mut sets = split_dns_domains(&server.domains);
        sets.rule_sets
            .retain(|tag| compiled_rule_sets.contains(tag));
        sets.geosites
            .retain(|name| compiled_rule_sets.contains(&format!("geosite-{name}")));
        if sets.domains.is_empty()
            && sets.suffixes.is_empty()
            && sets.keywords.is_empty()
            && sets.regexes.is_empty()
            && sets.geosites.is_empty()
            && sets.rule_sets.is_empty()
        {
            continue;
        }
        let goes_through_proxy = server
            .detour
            .as_deref()
            .and_then(|d| resolve_detour(model, d, default_group))
            .map(|d| {
                let effective = if d == "direct" || compiled_outbounds.contains(&d) {
                    d
                } else {
                    default_group.to_string()
                };
                effective != "direct" && effective == default_group
            })
            .unwrap_or(false);
        let mut server_rule = dns_server_rule(&sets, &server.tag);
        apply_singbox_dns_rule_extras(
            &mut server_rule,
            server,
            compiled_rule_sets,
            direct_fakeip,
            core_version,
            warnings,
        );
        if ipv4_only && server_rule.get("strategy").is_some() {
            server_rule["strategy"] = json!("ipv4_only");
        }
        if fake_enabled && goes_through_proxy {
            if filter_matchers.is_empty() {
                rules.push(dns_server_rule(&sets, &fake_tag));
            } else if let Some(server_matcher) = dns_domain_matcher(&sets) {
                let mut and_rules = vec![server_matcher];
                for matcher in &filter_matchers {
                    let mut inverted = matcher.clone();
                    if let Some(obj) = inverted.as_object_mut() {
                        obj.insert("invert".into(), json!(true));
                    }
                    and_rules.push(inverted);
                }
                rules.push(json!({
                    "type": "logical",
                    "mode": "and",
                    "rules": and_rules,
                    "action": "route",
                    "server": fake_tag
                }));
                rules.push(server_rule);
            }
        } else {
            rules.push(server_rule);
        }
    }

    if direct_fakeip {
        for matcher in &filter_matchers {
            let mut rule = matcher.clone();
            if let Some(obj) = rule.as_object_mut() {
                obj.insert("action".into(), json!("route"));
                obj.insert("server".into(), json!(&final_tag));
            }
            rules.push(rule);
        }
        rules.push(json!({"query_type": ["A", "AAAA"], "action": "route", "server": fake_tag}));
    }

    if ipv4_only {
        // Return local NODATA for AAAA queries ahead of internet DNS rules while
        // keeping private mesh DNS suffix rules (prepended later) unaffected.
        rules.insert(
            0,
            json!({
                "query_type": ["AAAA"],
                "action": "predefined",
                "rcode": "NOERROR",
                "answer": []
            }),
        );
    }

    let mut dns = json!({
        "servers": servers,
        "rules": rules,
        "final": final_tag,
        "strategy": strategy
    });
    if model.dns.independent_cache && !is_singbox_at_least(core_version, 1, 15) {
        dns["independent_cache"] = json!(true);
    }
    (dns, local_tag)
}

#[cfg(test)]
mod tests {
    #[test]
    fn mesh_exit_policy_preserves_services_and_subnets_and_handles_peer_dns() {
        use crate::mesh::{ExitBridge, MeshProfile, MeshProvider, MeshSecret};
        let profile = MeshProfile {
            provider: MeshProvider::Tailscale,
            advertise_exit_node: true,
            advertised_subnets: vec!["192.0.2.0/24".into()],
            ..Default::default()
        };
        let mut config = super::compile_mesh(
            &profile,
            std::path::Path::new("fixture"),
            19090,
            "fixture",
            (19091, "fixture"),
        )
        .unwrap();
        super::allow_mesh_services(&mut config, "127.0.0.1:19092".parse().unwrap(), "fixture");
        super::route_mesh_exit(
            &mut config,
            &ExitBridge {
                port: 19093,
                password: MeshSecret("fixture-secret-only".into()),
            },
        );
        let rules = config["route"]["rules"].as_array().unwrap();
        let service = rules
            .iter()
            .position(|rule| rule["outbound"] == "mesh-services")
            .unwrap();
        let subnet = rules
            .iter()
            .position(|rule| {
                rule["inbound"] == "mesh-ts"
                    && rule["ip_cidr"] == serde_json::json!(["192.0.2.0/24"])
            })
            .unwrap();
        let policy = rules
            .iter()
            .position(|rule| rule["outbound"] == "mesh-exit-policy")
            .unwrap();
        let reject = rules
            .iter()
            .position(|rule| rule["inbound"] == "mesh-ts" && rule["action"] == "reject")
            .unwrap();
        assert!(service < policy && subnet < policy && policy < reject);
        assert!(!rules.iter().any(|rule| {
            rule["outbound"] == "direct"
                && rule["ip_cidr"]
                    .as_array()
                    .is_some_and(|nets| nets.contains(&serde_json::json!("0.0.0.0/0")))
        }));
        assert_eq!(config["dns"]["rules"][0]["inbound"], "mesh-ts");
        assert_eq!(config["dns"]["rules"][0]["server"], "mesh-exit-policy-dns");
        let dns = config["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|server| server["tag"] == "mesh-exit-policy-dns")
            .unwrap();
        assert_eq!(dns["detour"], "mesh-exit-policy");
        let outbound = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|outbound| outbound["tag"] == "mesh-exit-policy")
            .unwrap();
        assert_eq!(outbound["server"], "127.0.0.1");
        assert_eq!(outbound["password"], "fixture-secret-only");
    }

    #[test]
    fn mesh_service_forward_matches_only_own_endpoint_and_selected_port() {
        use crate::mesh::{ForwardProtocol, MeshProfile, MeshProvider, ServiceForward};
        let profile = MeshProfile {
            provider: MeshProvider::Tailscale,
            service_forwards: vec![
                ServiceForward {
                    protocol: ForwardProtocol::Tcp,
                    port: 18080,
                    target: "192.0.2.10:80".parse().unwrap(),
                    http: None,
                },
                ServiceForward {
                    protocol: ForwardProtocol::Udp,
                    port: 15353,
                    target: "[::1]:5353".parse().unwrap(),
                    http: None,
                },
            ],
            ..Default::default()
        };
        let mut config = super::compile_mesh(
            &profile,
            std::path::Path::new("fixture"),
            19090,
            "fixture",
            (19091, "fixture"),
        )
        .unwrap();
        assert_eq!(
            config["endpoints"][0]["advertise_routes"],
            serde_json::json!([])
        );
        super::allow_mesh_services(&mut config, "127.0.0.1:19092".parse().unwrap(), "fixture");
        let rules = config["route"]["rules"].as_array().unwrap();
        let rule = &rules[0];
        assert_eq!(rule["inbound"], "mesh-ts");
        assert_eq!(
            rule["ip_cidr"],
            serde_json::json!(["127.0.0.1/32", "::1/128"])
        );
        assert_eq!(rule["outbound"], "mesh-services");
        assert!(rule.get("override_address").is_none());
        let mut empty = profile.clone();
        empty.service_forwards.clear();
        let mut unchanged = super::compile_mesh(
            &empty,
            std::path::Path::new("fixture"),
            19090,
            "fixture",
            (19091, "fixture"),
        )
        .unwrap();
        super::allow_mesh_services(
            &mut unchanged,
            "127.0.0.1:19092".parse().unwrap(),
            "fixture",
        );
        assert_eq!(config, unchanged);
        assert!(
            rules
                .iter()
                .any(|r| r["inbound"] == "mesh-ts" && r["action"] == "reject")
        );
    }
    #[test]
    fn managed_route_pins_an_eligible_node_and_keeps_other_groups_idle() {
        let (mut model, settings, ctx) = sample();
        let unavailable = model.nodes[0].id.clone();
        model.nodes[0].enabled = false;
        let valid = Node::new("可用节点", Protocol::Socks, "candidate.example", 1080);
        model.add_nodes([valid.clone()]);
        for g in &mut model.groups {
            g.kind = GroupKind::Fallback;
            g.switch_policy = Default::default();
            g.selected = Some(unavailable.clone());
        }
        let compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        assert_eq!(compiled.managed_groups.len(), 1);
        assert_eq!(compiled.managed_groups[0].id, "proxy");
        assert_eq!(compiled.managed_groups[0].members, [valid.id.clone()]);
        let outbound = compiled.json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "group-proxy")
            .unwrap();
        assert_eq!(outbound["type"], "selector");
        assert_eq!(outbound["outbounds"], json!([valid.outbound_tag()]));
        assert_eq!(outbound["default"], valid.outbound_tag());
    }

    #[test]
    fn vpn_endpoints_groups_dns_and_version_degradation() {
        let (mut model, settings, mut ctx) = sample();
        let existing = model.groups[0].members[0].clone();
        let mut vpn = crate::model::NodeDraft {
            protocol: Protocol::Openconnect,
            server: "vpn.example".into(),
            username: "fixture".into(),
            password: "fake-password".into(),
            ..Default::default()
        }
        .into_node(CoreKind::SingBox)
        .unwrap();
        vpn.name = "office".into();
        model.groups[0].members.push(vpn.id.clone());
        model.groups[0].selected = Some(vpn.id.clone());
        model.nodes.push(vpn.clone());
        let compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        assert_eq!(compiled.json["endpoints"][0]["type"], "openconnect");
        assert!(
            compiled.json["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["type"] == "openconnect" && s["endpoint"] == vpn.outbound_tag())
        );
        assert_eq!(
            compiled.json["dns"]["rules"][0]["preferred_by"],
            format!("vpn-dns-{}", vpn.id)
        );
        let probe = compile_probe(&vpn, 18080).unwrap();
        assert_eq!(probe["endpoints"][0]["type"], "openconnect");
        assert!(probe["outbounds"].as_array().unwrap().is_empty());
        ctx.core_version = Some(semver::Version::new(1, 13, 0));
        let degraded = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        assert_eq!(degraded.default_proxy.node.as_ref(), Some(&existing));
        assert!(
            degraded
                .warnings
                .iter()
                .any(|s| s.contains("已跳过") && s.contains("1.14"))
        );
        assert!(
            !degraded
                .to_pretty_string()
                .unwrap()
                .contains(&vpn.outbound_tag())
        );
        assert!(
            degraded
                .to_pretty_string()
                .unwrap()
                .contains(&model.node(&existing).unwrap().outbound_tag())
        );
        let xray = crate::adapters::XrayAdapter
            .compile(&model, &settings, &ctx)
            .unwrap();
        assert_eq!(xray.default_proxy.node.as_ref(), Some(&existing));
        assert!(xray.warnings.iter().any(|s| s.contains("OpenConnect")));
        assert!(
            !xray
                .to_pretty_string()
                .unwrap()
                .contains(&vpn.outbound_tag())
        );
    }

    #[test]
    fn wireguard_compiles_with_credentials_and_probe() {
        let (mut model, settings, ctx) = sample();
        let mut wg = Node::new("fixture wg", Protocol::Wireguard, "2001:db8::1", 51820);
        wg.credentials.wireguard = Some(crate::model::WireguardOptions {
            private_key: crate::util::encode_base64(&[1; 32]),
            public_key: crate::util::encode_base64(&[2; 32]),
            pre_shared_key: crate::util::encode_base64(&[3; 32]),
            addresses: vec!["10.0.0.2/32".into(), "fd00::2/128".into()],
            reserved: [1, 2, 3],
            ..Default::default()
        });
        model.nodes.clear();
        for group in &mut model.groups {
            group.members.clear();
            group.selected = None;
        }
        model.add_nodes([wg.clone()]);
        let compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let probe = super::super::compile_probe(CoreKind::SingBox, &wg, 12345).unwrap();
        let ep = &compiled.json["endpoints"][0];
        assert_eq!(
            ep["private_key"],
            wg.credentials.wireguard.as_ref().unwrap().private_key
        );
        assert_eq!(ep["peers"][0]["reserved"], json!([1, 2, 3]));
        assert_eq!(ep["peers"][0]["address"], "2001:db8::1");
        assert_eq!(probe["endpoints"][0], *ep);
        assert!(probe["outbounds"].as_array().unwrap().is_empty());
        let imported = crate::subscription::parse::parse_singbox_json(&compiled.json);
        assert_eq!(
            imported.nodes[0].credentials.wireguard,
            wg.credentials.wireguard
        );
    }
    #[test]
    fn custom_group_order_and_enabled_state_reach_compiler() {
        let (mut model, settings, ctx) = sample();
        model.routing.rules.clear();
        for (name, enabled) in [
            ("first.example", true),
            ("disabled.example", false),
            ("last.example", true),
        ] {
            model
                .routing
                .rule_groups
                .push(crate::model::RouteRuleGroup {
                    name: name.into(),
                    enabled,
                    rules: vec![crate::model::RouteRule::new(
                        name,
                        crate::model::Matchers {
                            domains: vec![name.into()],
                            ..Default::default()
                        },
                        crate::model::RouteAction::direct(),
                    )],
                    ..Default::default()
                });
        }
        let compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let rules = compiled.json["route"]["rules"].as_array().unwrap();
        let domains: Vec<_> = rules
            .iter()
            .filter_map(|r| r["domain"][0].as_str())
            .collect();
        assert_eq!(domains, ["first.example", "last.example"]);
    }

    #[test]
    fn anytls_emits_required_tls_and_private_probe_route() {
        let mut node = Node::new("test", Protocol::Anytls, "example.com", 443);
        node.credentials.password = Some("fake".into());
        node.credentials.anytls = Some(crate::model::AnytlsOptions {
            idle_session_timeout: Some("40s".into()),
            min_idle_session: Some(3),
            ..Default::default()
        });
        node.tls.server_name = Some("tls.example.com".into());
        let (mut model, settings, ctx) = sample();
        model.add_nodes(vec![node.clone()]);
        let compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let outbound = compiled.json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["type"] == "anytls")
            .unwrap();
        assert_eq!(outbound["password"], "fake");
        assert_eq!(outbound["idle_session_timeout"], "40s");
        assert_eq!(outbound["min_idle_session"], 3);
        assert_eq!(outbound["tls"]["enabled"], true);
        assert_eq!(outbound["tls"]["server_name"], "tls.example.com");
        assert!(outbound.get("transport").is_none());
        let probe = super::super::compile_probe(CoreKind::SingBox, &node, 12345).unwrap();
        assert_eq!(probe["outbounds"].as_array().unwrap().len(), 1);
        assert_eq!(probe["route"]["final"], node.outbound_tag());
        assert_eq!(probe["route"]["auto_detect_interface"], true);
        assert_eq!(probe["inbounds"][0]["listen"], "127.0.0.1");
        assert!(probe.get("experimental").is_none());
        assert!(probe["route"].get("rules").is_none());
        node.credentials.password = None;
        assert!(super::super::compile_probe(CoreKind::SingBox, &node, 12345).is_err());
    }

    use super::*;
    use crate::model::{AppModel, Node, Protocol};
    use crate::settings::Settings;

    fn sample() -> (AppModel, Settings, CompileContext) {
        let mut model = AppModel {
            work_mode: crate::model::WorkMode::Proxy,
            dns: crate::model::DnsConfig::default(),
            ..Default::default()
        };
        model.apply_preset(crate::model::RoutePreset::BypassMainland);
        let mut node = Node::new("n", Protocol::Vless, "example.com", 443);
        node.credentials.uuid = Some("11111111-2222-3333-4444-555555555555".into());
        node.tls.enabled = true;
        model.add_nodes(vec![node]);
        let settings = Settings::default();
        let ctx = CompileContext::new(
            &settings,
            std::path::PathBuf::from("/tmp/xrose-test-data"),
            std::path::PathBuf::from("/tmp/xrose-test-run"),
        );
        (model, settings, ctx)
    }

    #[test]
    fn legacy_front_node_and_update_proxy_do_not_chain_vless_outbounds() {
        let (mut model, mut settings, ctx) = sample();
        let front = Node::new("Fixture", Protocol::Socks, "front.example.invalid", 1080);
        let front_id = front.id.clone();
        model.add_nodes([front]);
        let mut old_profile = serde_json::to_value(&model).unwrap();
        old_profile["front_proxy"] = json!(front_id);
        let mut model: AppModel = serde_json::from_value(old_profile).unwrap();
        settings.update_proxy =
            crate::updates::Socks5Proxy::parse("socks5://localhost:1080").unwrap();
        settings.tun_enabled = true;
        settings.sync_inbounds(&mut model);
        for core in CoreKind::all() {
            let config = super::super::adapter_for(core)
                .compile(&model, &settings, &ctx)
                .unwrap();
            let outbounds = config.json["outbounds"].as_array().unwrap();
            let target = outbounds
                .iter()
                .find(|o| o["type"] == "vless" || o["protocol"] == "vless")
                .unwrap();
            assert!(target.get("detour").is_none());
            assert!(
                target["streamSettings"]["sockopt"]
                    .get("dialerProxy")
                    .is_none()
            );
        }
    }

    #[test]
    fn compiles_modern_dns_and_route() {
        let (model, settings, ctx) = sample();
        let compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let json = &compiled.json;
        let servers = json["dns"]["servers"].as_array().unwrap();
        assert!(servers.iter().any(|s| s["type"] == "fakeip"));
        assert!(servers.iter().all(|s| s.get("address").is_none()));
        assert_eq!(json["route"]["default_domain_resolver"], "local");
        assert!(json["route"].get("rule_set").is_some());
        assert_eq!(
            json["route"]["find_process"],
            cfg!(any(
                target_os = "linux",
                target_os = "windows",
                target_os = "macos"
            ))
        );
        let outbounds = json["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().all(|o| o["tag"] != "block"));
        assert!(!json.to_string().contains("geoip\""));
        assert!(!json.to_string().contains("geosite\""));
    }

    #[test]
    fn fake_ip_filter_compiles_logical_bypass_rules_and_collects_rule_sets() {
        let (mut model, settings, ctx) = sample();
        model.dns.fake_ip = true;
        model.dns.fake_ip_filter = vec![
            "*.lan".into(),
            "localhost".into(),
            "stun.l.google.com".into(),
            "*.stun.*.*".into(),
            "keyword:turn".into(),
            "geosite:private".into(),
        ];
        model.routing.rule_sets.push(crate::model::RuleSet {
            id: crate::util::new_id("ruleset"),
            tag: "geosite-private".into(),
            url: "https://rules.example.org/geosite-private.srs".into(),
            format: crate::model::RuleSetFormat::Binary,
            download_detour: false,
            update_interval_hours: 168,
        });

        let required = super::super::required_rule_sets(&model);
        assert!(required.iter().any(|s| s.tag == "geosite-private"));

        let compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        assert!(compiled.warnings.is_empty(), "{:?}", compiled.warnings);
        let rules = compiled.json["dns"]["rules"].as_array().unwrap();
        let fakeip_rule_pos = rules
            .iter()
            .position(|r| r["type"] == "logical" && r["mode"] == "and" && r["server"] == "fakeip")
            .unwrap();
        let remote_rule_pos = rules
            .iter()
            .position(|r| {
                r["server"] == "remote" && r["rule_set"] == json!(["geosite-geolocation-!cn"])
            })
            .unwrap();
        assert!(fakeip_rule_pos < remote_rule_pos);
        let and_rules = rules[fakeip_rule_pos]["rules"].as_array().unwrap();
        assert!(and_rules.iter().any(|r| {
            r["invert"] == true
                && r["domain"]
                    .as_array()
                    .is_some_and(|d| d.contains(&json!("stun.l.google.com")))
        }));
        assert!(and_rules.iter().any(|r| {
            r["invert"] == true
                && r["domain_suffix"]
                    .as_array()
                    .is_some_and(|d| d.contains(&json!("lan")))
        }));
        assert!(and_rules.iter().any(|r| {
            r["invert"] == true
                && r["domain_keyword"]
                    .as_array()
                    .is_some_and(|d| d.contains(&json!("turn")))
        }));
        assert!(and_rules.iter().any(|r| {
            r["invert"] == true && r["domain_regex"].as_array().is_some_and(|d| !d.is_empty())
        }));
        assert!(and_rules.iter().any(|r| {
            r["invert"] == true
                && r["rule_set"]
                    .as_array()
                    .is_some_and(|d| d.contains(&json!("geosite-private")))
        }));

        // Direct mode routes filtered domains to the real final DNS before fakeip catch-all.
        model.work_mode = crate::model::WorkMode::Direct;
        let direct_compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let direct_rules = direct_compiled.json["dns"]["rules"].as_array().unwrap();
        let filter_pos = direct_rules
            .iter()
            .position(|r| r["server"] == "local" && r["domain"].is_array())
            .unwrap();
        let catch_all_pos = direct_rules
            .iter()
            .position(|r| r["server"] == "fakeip" && r["query_type"] == json!(["A", "AAAA"]))
            .unwrap();
        assert!(filter_pos < catch_all_pos);
    }

    #[test]
    fn mesh_precedes_fake_ip_and_preserves_original_tun_intent() {
        use crate::mesh::coexist::{CoexistencePlan, MeshDns, MeshRoute};
        let (mut model, settings, mut ctx) = sample();
        let tun = model
            .inbounds
            .iter_mut()
            .find(|i| i.kind == InboundKind::Tun)
            .unwrap();
        tun.enabled = true;
        tun.tun.strict_route = true;
        tun.tun.route_exclude_addresses.push("192.0.2.0/24".into());
        let original = serde_json::to_value(&model).unwrap();
        ctx.mesh = CoexistencePlan {
            active: true,
            routes: vec![MeshRoute {
                cidr: "100.64.0.0/10".into(),
                interface: "xrose-mesh-ts-test".into(),
            }],
            dns: vec![MeshDns {
                suffix: "example.ts.net".into(),
                address: "127.0.0.153".into(),
            }],
        };
        let compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let tun = compiled.json["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["type"] == "tun")
            .unwrap();
        assert!(
            tun["route_exclude_address"]
                .as_array()
                .unwrap()
                .contains(&json!("100.64.0.0/10"))
        );
        assert!(
            tun["route_exclude_address"]
                .as_array()
                .unwrap()
                .contains(&json!("192.0.2.0/24"))
        );
        assert_eq!(tun["strict_route"], json!(true));
        assert_eq!(
            compiled.json["dns"]["rules"][0]["server"],
            "xrose-mesh-dns-0"
        );
        assert_eq!(compiled.json["route"]["rules"][0]["action"], "resolve");
        assert_eq!(serde_json::to_value(&model).unwrap(), original);
        ctx.mesh = Default::default();
        let restored = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let tun = restored.json["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["type"] == "tun")
            .unwrap();
        assert_eq!(tun["strict_route"], true);
    }

    #[test]
    fn tailscale_scopes_routes_before_starting_and_has_no_exit() {
        let p = crate::mesh::MeshProfile {
            provider: crate::mesh::MeshProvider::Tailscale,
            remote_subnets: vec!["192.168.50.0/24".into()],
            ..Default::default()
        };
        let json = compile_mesh(
            &p,
            Path::new("mesh-test"),
            19090,
            "fake-key",
            (19091, "fixture-forward"),
        )
        .unwrap();
        assert_eq!(json["endpoints"][0]["system_interface"], false);
        assert_eq!(json["endpoints"][0]["advertise_exit_node"], false);
        assert_eq!(json["endpoints"][0]["advertise_routes"], json!([]));
        assert_eq!(json["route"]["auto_detect_interface"], !cfg!(windows));
        let tun = &json["inbounds"][1];
        assert_eq!(tun["strict_route"], false);
        assert_eq!(
            tun["route_address"],
            json!(["100.64.0.0/10", "fd7a:115c:a1e0::/48", "192.168.50.0/24"])
        );
        assert_eq!(json["services"][0]["listen"], "127.0.0.1");
        assert_eq!(json["services"][0]["secret"], "fake-key");
    }

    #[test]
    fn mesh_exit_gateway_forwarding_and_subnet_publication() {
        use crate::mesh::{MeshProfile, MeshProvider, MeshSecret, PortForward};
        let mut p = MeshProfile {
            provider: MeshProvider::Tailscale,
            exit_node: "100.64.1.1".into(),
            outbound_port: 19081,
            outbound_secret: MeshSecret("fixture-secret".into()),
            advertised_subnets: vec!["192.168.50.0/24".into()],
            port_forwards: vec![PortForward::parse("udp://127.0.0.1:5533/100.64.1.2:53").unwrap()],
            ..Default::default()
        };
        let config = compile_mesh(
            &p,
            Path::new("fixture"),
            19090,
            "fixture-api",
            (19091, "fixture-forward"),
        )
        .unwrap();
        assert_eq!(config["endpoints"][0]["exit_node"], "100.64.1.1");
        assert_eq!(config["route"]["auto_detect_interface"], true);
        assert_eq!(
            config["dns"]["servers"][1]["accept_default_resolvers"],
            true
        );
        assert_eq!(config["endpoints"][0]["exit_node_allow_lan_access"], false);
        assert_eq!(
            config["endpoints"][0]["advertise_routes"],
            json!(["192.168.50.0/24"])
        );
        assert_eq!(
            config["inbounds"][2]["users"][0]["password"],
            "fixture-secret"
        );
        assert_eq!(config["inbounds"][3]["listen"], "127.0.0.1");
        assert_eq!(
            config["inbounds"][3]["users"][0]["password"],
            "fixture-forward"
        );
        assert_eq!(config["route"]["rules"][0]["outbound"], "mesh-ts");
        assert!(
            !config["inbounds"][1]["route_address"]
                .as_array()
                .unwrap()
                .contains(&json!("0.0.0.0/0"))
        );
        p.exit_node.clear();
        p.outbound_port = 0;
        p.advertise_exit_node = true;
        let config = compile_mesh(
            &p,
            Path::new("fixture"),
            19090,
            "fixture-api",
            (19091, "fixture-forward"),
        )
        .unwrap();
        assert_eq!(config["endpoints"][0]["advertise_exit_node"], true);
        assert!(
            config["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["inbound"] == "mesh-ts" && r["outbound"] == "direct")
        );
        assert!(
            !config["inbounds"][1]["route_address"]
                .as_array()
                .unwrap()
                .contains(&json!("0.0.0.0/0"))
        );
    }

    #[test]
    fn rejects_missing_nodes() {
        let mut model = AppModel {
            work_mode: crate::model::WorkMode::Proxy,
            ..Default::default()
        };
        model.nodes.clear();
        let settings = Settings::default();
        let ctx = CompileContext::new(
            &settings,
            std::path::PathBuf::from("/tmp/xrose-test-data"),
            std::path::PathBuf::from("/tmp/xrose-test-run"),
        );
        assert!(SingBoxAdapter.compile(&model, &settings, &ctx).is_err());
    }

    #[test]
    fn selector_uses_singbox_native_type() {
        let (mut model, settings, ctx) = sample();
        let mut group = crate::model::OutboundGroup::new("测速组", GroupKind::UrlTest);
        group.members = model.groups[0].members.clone();
        let group_id = group.id.clone();
        model.groups.push(group);
        let compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let outbounds = compiled.json["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().any(|o| o["type"] == "selector"));
        assert!(outbounds.iter().any(|o| o["type"] == "urltest"));

        let second = Node::new("备用", Protocol::Socks, "backup.example", 1080);
        model.add_nodes([second.clone()]);
        let group = model.group_mut(&group_id).unwrap();
        group.members.push(second.id.clone());
        group.selected = Some(second.id.clone());
        group.switch_policy.mode = crate::model::SwitchMode::Off;
        let tag = group.tag();
        model.default_group = Some(group_id);
        let manual = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        assert!(manual.managed_groups.is_empty());
        let outbound = manual.json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == tag)
            .unwrap();
        assert_eq!(outbound["type"], "selector");
        assert_eq!(outbound["default"], second.outbound_tag());
        assert_eq!(outbound["outbounds"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn gfwlist_uses_a_published_rule_set_and_shares_the_download_source() {
        let (mut model, settings, ctx) = sample();
        model.apply_preset(crate::model::RoutePreset::GfwList);
        let compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let set = compiled.json["route"]["rule_set"]
            .as_array()
            .unwrap()
            .iter()
            .find(|set| set["tag"] == "geosite-gfw")
            .unwrap();
        assert_eq!(
            set["url"],
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/gfw.srs"
        );
        let downloads = super::super::required_rule_sets(&model);
        assert_eq!(
            set["url"],
            downloads
                .iter()
                .find(|set| set.tag == "geosite-gfw")
                .unwrap()
                .url
        );
        assert!(
            compiled.json["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| rule["rule_set"] == json!(["geosite-gfw"]))
        );
        let mut legacy = super::super::default_rule_set("geosite-gfw").unwrap();
        legacy.url =
            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-gfw.srs"
                .into();
        model.routing.rule_sets.push(legacy);
        assert_eq!(
            resolve_rule_set(&model, "geosite-gfw").unwrap().url,
            set["url"].as_str().unwrap()
        );
        model.routing.rule_sets.last_mut().unwrap().url =
            "https://example.com/custom-gfw.srs".into();
        assert_eq!(
            resolve_rule_set(&model, "geosite-gfw").unwrap().url,
            "https://example.com/custom-gfw.srs"
        );
    }
    #[test]
    fn compiles_separate_authenticated_lan() {
        let (mut model, mut settings, ctx) = sample();
        let password = uuid::Uuid::new_v4().to_string();
        settings.allow_lan = true;
        settings.separate_lan_port = true;
        settings.lan_auth = true;
        settings.lan_account = crate::settings::ProxyAccount {
            username: "fixture".into(),
            password: password.clone(),
        };
        settings.sync_inbounds(&mut model);
        let config = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let items = config.json["inbounds"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["listen"], "127.0.0.1");
        assert!(items[0]["users"].is_null());
        assert_eq!(items[1]["listen"], "0.0.0.0");
        assert_eq!(items[1]["listen_port"], settings.lan_port);
        assert_eq!(items[1]["users"][0]["password"], password);
        settings.separate_lan_port = false;
        settings.sync_inbounds(&mut model);
        let shared = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        assert_eq!(shared.json["inbounds"][0]["users"][0]["password"], password);
    }

    #[test]
    fn bind_probe_interface_routes_dns_and_keeps_mesh_exit_dns() {
        use crate::adapters::singbox::bind_probe_interface;

        let mut direct = super::super::compile_direct_probe(CoreKind::SingBox, 18080);
        bind_probe_interface(&mut direct, "en0", true);
        assert_eq!(direct["outbounds"][0]["bind_interface"], "en0");
        assert_eq!(direct["dns"]["servers"][0]["type"], "udp");
        assert_eq!(direct["dns"]["servers"][0]["server"], "223.5.5.5");
        assert_eq!(direct["dns"]["servers"][0]["server_port"], 53);
        assert_eq!(direct["dns"]["servers"][0]["bind_interface"], "en0");
        assert_eq!(direct["route"]["rules"][0]["action"], "resolve");

        let mut gateway = Node::new("mesh-exit", Protocol::Socks, "127.0.0.1", 19080);
        gateway.id = "mesh-exit-test".into();
        gateway.tags.push("mesh-exit".into());
        let mut mesh_probe =
            super::super::compile_probe(CoreKind::SingBox, &gateway, 18081).unwrap();
        bind_probe_interface(&mut mesh_probe, "en0", false);
        assert_eq!(mesh_probe["outbounds"][0]["bind_interface"], "en0");
        assert_eq!(mesh_probe["dns"]["final"], "exit-dns");
        let servers = mesh_probe["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers.len(), 2);
        let local = servers.iter().find(|s| s["tag"] == "local").unwrap();
        assert_eq!(local["type"], "udp");
        assert_eq!(local["server"], "223.5.5.5");
        assert_eq!(local["bind_interface"], "en0");
        let exit_dns = servers.iter().find(|s| s["tag"] == "exit-dns").unwrap();
        assert_eq!(exit_dns["detour"], gateway.outbound_tag());
    }

    #[test]
    fn tuic_exit_uses_vision_for_live_traffic_and_isolated_probes() {
        use crate::model::{OutboundGroup, RealityOptions};
        let (mut model, settings, ctx) = sample();
        let entry = &mut model.nodes[0];
        entry.credentials.flow = Some("xtls-rprx-vision".into());
        entry.tls.reality = Some(RealityOptions {
            public_key: crate::util::encode_base64(&[1; 32]),
            short_id: "0011".into(),
            ..Default::default()
        });
        let entry = entry.clone();
        let mut exit = Node::new("TUIC", Protocol::Tuic, "exit.test", 8443);
        exit.credentials.uuid = entry.credentials.uuid.clone();
        exit.credentials.password = Some("fixture".into());
        exit.tls.enabled = true;
        exit.tls.server_name = Some("tls.exit.test".into());
        let http = Node::new("HTTP", Protocol::Http, "proxy.test", 8080);
        let mut group = OutboundGroup::new("Entry", GroupKind::UrlTest);
        group.members = vec![exit.id.clone(), http.id.clone(), entry.id.clone()];
        group.selected = Some(exit.id.clone());
        let ordinary = Node::new_chain(
            "fixed",
            vec![
                ChainHop::Node(entry.id.clone()),
                ChainHop::Node(exit.id.clone()),
            ],
        );
        let grouped = Node::new_chain(
            "grouped",
            vec![
                ChainHop::Group(group.id.clone()),
                ChainHop::Node(exit.id.clone()),
            ],
        );
        model.add_nodes([
            exit.clone(),
            http.clone(),
            ordinary.clone(),
            grouped.clone(),
        ]);
        model.groups.push(group.clone());

        for kind in [GroupKind::UrlTest, GroupKind::Selector] {
            model.group_mut(&group.id).unwrap().kind = kind;
            let config = SingBoxAdapter
                .compile(&model, &settings, &ctx)
                .unwrap()
                .json;
            let outs = config["outbounds"].as_array().unwrap();
            let get = |tag: String| outs.iter().find(|out| out["tag"] == tag).unwrap();
            let filtered_tag = chain_entry_tag(&grouped);
            let restricted = get(filtered_tag.clone());
            assert_eq!(
                restricted["type"],
                if kind == GroupKind::UrlTest {
                    "urltest"
                } else {
                    "selector"
                }
            );
            assert_eq!(restricted["outbounds"], json!([entry.outbound_tag()]));
            assert_eq!(get(group.tag())["outbounds"].as_array().unwrap().len(), 3);
            assert_eq!(get(grouped.outbound_tag())["detour"], filtered_tag);
            let landing = get(ordinary.outbound_tag());
            assert_eq!(landing["detour"], entry.outbound_tag());
            assert_eq!(landing["server_port"], 8443);
            assert_eq!(landing["tls"]["server_name"], "tls.exit.test");
            assert!(get(exit.outbound_tag())["detour"].is_null());

            let hops = model
                .resolve_probe_hops(&grouped, CoreKind::SingBox)
                .unwrap();
            let probe = compile_probe_hops(&hops, 1080).unwrap();
            let probe_entry = &probe["outbounds"][0];
            assert_eq!(probe_entry["flow"], "xtls-rprx-vision");
            assert_eq!(probe_entry["tls"]["reality"]["enabled"], true);
            assert_eq!(probe_entry["packet_encoding"], "xudp");
            let probe_exit = &probe["outbounds"][1];
            assert_eq!(probe_exit["type"], "tuic");
            assert_eq!(probe_exit["detour"], probe_entry["tag"]);
            assert_eq!(probe_exit["tls"], landing["tls"]);
            assert_eq!(probe["route"]["final"], probe_exit["tag"]);
        }

        model.node_mut(&entry.id).unwrap().udp = false;
        let invalid = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        assert!(invalid.warnings.iter().any(|w| w.contains("UDP/8443")));
        assert!(
            invalid.json["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .all(|out| out["tag"] != ordinary.outbound_tag()
                    && out["tag"] != grouped.outbound_tag())
        );
    }

    #[test]
    fn compiles_proxy_chains_with_cloned_detours_group_entry_and_probe() {
        use crate::adapters::singbox::bind_probe_interface;
        use crate::model::{ChainHop, OutboundGroup};

        let (mut model, settings, ctx) = sample();
        let entry = model.nodes[0].clone();
        let mut mid = Node::new("Mid-SOCKS", Protocol::Socks, "203.0.113.20", 1080);
        mid.id = "node-mid".into();
        let mut exit = Node::new("US-Home", Protocol::Socks, "203.0.113.30", 1080);
        exit.id = "node-exit".into();
        model.add_nodes([mid.clone(), exit.clone()]);

        let mut relay = OutboundGroup::new("HK Relay", GroupKind::UrlTest);
        relay.members = vec![entry.id.clone()];
        relay.selected = Some(entry.id.clone());
        model.groups.push(relay.clone());

        let chain_3 = Node::new_chain(
            "3-Hop",
            vec![
                ChainHop::Node(entry.id.clone()),
                ChainHop::Node(mid.id.clone()),
                ChainHop::Node(exit.id.clone()),
            ],
        );
        let chain_grp = Node::new_chain(
            "Group-Entry",
            vec![
                ChainHop::Group(relay.id.clone()),
                ChainHop::Node(exit.id.clone()),
            ],
        );
        model.add_nodes([chain_3.clone(), chain_grp.clone()]);

        let compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let outbounds = compiled.json["outbounds"].as_array().unwrap();

        // Original single-hop nodes must remain untouched without `detour`.
        let orig_mid = outbounds
            .iter()
            .find(|o| o["tag"] == mid.outbound_tag())
            .unwrap();
        assert!(orig_mid.get("detour").is_none());
        let orig_exit = outbounds
            .iter()
            .find(|o| o["tag"] == exit.outbound_tag())
            .unwrap();
        assert!(orig_exit.get("detour").is_none());

        // 3-hop chain clones hop 1 and final hop with sequential detours.
        let mid_clone_tag = format!("chain-hop-{}-1", chain_3.id);
        let mid_clone = outbounds
            .iter()
            .find(|o| o["tag"] == mid_clone_tag)
            .unwrap();
        assert_eq!(mid_clone["detour"], entry.outbound_tag());
        let exit_clone = outbounds
            .iter()
            .find(|o| o["tag"] == chain_3.outbound_tag())
            .unwrap();
        assert_eq!(exit_clone["detour"], mid_clone_tag);

        // Group-entry chain detours directly through the sing-box group tag.
        let grp_exit = outbounds
            .iter()
            .find(|o| o["tag"] == chain_grp.outbound_tag())
            .unwrap();
        assert_eq!(grp_exit["detour"], relay.tag());

        // DNS bootstrap rules must never contain empty chain server hostnames.
        if let Some(rules) = compiled.json["dns"]["rules"].as_array() {
            for rule in rules {
                if let Some(domains) = rule["domain"].as_array() {
                    assert!(domains.iter().all(|d| !d.as_str().unwrap_or("").is_empty()));
                }
            }
        }

        // Multi-hop isolated probe binds interface ONLY on the entry hop (not detoured hops).
        let mut probe = super::super::compile_probe_hops(
            CoreKind::SingBox,
            &[entry.clone(), exit.clone()],
            18082,
        )
        .unwrap();
        bind_probe_interface(&mut probe, "en0", false);
        let probe_outs = probe["outbounds"].as_array().unwrap();
        assert_eq!(probe_outs.len(), 2);
        assert_eq!(probe_outs[0]["tag"], "probe-hop-0");
        assert!(probe_outs[0].get("detour").is_none());
        assert_eq!(probe_outs[0]["bind_interface"], "en0");
        assert_eq!(probe_outs[1]["tag"], exit.outbound_tag());
        assert_eq!(probe_outs[1]["detour"], "probe-hop-0");
        assert!(probe_outs[1].get("bind_interface").is_none());
        assert_eq!(probe["route"]["final"], exit.outbound_tag());
    }

    #[test]
    fn degrades_dangling_dns_detour_unknown_rule_set_and_dedups_ws_host() {
        use crate::adapters::{CompileContext, CoreAdapter};
        use crate::model::{
            AppModel, DnsServer, DnsServerType, Matchers, Node, Protocol, RouteAction, RouteRule,
            Transport, WorkMode,
        };
        use crate::settings::Settings;

        let mut model = AppModel::default();
        model.work_mode = WorkMode::Proxy;
        let mut node = Node::new("WS-Node", Protocol::Vless, "ws.example.com", 443);
        node.credentials.uuid = Some("11111111-2222-3333-4444-555555555555".into());
        node.transport = Transport::WebSocket {
            path: "/ws".into(),
            host: Some("cdn.example.com".into()),
            headers: std::collections::BTreeMap::from([
                ("host".into(), "cdn.example.com".into()),
                ("X-Extra".into(), "ok".into()),
            ]),
            max_early_data: None,
            early_data_header_name: None,
        };
        model.add_nodes([node.clone()]);
        model.routing.rules.push(RouteRule::new(
            "stale-group-rule",
            Matchers {
                domain_suffixes: vec!["app.example".into()],
                ..Default::default()
            },
            RouteAction::proxy_via("group-missing"),
        ));
        model.dns.enabled = true;
        model.dns.servers = vec![
            DnsServer::udp("local", "system"),
            DnsServer {
                id: crate::util::new_id("dns"),
                tag: "remote".into(),
                server_type: DnsServerType::Https,
                address: "https://1.1.1.1/dns-query".into(),
                domains: vec!["rule_set:missing-only".into()],
                detour: Some("group-deleted".into()),
                strategy: None,
                expect_ips: Vec::new(),
                client_subnet: None,
                preset_managed: Some(false),
            },
            DnsServer {
                id: crate::util::new_id("dns"),
                tag: "partial".into(),
                server_type: DnsServerType::Udp,
                address: "223.5.5.5".into(),
                domains: vec!["rule_set:missing-only".into(), "suffix:keep.example".into()],
                detour: Some("direct".into()),
                strategy: None,
                expect_ips: Vec::new(),
                client_subnet: None,
                preset_managed: Some(false),
            },
        ];
        model.dns.final_server = Some("remote".into());

        let settings = Settings::default();
        let ctx = CompileContext::new(
            &settings,
            std::path::PathBuf::from("/tmp/xrose-test-data"),
            std::path::PathBuf::from("/tmp/xrose-test-run"),
        );
        let compiled = super::SingBoxAdapter
            .compile(&model, &settings, &ctx)
            .unwrap();

        // WebSocket headers must emit canonical Host once without lowercase duplicate.
        let outbounds = compiled.json["outbounds"].as_array().unwrap();
        let ws_out = outbounds
            .iter()
            .find(|o| o["tag"] == node.outbound_tag())
            .unwrap();
        let ws_headers = ws_out["transport"]["headers"].as_object().unwrap();
        assert_eq!(
            ws_headers.get("Host").and_then(|v| v.as_str()),
            Some("cdn.example.com")
        );
        assert_eq!(
            ws_headers.get("X-Extra").and_then(|v| v.as_str()),
            Some("ok")
        );
        assert!(!ws_headers.contains_key("host"));

        // Dangling DNS detour must degrade to compiled default group tag.
        let outbound_tags: std::collections::BTreeSet<&str> =
            outbounds.iter().filter_map(|o| o["tag"].as_str()).collect();
        let dns_servers = compiled.json["dns"]["servers"].as_array().unwrap();
        let remote = dns_servers.iter().find(|s| s["tag"] == "remote").unwrap();
        let remote_detour = remote["detour"].as_str().unwrap();
        assert!(outbound_tags.contains(remote_detour));
        assert_eq!(remote_detour, "group-proxy");

        // DNS rules must neither reference unknown rule_sets nor emit empty catch-all rules.
        let dns_rules = compiled.json["dns"]["rules"].as_array().unwrap();
        for rule in dns_rules {
            if let Some(rs) = rule.get("rule_set").and_then(|v| v.as_array()) {
                assert!(rs.iter().all(|t| t.as_str() != Some("missing-only")));
            }
            if rule.get("server").and_then(|v| v.as_str()) == Some("remote") {
                panic!(
                    "server with only missing rule_set must not emit a catch-all DNS rule: {rule}"
                );
            }
        }
        assert!(dns_rules.iter().any(|r| {
            r.get("server").and_then(|v| v.as_str()) == Some("partial")
                && r.get("domain_suffix")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("keep.example")))
        }));
    }

    #[test]
    fn phase1_singbox_version_gates_rule_sets_and_tun_stack() {
        let (mut model, mut settings, mut ctx) = sample();
        settings.tun_enabled = true;
        model.inbounds.push(crate::model::Inbound::new(
            "tun-in",
            crate::model::InboundKind::Tun,
            0,
        ));
        model.routing.rule_sets.push(crate::model::RuleSet {
            id: "rs-test".into(),
            tag: "custom-phase1".into(),
            url: "https://rules.example.org/custom-phase1.srs".into(),
            format: crate::model::RuleSetFormat::Binary,
            download_detour: true,
            update_interval_hours: 12,
        });
        model.routing.rules.push(crate::model::RouteRule::new(
            "custom-rs",
            crate::model::Matchers {
                rule_sets: vec!["custom-phase1".into()],
                ..Default::default()
            },
            crate::model::RouteAction::direct(),
        ));

        // Legacy < 1.14 uses download_detour and retains TUN stack + independent_cache.
        ctx.core_version = Some(semver::Version::new(1, 13, 8));
        let v13 = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let tun_13 = v13.json["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        assert!(tun_13.get("stack").is_some());
        assert_eq!(v13.json["dns"]["independent_cache"], true);
        let rs_13 = v13.json["route"]["rule_set"].as_array().unwrap();
        let rs_priv_13 = rs_13.iter().find(|r| r["tag"] == "custom-phase1").unwrap();
        assert_eq!(rs_priv_13["download_detour"], "group-proxy");
        assert!(rs_priv_13.get("http_client").is_none());

        // 1.14.4 uses http_client.detour and retains stack + independent_cache.
        ctx.core_version = Some(semver::Version::new(1, 14, 4));
        let v14 = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let tun_14 = v14.json["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        assert!(tun_14.get("stack").is_some());
        assert_eq!(v14.json["dns"]["independent_cache"], true);
        let rs_priv_14 = v14.json["route"]["rule_set"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["tag"] == "custom-phase1")
            .unwrap();
        assert_eq!(rs_priv_14["http_client"]["detour"], "group-proxy");
        assert!(rs_priv_14.get("download_detour").is_none());

        // 1.15.0-alpha.17 uses http_client.detour and omits deprecated TUN stack & independent_cache.
        ctx.core_version = Some(semver::Version::parse("1.15.0-alpha.17").unwrap());
        let v15 = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let tun_15 = v15.json["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        assert!(tun_15.get("stack").is_none());
        assert!(v15.json["dns"].get("independent_cache").is_none());
    }

    #[test]
    fn phase1_singbox_uot_hy2_ports_dns_extras_and_xray_exclusions() {
        let (mut model, settings, mut ctx) = sample();
        model.dns.fake_ip = false;

        let mut ss = Node::new("SS-UoT", Protocol::Shadowsocks, "ss.example.com", 8388);
        ss.credentials.method = Some("aes-256-gcm".into());
        ss.credentials.password = Some("pw".into());
        ss.udp_over_tcp = true;

        let mut hy2 = Node::new("Hy2-Hop", Protocol::Hysteria2, "hy2.example.com", 8443);
        hy2.credentials.password = Some("hy2-pw".into());
        hy2.credentials.server_ports = vec!["20000:30000".into(), "40000".into()];
        hy2.credentials.hop_interval_secs = Some(20);
        hy2.credentials.up_mbps = Some(40);
        hy2.credentials.down_mbps = Some(150);

        let mut xhttp_node = Node::new("XHTTP-Only", Protocol::Vless, "x.example.com", 443);
        xhttp_node.credentials.uuid = Some("22222222-2222-3333-4444-555555555555".into());
        xhttp_node.tls.enabled = true;
        xhttp_node.transport = Transport::Xhttp {
            path: "/split".into(),
            host: None,
            mode: crate::model::XhttpMode::StreamUp,
            headers: std::collections::BTreeMap::new(),
            extra: None,
        };

        let mut kcp_node = Node::new("mKCP-Only", Protocol::Vmess, "k.example.com", 20000);
        kcp_node.credentials.uuid = Some("33333333-2222-3333-4444-555555555555".into());
        kcp_node.transport = Transport::Kcp {
            seed: Some("s".into()),
            header_type: Some("dtls".into()),
            header_domain: None,
            mtu: None,
            tti: None,
            uplink_capacity: None,
            downlink_capacity: None,
            congestion: None,
        };

        let mut enc_node = Node::new("VLESS-Enc", Protocol::Vless, "e.example.com", 443);
        enc_node.credentials.uuid = Some("44444444-2222-3333-4444-555555555555".into());
        enc_node.credentials.vless_encryption = Some("mlkem768x25519plus.native.example".into());

        // Add spiderX / pqv onto default node to check Reality warning.
        model.nodes[0].tls.reality = Some(crate::model::RealityOptions {
            public_key: "pbk".into(),
            short_id: "01".into(),
            spider_x: Some("/custom".into()),
            mldsa65_verify: Some("pqv".into()),
        });

        model.add_nodes([
            ss.clone(),
            hy2.clone(),
            xhttp_node.clone(),
            kcp_node.clone(),
            enc_node.clone(),
        ]);

        if let Some(cn) = model.dns.servers.iter_mut().find(|s| s.tag == "cn") {
            cn.strategy = Some("prefer_ipv4".into());
            cn.expect_ips = vec!["geoip:cn".into(), "geoip:private".into()];
        }

        ctx.core_version = Some(semver::Version::new(1, 14, 4));
        let compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let outs = compiled.json["outbounds"].as_array().unwrap();

        let ss_out = outs.iter().find(|o| o["tag"] == ss.outbound_tag()).unwrap();
        assert_eq!(
            ss_out["udp_over_tcp"],
            json!({"enabled": true, "version": 2})
        );

        let hy2_out = outs
            .iter()
            .find(|o| o["tag"] == hy2.outbound_tag())
            .unwrap();
        assert_eq!(
            hy2_out["server_ports"],
            json!(["20000:30000", "40000:40000"])
        );
        assert_eq!(hy2_out["hop_interval"], "20s");
        assert_eq!(hy2_out["up_mbps"], 40);
        assert_eq!(hy2_out["down_mbps"], 150);

        assert!(!outs.iter().any(|o| o["tag"] == xhttp_node.outbound_tag()));
        assert!(!outs.iter().any(|o| o["tag"] == kcp_node.outbound_tag()));
        assert!(!outs.iter().any(|o| o["tag"] == enc_node.outbound_tag()));
        assert!(compiled.warnings.iter().any(|w| w.contains("XHTTP")));
        assert!(compiled.warnings.iter().any(|w| w.contains("mKCP")));
        assert!(
            compiled
                .warnings
                .iter()
                .any(|w| w.contains("VLESS Encryption"))
        );
        assert!(compiled.warnings.iter().any(|w| w.contains("spiderX")));

        assert!(
            compiled.json["route"]["rule_set"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rs| rs["tag"] == "geoip-cn")
        );
        let cn_rule = compiled.json["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["server"] == "cn")
            .unwrap();
        assert_eq!(cn_rule["action"], "route");
        assert_eq!(cn_rule["strategy"], "prefer_ipv4");
        assert_eq!(cn_rule["ip_is_private"], true);

        // Standalone probes must refuse XHTTP / mKCP / VLESS Encryption on sing-box.
        assert!(super::super::compile_probe(CoreKind::SingBox, &xhttp_node, 18080).is_err());
        assert!(super::super::compile_probe(CoreKind::SingBox, &kcp_node, 18081).is_err());
        assert!(super::super::compile_probe(CoreKind::SingBox, &enc_node, 18082).is_err());

        // sing-box 1.15 degrades legacy DNS expect_ips/strategy cleanly.
        ctx.core_version = Some(semver::Version::new(1, 15, 0));
        let compiled_15 = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        assert!(
            compiled_15
                .warnings
                .iter()
                .any(|w| w.contains("expect_ips"))
        );
        let cn_rule_15 = compiled_15.json["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["server"] == "cn")
            .unwrap();
        assert!(cn_rule_15.get("ip_is_private").is_none());
    }

    #[test]
    fn phase2_singbox_six_protocols_mux_tls_fragment_and_ws_early_data() {
        use crate::model::{
            FragmentOptions, MasqueOptions, MultiplexOptions, MultiplexProtocol, NaiveOptions,
            ShadowtlsInnerProtocol, ShadowtlsOptions, SnellOptions, SshOptions,
        };
        let (mut model, settings, mut ctx) = sample();
        model.nodes.clear();
        for g in &mut model.groups {
            g.members.clear();
            g.selected = None;
        }

        // 1. VLESS + Mux + ECH/CA/SHA256 + Fragment + WS Early Data
        let mut ws_vless = Node::new("WS-ED-Mux", Protocol::Vless, "ws.example.com", 443);
        ws_vless.credentials.uuid = Some("11111111-2222-3333-4444-555555555555".into());
        ws_vless.tls.enabled = true;
        ws_vless.tls.ech_config = Some("AQIDBA==".into());
        ws_vless.tls.ca_pem =
            Some("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----".into());
        ws_vless.tls.cert_sha256 =
            vec!["000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".into()];
        ws_vless.transport = Transport::WebSocket {
            path: "/ws?foo=1&ed=2048".into(),
            host: Some("cdn.example.com".into()),
            headers: std::collections::BTreeMap::new(),
            max_early_data: Some(2048),
            early_data_header_name: None,
        };
        ws_vless.multiplex = MultiplexOptions {
            enabled: true,
            protocol: MultiplexProtocol::Yamux,
            max_connections: Some(4),
            max_streams: Some(16),
            padding: true,
            brutal_up_mbps: Some(50),
            brutal_down_mbps: Some(200),
            ..Default::default()
        };
        ws_vless.fragment = FragmentOptions {
            enabled: true,
            record_fragment: true,
            udp_noise: true,
            ..Default::default()
        };

        // 2. Embedded ShadowTLS v3 (inner SS) + bare ShadowTLS chain hop
        let mut st_embedded = Node::new("ST-SS", Protocol::Shadowtls, "st.example.com", 443);
        st_embedded.credentials.password = Some("st-outer".into());
        st_embedded.tls.enabled = true;
        st_embedded.tls.server_name = Some("gateway.example.com".into());
        st_embedded.credentials.shadowtls = Some(ShadowtlsOptions {
            inner_protocol: Some(ShadowtlsInnerProtocol::Shadowsocks),
            inner_method: Some("aes-256-gcm".into()),
            inner_password: Some("ss-inner".into()),
            inner_uuid: None,
        });
        st_embedded.udp_over_tcp = true;

        let mut st_bare = Node::new("ST-Bare", Protocol::Shadowtls, "bare.example.com", 443);
        st_bare.credentials.password = Some("bare-pass".into());
        st_bare.tls.enabled = true;
        st_bare.credentials.shadowtls = Some(ShadowtlsOptions::default());

        let mut ss_hop = Node::new("SS-Hop", Protocol::Shadowsocks, "bare.example.com", 443);
        ss_hop.credentials.method = Some("2022-blake3-aes-128-gcm".into());
        ss_hop.credentials.password = Some("hop-pass".into());
        ss_hop.fragment.enabled = true;

        let st_chain = Node::new_chain(
            "ST-Chain",
            vec![
                crate::model::ChainHop::Node(st_bare.id.clone()),
                crate::model::ChainHop::Node(ss_hop.id.clone()),
            ],
        );

        // 3. NaiveProxy + SSH + Snell v6 + Hysteria v1 + MASQUE
        let mut naive = Node::new("Naive", Protocol::Naive, "naive.example.com", 443);
        naive.credentials.username = Some("user".into());
        naive.credentials.password = Some("pass".into());
        naive.tls.enabled = true;
        naive.tls.fingerprint = Some("chrome".into());
        naive.udp_over_tcp = true;
        naive.credentials.naive = Some(NaiveOptions {
            quic: true,
            quic_congestion_control: Some("bbr".into()),
            insecure_concurrency: Some(2),
            extra_headers: std::collections::BTreeMap::from([("X-N".into(), "1".into())]),
        });

        let mut ssh = Node::new("SSH", Protocol::Ssh, "ssh.example.com", 22);
        ssh.credentials.username = Some("ops".into());
        ssh.credentials.ssh = Some(SshOptions {
            private_key: Some(
                "-----BEGIN OPENSSH PRIVATE KEY-----\nAAA\n-----END OPENSSH PRIVATE KEY-----"
                    .into(),
            ),
            host_key: vec!["ssh-ed25519 AAAA".into()],
            ..Default::default()
        });

        let mut snell = Node::new("Snell6", Protocol::Snell, "snell.example.com", 443);
        snell.credentials.password = Some("psk".into());
        snell.credentials.snell = Some(SnellOptions {
            version: 6,
            mode: Some("unshaped".into()),
            ..Default::default()
        });

        let mut hy1 = Node::new("Hy1", Protocol::Hysteria, "hy1.example.com", 443);
        hy1.credentials.password = Some("hy1-pw".into());
        hy1.credentials.obfs = Some("xplus".into());
        hy1.credentials.up_mbps = Some(80);
        hy1.credentials.down_mbps = Some(160);
        hy1.tls.enabled = true;

        let mut masque = Node::new("MASQUE", Protocol::Masque, "masque.example.com", 443);
        masque.tls.enabled = true;
        masque.credentials.masque = Some(MasqueOptions {
            path: Some("/.well-known/masque/".into()),
            version: Some(3),
            disable_version_fallback: true,
            mtu: 1360,
            headers: std::collections::BTreeMap::from([("X-M".into(), "1".into())]),
        });

        model.add_nodes([
            ws_vless.clone(),
            st_embedded.clone(),
            st_bare.clone(),
            ss_hop.clone(),
            st_chain.clone(),
            naive.clone(),
            ssh.clone(),
            snell.clone(),
            hy1.clone(),
            masque.clone(),
        ]);

        // Test 1.15.0 compiles everything including MASQUE endpoint.
        ctx.core_version = Some(semver::Version::new(1, 15, 0));
        let compiled = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        let outs = compiled.json["outbounds"].as_array().unwrap();
        let eps = compiled.json["endpoints"].as_array().unwrap();

        let ws_out = outs
            .iter()
            .find(|o| o["tag"] == ws_vless.outbound_tag())
            .unwrap();
        assert_eq!(ws_out["transport"]["path"], "/ws?foo=1");
        assert_eq!(ws_out["transport"]["max_early_data"], 2048);
        assert_eq!(
            ws_out["transport"]["early_data_header_name"],
            "Sec-WebSocket-Protocol"
        );
        assert_eq!(ws_out["multiplex"]["enabled"], true);
        assert_eq!(ws_out["multiplex"]["protocol"], "yamux");
        assert_eq!(ws_out["multiplex"]["max_streams"], 16);
        assert!(ws_out["multiplex"].get("max_connections").is_none());
        assert_eq!(ws_out["multiplex"]["brutal"]["up_mbps"], 50);
        assert_eq!(ws_out["tls"]["ech"]["enabled"], true);
        assert_eq!(
            ws_out["tls"]["ech"]["config"][0],
            "-----BEGIN ECH CONFIGS-----"
        );
        assert_eq!(
            ws_out["tls"]["certificate"][0],
            "-----BEGIN CERTIFICATE-----"
        );
        assert!(
            ws_out["tls"]["certificate_public_key_sha256"][0]
                .as_str()
                .is_some()
        );
        assert_eq!(ws_out["tls_fragment"], true);
        assert_eq!(ws_out["tls_record_fragment"], true);

        // Embedded ShadowTLS generates outer shadowtls + inner shadowsocks detouring outer.
        let st_inner = outs
            .iter()
            .find(|o| o["tag"] == st_embedded.outbound_tag())
            .unwrap();
        assert_eq!(st_inner["type"], "shadowsocks");
        let st_outer_tag = st_inner["detour"].as_str().unwrap();
        let st_outer = outs.iter().find(|o| o["tag"] == st_outer_tag).unwrap();
        assert_eq!(st_outer["type"], "shadowtls");
        assert_eq!(st_outer["version"], 3);

        // Bare ShadowTLS stays available as chain hop, removed from selector group, and detour hop strips fragment.
        let chain_out = outs
            .iter()
            .find(|o| o["tag"] == st_chain.outbound_tag())
            .unwrap();
        assert_eq!(chain_out["detour"], st_bare.outbound_tag());
        assert!(chain_out.get("tls_fragment").is_none());
        let default_group = outs.iter().find(|o| o["tag"] == "group-proxy").unwrap();
        assert!(
            !default_group["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some(st_bare.outbound_tag().as_str()))
        );

        let naive_out = outs
            .iter()
            .find(|o| o["tag"] == naive.outbound_tag())
            .unwrap();
        assert_eq!(naive_out["type"], "naive");
        assert_eq!(naive_out["quic"], true);
        assert!(naive_out["tls"].get("utls").is_none());

        let ssh_out = outs
            .iter()
            .find(|o| o["tag"] == ssh.outbound_tag())
            .unwrap();
        assert_eq!(ssh_out["type"], "ssh");
        assert_eq!(ssh_out["user"], "ops");

        let snell_out = outs
            .iter()
            .find(|o| o["tag"] == snell.outbound_tag())
            .unwrap();
        assert_eq!(snell_out["type"], "snell");
        assert_eq!(snell_out["version"], 6);
        assert_eq!(snell_out["mode"], "unshaped");

        let hy1_out = outs
            .iter()
            .find(|o| o["tag"] == hy1.outbound_tag())
            .unwrap();
        assert_eq!(hy1_out["type"], "hysteria");
        assert_eq!(hy1_out["auth_str"], "hy1-pw");

        let masque_ep = eps
            .iter()
            .find(|o| o["tag"] == masque.outbound_tag())
            .unwrap();
        assert_eq!(masque_ep["type"], "masque-client");
        assert_eq!(masque_ep["version"], 3);
        assert_eq!(masque_ep["disable_version_fallback"], true);

        // 1.14.4 skips MASQUE with explicit upgrade warning; 1.12.9 skips Naive and MASQUE.
        ctx.core_version = Some(semver::Version::new(1, 14, 4));
        let v14 = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        assert!(v14.warnings.iter().any(|w| w.contains("1.15.0")));
        assert!(
            v14.json
                .get("endpoints")
                .and_then(Value::as_array)
                .is_none_or(|eps| !eps.iter().any(|e| e["type"] == "masque-client"))
        );
        ctx.core_version = Some(semver::Version::new(1, 12, 9));
        let v12 = SingBoxAdapter.compile(&model, &settings, &ctx).unwrap();
        assert!(v12.warnings.iter().any(|w| w.contains("1.13.0")));
    }

    #[test]
    fn compile_mesh_emits_tailscale_options_and_control_proxy() {
        use crate::mesh::{
            MeshProfile, MeshProvider, MeshSecret, TailscaleOptions, TailscaleSshServerOptions,
        };
        let dir = tempfile::tempdir().unwrap();
        let taildrop_dir = dir.path().join("taildrop");
        let taildrop_str = taildrop_dir.display().to_string();
        let mut profile = MeshProfile {
            provider: MeshProvider::Tailscale,
            tailscale: TailscaleOptions {
                auth_key: MeshSecret("tskey-auth-fixture".into()),
                ephemeral: true,
                advertise_tags: vec!["tag:server".into()],
                ssh_server: TailscaleSshServerOptions {
                    enabled: true,
                    disable_pty: true,
                    disable_sftp: false,
                    disable_forwarding: true,
                },
                taildrop_directory: taildrop_str.clone(),
                listen_port: 41641,
                relay_server_port: Some(40000),
                relay_server_static_endpoints: vec!["203.0.113.10:40000".into()],
                control_proxy: MeshSecret("socks5://demo:secret@127.0.0.1:1080".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let compiled = compile_mesh(&profile, dir.path(), 19090, "secret", (19091, "fwd")).unwrap();
        let ep = &compiled["endpoints"][0];
        assert_eq!(ep["auth_key"], "tskey-auth-fixture");
        assert_eq!(ep["ephemeral"], true);
        assert_eq!(ep["advertise_tags"], json!(["tag:server"]));
        assert_eq!(ep["listen_port"], 41641);
        assert_eq!(ep["relay_server_port"], 40000);
        assert_eq!(
            ep["relay_server_static_endpoints"],
            json!(["203.0.113.10:40000"])
        );
        assert_eq!(ep["taildrop_directory"], taildrop_str);
        assert_eq!(ep["ssh_server"]["enabled"], true);
        assert_eq!(ep["ssh_server"]["disable_pty"], true);
        assert_eq!(ep["ssh_server"]["disable_forwarding"], true);
        assert_eq!(ep["detour"], "mesh-control-proxy");
        let proxy_ob = compiled["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "mesh-control-proxy")
            .unwrap();
        assert_eq!(proxy_ob["type"], "socks");
        assert_eq!(proxy_ob["server"], "127.0.0.1");
        assert_eq!(proxy_ob["server_port"], 1080);
        assert_eq!(proxy_ob["username"], "demo");
        assert_eq!(proxy_ob["password"], "secret");

        profile.tailscale.control_proxy = MeshSecret("https://[2001:db8::9]:8443".into());
        let compiled_https =
            compile_mesh(&profile, dir.path(), 19090, "secret", (19091, "fwd")).unwrap();
        let https_ob = compiled_https["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "mesh-control-proxy")
            .unwrap();
        assert_eq!(https_ob["type"], "http");
        assert_eq!(https_ob["server"], "2001:db8::9");
        assert_eq!(https_ob["server_port"], 8443);
        assert_eq!(https_ob["tls"]["enabled"], true);
        assert_eq!(https_ob["tls"]["server_name"], "2001:db8::9");
    }
}
