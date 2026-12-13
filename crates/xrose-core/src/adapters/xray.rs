use std::path::Path;

use serde_json::{Map, Value, json};

use super::{
    CompileContext, CompiledConfig, CompiledInbound, CoreAdapter, action_tag, network_str,
    xray_dns_address,
};
use crate::error::{Error, Result};
use crate::model::{
    AppModel, ChainHop, CoreKind, DomainStrategy, GroupKind, Inbound, InboundKind, Node, Protocol,
    RouteRule, Transport,
};
use crate::settings::Settings;

pub struct XrayAdapter;

pub(super) fn authenticate_exit_gateway(
    config: &mut CompiledConfig,
    model: &AppModel,
    password: &str,
) -> Result<()> {
    for group in super::mesh::policy_groups(model, CoreKind::Xray)? {
        if !group
            .members
            .iter()
            .filter_map(|id| model.node(id))
            .any(|node| {
                config.json["outbounds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|outbound| outbound["tag"] == node.outbound_tag())
            })
        {
            return Err(Error::config("出口出站组无法编译，请检查节点配置后重试"));
        }
    }
    for inbound in config.json["inbounds"].as_array_mut().unwrap() {
        if inbound["tag"] == super::mesh::EXIT_INBOUND {
            inbound["settings"]["auth"] = json!("password");
            inbound["settings"]["accounts"] = json!([{"user":"xrose","pass":password}]);
        }
    }
    Ok(())
}

impl CoreAdapter for XrayAdapter {
    fn kind(&self) -> CoreKind {
        CoreKind::Xray
    }

    fn check_args(&self, config_path: &Path) -> Vec<String> {
        vec![
            "run".into(),
            "-test".into(),
            "-config".into(),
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
            return super::mesh::compile_client(CoreKind::Xray, model, settings, ctx);
        }
        let mut warnings = Vec::new();
        let mut effective = super::compilation_model(model, &mut warnings);
        let model = &effective;
        let direct = model.work_mode == crate::model::WorkMode::Direct;
        // Xray's OS resolver would query its own TUN DNS if the virtual NIC
        // became the system nameserver. Leave physical DNS in place in this case.
        let preserve_os_dns = direct
            && model.dns.enabled
            && (model.dns.final_server.is_none()
                || model.dns.servers.iter().any(|s| {
                    (model.dns.final_server.as_ref() == Some(&s.tag) || !s.domains.is_empty())
                        && matches!(
                            s.server_type,
                            crate::model::DnsServerType::Udp | crate::model::DnsServerType::Tcp
                        )
                        && matches!(s.address.trim(), "system" | "local" | "localhost")
                }));
        if direct {
            warnings.push(
                "Xray 不支持连接列表及进程/域名流量分类；如需完整网络监控请切换至 sing-box".into(),
            );
        } else if settings.traffic_statistics_enabled {
            warnings.push("Xray 不提供进程和域名流量分类；仅记录节点流量与总量".into());
        }
        let mut compiled_inbounds = Vec::new();
        let mut inbounds = Vec::new();

        let listeners = crate::model::inbound::effective_inbounds(model, settings);
        crate::model::inbound::validate_listeners(&listeners, CoreKind::Xray, settings)?;
        for inbound in &listeners {
            let account = (inbound.allow_lan && settings.lan_auth).then_some(&settings.lan_account);
            match inbound.kind {
                InboundKind::Mixed => {
                    // Xray has no "mixed" inbound. SOCKS and HTTP must use
                    // different ports, so we allocate port+1 for HTTP.
                    let http_port =
                        crate::model::inbound::mixed_http_port(CoreKind::Xray, inbound.port)?;
                    inbounds.push(socks_inbound(inbound, account)?);
                    inbounds.push(http_inbound(inbound, http_port, account)?);
                    compiled_inbounds.push(CompiledInbound {
                        listen: inbound.listen_address().into(),
                        tag: inbound.tag.clone(),
                        kind: "socks".into(),
                        port: inbound.port,
                        allow_lan: inbound.allow_lan,
                    });
                    compiled_inbounds.push(CompiledInbound {
                        listen: inbound.listen_address().into(),
                        tag: format!("{}-http", inbound.tag),
                        kind: "http".into(),
                        port: http_port,
                        allow_lan: inbound.allow_lan,
                    });
                    warnings.push(format!(
                        "Xray 没有 mixed 入站：{} 使用 SOCKS:{} + HTTP:{}",
                        inbound.tag, inbound.port, http_port
                    ));
                }
                InboundKind::Socks => {
                    inbounds.push(socks_inbound(inbound, account)?);
                    compiled_inbounds.push(CompiledInbound {
                        listen: inbound.listen_address().into(),
                        tag: inbound.tag.clone(),
                        kind: "socks".into(),
                        port: inbound.port,
                        allow_lan: inbound.allow_lan,
                    });
                }
                InboundKind::Http => {
                    inbounds.push(http_inbound(inbound, inbound.port, account)?);
                    compiled_inbounds.push(CompiledInbound {
                        listen: inbound.listen_address().into(),
                        tag: inbound.tag.clone(),
                        kind: "http".into(),
                        port: inbound.port,
                        allow_lan: inbound.allow_lan,
                    });
                }
                InboundKind::Tun => {
                    let mut tun = inbound.clone();
                    if preserve_os_dns && tun.tun.dns_hijack {
                        tun.tun.dns_hijack = false;
                        warnings.push("直连模式使用系统 DNS；Xray TUN 保留系统 DNS 设置以避免解析回环，代理入站仍使用配置的 DNS".into());
                    }
                    inbounds.push(tun_inbound(&tun, ctx, model.dns.enabled, &mut warnings)?);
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
                    inbounds.push(transparent_inbound(inbound));
                    compiled_inbounds.push(CompiledInbound {
                        listen: inbound.listen_address().into(),
                        tag: inbound.tag.clone(),
                        kind: inbound.kind.as_str().into(),
                        port: inbound.port,
                        allow_lan: false,
                    });
                }
            }
        }

        if compiled_inbounds.is_empty() {
            return Err(Error::config(
                "没有可用的入站，请启用至少一个代理或 TUN 入站",
            ));
        }

        // --- API inbound -------------------------------------------------
        inbounds.push(json!({
            "tag": "api-in",
            "listen": "127.0.0.1",
            "port": ctx.stats_port,
            "protocol": "dokodemo-door",
            "settings": { "address": "127.0.0.1", "network": "tcp" }
        }));

        // --- Outbounds ---------------------------------------------------
        let mut outbounds = Vec::new();
        for node in &model.nodes {
            if !node.enabled || node.is_chain() {
                continue;
            }
            if !node.protocol.supported_by(CoreKind::Xray) {
                warnings.push(format!(
                    "节点“{}”使用 {}，Xray 不支持，已跳过",
                    node.name,
                    node.protocol.display_name()
                ));
                continue;
            }
            match compile_xray_node_outbounds(
                node,
                None,
                None,
                ctx.core_version.as_ref(),
                &mut warnings,
            ) {
                Ok((value, frag_opt)) => {
                    outbounds.push(value);
                    if let Some(frag) = frag_opt {
                        outbounds.push(frag);
                    }
                }
                Err(err) => warnings.push(format!("节点“{}”编译失败：{err}", node.name)),
            }
        }
        let mut valid_tags: std::collections::HashSet<String> = outbounds
            .iter()
            .filter_map(|o| {
                let tag = o["tag"].as_str()?;
                (!tag.starts_with("frag-")).then(|| tag.to_owned())
            })
            .collect();
        compile_xray_chains(
            model,
            ctx.core_version.as_ref(),
            &mut outbounds,
            &mut valid_tags,
            &mut warnings,
        );

        if !direct
            && super::mesh::requires_proxy(model)
            && !outbounds
                .iter()
                .any(|o| o["protocol"] != "blackhole" && o["protocol"] != "dns")
        {
            if let Some(reason) = warnings.iter().rev().find(|w| w.contains("编译失败：")) {
                return Err(Error::config(format!("没有可编译的出站节点（{reason}）")));
            }
            return Err(Error::config("没有可编译的出站节点"));
        }
        outbounds.push(json!({"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIP"}}));
        outbounds.push(json!({"tag": "block", "protocol": "blackhole", "settings": {}}));
        if model.dns.enabled {
            outbounds.push(json!({"tag": "dns-out", "protocol": "dns", "settings": {}}));
        }

        // Resolve group selections against successfully compiled nodes and chains only.
        let nodes = &effective.nodes;
        for group in &mut effective.groups {
            group.members.retain(|id| {
                nodes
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

        // --- Groups / balancers -----------------------------------------
        let mut balancers = Vec::new();
        let mut observatory_needed = false;
        for group in model.groups.iter().filter(|g| g.enabled) {
            let member_tags: Vec<String> = group
                .members
                .iter()
                .filter_map(|id| model.node(id))
                .map(|n| n.outbound_tag())
                .filter(|tag| valid_tags.contains(tag))
                .collect();
            if group.manually_selectable() || group.managed() {
                // Selector is compiled via routing target resolution; no
                // balancer is necessary and Xray cannot switch it at runtime.
                if group.active_node().is_none() {
                    warnings.push(format!("选择组“{}”没有可用成员", group.name));
                }
                continue;
            }
            if member_tags.is_empty() {
                warnings.push(format!("出站组“{}”没有可用成员，已跳过", group.name));
                continue;
            }
            let strategy = match group.kind {
                GroupKind::LoadBalance => json!({"type": "random"}),
                _ => {
                    observatory_needed = true;
                    json!({"type": "leastPing"})
                }
            };
            balancers.push(json!({
                "tag": group.tag(),
                "selector": member_tags,
                "strategy": strategy
            }));
        }

        // --- Routing -----------------------------------------------------
        let mut rules: Vec<Value> = Vec::new();
        rules.push(json!({"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}));
        if ctx.mesh_transport {
            if let Some(process) = ctx
                .mesh_exit
                .as_ref()
                .and_then(|exit| exit.transport_process.as_ref())
            {
                let process = super::mesh::transport_process_path(CoreKind::Xray, process);
                rules.push(json!({"type":"field","inboundTag":["mesh-system-tun"],"process":[process],"outboundTag":"direct"}));
            }
        }
        if model.dns.enabled {
            for (index, server) in model.dns.servers.iter().enumerate() {
                if server.is_fakeip() {
                    continue;
                }
                if let Some(target) = dns_detour(model, server) {
                    rules.push(json!({"type":"field", "inboundTag":[format!("xrose-dns-{index}")], (target_field(&target)):target}));
                }
            }
        }
        if ctx.mesh_transport {
            if let Some(address) = ctx
                .mesh_exit
                .as_ref()
                .and_then(|exit| exit.dns_address)
                .filter(|address| address.ip().is_loopback())
            {
                rules.push(json!({"type":"field", "ip":[address.ip().to_string()], "port":address.port(), "network":"tcp,udp", "outboundTag":"direct"}));
            }
        }
        for (index, route) in ctx.mesh.routes.iter().enumerate() {
            let tag = format!("xrose-mesh-{index}");
            outbounds.push(json!({"tag":tag,"protocol":"freedom","settings":{},"streamSettings":{"sockopt":{"interface":route.interface}}}));
            rules.push(json!({"type":"field","ip":[route.cidr],"outboundTag":tag}));
        }
        if !ctx.mesh.dns.is_empty() {
            rules.push(json!({"type":"field","domain":ctx.mesh.dns.iter().map(|d|format!("domain:{}",d.suffix)).collect::<Vec<_>>(),"outboundTag":"direct"}));
            let mut dns_cidrs = Vec::new();
            for resolver in &ctx.mesh.dns {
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
            rules.push(json!({"type":"field","ip":dns_cidrs,"outboundTag":"direct"}));
        }
        let tun_dns_tags: Vec<_> = model
            .inbounds
            .iter()
            .filter(|i| i.enabled && i.kind == InboundKind::Tun && i.tun.dns_hijack)
            .map(|i| &i.tag)
            .collect();
        if !preserve_os_dns && !tun_dns_tags.is_empty() && model.dns.enabled {
            rules.push(json!({"type":"field", "inboundTag":tun_dns_tags, "network":"tcp,udp", "port":"53", "outboundTag":"dns-out"}));
        }
        if model.dns.enabled {
            // Never intercept the resolver's own upstream requests.
            let tags: Vec<_> = compiled_inbounds
                .iter()
                .filter(|i| i.kind != "tun")
                .map(|i| &i.tag)
                .collect();
            if !tags.is_empty() {
                rules.push(json!({"type":"field","network":"tcp,udp","inboundTag":tags,"port":"53","outboundTag":"dns-out"}));
            }
        }
        for rule in model.routing.rules_for_mode(model.work_mode) {
            if let Some(value) = xray_rule(model, rule, &mut warnings) {
                rules.push(value);
            }
        }
        let final_tag = action_tag(CoreKind::Xray, model, &model.routing.final_action)
            .unwrap_or_else(|| "direct".into());
        // Xray has no "final" field: append a catch-all rule.
        rules.push(
            json!({"type": "field", "network": "tcp,udp", (target_field(&final_tag)): final_tag}),
        );

        // Resolve a domain only when an address matcher actually needs it.
        let domain_strategy = if direct && model.dns.enabled {
            "IPOnDemand"
        } else {
            xray_domain_strategy(model.routing.domain_strategy)
        };
        let mut routing = json!({
            "domainStrategy": domain_strategy,
            "rules": rules
        });
        if !balancers.is_empty() {
            routing["balancers"] = json!(balancers);
        }

        let mut root = Map::new();
        root.insert(
            "log".into(),
            json!({
                "loglevel": ctx.log_level.xray(),
                "access": "none",
                "error": ""
            }),
        );
        root.insert(
            "api".into(),
            json!({"tag": "api", "services": ["StatsService"]}),
        );
        root.insert("stats".into(), json!({}));
        root.insert(
            "policy".into(),
            json!({
                "levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}},
                "system": {
                    "statsInboundUplink": true,
                    "statsInboundDownlink": true,
                    "statsOutboundUplink": true,
                    "statsOutboundDownlink": true
                }
            }),
        );
        root.insert("inbounds".into(), json!(inbounds));
        root.insert("outbounds".into(), json!(outbounds));
        root.insert("routing".into(), routing);

        if observatory_needed {
            root.insert(
                "observatory".into(),
                json!({
                    "subjectSelector": ["node-"],
                    "probeUrl": ctx.urltest_url,
                    "probeInterval": format!("{}s", settings.urltest_interval_secs.max(30)),
                    "enableConcurrency": true
                }),
            );
        }

        if model.dns.enabled {
            let mut dns_servers = Vec::new();
            let mut backups = Vec::new();
            let mut final_address = String::from("localhost");
            let mut final_dns_tag = None;
            let mut final_dns_port = None;
            let mut final_server_ref: Option<&crate::model::DnsServer> = None;
            for (index, server) in model.dns.servers.iter().enumerate() {
                if ctx.mesh_transport
                    && server.tag == super::mesh::BOOTSTRAP_DNS
                    && model.dns.final_server.as_ref() != Some(&server.tag)
                    && server.domains.is_empty()
                {
                    continue;
                }
                if let Some(address) = xray_dns_address(server, &mut warnings) {
                    let address = if !direct
                        && !tun_dns_tags.is_empty()
                        && matches!(address.as_str(), "localhost" | "system" | "local")
                    {
                        warnings.push("TUN DNS 已将系统解析器替换为 1.1.1.1，避免 DNS 回环".into());
                        "1.1.1.1".to_string()
                    } else {
                        address
                    };
                    let (address, port) = if server.server_type == crate::model::DnsServerType::Udp
                    {
                        match address.parse::<std::net::SocketAddr>() {
                            Ok(socket) => (socket.ip().to_string(), Some(socket.port())),
                            Err(_) => (address, None),
                        }
                    } else {
                        (address, None)
                    };
                    let is_final = model.dns.final_server.as_ref() == Some(&server.tag);
                    if is_final {
                        final_address = address.clone();
                        final_dns_port = port;
                        final_server_ref = Some(server);
                    }
                    let mut entry = json!({"address": address});
                    if let Some(port) = port {
                        entry["port"] = json!(port);
                    }
                    if dns_detour(model, server).is_some() && address != "localhost" {
                        let tag = format!("xrose-dns-{index}");
                        entry["tag"] = json!(tag);
                        if is_final {
                            final_dns_tag = Some(tag);
                        }
                    }
                    if !server.domains.is_empty() {
                        entry["domains"] = json!(
                            server
                                .domains
                                .iter()
                                .map(|d| {
                                    if d.starts_with("geosite:")
                                        || d.starts_with("domain:")
                                        || d.starts_with("full:")
                                    {
                                        d.clone()
                                    } else if d.starts_with('.') {
                                        format!("domain:{}", d.trim_start_matches('.'))
                                    } else {
                                        d.clone()
                                    }
                                })
                                .collect::<Vec<_>>()
                        );
                    }
                    apply_xray_dns_server_options(&mut entry, server);
                    if direct && server.domains.is_empty() {
                        if !is_final
                            && !preserve_os_dns
                            && !tun_dns_tags.is_empty()
                            && address == "localhost"
                        {
                            warnings.push(
                                "Xray TUN 已跳过系统 DNS 备用服务器，以免 DNS 查询回环".into(),
                            );
                        } else if !is_final {
                            backups.push(entry);
                        }
                    } else {
                        if direct
                            || (ctx.mesh_transport && server.tag == super::mesh::BOOTSTRAP_DNS)
                        {
                            entry["skipFallback"] = json!(true);
                        }
                        dns_servers.push(entry);
                    }
                }
            }
            if !direct && !tun_dns_tags.is_empty() && final_address == "localhost" {
                final_address = "1.1.1.1".into();
            }
            // Scoped servers are only consulted for matching domains. The
            // chosen final is first among unscoped fallbacks, ahead of backups.
            let mut fallback = json!({"address": final_address});
            if let Some(port) = final_dns_port {
                fallback["port"] = json!(port);
            }
            if let Some(tag) = final_dns_tag {
                fallback["tag"] = json!(tag);
            }
            if let Some(server) = final_server_ref {
                apply_xray_dns_server_options(&mut fallback, server);
            }
            dns_servers.push(fallback);
            dns_servers.extend(backups);
            let ipv4_only =
                ctx.mesh_transport && ctx.mesh_exit.as_ref().is_some_and(|exit| !exit.ipv6);
            if ipv4_only {
                for entry in &mut dns_servers {
                    if entry.get("queryStrategy").is_some() {
                        entry["queryStrategy"] = json!("UseIPv4");
                    }
                }
            }
            let query_strategy = if ipv4_only {
                "UseIPv4"
            } else {
                xray_query_strategy(model.routing.domain_strategy)
            };
            let mut dns = json!({
                "servers": dns_servers,
                "queryStrategy": query_strategy
            });
            if !model.dns.hosts.is_empty() {
                dns["hosts"] = json!(model.dns.hosts);
            }
            root.insert("dns".into(), dns);
        }

        if !ctx.mesh.dns.is_empty() {
            let dns = root
                .entry("dns")
                .or_insert_with(|| json!({"servers":["localhost"]}));
            let mut servers: Vec<Value> = ctx.mesh.dns.iter().map(|d|json!({"address":d.address,"port":53,"domains":[format!("domain:{}",d.suffix)],"skipFallback":true})).collect();
            if let Some(existing) = dns["servers"].as_array() {
                servers.extend(existing.iter().cloned());
            }
            dns["servers"] = json!(servers);
        }
        let default_outbound = final_tag;
        Ok(CompiledConfig {
            core: CoreKind::Xray,
            json: Value::Object(root),
            warnings,
            inbounds: compiled_inbounds,
            default_proxy: super::CompiledProxySelection::from_model(model, CoreKind::Xray),
            managed_groups: model.managed_route_groups(),
            core_version: ctx.core_version.clone(),
            rule_sets: model.routing.rule_sets.clone(),
            default_outbound,
        })
    }
}

fn xray_server_query_strategy(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "useipv4" | "use_ipv4" | "prefer_ipv4" | "ipv4_only" => Some("UseIPv4"),
        "useipv6" | "use_ipv6" | "prefer_ipv6" | "ipv6_only" => Some("UseIPv6"),
        "useip" | "use_ip" => Some("UseIP"),
        "asis" | "as_is" => Some("AsIs"),
        _ => None,
    }
}

fn apply_xray_dns_server_options(entry: &mut Value, server: &crate::model::DnsServer) {
    if !server.expect_ips.is_empty() {
        entry["expectIPs"] = json!(server.expect_ips);
    }
    if let Some(subnet) = server
        .client_subnet
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        entry["clientIp"] = json!(subnet);
    }
    if let Some(qs) = server
        .strategy
        .as_deref()
        .and_then(xray_server_query_strategy)
    {
        entry["queryStrategy"] = json!(qs);
    }
}

fn dns_detour(model: &AppModel, server: &crate::model::DnsServer) -> Option<String> {
    let raw = server.detour.as_deref()?.trim();
    if raw.is_empty() {
        return None;
    }
    if model.work_mode == crate::model::WorkMode::Direct || raw == "direct" {
        return Some("direct".into());
    }
    let action = match raw {
        "proxy" | "default" => crate::model::RouteAction::proxy(),
        id => {
            if let Some(group) = model
                .groups
                .iter()
                .find(|group| group.id == id || group.tag() == id)
            {
                return action_tag(
                    CoreKind::Xray,
                    model,
                    &crate::model::RouteAction::proxy_via(&group.id),
                );
            }
            return Some(
                model
                    .node(id)
                    .map(Node::outbound_tag)
                    .unwrap_or_else(|| id.to_owned()),
            );
        }
    };
    action_tag(CoreKind::Xray, model, &action)
}

fn xray_domain_strategy(strategy: DomainStrategy) -> &'static str {
    match strategy {
        DomainStrategy::IpIfNonMatch => "IPIfNonMatch",
        DomainStrategy::IpOnDemand => "IPOnDemand",
        _ => "AsIs",
    }
}

fn xray_query_strategy(strategy: DomainStrategy) -> &'static str {
    match strategy {
        DomainStrategy::PreferIpv4 => "UseIPv4",
        DomainStrategy::PreferIpv6 => "UseIPv6",
        DomainStrategy::AsIs => "AsIs",
        _ => "UseIP",
    }
}

fn socks_inbound(
    inbound: &Inbound,
    account: Option<&crate::settings::ProxyAccount>,
) -> Result<Value> {
    if inbound.port == 0 {
        return Err(Error::config(format!("入站 {} 端口不能为 0", inbound.tag)));
    }
    let mut options = json!({"auth": "noauth", "udp": inbound.udp, "userLevel": 0});
    if let Some(a) = account {
        options["auth"] = json!("password");
        options["accounts"] = json!([{"user":a.username, "pass":a.password}]);
    }
    Ok(json!({
        "tag": inbound.tag,
        "listen": inbound.listen_address(),
        "port": inbound.port,
        "protocol": "socks",
        "settings": options,
        "sniffing": sniffing(inbound)
    }))
}

fn http_inbound(
    inbound: &Inbound,
    port: u16,
    account: Option<&crate::settings::ProxyAccount>,
) -> Result<Value> {
    if port == 0 {
        return Err(Error::config(format!("入站 {} 端口不能为 0", inbound.tag)));
    }
    let mut options = json!({"timeout":300});
    if let Some(a) = account {
        options["accounts"] = json!([{"user":a.username, "pass":a.password}]);
    }
    Ok(json!({
        "tag": if port == inbound.port { inbound.tag.clone() } else { format!("{}-http", inbound.tag) },
        "listen": inbound.listen_address(),
        "port": port,
        "protocol": "http",
        "settings": options,
        "sniffing": sniffing(inbound)
    }))
}

fn sniffing(inbound: &Inbound) -> Value {
    if inbound.sniff {
        json!({"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": false})
    } else {
        json!({"enabled": false})
    }
}

fn transparent_inbound(inbound: &Inbound) -> Value {
    let follow = inbound.kind == InboundKind::Tproxy;
    let mut value = json!({
        "tag": inbound.tag,
        "listen": inbound.listen_address(),
        "port": inbound.port,
        "protocol": "dokodemo-door",
        "settings": {
            "network": if follow { "tcp,udp" } else { "tcp" },
            "followRedirect": true
        },
        "sniffing": sniffing(inbound),
        "streamSettings": {"sockopt": {"tproxy": if follow { "tproxy" } else { "redirect" }}}
    });
    if !follow {
        value["settings"]["network"] = json!("tcp");
    }
    value
}

/// Subtract excluded prefixes from the captured routes, including mesh networks.
fn subtract_prefix(network: ipnet::IpNet, excluded: ipnet::IpNet, result: &mut Vec<ipnet::IpNet>) {
    if excluded.contains(&network.network()) && excluded.prefix_len() <= network.prefix_len() {
        return;
    }
    if !network.contains(&excluded.network()) {
        result.push(network);
        return;
    }
    let prefix = network.prefix_len() + 1;
    let first = network.network();
    let second = match first {
        std::net::IpAddr::V4(ip) => {
            std::net::IpAddr::V4((u32::from(ip) | (1 << (32 - prefix))).into())
        }
        std::net::IpAddr::V6(ip) => {
            std::net::IpAddr::V6((u128::from(ip) | (1 << (128 - prefix))).into())
        }
    };
    for address in [first, second] {
        subtract_prefix(
            ipnet::IpNet::new(address, prefix).expect("valid child prefix"),
            excluded,
            result,
        );
    }
}

fn tun_inbound(
    inbound: &Inbound,
    ctx: &CompileContext,
    dns_enabled: bool,
    warnings: &mut Vec<String>,
) -> Result<Value> {
    let tun = &inbound.tun;
    let mut gateways = Vec::new();
    let mut dns = Vec::new();
    for address in [&tun.inet4_address, &tun.inet6_address]
        .into_iter()
        .filter(|s| !s.is_empty())
    {
        let net: ipnet::IpNet = address
            .parse()
            .map_err(|_| Error::config("TUN 地址必须为有效 IP/CIDR"))?;
        gateways.push(address.clone());
        let candidate = match net.network() {
            std::net::IpAddr::V4(ip) => {
                let host = u32::from(ip).checked_add(
                    if u32::from(ip)
                        .checked_add(1)
                        .map(std::net::Ipv4Addr::from)
                        .map(std::net::IpAddr::V4)
                        == Some(net.addr())
                    {
                        2
                    } else {
                        1
                    },
                );
                host.map(|v| std::net::IpAddr::V4(v.into()))
            }
            std::net::IpAddr::V6(ip) => {
                let host = u128::from(ip).checked_add(
                    if u128::from(ip)
                        .checked_add(1)
                        .map(std::net::Ipv6Addr::from)
                        .map(std::net::IpAddr::V6)
                        == Some(net.addr())
                    {
                        2
                    } else {
                        1
                    },
                );
                host.map(|v| std::net::IpAddr::V6(v.into()))
            }
        }
        .filter(|ip| *ip != net.addr() && net.contains(ip));
        if tun.dns_hijack && dns_enabled {
            dns.push(
                candidate
                    .ok_or_else(|| Error::config("TUN 地址段需要保留一个 DNS 地址，请扩大子网"))?
                    .to_string(),
            );
        }
    }
    if gateways.is_empty() {
        return Err(Error::config("TUN 至少需要一个 IPv4 或 IPv6 地址段"));
    }
    let mut settings = json!({"mtu":tun.mtu, "gateway":gateways, "autoOutboundsInterface":"auto"});
    // Let Xray choose an available utun name on macOS; other platforms use a stable name.
    if let Some(name) = tun.interface_name.as_deref().filter(|s| !s.is_empty()) {
        settings["name"] = json!(name);
    } else if !cfg!(target_os = "macos") {
        settings["name"] = json!("xrose-tun");
    }
    if tun.auto_route {
        let mut routes: Vec<ipnet::IpNet> = Vec::new();
        if !tun.inet4_address.is_empty() {
            routes.push("0.0.0.0/0".parse().unwrap());
        }
        if !tun.inet6_address.is_empty() {
            routes.push("::/0".parse().unwrap());
        }
        let mut excludes = tun.route_exclude_addresses.clone();
        excludes.extend(ctx.mesh.routes.iter().map(|r| r.cidr.clone()));
        if ctx.mesh.active {
            excludes.push("127.0.0.153/32".into());
            excludes.push("127.0.0.154/32".into());
            for resolver in &ctx.mesh.dns {
                if let Ok(ip) = resolver.address.parse::<std::net::IpAddr>()
                    && ip.is_loopback()
                    && ip != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                    && ip != std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                {
                    excludes.push(format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }));
                }
            }
        }
        for cidr in excludes {
            let excluded = cidr
                .parse()
                .map_err(|_| Error::config(format!("TUN 排除路由无效：{cidr}")))?;
            let mut next = Vec::new();
            for network in routes {
                subtract_prefix(network, excluded, &mut next);
            }
            routes = next;
        }
        settings["autoSystemRoutingTable"] =
            json!(routes.iter().map(ToString::to_string).collect::<Vec<_>>());
    }
    if tun.dns_hijack && dns_enabled {
        settings["dns"] = json!(dns);
    }
    if tun.dns_hijack && !dns_enabled {
        warnings.push("未启用 DNS 配置，TUN DNS 劫持已停用".into());
    }
    if tun.strict_route {
        warnings.push("Xray TUN 已使用自动路由；不支持 sing-box 严格路由选项".into());
    }
    if tun.stack != crate::model::TunStack::Mixed {
        warnings.push("Xray TUN 使用内置网络栈，已忽略网络栈选择".into());
    }
    if tun.dns_hijack && !cfg!(windows) {
        warnings.push("Xray TUN 在当前平台不自动修改系统 DNS，请确认系统 DNS 设置".into());
    }
    Ok(
        json!({"tag":inbound.tag, "protocol":"tun", "settings":settings, "sniffing":sniffing(inbound)}),
    )
}

/// Minimal configuration used only by private per-node or chain probes.
pub(super) fn compile_probe_hops(hops: &[Node], port: u16) -> Result<Value> {
    compile_probe_with_inbounds(
        hops,
        vec![json!({
            "protocol": "socks",
            "tag": "probe",
            "listen": "127.0.0.1",
            "port": port,
            "settings": {"auth": "noauth", "udp": true, "userLevel": 0}
        })],
    )
}

pub(super) fn compile_direct_probe(port: u16) -> Value {
    compile_probe_with_inbounds(
        &[],
        vec![json!({
            "protocol": "socks",
            "tag": "probe",
            "listen": "127.0.0.1",
            "port": port,
            "settings": {"auth": "noauth", "udp": true, "userLevel": 0}
        })],
    )
    .expect("direct probe compiles")
}

fn compile_probe_with_inbounds(hops: &[Node], inbounds: Vec<Value>) -> Result<Value> {
    let outbounds = if hops.is_empty() {
        vec![json!({"protocol": "freedom", "tag": "direct", "settings": {}})]
    } else if hops.len() == 1 {
        let (outbound, frag_opt) =
            compile_xray_node_outbounds(&hops[0], None, None, None, &mut Vec::new())?;
        let mut built = vec![outbound];
        if let Some(frag) = frag_opt {
            built.push(frag);
        }
        built
    } else {
        // Place the landing hop at outbounds[0] (Xray's default routing target)
        // and the entry hop at outbounds.last() (where bind_probe_interface binds).
        let last_idx = hops.len() - 1;
        let mut built = Vec::with_capacity(hops.len());
        let mut prev_tag: Option<String> = None;
        for (idx, node) in hops.iter().enumerate() {
            let tag = if idx == last_idx {
                node.outbound_tag()
            } else {
                format!("probe-hop-{idx}")
            };
            let (outbound, frag_opt) = compile_xray_node_outbounds(
                node,
                Some(&tag),
                prev_tag.as_deref(),
                None,
                &mut Vec::new(),
            )?;
            if let Some(frag) = frag_opt {
                built.push(frag);
            }
            built.push(outbound);
            prev_tag = Some(tag);
        }
        built.reverse();
        built
    };
    Ok(json!({
        "log": {"loglevel": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds
    }))
}

/// Bind probe sockets before they can be captured by a running TUN.
pub(crate) fn bind_probe_interface(config: &mut Value, interface: &str) {
    let first_hop = config["outbounds"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap();
    first_hop["streamSettings"]["sockopt"]["interface"] = json!(interface);
}

fn set_xray_dialer_proxy(outbound: &mut Value, proxy_tag: &str) {
    let obj = outbound.as_object_mut().expect("outbound JSON object");
    let stream = obj.entry("streamSettings").or_insert_with(|| json!({}));
    let sockopt = stream
        .as_object_mut()
        .expect("streamSettings JSON object")
        .entry("sockopt")
        .or_insert_with(|| json!({}));
    sockopt["dialerProxy"] = json!(proxy_tag);
}

fn compile_xray_chains(
    model: &AppModel,
    core_version: Option<&semver::Version>,
    outbounds: &mut Vec<Value>,
    valid_tags: &mut std::collections::HashSet<String>,
    warnings: &mut Vec<String>,
) {
    let chains: Vec<&Node> = model
        .nodes
        .iter()
        .filter(|n| n.enabled && n.is_chain())
        .collect();
    if chains.is_empty() {
        return;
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
            let mut group_degrade_warning = None;
            let entry_tag = match &chain.chain_hops[0] {
                ChainHop::Node(id) => model
                    .node(id)
                    .filter(|n| !n.is_chain() && valid_tags.contains(&n.outbound_tag()))
                    .map(Node::outbound_tag),
                ChainHop::Group(gid) => model.group(gid).filter(|g| g.enabled).and_then(|g| {
                    let resolved = g
                        .selected
                        .as_deref()
                        .filter(|id| g.members.iter().any(|mid| mid.as_str() == *id) && model.chain_entry_allows(&chain.chain_hops, id))
                        .and_then(|id| model.node(id))
                        .filter(|n| valid_tags.contains(&n.outbound_tag()))
                        .or_else(|| {
                            g.members
                                .iter()
                                .filter(|id| model.chain_entry_allows(&chain.chain_hops, id))
                                .filter_map(|id| model.node(id))
                                .find(|n| valid_tags.contains(&n.outbound_tag()))
                        });
                    if resolved.is_some() && !g.manually_selectable() && !g.managed() {
                        group_degrade_warning = Some(format!(
                            "代理链“{}”的前置出站组“{}”在 Xray 中不支持作为负载均衡前置，已降级为该组当前可用节点",
                            chain.name, g.name
                        ));
                    }
                    resolved.map(Node::outbound_tag)
                }),
            };
            let Some(mut prev_tag) = entry_tag else {
                continue;
            };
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
            let mut staged = Vec::new();
            let mut compile_err = None;
            let last_idx = trailing_nodes.len() - 1;
            for (idx, hop_node) in trailing_nodes.iter().enumerate() {
                let tag = if idx == last_idx {
                    chain.outbound_tag()
                } else {
                    format!("chain-hop-{}-{}", chain.id, idx + 1)
                };
                match compile_xray_node_outbounds(
                    hop_node,
                    Some(&tag),
                    Some(&prev_tag),
                    core_version,
                    warnings,
                ) {
                    Ok((cloned, frag_opt)) => {
                        staged.push(cloned);
                        if let Some(frag) = frag_opt {
                            staged.push(frag);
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
            if let Some(warning) = group_degrade_warning {
                warnings.push(warning);
            }
            outbounds.extend(staged);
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
}

fn is_xray_before(version: Option<&semver::Version>, major: u64, minor: u64, patch: u64) -> bool {
    version.is_some_and(|v| (v.major, v.minor, v.patch) < (major, minor, patch))
}

fn is_xray_at_least(version: Option<&semver::Version>, major: u64, minor: u64, patch: u64) -> bool {
    version.is_some_and(|v| (v.major, v.minor, v.patch) >= (major, minor, patch))
}

fn is_private_or_local_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
        return true;
    }
    match trimmed.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
        Err(_) => false,
    }
}

fn compile_xray_node_outbounds(
    node: &Node,
    tag_override: Option<&str>,
    upstream_detour: Option<&str>,
    core_version: Option<&semver::Version>,
    warnings: &mut Vec<String>,
) -> Result<(Value, Option<Value>)> {
    let public_tag = tag_override
        .map(str::to_owned)
        .unwrap_or_else(|| node.outbound_tag());
    let mut outbound = node_outbound(node, core_version, warnings)?;
    outbound["tag"] = json!(public_tag);

    let legacy_fragment = is_xray_before(core_version, 26, 0, 0)
        && (node.fragment.enabled || node.fragment.record_fragment);
    if legacy_fragment {
        if node.protocol == Protocol::Hysteria2 {
            warnings.push(format!(
                "节点“{}”使用 Hysteria2 (UDP/QUIC)，已忽略 TCP 分片",
                node.name
            ));
            if let Some(proxy_tag) = upstream_detour {
                set_xray_dialer_proxy(&mut outbound, proxy_tag);
            }
            return Ok((outbound, None));
        }
        let frag_tag = format!("frag-{public_tag}");
        let mut frag_outbound = json!({
            "tag": frag_tag,
            "protocol": "freedom",
            "settings": {
                "fragment": {
                    "packets": node.fragment.packets.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("tlshello"),
                    "length": node.fragment.length.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("10-50"),
                    "interval": node.fragment.interval_ms.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("10-20")
                }
            },
            "streamSettings": {
                "sockopt": {}
            }
        });
        set_xray_dialer_proxy(&mut outbound, &frag_tag);
        if let Some(proxy_tag) = upstream_detour {
            set_xray_dialer_proxy(&mut frag_outbound, proxy_tag);
        }
        return Ok((outbound, Some(frag_outbound)));
    }

    if let Some(proxy_tag) = upstream_detour {
        set_xray_dialer_proxy(&mut outbound, proxy_tag);
    }
    Ok((outbound, None))
}

fn node_outbound(
    node: &Node,
    core_version: Option<&semver::Version>,
    warnings: &mut Vec<String>,
) -> Result<Value> {
    let address = &node.server;
    let port = node.port;
    let cred = &node.credentials;
    if matches!(node.protocol, Protocol::Vless | Protocol::Trojan) {
        let encrypted = node.tls.enabled
            || node.tls.reality.is_some()
            || (node.protocol == Protocol::Vless && cred.has_vless_encryption());
        if !encrypted && !is_private_or_local_host(address) {
            if is_xray_at_least(core_version, 26, 9, 9) {
                return Err(Error::config(format!(
                    "Xray 26.9.9+ 拒绝连接未加密的公网 {} 节点，请启用 TLS / Reality 或配置 VLESS Encryption",
                    node.protocol.display_name()
                )));
            } else if core_version.is_none() {
                warnings.push(format!(
                    "节点“{}”为未加密公网 {}，Xray 26.9.9+ 默认拒绝启动，建议开启 TLS / Reality 或 VLESS Encryption",
                    node.name,
                    node.protocol.display_name()
                ));
            }
        }
    }
    let mut outbound = match node.protocol {
        Protocol::Vmess => {
            let uuid = cred
                .uuid
                .as_ref()
                .ok_or_else(|| Error::config("缺少 uuid"))?;
            json!({
                "tag": node.outbound_tag(),
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": address,
                        "port": port,
                        "users": [{
                            "id": uuid,
                            "alterId": cred.alter_id,
                            "security": cred.method.as_deref().unwrap_or("auto"),
                            "level": 0
                        }]
                    }]
                }
            })
        }
        Protocol::Vless => {
            let uuid = cred
                .uuid
                .as_ref()
                .ok_or_else(|| Error::config("缺少 uuid"))?;
            let encryption = cred
                .vless_encryption
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("none");
            let mut user = json!({
                "id": uuid,
                "encryption": encryption,
                "level": 0
            });
            if let Some(flow) = &cred.flow {
                if !flow.is_empty() {
                    user["flow"] = json!(flow);
                }
            }
            json!({
                "tag": node.outbound_tag(),
                "protocol": "vless",
                "settings": {"vnext": [{"address": address, "port": port, "users": [user]}]}
            })
        }
        Protocol::Trojan => {
            let password = cred
                .password
                .as_ref()
                .ok_or_else(|| Error::config("缺少密码"))?;
            json!({
                "tag": node.outbound_tag(),
                "protocol": "trojan",
                "settings": {"servers": [{"address": address, "port": port, "password": password, "level": 0}]}
            })
        }
        Protocol::Shadowsocks => {
            let method = cred
                .method
                .as_ref()
                .ok_or_else(|| Error::config("缺少加密方式"))?;
            let password = cred
                .password
                .as_ref()
                .ok_or_else(|| Error::config("缺少密码"))?;
            if cred.plugin.as_deref().is_some_and(|p| !p.trim().is_empty()) {
                warnings.push(format!(
                    "节点“{}”配置了 Shadowsocks SIP003 插件，Xray 不支持该插件，已忽略（建议切换至 sing-box）",
                    node.name
                ));
            }
            json!({
                "tag": node.outbound_tag(),
                "protocol": "shadowsocks",
                "settings": {"servers": [{
                    "address": address,
                    "port": port,
                    "method": method,
                    "password": password,
                    "uot": true,
                    "level": 0
                }]}
            })
        }
        Protocol::Socks => json!({
            "tag": node.outbound_tag(),
            "protocol": "socks",
            "settings": {"servers": [{
                "address": address,
                "port": port,
                "users": auth_users(cred)
            }]}
        }),
        Protocol::Http => json!({
            "tag": node.outbound_tag(),
            "protocol": "http",
            "settings": {"servers": [{
                "address": address,
                "port": port,
                "users": auth_users(cred)
            }]}
        }),
        Protocol::Wireguard => {
            let wg = cred
                .wireguard
                .as_ref()
                .ok_or_else(|| Error::config("WireGuard 缺少密钥和地址配置"))?;
            wg.validate()?;
            if node.multiplex.enabled {
                warnings.push(format!(
                    "节点“{}”使用 WireGuard，不支持多路复用 (Mux)，已忽略",
                    node.name
                ));
            }
            return Ok(
                json!({"tag":node.outbound_tag(),"protocol":"wireguard","settings":{
                "secretKey":wg.private_key,"address":wg.addresses,"mtu":wg.mtu,"reserved":wg.reserved,"noKernelTun":true,
                "peers":[{"endpoint":format!("{}:{}",crate::subscription::links::format_host(address),port),
                    "publicKey":wg.public_key,"preSharedKey":wg.pre_shared_key,"allowedIPs":wg.allowed_ips}]}}),
            );
        }
        Protocol::Hysteria2 => {
            if is_xray_before(core_version, 26, 0, 0) {
                return Err(Error::config(
                    "Xray 原生 Hysteria2 需要 Xray 26.0.0 或更新版本，请更新内核或切换至 sing-box",
                ));
            }
            let password = cred
                .password
                .as_ref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| Error::config("缺少密码"))?;
            let mut outbound = json!({
                "tag": node.outbound_tag(),
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": address,
                    "port": port
                }
            });
            let mut stream = Map::new();
            stream.insert("network".into(), json!("hysteria"));
            stream.insert(
                "hysteriaSettings".into(),
                json!({ "version": 2, "auth": password }),
            );
            stream.insert("security".into(), json!("tls"));
            let mut tls = json!({
                "allowInsecure": node.tls.insecure,
                "alpn": if node.tls.alpn.is_empty() {
                    vec!["h3".to_string()]
                } else {
                    node.tls.alpn.clone()
                }
            });
            if let Some(sni) = node.tls.server_name.as_deref().filter(|s| !s.is_empty()) {
                tls["serverName"] = json!(sni);
            }
            if let Some(fp) = node.tls.fingerprint.as_deref().filter(|s| !s.is_empty()) {
                tls["fingerprint"] = json!(fp);
            }
            apply_xray_tls_enhancements(&mut tls, &node.tls);
            stream.insert("tlsSettings".into(), tls);

            let mut finalmask = Map::new();
            let mut udp_masks = Vec::new();
            let hop_ports: Vec<String> = cred
                .server_ports
                .iter()
                .filter_map(|p| crate::model::Credentials::normalize_port_hop(p))
                .map(|p| p.replace(':', "-"))
                .collect();
            if !hop_ports.is_empty() {
                udp_masks.push(json!({
                    "type": "udphop",
                    "settings": {
                        "ports": hop_ports.join(","),
                        "interval": cred.hop_interval_secs.unwrap_or(30).max(5)
                    }
                }));
            }
            if cred
                .obfs
                .as_deref()
                .is_some_and(|o| o.eq_ignore_ascii_case("salamander"))
            {
                udp_masks.push(json!({
                    "type": "salamander",
                    "settings": {
                        "password": cred.obfs_password.clone().unwrap_or_default()
                    }
                }));
            }
            if node.fragment.udp_noise && !is_xray_before(core_version, 26, 0, 0) {
                udp_masks.push(xray_udp_noise_mask(&node.fragment));
            }
            if node.fragment.enabled || node.fragment.record_fragment {
                warnings.push(format!(
                    "节点“{}”使用 Hysteria2 (UDP/QUIC)，已忽略 TCP 分片",
                    node.name
                ));
            }
            if !udp_masks.is_empty() {
                finalmask.insert("udp".into(), json!(udp_masks));
            }
            let mut quic_params = Map::new();
            if let Some(up) = cred.up_mbps.filter(|v| *v > 0) {
                quic_params.insert("brutalUp".into(), json!(format!("{up} mbps")));
            }
            if let Some(down) = cred.down_mbps.filter(|v| *v > 0) {
                quic_params.insert("brutalDown".into(), json!(format!("{down} mbps")));
            }
            if !quic_params.is_empty() {
                quic_params.insert("congestion".into(), json!("brutal"));
                finalmask.insert("quicParams".into(), Value::Object(quic_params));
            }
            if !finalmask.is_empty() {
                stream.insert("finalmask".into(), Value::Object(finalmask));
            }
            if node.multiplex.enabled {
                warnings.push(format!(
                    "节点“{}”使用 Hysteria2，不支持多路复用 (Mux)，已忽略",
                    node.name
                ));
            }
            outbound["streamSettings"] = Value::Object(stream);
            return Ok(outbound);
        }
        Protocol::Tuic
        | Protocol::Anytls
        | Protocol::Openvpn
        | Protocol::Openconnect
        | Protocol::Shadowtls
        | Protocol::Naive
        | Protocol::Ssh
        | Protocol::Snell
        | Protocol::Hysteria
        | Protocol::Masque => {
            return Err(Error::other(format!(
                "{} 仅 sing-box 支持",
                node.protocol.display_name()
            )));
        }
        Protocol::Chain => return Err(Error::config("代理链不能直接作为单跳出站编译")),
    };

    apply_xray_mux(&mut outbound, node, warnings);
    let has_finalmask =
        node.fragment.enabled || node.fragment.record_fragment || node.fragment.udp_noise;
    if !node.protocol.is_plain_proxy()
        || node.tls.enabled
        || node.tls.reality.is_some()
        || node.transport != Transport::Tcp
        || has_finalmask
    {
        outbound["streamSettings"] = stream_settings(node, core_version, warnings)?;
    }
    Ok(outbound)
}

fn apply_xray_mux(outbound: &mut Value, node: &Node, warnings: &mut Vec<String>) {
    let mux = &node.multiplex;
    if !mux.enabled {
        return;
    }
    if !matches!(
        node.protocol,
        Protocol::Vmess
            | Protocol::Vless
            | Protocol::Trojan
            | Protocol::Shadowsocks
            | Protocol::Socks
            | Protocol::Http
    ) {
        warnings.push(format!(
            "节点“{}”开启了多路复用 (Mux)，协议 {} 不支持，已忽略",
            node.name,
            node.protocol.display_name()
        ));
        return;
    }
    if mux.padding || mux.brutal_up_mbps.is_some() || mux.brutal_down_mbps.is_some() {
        warnings.push(format!(
            "节点“{}”的 Mux Padding / TCP Brutal 参数仅 sing-box 支持，Xray 已忽略",
            node.name
        ));
    }
    let has_vless_flow = node.protocol == Protocol::Vless
        && node
            .credentials
            .flow
            .as_deref()
            .is_some_and(|f| !f.trim().is_empty());
    if has_vless_flow {
        if let Some(xudp) = mux.xudp_concurrency.filter(|v| *v > 0) {
            warnings.push(format!(
                "节点“{}”启用了 VLESS Flow，Xray 已将 TCP Mux 设为 -1 并启用 xudpConcurrency ({xudp})",
                node.name
            ));
            outbound["mux"] = json!({
                "enabled": true,
                "concurrency": -1,
                "xudpConcurrency": xudp,
                "xudpProxyUDP443": "reject"
            });
        } else {
            warnings.push(format!(
                "节点“{}”启用了 VLESS Flow，Xray 不支持同时开启 TCP Mux，已忽略",
                node.name
            ));
        }
        return;
    }
    let concurrency = mux
        .max_connections
        .or(mux.max_streams)
        .unwrap_or(8)
        .clamp(1, 1024);
    let mut obj = json!({
        "enabled": true,
        "concurrency": concurrency
    });
    if let Some(xudp) = mux.xudp_concurrency.filter(|v| *v > 0) {
        obj["xudpConcurrency"] = json!(xudp);
        obj["xudpProxyUDP443"] = json!("reject");
    }
    outbound["mux"] = obj;
}

fn apply_xray_tls_enhancements(tls_obj: &mut Value, tls: &crate::model::TlsOptions) {
    if let Some(ech) = tls.ech_config.as_deref().filter(|s| !s.trim().is_empty()) {
        tls_obj["echConfigList"] = json!(ech.trim());
    }
    if let Some(ca) = tls.ca_pem.as_deref().filter(|s| !s.trim().is_empty()) {
        tls_obj["certificates"] = json!([{
            "usage": "verify",
            "certificate": ca.trim().lines().collect::<Vec<_>>()
        }]);
    }
    let pins: Vec<String> = tls
        .cert_sha256
        .iter()
        .filter_map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            let hex_candidate: String = trimmed
                .chars()
                .filter(|c| *c != ':' && !c.is_whitespace())
                .collect();
            if hex_candidate.len() == 64 && hex_candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                Some(hex_candidate.to_ascii_lowercase())
            } else if let Some(bytes) = crate::util::decode_base64_any(trimmed) {
                Some(hex::encode(bytes))
            } else {
                Some(trimmed.to_string())
            }
        })
        .collect();
    if !pins.is_empty() {
        tls_obj["pinnedPeerCertSha256"] = json!(pins.join(","));
    }
}

fn xray_udp_noise_mask(frag: &crate::model::FragmentOptions) -> Value {
    let rand_len = frag
        .length
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("10-50");
    let delay = frag
        .interval_ms
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("10-20");
    json!({
        "type": "noise",
        "settings": {
            "reset": 0,
            "noise": [{
                "rand": rand_len,
                "delay": delay
            }]
        }
    })
}

fn auth_users(cred: &crate::model::Credentials) -> Value {
    match (&cred.username, &cred.password) {
        (Some(user), Some(pass)) => json!([{"user": user, "pass": pass}]),
        (None, Some(pass)) => json!([{"user": "", "pass": pass}]),
        _ => json!([]),
    }
}

fn stream_settings(
    node: &Node,
    core_version: Option<&semver::Version>,
    warnings: &mut Vec<String>,
) -> Result<Value> {
    let mut stream = Map::new();
    let mut finalmask_udp: Vec<Value> = Vec::new();
    let mut finalmask_tcp: Vec<Value> = Vec::new();
    let (network, settings) = match &node.transport {
        Transport::Tcp => ("tcp", Value::Null),
        Transport::WebSocket {
            path,
            host,
            headers,
            max_early_data,
            early_data_header_name,
        } => {
            let (clean_path, extracted_ed) = super::singbox::extract_ws_early_data(path);
            let effective_path =
                if let Some(ed) = max_early_data.or(extracted_ed).filter(|v| *v > 0) {
                    if clean_path.contains('?') {
                        format!("{clean_path}&ed={ed}")
                    } else {
                        format!("{clean_path}?ed={ed}")
                    }
                } else {
                    path.clone()
                };
            if let Some(header) = early_data_header_name.as_deref().filter(|s| {
                !s.trim().is_empty() && !s.eq_ignore_ascii_case("Sec-WebSocket-Protocol")
            }) {
                warnings.push(format!(
                    "节点“{}”配置了自定义 Early Data 请求头“{header}”，Xray 仅支持 Sec-WebSocket-Protocol (?ed=)",
                    node.name
                ));
            }
            let mut value = json!({"path": effective_path});
            if let Some(host) = host {
                if !host.is_empty() {
                    value["headers"] = json!({"Host": host});
                }
            }
            if !headers.is_empty() {
                let mut map = value["headers"].as_object().cloned().unwrap_or_default();
                for (k, v) in headers {
                    map.insert(k.clone(), json!(v));
                }
                value["headers"] = Value::Object(map);
            }
            ("ws", value)
        }
        Transport::Grpc { service_name } => ("grpc", json!({"serviceName": service_name})),
        Transport::Http2 { path, host } => {
            let mut value = json!({"path": path});
            if let Some(host) = host {
                value["host"] = json!([host]);
            }
            ("http", value)
        }
        Transport::HttpUpgrade { path, host } => {
            let mut value = json!({"path": path});
            if let Some(host) = host {
                value["host"] = json!(host);
            }
            ("httpupgrade", value)
        }
        Transport::Xhttp {
            path,
            host,
            mode,
            headers,
            extra,
        } => {
            let mut map = Map::new();
            map.insert("path".into(), json!(path));
            map.insert("mode".into(), json!(mode.as_str()));
            if let Some(host) = host.as_deref().filter(|h| !h.is_empty()) {
                map.insert("host".into(), json!(host));
            }
            if !headers.is_empty() {
                map.insert("headers".into(), json!(headers));
            }
            if let Some(extra_val) = extra {
                if let Some(obj) = extra_val.as_object() {
                    if obj.contains_key("extra") {
                        for (k, v) in obj {
                            map.insert(k.clone(), v.clone());
                        }
                    } else {
                        map.insert("extra".into(), Value::Object(obj.clone()));
                    }
                } else if !extra_val.is_null() {
                    map.insert("extra".into(), extra_val.clone());
                }
            }
            ("xhttp", Value::Object(map))
        }
        Transport::Quic => ("quic", json!({"security": "none", "key": ""})),
        Transport::Kcp {
            seed,
            header_type,
            header_domain,
            mtu,
            tti,
            uplink_capacity,
            downlink_capacity,
            congestion,
        } => {
            let mut map = Map::new();
            if let Some(v) = mtu {
                map.insert("mtu".into(), json!(v));
            }
            if let Some(v) = tti {
                map.insert("tti".into(), json!(v));
            }
            if let Some(v) = uplink_capacity {
                map.insert("uplinkCapacity".into(), json!(v));
            }
            if let Some(v) = downlink_capacity {
                map.insert("downlinkCapacity".into(), json!(v));
            }
            if let Some(v) = congestion {
                map.insert("congestion".into(), json!(v));
            }
            let ht = header_type
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty() && !h.eq_ignore_ascii_case("none"));
            let hd = header_domain
                .as_deref()
                .map(str::trim)
                .filter(|d| !d.is_empty());
            let sd = seed.as_deref().map(str::trim).filter(|s| !s.is_empty());
            if is_xray_before(core_version, 26, 0, 0) {
                let mut header = json!({"type": ht.unwrap_or("none")});
                if let Some(domain) = hd {
                    header["domain"] = json!(domain);
                }
                map.insert("header".into(), header);
                if let Some(seed_val) = sd {
                    map.insert("seed".into(), json!(seed_val));
                }
            } else if ht.is_some() || hd.is_some() || sd.is_some() {
                let mut settings = Map::new();
                if let Some(h) = ht {
                    settings.insert("header".into(), json!(h));
                }
                if let Some(domain) = hd {
                    settings.insert("domain".into(), json!(domain));
                }
                if let Some(seed_val) = sd {
                    settings.insert("seed".into(), json!(seed_val));
                }
                finalmask_udp.push(json!({
                    "type": "mkcp-legacy",
                    "settings": Value::Object(settings)
                }));
            }
            ("kcp", Value::Object(map))
        }
    };
    stream.insert("network".into(), json!(network));
    if !settings.is_null() {
        stream.insert(format!("{network}Settings"), settings);
    }

    if let Some(reality) = &node.tls.reality {
        stream.insert("security".into(), json!("reality"));
        let mut reality_settings = json!({
            "fingerprint": node.tls.fingerprint.clone().unwrap_or_else(|| "chrome".into()),
            "publicKey": reality.public_key,
            "shortId": reality.short_id,
            "spiderX": reality
                .spider_x
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("/")
        });
        if let Some(sni) = &node.tls.server_name {
            reality_settings["serverName"] = json!(sni);
        }
        if let Some(pqv) = reality.mldsa65_verify.as_deref().filter(|s| !s.is_empty()) {
            reality_settings["mldsa65Verify"] = json!(pqv);
        }
        stream.insert("realitySettings".into(), reality_settings);
    } else if node.tls.enabled {
        stream.insert("security".into(), json!("tls"));
        let mut tls = json!({"allowInsecure": node.tls.insecure});
        if let Some(sni) = &node.tls.server_name {
            tls["serverName"] = json!(sni);
        }
        if !node.tls.alpn.is_empty() {
            tls["alpn"] = json!(node.tls.alpn);
        }
        if let Some(fp) = &node.tls.fingerprint {
            tls["fingerprint"] = json!(fp);
        }
        apply_xray_tls_enhancements(&mut tls, &node.tls);
        stream.insert("tlsSettings".into(), tls);
    }

    if !is_xray_before(core_version, 26, 0, 0) {
        if node.fragment.enabled || node.fragment.record_fragment {
            finalmask_tcp.push(json!({
                "type": "fragment",
                "settings": {
                    "packets": node.fragment.packets.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("tlshello"),
                    "length": node.fragment.length.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("10-50"),
                    "delay": node.fragment.interval_ms.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("10-20")
                }
            }));
        }
        if node.fragment.udp_noise {
            finalmask_udp.push(xray_udp_noise_mask(&node.fragment));
        }
    } else if node.fragment.udp_noise {
        warnings.push(format!(
            "节点“{}”开启了 UDP Noise 干扰包，需要 Xray 26.0.0 或更新版本，已忽略",
            node.name
        ));
    }

    let mut finalmask = Map::new();
    if !finalmask_tcp.is_empty() {
        finalmask.insert("tcp".into(), json!(finalmask_tcp));
    }
    if !finalmask_udp.is_empty() {
        finalmask.insert("udp".into(), json!(finalmask_udp));
    }
    if !finalmask.is_empty() {
        stream.insert("finalmask".into(), Value::Object(finalmask));
    }
    Ok(Value::Object(stream))
}

/// Only native balancers resolve to group tags; managed and manual groups resolve to node tags.
fn target_field(tag: &str) -> &'static str {
    if tag.starts_with("group-") {
        "balancerTag"
    } else {
        "outboundTag"
    }
}

fn xray_rule(model: &AppModel, rule: &RouteRule, warnings: &mut Vec<String>) -> Option<Value> {
    let mut object = Map::new();
    object.insert("type".into(), json!("field"));
    let m = &rule.matchers;

    let mut domains: Vec<String> = Vec::new();
    domains.extend(m.domains.iter().map(|d| format!("full:{d}")));
    domains.extend(m.domain_suffixes.iter().map(|d| format!("domain:{d}")));
    domains.extend(m.domain_keywords.iter().map(|d| format!("keyword:{d}")));
    domains.extend(m.domain_regexes.iter().map(|d| format!("regexp:{d}")));
    domains.extend(m.geosites.iter().map(|g| format!("geosite:{g}")));
    for tag in &m.rule_sets {
        if let Some(geosite) = tag.strip_prefix("geosite-") {
            domains.push(format!("geosite:{geosite}"));
        } else if tag.starts_with("geoip-") {
            // handled as ip below
        } else {
            warnings.push(format!(
                "路由规则“{}”引用了自定义 rule-set“{tag}”，Xray 不支持，已忽略",
                rule.name
            ));
        }
    }
    if !domains.is_empty() {
        object.insert("domain".into(), json!(domains));
    }

    let mut ips: Vec<String> = m.ip_cidrs.clone();
    ips.extend(m.geoips.iter().map(|g| format!("geoip:{g}")));
    for tag in &m.rule_sets {
        if let Some(geoip) = tag.strip_prefix("geoip-") {
            ips.push(format!("geoip:{geoip}"));
        }
    }
    if !ips.is_empty() {
        object.insert("ip".into(), json!(ips));
    }
    if !m.source_ip_cidrs.is_empty() {
        object.insert("sourceIP".into(), json!(m.source_ip_cidrs));
    }
    if !m.ports.is_empty() {
        object.insert("port".into(), json!(m.ports.join(",")));
    }
    if !m.source_ports.is_empty() {
        object.insert("sourcePort".into(), json!(m.source_ports.join(",")));
    }
    if let Some(network) = network_str(m) {
        object.insert("network".into(), json!(network));
    }
    let mut processes: Vec<String> = m
        .process_names
        .iter()
        .chain(m.process_paths.iter())
        .map(|p| super::mesh::transport_process_path(CoreKind::Xray, p))
        .filter(|p| !p.is_empty())
        .collect();
    if !processes.is_empty() {
        let mut seen = std::collections::HashSet::new();
        processes.retain(|p| seen.insert(p.clone()));
        object.insert("process".into(), json!(processes));
    }
    if !m.inbound_tags.is_empty() {
        object.insert("inboundTag".into(), json!(m.inbound_tags));
    }
    if !m.protocols.is_empty() {
        object.insert("protocol".into(), json!(m.protocols));
    }
    if object.len() == 1 {
        return None;
    }
    let target = action_tag(CoreKind::Xray, model, &rule.action)?;
    object.insert(target_field(&target).into(), json!(target));
    Some(Value::Object(object))
}

#[cfg(test)]
mod tests {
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
        let compiled = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        assert_eq!(compiled.managed_groups.len(), 1);
        assert_eq!(compiled.managed_groups[0].id, "proxy");
        assert_eq!(compiled.managed_groups[0].members, [valid.id.clone()]);
        assert_eq!(
            compiled.json["routing"]["rules"]
                .as_array()
                .unwrap()
                .last()
                .unwrap()["outboundTag"],
            valid.outbound_tag()
        );
        assert!(compiled.json["routing"].get("balancers").is_none());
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
        let compiled = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let probe = super::super::compile_probe(CoreKind::Xray, &wg, 12345).unwrap();
        let out = compiled.json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["protocol"] == "wireguard")
            .unwrap();
        assert_eq!(
            out["settings"]["secretKey"],
            wg.credentials.wireguard.as_ref().unwrap().private_key
        );
        assert_eq!(
            out["settings"]["peers"][0]["endpoint"],
            "[2001:db8::1]:51820"
        );
        assert_eq!(
            out["settings"]["peers"][0]["preSharedKey"],
            wg.credentials.wireguard.as_ref().unwrap().pre_shared_key
        );
        assert_eq!(probe["outbounds"][0], *out);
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
        let compiled = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let rules = compiled.json["routing"]["rules"].as_array().unwrap();
        let domains: Vec<_> = rules
            .iter()
            .filter_map(|r| r["domain"][0].as_str())
            .collect();
        assert_eq!(domains, ["full:first.example", "full:last.example"]);
    }

    #[test]
    fn native_tun_compiles_without_proxy_ports_and_routes_dns_before_lan() {
        let (mut model, settings, ctx) = sample();
        let mut tun = Inbound::new("tun-fixture", InboundKind::Tun, 0);
        tun.tun.interface_name = Some("xrose-test".into());
        model.inbounds = vec![tun];
        assert!(model.validate(CoreKind::Xray).is_empty());
        let compiled = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let inbound = &compiled.json["inbounds"][0];
        assert_eq!(inbound["protocol"], "tun");
        assert!(inbound.get("port").is_none());
        assert_eq!(inbound["settings"]["name"], "xrose-test");
        assert_eq!(
            inbound["settings"]["gateway"],
            json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
        );
        assert_eq!(
            inbound["settings"]["dns"],
            json!(["172.19.0.2", "fdfe:dcba:9876::2"])
        );
        assert_eq!(
            inbound["settings"]["autoSystemRoutingTable"],
            json!(["0.0.0.0/0", "::/0"])
        );
        assert_eq!(inbound["settings"]["autoOutboundsInterface"], "auto");
        assert_eq!(compiled.inbounds[0].kind, "tun");
        let rules = compiled.json["routing"]["rules"].as_array().unwrap();
        let dns = rules
            .iter()
            .position(|r| {
                r["inboundTag"] == json!(["tun-fixture"]) && r["outboundTag"] == "dns-out"
            })
            .unwrap();
        let lan = rules
            .iter()
            .position(|r| r["ip"] == json!(crate::model::lan_direct_rules()[0].matchers.ip_cidrs))
            .unwrap();
        assert!(dns < lan);
        assert_eq!(rules[dns]["network"], "tcp,udp");
        assert!(
            compiled.json["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| !matches!(
                    r["address"].as_str(),
                    Some("localhost" | "system" | "local")
                ))
        );
    }

    #[test]
    fn tun_subtracts_exclusions_and_mesh_routes_in_both_ip_families() {
        let (mut model, settings, mut ctx) = sample();
        let mut tun = Inbound::new("tun", InboundKind::Tun, 0);
        tun.tun.route_exclude_addresses = vec!["192.0.2.0/24".into(), "2001:db8::/32".into()];
        ctx.mesh.active = true;
        ctx.mesh.routes.push(crate::mesh::coexist::MeshRoute {
            cidr: "100.64.0.0/10".into(),
            interface: "mesh-test".into(),
        });
        model.inbounds = vec![tun];
        let compiled = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let routes: Vec<ipnet::IpNet> =
            compiled.json["inbounds"][0]["settings"]["autoSystemRoutingTable"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().parse().unwrap())
                .collect();
        for address in ["192.0.2.5", "2001:db8::1", "100.64.0.2", "127.0.0.153"] {
            let ip: std::net::IpAddr = address.parse().unwrap();
            assert!(
                !routes.iter().any(|r| r.contains(&ip)),
                "excluded: {address}"
            );
        }
        for address in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            let ip: std::net::IpAddr = address.parse().unwrap();
            assert!(routes.iter().any(|r| r.contains(&ip)));
        }
    }

    #[test]
    fn tun_manual_routing_disabled_dns_and_invalid_prefixes() {
        let (mut model, settings, ctx) = sample();
        let mut tun = Inbound::new("tun", InboundKind::Tun, 0);
        tun.tun.auto_route = false;
        model.inbounds = vec![tun];
        model.dns.enabled = false;
        let compiled = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        assert!(
            compiled.json["inbounds"][0]["settings"]
                .get("autoSystemRoutingTable")
                .is_none()
        );
        assert!(
            compiled.json["inbounds"][0]["settings"]
                .get("dns")
                .is_none()
        );
        assert!(
            compiled
                .warnings
                .iter()
                .any(|w| w.contains("DNS 劫持已停用"))
        );
        model.inbounds[0].tun.auto_route = true;
        model.inbounds[0]
            .tun
            .route_exclude_addresses
            .push("invalid".into());
        assert!(XrayAdapter.compile(&model, &settings, &ctx).is_err());
        model.inbounds[0].tun.route_exclude_addresses.clear();
        model.inbounds[0].tun.inet4_address = "255.255.255.255/32".into();
        model.dns.enabled = true;
        assert!(XrayAdapter.compile(&model, &settings, &ctx).is_err());
    }

    #[test]
    fn xray_probe_binds_only_the_requested_node_to_the_uplink() {
        let (model, _, _) = sample();
        let mut config =
            super::super::compile_probe(CoreKind::Xray, &model.nodes[0], 12345).unwrap();
        bind_probe_interface(&mut config, "test-uplink");
        assert_eq!(config["outbounds"].as_array().unwrap().len(), 1);
        assert_eq!(
            config["outbounds"][0]["streamSettings"]["sockopt"]["interface"],
            "test-uplink"
        );
        assert!(
            config["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .all(|i| i["protocol"] != "tun")
        );
    }

    #[test]
    fn anytls_is_skipped_with_warning_and_probe_never_falls_back() {
        let (mut model, settings, ctx) = sample();
        let mut node = Node::new("AnyTLS fixture", Protocol::Anytls, "example.com", 443);
        node.credentials.password = Some("fake".into());
        model.add_nodes(vec![node.clone()]);
        let compiled = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        assert!(compiled.warnings.iter().any(|w| w.contains("AnyTLS")));
        assert!(
            !compiled.json["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["tag"] == node.outbound_tag())
        );
        assert!(super::super::compile_probe(CoreKind::Xray, &node, 12345).is_err());
        let probe = super::super::compile_probe(CoreKind::Xray, &model.nodes[0], 12345).unwrap();
        assert_eq!(probe["outbounds"].as_array().unwrap().len(), 1);
        assert_eq!(probe["outbounds"][0]["tag"], model.nodes[0].outbound_tag());
        assert_eq!(probe["inbounds"][0]["listen"], "127.0.0.1");
        assert!(probe.get("routing").is_none());
        assert!(probe.get("api").is_none());
    }

    use super::*;
    use crate::model::AppModel;
    use crate::settings::Settings;

    fn sample() -> (AppModel, Settings, CompileContext) {
        let mut model = AppModel {
            work_mode: crate::model::WorkMode::Proxy,
            dns: crate::model::DnsConfig::default(),
            ..Default::default()
        };
        model.apply_preset(crate::model::RoutePreset::BypassMainland);
        let mut node = crate::model::Node::new("n", Protocol::Vless, "example.com", 443);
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
    fn mesh_domains_and_addresses_precede_proxy_rules() {
        let (model, settings, mut ctx) = sample();
        ctx.mesh.active = true;
        ctx.mesh.routes.push(crate::mesh::coexist::MeshRoute {
            cidr: "100.64.0.0/10".into(),
            interface: "mesh-test".into(),
        });
        ctx.mesh.dns.push(crate::mesh::coexist::MeshDns {
            suffix: "example.ts.net".into(),
            address: "127.0.0.153".into(),
        });
        let config = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let rules = config.json["routing"]["rules"].as_array().unwrap();
        let mesh_address = rules
            .iter()
            .position(|rule| rule["ip"] == json!(["100.64.0.0/10"]))
            .unwrap();
        let mesh_domain = rules
            .iter()
            .position(|rule| rule["domain"] == json!(["domain:example.ts.net"]))
            .unwrap();
        let proxy = rules
            .iter()
            .position(|rule| rule["ip"] == json!(["geoip:cn"]))
            .unwrap();
        assert!(mesh_address < proxy);
        assert!(mesh_domain < proxy);
        assert_eq!(
            config.json["dns"]["servers"][0]["domains"],
            json!(["domain:example.ts.net"])
        );
    }

    #[test]
    fn splits_mixed_and_adds_api() {
        let (model, settings, ctx) = sample();
        let compiled = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let tags: Vec<&str> = compiled.json["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|i| i["tag"].as_str())
            .collect();
        assert!(tags.contains(&"mixed-in"));
        assert!(tags.contains(&"mixed-in-http"));
        assert!(tags.contains(&"api-in"));
        assert_eq!(compiled.http_port(), 7891);
        assert!(compiled.warnings.iter().any(|w| w.contains("mixed")));
    }

    #[test]
    fn uses_balancer_for_urltest() {
        let (mut model, settings, ctx) = sample();
        let mut group = crate::model::OutboundGroup::new("测速组", GroupKind::UrlTest);
        group.id = "auto".into();
        group.members = model.groups[0].members.clone();
        model.groups.push(group);
        model.default_group = Some("auto".into());
        let compiled = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let balancers = compiled.json["routing"]["balancers"].as_array().unwrap();
        assert!(balancers.iter().any(|b| b["tag"] == "group-auto"));
        let rules = compiled.json["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.last().unwrap()["balancerTag"], "group-auto");
        assert!(rules.iter().all(|r| r["outboundTag"] != "group-auto"));
        assert!(compiled.json["observatory"].is_object());

        model.group_mut("auto").unwrap().switch_policy.mode = crate::model::SwitchMode::Off;
        let manual = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        assert!(manual.managed_groups.is_empty());
        assert!(manual.json.get("observatory").is_none());
        assert!(manual.json["routing"].get("balancers").is_none());
        let rules = manual.json["routing"]["rules"].as_array().unwrap();
        assert_eq!(
            rules.last().unwrap()["outboundTag"],
            model.nodes[0].outbound_tag()
        );
    }

    #[test]
    fn skips_fakeip_with_warning() {
        let (model, settings, ctx) = sample();
        let compiled = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        assert!(compiled.warnings.iter().any(|w| w.contains("fake-ip")));
        assert!(
            compiled.json["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .all(|s| s["address"] != "fakeip")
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
        let config = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let items = config.json["inbounds"].as_array().unwrap();
        for i in &items[..2] {
            assert_eq!(i["listen"], "127.0.0.1");
            assert!(i["settings"]["accounts"].is_null());
        }
        for i in &items[2..4] {
            assert_eq!(i["listen"], "0.0.0.0");
            assert_eq!(i["settings"]["accounts"][0]["pass"], password);
        }
        assert_eq!(items[2]["settings"]["auth"], "password");
        assert_eq!(items[3]["port"], settings.lan_port + 1);
        settings.separate_lan_port = false;
        settings.sync_inbounds(&mut model);
        let shared = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        for i in &shared.json["inbounds"].as_array().unwrap()[..2] {
            assert_eq!(i["settings"]["accounts"][0]["pass"], password);
        }
    }

    #[test]
    fn compiles_proxy_chains_with_dialer_proxy_degradation_and_probe() {
        use crate::adapters::xray::bind_probe_interface;
        use crate::model::{ChainHop, OutboundGroup};

        let (mut model, settings, ctx) = sample();
        let entry = model.nodes[0].clone();
        let mut mid = Node::new("Mid-SOCKS", Protocol::Socks, "203.0.113.20", 1080);
        mid.id = "node-mid".into();
        let mut exit = Node::new("HTTPS", Protocol::Http, "exit.test", 8443);
        exit.id = "node-exit".into();
        exit.tls.enabled = true;
        exit.tls.server_name = Some("tls.exit.test".into());
        model.add_nodes([mid.clone(), exit.clone()]);

        let mut urltest = OutboundGroup::new("HK Auto", GroupKind::UrlTest);
        urltest.members = vec![entry.id.clone()];
        urltest.selected = Some(entry.id.clone());
        model.groups.push(urltest.clone());

        let chain_3 = Node::new_chain(
            "3-Hop",
            vec![
                ChainHop::Node(entry.id.clone()),
                ChainHop::Node(mid.id.clone()),
                ChainHop::Node(exit.id.clone()),
            ],
        );
        let chain_grp = Node::new_chain(
            "Auto-Entry",
            vec![
                ChainHop::Group(urltest.id.clone()),
                ChainHop::Node(exit.id.clone()),
            ],
        );
        model.add_nodes([chain_3.clone(), chain_grp.clone()]);

        let compiled = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let outbounds = compiled.json["outbounds"].as_array().unwrap();

        // Standalone hops must keep no dialerProxy.
        let orig_exit = outbounds
            .iter()
            .find(|o| o["tag"] == exit.outbound_tag())
            .unwrap();
        assert!(orig_exit["streamSettings"]["sockopt"]["dialerProxy"].is_null());
        assert_eq!(
            orig_exit["streamSettings"]["tlsSettings"]["serverName"],
            "tls.exit.test"
        );

        // 3-hop chain clones hop 1 and landing hop with dialerProxy.
        let mid_clone_tag = format!("chain-hop-{}-1", chain_3.id);
        let mid_clone = outbounds
            .iter()
            .find(|o| o["tag"] == mid_clone_tag)
            .unwrap();
        assert_eq!(
            mid_clone["streamSettings"]["sockopt"]["dialerProxy"],
            entry.outbound_tag()
        );
        let exit_clone = outbounds
            .iter()
            .find(|o| o["tag"] == chain_3.outbound_tag())
            .unwrap();
        assert_eq!(
            exit_clone["streamSettings"]["sockopt"]["dialerProxy"],
            mid_clone_tag
        );
        assert_eq!(exit_clone["streamSettings"]["security"], "tls");
        assert_eq!(
            exit_clone["streamSettings"]["tlsSettings"],
            orig_exit["streamSettings"]["tlsSettings"]
        );

        // Native balancer group entry degrades to concrete node with a Chinese warning.
        let grp_exit = outbounds
            .iter()
            .find(|o| o["tag"] == chain_grp.outbound_tag())
            .unwrap();
        assert_eq!(
            grp_exit["streamSettings"]["sockopt"]["dialerProxy"],
            entry.outbound_tag()
        );
        assert!(
            compiled
                .warnings
                .iter()
                .any(|w| w.contains("Auto-Entry") && w.contains("降级"))
        );

        // Multi-hop isolated probe places landing hop at index 0 and entry hop last.
        let mut probe =
            super::super::compile_probe_hops(CoreKind::Xray, &[entry.clone(), exit.clone()], 18083)
                .unwrap();
        bind_probe_interface(&mut probe, "en0");
        let probe_outs = probe["outbounds"].as_array().unwrap();
        assert_eq!(probe_outs.len(), 2);
        assert_eq!(probe_outs[0]["tag"], exit.outbound_tag());
        assert_eq!(probe_outs[0]["streamSettings"]["security"], "tls");
        assert_eq!(
            probe_outs[0]["streamSettings"]["tlsSettings"],
            orig_exit["streamSettings"]["tlsSettings"]
        );
        assert_eq!(
            probe_outs[0]["streamSettings"]["sockopt"]["dialerProxy"],
            "probe-hop-0"
        );
        assert!(probe_outs[0]["streamSettings"]["sockopt"]["interface"].is_null());
        assert_eq!(probe_outs[1]["tag"], "probe-hop-0");
        assert!(probe_outs[1]["streamSettings"]["sockopt"]["dialerProxy"].is_null());
        assert_eq!(
            probe_outs[1]["streamSettings"]["sockopt"]["interface"],
            "en0"
        );
    }

    #[test]
    fn phase1_xray_dns_process_paths_and_plugin_warnings_compile() {
        let (mut model, settings, ctx) = sample();
        let mut dns_cn = crate::model::DnsServer::udp("cn", "223.5.5.5");
        dns_cn.domains = vec!["geosite:cn".into()];
        dns_cn.expect_ips = vec!["geoip:cn".into(), "geoip:private".into()];
        dns_cn.client_subnet = Some("198.51.100.0/24".into());
        dns_cn.strategy = Some("prefer_ipv4".into());

        let mut dns_final =
            crate::model::DnsServer::https("remote", "https://dns.example/dns-query");
        dns_final.expect_ips = vec!["geoip:!cn".into()];
        dns_final.client_subnet = Some("203.0.113.0/24".into());
        dns_final.strategy = Some("UseIPv6".into());

        model.dns.servers = vec![dns_cn, dns_final];
        model.dns.final_server = Some("remote".into());

        let mut ss = Node::new("SS-Plugin", Protocol::Shadowsocks, "ss.example.com", 8388);
        ss.credentials.method = Some("aes-256-gcm".into());
        ss.credentials.password = Some("pw".into());
        ss.credentials.plugin = Some("obfs-local".into());
        model.add_nodes([ss]);

        model.routing.rules.push(RouteRule::new(
            "app-by-path",
            crate::model::Matchers {
                process_names: vec!["curl".into()],
                process_paths: vec![r"\\?\C:\Tools\app.exe".into(), "/usr/bin/app".into()],
                ..Default::default()
            },
            crate::model::RouteAction::direct(),
        ));

        let compiled = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let servers = compiled.json["dns"]["servers"].as_array().unwrap();
        let cn_entry = servers
            .iter()
            .find(|s| s["address"] == "223.5.5.5")
            .unwrap();
        assert_eq!(cn_entry["expectIPs"], json!(["geoip:cn", "geoip:private"]));
        assert_eq!(cn_entry["clientIp"], "198.51.100.0/24");
        assert_eq!(cn_entry["queryStrategy"], "UseIPv4");
        let final_entry = servers
            .iter()
            .find(|s| {
                s["address"] == "https+local://dns.example/dns-query"
                    || s["address"] == "https://dns.example/dns-query"
            })
            .unwrap();
        assert_eq!(final_entry["expectIPs"], json!(["geoip:!cn"]));
        assert_eq!(final_entry["clientIp"], "203.0.113.0/24");
        assert_eq!(final_entry["queryStrategy"], "UseIPv6");

        let rules = compiled.json["routing"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|r| { r["process"] == json!(["curl", "C:/Tools/app.exe", "/usr/bin/app"]) })
        );
        assert!(
            compiled
                .warnings
                .iter()
                .any(|w| w.contains("SS-Plugin") && w.contains("SIP003"))
        );
    }

    #[test]
    fn phase1_xray_xhttp_vless_encryption_reality_and_mkcp_compile() {
        let (mut model, settings, mut ctx) = sample();
        model.nodes.clear();
        for g in &mut model.groups {
            g.members.clear();
            g.selected = None;
        }

        let mut xhttp_node = Node::new("XHTTP", Protocol::Vless, "xhttp.example.com", 443);
        xhttp_node.credentials.uuid = Some("11111111-2222-3333-4444-555555555555".into());
        xhttp_node.credentials.vless_encryption =
            Some("mlkem768x25519plus.native.0rtt.example".into());
        xhttp_node.tls.enabled = true;
        xhttp_node.tls.server_name = Some("cdn.example.com".into());
        xhttp_node.tls.reality = Some(crate::model::RealityOptions {
            public_key: "pbk-example".into(),
            short_id: "01ab".into(),
            spider_x: Some("/crawl".into()),
            mldsa65_verify: Some("pqv-example".into()),
        });
        xhttp_node.transport = Transport::Xhttp {
            path: "/split".into(),
            host: Some("edge.example.com".into()),
            mode: crate::model::XhttpMode::PacketUp,
            headers: std::collections::BTreeMap::from([("X-Mode".into(), "test".into())]),
            extra: Some(json!({ "noGRPCHeader": true })),
        };

        let mut kcp_node = Node::new("mKCP", Protocol::Vmess, "kcp.example.com", 20443);
        kcp_node.credentials.uuid = Some("22222222-2222-3333-4444-555555555555".into());
        kcp_node.transport = Transport::Kcp {
            seed: Some("kcp-seed".into()),
            header_type: Some("dns".into()),
            header_domain: Some("dns.example.com".into()),
            mtu: Some(1350),
            tti: Some(40),
            uplink_capacity: Some(12),
            downlink_capacity: Some(80),
            congestion: Some(true),
        };
        model.add_nodes([xhttp_node.clone(), kcp_node.clone()]);

        ctx.core_version = Some(semver::Version::new(26, 10, 31));
        let modern = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let outs = modern.json["outbounds"].as_array().unwrap();
        let xhttp_out = outs
            .iter()
            .find(|o| o["tag"] == xhttp_node.outbound_tag())
            .unwrap();
        assert_eq!(
            xhttp_out["settings"]["vnext"][0]["users"][0]["encryption"],
            "mlkem768x25519plus.native.0rtt.example"
        );
        assert_eq!(xhttp_out["streamSettings"]["network"], "xhttp");
        assert_eq!(
            xhttp_out["streamSettings"]["xhttpSettings"]["mode"],
            "packet-up"
        );
        assert_eq!(
            xhttp_out["streamSettings"]["xhttpSettings"]["extra"]["noGRPCHeader"],
            true
        );
        assert_eq!(
            xhttp_out["streamSettings"]["realitySettings"]["spiderX"],
            "/crawl"
        );
        assert_eq!(
            xhttp_out["streamSettings"]["realitySettings"]["mldsa65Verify"],
            "pqv-example"
        );

        let kcp_out = outs
            .iter()
            .find(|o| o["tag"] == kcp_node.outbound_tag())
            .unwrap();
        assert_eq!(kcp_out["streamSettings"]["kcpSettings"]["mtu"], 1350);
        assert_eq!(
            kcp_out["streamSettings"]["finalmask"]["udp"][0]["type"],
            "mkcp-legacy"
        );
        assert_eq!(
            kcp_out["streamSettings"]["finalmask"]["udp"][0]["settings"]["header"],
            "dns"
        );
        assert_eq!(
            kcp_out["streamSettings"]["finalmask"]["udp"][0]["settings"]["seed"],
            "kcp-seed"
        );
        assert!(modern.warnings.iter().all(|w| !w.contains("Xray 支持有限")));

        ctx.core_version = Some(semver::Version::new(25, 12, 8));
        let legacy = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let legacy_kcp = legacy.json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == kcp_node.outbound_tag())
            .unwrap();
        assert_eq!(
            legacy_kcp["streamSettings"]["kcpSettings"]["header"]["type"],
            "dns"
        );
        assert_eq!(
            legacy_kcp["streamSettings"]["kcpSettings"]["seed"],
            "kcp-seed"
        );
        assert!(legacy_kcp["streamSettings"].get("finalmask").is_none());
    }

    #[test]
    fn phase1_xray_native_hysteria2_and_26_9_9_plaintext_guard() {
        let (mut model, settings, mut ctx) = sample();
        model.nodes.clear();
        for g in &mut model.groups {
            g.members.clear();
            g.selected = None;
        }

        let mut hy2 = Node::new("Hy2-Native", Protocol::Hysteria2, "hy2.example.com", 443);
        hy2.credentials.password = Some("pw-hy2".into());
        hy2.credentials.obfs = Some("salamander".into());
        hy2.credentials.obfs_password = Some("salamander-pw".into());
        hy2.credentials.server_ports = vec!["20000:30000".into(), "40000".into()];
        hy2.credentials.hop_interval_secs = Some(25);
        hy2.credentials.up_mbps = Some(50);
        hy2.credentials.down_mbps = Some(200);
        hy2.tls.enabled = true;
        hy2.tls.server_name = Some("hy2.example.com".into());

        let mut plain_vless = Node::new("PlainPublic", Protocol::Vless, "203.0.113.10", 80);
        plain_vless.credentials.uuid = Some("33333333-2222-3333-4444-555555555555".into());
        plain_vless.tls.enabled = false;

        let mut plain_local = Node::new("PlainLocal", Protocol::Trojan, "127.0.0.1", 8080);
        plain_local.credentials.password = Some("local-pw".into());
        plain_local.tls.enabled = false;

        model.add_nodes([hy2.clone(), plain_vless.clone(), plain_local.clone()]);

        ctx.core_version = Some(semver::Version::new(26, 10, 31));
        let compiled = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let outs = compiled.json["outbounds"].as_array().unwrap();
        let hy2_out = outs
            .iter()
            .find(|o| o["tag"] == hy2.outbound_tag())
            .unwrap();
        assert_eq!(hy2_out["protocol"], "hysteria");
        assert_eq!(hy2_out["settings"]["version"], 2);
        assert_eq!(hy2_out["streamSettings"]["network"], "hysteria");
        assert_eq!(
            hy2_out["streamSettings"]["hysteriaSettings"]["auth"],
            "pw-hy2"
        );
        assert_eq!(
            hy2_out["streamSettings"]["finalmask"]["udp"][0]["type"],
            "udphop"
        );
        assert_eq!(
            hy2_out["streamSettings"]["finalmask"]["udp"][0]["settings"]["ports"],
            "20000-30000,40000"
        );
        assert_eq!(
            hy2_out["streamSettings"]["finalmask"]["udp"][0]["settings"]["interval"],
            25
        );
        assert_eq!(
            hy2_out["streamSettings"]["finalmask"]["udp"][1]["type"],
            "salamander"
        );
        assert_eq!(
            hy2_out["streamSettings"]["finalmask"]["quicParams"]["congestion"],
            "brutal"
        );
        assert_eq!(
            hy2_out["streamSettings"]["finalmask"]["quicParams"]["brutalUp"],
            "50 mbps"
        );
        assert!(
            !outs.iter().any(|o| o["tag"] == plain_vless.outbound_tag()),
            "26.9.9+ must reject unencrypted public VLESS"
        );
        assert!(
            outs.iter().any(|o| o["tag"] == plain_local.outbound_tag()),
            "loopback plaintext remains allowed"
        );
        assert!(
            compiled
                .warnings
                .iter()
                .any(|w| w.contains("26.9.9+") && w.contains("PlainPublic"))
        );

        // Xray < 26.0.0 rejects native Hysteria2 with version upgrade hint.
        ctx.core_version = Some(semver::Version::new(25, 12, 8));
        let legacy = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        assert!(
            legacy
                .warnings
                .iter()
                .any(|w| w.contains("Hy2-Native") && w.contains("26.0.0"))
        );
        assert!(
            legacy.json["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["tag"] == plain_vless.outbound_tag())
        );

        // Unknown version emits diagnostic warning for plaintext public VLESS.
        ctx.core_version = None;
        let unknown = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        assert!(
            unknown
                .warnings
                .iter()
                .any(|w| w.contains("PlainPublic") && w.contains("26.9.9+"))
        );
    }

    #[test]
    fn phase2_xray_mux_tls_finalmask_legacy_fragment_ws_ed_and_exclusions() {
        use crate::model::{FragmentOptions, MultiplexOptions, MultiplexProtocol};
        let (mut model, settings, mut ctx) = sample();
        model.nodes.clear();
        for g in &mut model.groups {
            g.members.clear();
            g.selected = None;
        }

        // 1. Standard VLESS + Mux + XUDP + ECH/CA/SHA256 + Fragment/Noise + WS ED
        let mut ws_vless = Node::new("Xray-WS-Mux", Protocol::Vless, "ws.example.com", 443);
        ws_vless.credentials.uuid = Some("11111111-2222-3333-4444-555555555555".into());
        ws_vless.tls.enabled = true;
        ws_vless.tls.ech_config = Some("AQIDBA==".into());
        ws_vless.tls.ca_pem =
            Some("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----".into());
        ws_vless.tls.cert_sha256 = vec![crate::util::encode_base64(&[0xab; 32])];
        ws_vless.transport = Transport::WebSocket {
            path: "/ws".into(),
            host: Some("cdn.example.com".into()),
            headers: std::collections::BTreeMap::new(),
            max_early_data: Some(2048),
            early_data_header_name: Some("X-Custom-ED".into()),
        };
        ws_vless.multiplex = MultiplexOptions {
            enabled: true,
            protocol: MultiplexProtocol::Smux,
            max_connections: Some(6),
            padding: true,
            xudp_concurrency: Some(8),
            ..Default::default()
        };
        ws_vless.fragment = FragmentOptions {
            enabled: true,
            packets: Some("1-3".into()),
            length: Some("20-40".into()),
            interval_ms: Some("5-15".into()),
            record_fragment: false,
            udp_noise: true,
        };

        // 2. Vision VLESS with xudp_concurrency sets concurrency = -1
        let mut vision = Node::new("Vision-XUDP", Protocol::Vless, "v.example.com", 443);
        vision.credentials.uuid = Some("22222222-2222-3333-4444-555555555555".into());
        vision.credentials.flow = Some("xtls-rprx-vision".into());
        vision.tls.enabled = true;
        vision.multiplex = MultiplexOptions {
            enabled: true,
            xudp_concurrency: Some(16),
            ..Default::default()
        };

        // 3. mKCP + udp_noise merges into finalmask.udp
        let mut kcp_noise = Node::new("KCP-Noise", Protocol::Vmess, "k.example.com", 20000);
        kcp_noise.credentials.uuid = Some("33333333-2222-3333-4444-555555555555".into());
        kcp_noise.transport = Transport::Kcp {
            seed: Some("seed1".into()),
            header_type: Some("dtls".into()),
            header_domain: None,
            mtu: None,
            tti: None,
            uplink_capacity: None,
            downlink_capacity: None,
            congestion: None,
        };
        kcp_noise.fragment.udp_noise = true;

        // 4. sing-box-only protocols skipped on Xray with warning
        let mut naive = Node::new("Naive-Skip", Protocol::Naive, "naive.example.com", 443);
        naive.credentials.username = Some("u".into());
        naive.credentials.password = Some("p".into());
        naive.tls.enabled = true;

        model.add_nodes([
            ws_vless.clone(),
            vision.clone(),
            kcp_noise.clone(),
            naive.clone(),
        ]);

        ctx.core_version = Some(semver::Version::new(26, 2, 0));
        let v26 = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let outs = v26.json["outbounds"].as_array().unwrap();

        let ws_out = outs
            .iter()
            .find(|o| o["tag"] == ws_vless.outbound_tag())
            .unwrap();
        assert_eq!(ws_out["mux"]["enabled"], true);
        assert_eq!(ws_out["mux"]["concurrency"], 6);
        assert_eq!(ws_out["mux"]["xudpConcurrency"], 8);
        assert_eq!(
            ws_out["streamSettings"]["wsSettings"]["path"],
            "/ws?ed=2048"
        );
        assert_eq!(
            ws_out["streamSettings"]["tlsSettings"]["echConfigList"],
            "AQIDBA=="
        );
        assert!(
            ws_out["streamSettings"]["tlsSettings"]["certificates"][0]["certificate"].is_array()
        );
        assert_eq!(
            ws_out["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],
            "ab".repeat(32)
        );
        assert_eq!(
            ws_out["streamSettings"]["finalmask"]["tcp"][0]["type"],
            "fragment"
        );
        assert_eq!(
            ws_out["streamSettings"]["finalmask"]["tcp"][0]["settings"]["delay"],
            "5-15"
        );
        assert_eq!(
            ws_out["streamSettings"]["finalmask"]["udp"][0]["type"],
            "noise"
        );
        assert!(
            v26.warnings
                .iter()
                .any(|w| w.contains("X-Custom-ED") || w.contains("Early Data"))
        );
        assert!(v26.warnings.iter().any(|w| w.contains("NaiveProxy")));

        let vision_out = outs
            .iter()
            .find(|o| o["tag"] == vision.outbound_tag())
            .unwrap();
        assert_eq!(vision_out["mux"]["concurrency"], -1);
        assert_eq!(vision_out["mux"]["xudpConcurrency"], 16);

        let kcp_out = outs
            .iter()
            .find(|o| o["tag"] == kcp_noise.outbound_tag())
            .unwrap();
        let udp_masks = kcp_out["streamSettings"]["finalmask"]["udp"]
            .as_array()
            .unwrap();
        assert_eq!(udp_masks[0]["type"], "mkcp-legacy");
        assert_eq!(udp_masks[1]["type"], "noise");

        // Legacy < 26.0.0 uses freedom frag- outbound + sockopt.dialerProxy
        ctx.core_version = Some(semver::Version::new(25, 12, 8));
        let v25 = XrayAdapter.compile(&model, &settings, &ctx).unwrap();
        let outs_25 = v25.json["outbounds"].as_array().unwrap();
        let ws_25 = outs_25
            .iter()
            .find(|o| o["tag"] == ws_vless.outbound_tag())
            .unwrap();
        let expected_frag_tag = format!("frag-{}", ws_vless.outbound_tag());
        assert_eq!(
            ws_25["streamSettings"]["sockopt"]["dialerProxy"],
            expected_frag_tag
        );
        let frag_out = outs_25
            .iter()
            .find(|o| o["tag"] == expected_frag_tag)
            .unwrap();
        assert_eq!(frag_out["protocol"], "freedom");
        assert_eq!(frag_out["settings"]["fragment"]["packets"], "1-3");
        assert_eq!(frag_out["settings"]["fragment"]["interval"], "5-15");
    }
}
