//! Advanced settings for the embedded mesh backends.
use super::*;
use gpui_base::SelectableText;
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use xrose_core::mesh::{
    EasyTierAclAction, EasyTierAclChainType, EasyTierAclProtocol, EasyTierCompression,
    EasyTierEncryption, P2pPolicy, TailscaleSshServerOptions, TcpAcceleration,
};

impl AppView {
    pub(super) fn easytier_advanced_settings(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let options = &self.mesh_form.easytier;
        let options_list = || div().flex().flex_col().gap_2();
        // Bind each displayed value and its edit handler to the same draft field.
        macro_rules! option {
            ($($field:ident).+, $zh:literal, $en:literal, $hint:literal, $tip:literal) => {{
                let title = self.tr($zh, $en);
                dialog_control_row(
                    p,
                    title.clone(),
                    self.tr($hint, $tip),
                    Switch::new(concat!("et-", stringify!($($field).+)))
                        .checked(options.$($field).+)
                        .accessibility_label(title)
                        .on_change(cx.listener(|this, value, _, cx| {
                            this.mesh_form.easytier.$($field).+ = *value;
                            cx.notify();
                        })),
                )
            }};
        }
        let policies = [
            P2pPolicy::Automatic,
            P2pPolicy::OnDemand,
            P2pPolicy::Disabled,
        ];
        let acceleration = [
            TcpAcceleration::Off,
            TcpAcceleration::Kcp,
            TcpAcceleration::Quic,
        ];
        let compressions = [EasyTierCompression::None, EasyTierCompression::Zstd];
        let encryptions = [
            EasyTierEncryption::AesGcm,
            EasyTierEncryption::Aes256Gcm,
            EasyTierEncryption::ChaCha20,
            EasyTierEncryption::Xor,
        ];
        let acl_actions = [EasyTierAclAction::Allow, EasyTierAclAction::Drop];
        let acl_chains = [
            EasyTierAclChainType::Inbound,
            EasyTierAclChainType::Outbound,
            EasyTierAclChainType::Forward,
        ];
        let acl_protos = [
            EasyTierAclProtocol::Any,
            EasyTierAclProtocol::Tcp,
            EasyTierAclProtocol::Udp,
            EasyTierAclProtocol::Icmp,
            EasyTierAclProtocol::Icmpv6,
        ];

        let secure_key_saved = self.mesh_form.editing
            && self.mesh_form.et_secure_has_key
            && !self.mesh_form.et_secure_clear_key;
        let secure_key_label = if secure_key_saved {
            self.tr(
                "本机 X25519 私钥（留空保留）",
                "Local X25519 key (blank to keep)",
            )
        } else {
            self.tr(
                "本机 X25519 私钥（可选）",
                "Local X25519 private key (optional)",
            )
        };
        let secure_key_desc = if self.mesh_form.et_secure_clear_key {
            self.tr(
                "保存时将清除已保存的私钥；启用安全模式且留空时将重新自动生成。",
                "Saved key will be cleared on save; a new key is generated if enabled and blank.",
            )
        } else {
            self.tr(
                "32 字节 Base64 私钥；启用安全模式时留空可自动生成。",
                "32-byte Base64 private key; leave blank to auto-generate when enabled.",
            )
        };
        let secure_key_control = div()
            .w_full()
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .child(Input::new(&self.mesh_form.et_secure_private_key).mask_toggle()),
            )
            .when(secure_key_saved, |d| {
                d.child(
                    Button::new("et-clear-secure-key")
                        .ghost()
                        .compact()
                        .label(self.tr("清除已存密钥", "Clear saved"))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.mesh_form.et_secure_clear_key = true;
                            this.mesh_form
                                .et_secure_private_key
                                .update(cx, |s, cx| s.set_value("", window, cx));
                            cx.notify();
                        })),
                )
            });

        let acl_rules = self.mesh_form.et_acl_rules.clone();
        let chain_label = |chain: EasyTierAclChainType| match chain {
            EasyTierAclChainType::Inbound => self.tr("入站", "Inbound"),
            EasyTierAclChainType::Outbound => self.tr("出站", "Outbound"),
            EasyTierAclChainType::Forward => self.tr("转发", "Forward"),
        };
        let action_label = |action: EasyTierAclAction| match action {
            EasyTierAclAction::Allow => self.tr("允许", "Allow"),
            EasyTierAclAction::Drop => self.tr("丢弃", "Drop"),
        };
        let proto_label = |proto: EasyTierAclProtocol| match proto {
            EasyTierAclProtocol::Any => self.tr("全部", "Any"),
            EasyTierAclProtocol::Tcp => "TCP".into(),
            EasyTierAclProtocol::Udp => "UDP".into(),
            EasyTierAclProtocol::Icmp => "ICMP".into(),
            EasyTierAclProtocol::Icmpv6 => "ICMPv6".into(),
        };

        div()
            .flex()
            .flex_col()
            .flex_shrink_0()
            .gap_2()
            .min_w(px(0.))
            .pb_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(dialog_section_heading(
                        p,
                        self.tr("连接与路由", "Connections and routing"),
                    ))
                    .child(
                        Button::new("et-reset")
                            .ghost()
                            .compact()
                            .label(self.tr("恢复高级设置默认值", "Reset advanced settings"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.mesh_form.easytier = EasyTierOptions::default();
                                this.mesh_form.et_secure_clear_key =
                                    this.mesh_form.et_secure_has_key;
                                this.mesh_form.et_acl_rules.clear();
                                this.mesh_form.et_rule_chain = EasyTierAclChainType::Inbound;
                                this.mesh_form.et_rule_action = EasyTierAclAction::Allow;
                                this.mesh_form.et_rule_proto = EasyTierAclProtocol::Any;
                                this.mesh_form.et_rule_stateful = false;
                                for input in [
                                    &this.mesh_form.mtu,
                                    &this.mesh_form.et_listeners,
                                    &this.mesh_form.et_mapped_listeners,
                                    &this.mesh_form.et_relay_whitelist,
                                    &this.mesh_form.et_relay_bps_limit,
                                    &this.mesh_form.et_magic_dns_zone,
                                    &this.mesh_form.et_portal_listen,
                                    &this.mesh_form.et_portal_cidr,
                                    &this.mesh_form.et_secure_private_key,
                                    &this.mesh_form.et_peer_pubkeys,
                                    &this.mesh_form.et_acl_groups,
                                    &this.mesh_form.et_rule_name,
                                    &this.mesh_form.et_rule_ports,
                                    &this.mesh_form.et_rule_src_ips,
                                    &this.mesh_form.et_rule_dst_ips,
                                    &this.mesh_form.et_rule_src_groups,
                                    &this.mesh_form.et_rule_dst_groups,
                                ] {
                                    input.update(cx, |s, cx| s.set_value("", window, cx));
                                }
                                this.mesh_form
                                    .et_rule_priority
                                    .update(cx, |s, cx| s.set_value("100", window, cx));
                                this.mesh_form.error = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(dialog_control_row(
                p,
                self.tr("自动建立 P2P 连接", "Establish P2P connections"),
                "",
                ChoiceGroup::new(
                    "et-p2p",
                    vec![
                        self.tr("自动", "Auto"),
                        self.tr("按需", "On demand"),
                        self.tr("关闭", "Off"),
                    ],
                    policies.iter().position(|v| v == &options.p2p),
                )
                .small()
                .on_change(cx.listener(move |this, index: &usize, _, cx| {
                    this.mesh_form.easytier.p2p = policies[*index];
                    cx.notify();
                })),
            ))
            .child(
                options_list()
                    .child(option!(
                        p2p_only,
                        "仅使用直连",
                        "Direct connections only",
                        "没有直连时不经中继传输数据。",
                        "Peers without a direct link cannot exchange data."
                    ))
                    .child(option!(
                        request_p2p,
                        "请求对端主动连接",
                        "Request a direct link",
                        "请对端主动与本机建立 P2P 连接。",
                        "Ask peers to initiate a P2P connection to this device."
                    ))
                    .child(option!(
                        latency_first,
                        "延迟优先",
                        "Prefer lower latency",
                        "按总延迟而非跳数选择路径。",
                        "Choose the lowest-latency path regardless of hop count."
                    ))
                    .child(option!(
                        ipv6_transport,
                        "允许 IPv6 传输",
                        "Allow IPv6 transport",
                        "允许通过 IPv6 连接组网设备。",
                        "Allow EasyTier to reach peers over IPv6."
                    ))
                    .child(option!(
                        device.bind_physical,
                        "绑定物理网卡",
                        "Bind to physical interfaces",
                        "避免通过其他虚拟网络建立连接。",
                        "Avoid connecting through other virtual networks."
                    ))
                    .child(option!(
                        device.private_mode,
                        "私有模式",
                        "Private mode",
                        "拒绝未经信任的其他网络接入。",
                        "Reject untrusted connections from other networks."
                    )),
            )
            .child(divider(p))
            .child(dialog_section_heading(
                p,
                self.tr("传输、压缩与加密", "Transport, compression & encryption"),
            ))
            .child(dialog_control_row(
                p,
                self.tr("TCP 流量加速", "TCP acceleration"),
                "",
                ChoiceGroup::new(
                    "et-tcp",
                    vec![self.tr("关闭", "Off"), "KCP".into(), "QUIC".into()],
                    acceleration
                        .iter()
                        .position(|v| v == &options.tcp_acceleration),
                )
                .small()
                .on_change(cx.listener(move |this, index: &usize, _, cx| {
                    this.mesh_form.easytier.tcp_acceleration = acceleration[*index];
                    cx.notify();
                })),
            ))
            .child(dialog_control_row(
                p,
                self.tr("数据压缩算法", "Data compression"),
                self.tr(
                    "开启 Zstd 可降低隧道带宽占用（需对端版本兼容）。",
                    "Zstd compression reduces tunnel bandwidth usage.",
                ),
                ChoiceGroup::new(
                    "et-compression",
                    vec![self.tr("关闭", "Off"), "Zstd".into()],
                    compressions
                        .iter()
                        .position(|v| v == &options.data_compression),
                )
                .small()
                .on_change(cx.listener(move |this, index: &usize, _, cx| {
                    this.mesh_form.easytier.data_compression = compressions[*index];
                    cx.notify();
                })),
            ))
            .child(dialog_control_row(
                p,
                self.tr("隧道加密算法", "Encryption cipher"),
                "",
                ChoiceGroup::new(
                    "et-encryption",
                    vec![
                        "AES-GCM".into(),
                        "AES-256-GCM".into(),
                        "ChaCha20".into(),
                        "XOR".into(),
                    ],
                    encryptions
                        .iter()
                        .position(|v| v == &options.encryption_algorithm),
                )
                .small()
                .disabled(options.disable_encryption)
                .on_change(cx.listener(move |this, index: &usize, _, cx| {
                    this.mesh_form.easytier.encryption_algorithm = encryptions[*index];
                    cx.notify();
                })),
            ))
            .child(
                options_list()
                    .child(option!(
                        device.accept_kcp,
                        "接受 KCP 代理",
                        "Accept KCP proxy",
                        "允许对端使用 KCP 代理连接本机。",
                        "Accept KCP-proxied connections from peers."
                    ))
                    .child(option!(
                        device.accept_quic,
                        "接受 QUIC 代理",
                        "Accept QUIC proxy",
                        "允许对端使用 QUIC 代理连接本机。",
                        "Accept QUIC-proxied connections from peers."
                    ))
                    .child(option!(
                        device.userspace_stack,
                        "用户态 TCP/IP 栈",
                        "User-space TCP/IP stack",
                        "用于子网代理及支持的传输代理。",
                        "Use a user-space stack for subnet and transport proxies."
                    ))
                    .child(option!(
                        device.multi_thread,
                        "多线程运行",
                        "Multi-threaded runtime",
                        "使用多个线程处理此网络的流量。",
                        "Use multiple threads to handle this network."
                    ))
                    .child(option!(
                        disable_encryption,
                        "关闭组网传输加密",
                        "Disable traffic encryption",
                        "流量将不再加密；需与对端设置一致。",
                        "Traffic will be unencrypted. Peers must use the same setting."
                    )),
            )
            .child(dialog_field_with_desc(
                p,
                self.tr("虚拟网卡 MTU", "Interface MTU"),
                self.tr(
                    "留空使用默认值（有效范围 400–1380）。",
                    "Leave blank for default (valid range 400–1380).",
                ),
                &self.mesh_form.mtu,
                FieldWidth::Compact,
            ))
            .child(divider(p))
            .child(dialog_section_heading(
                p,
                self.tr("监听与中继", "Listeners and relay"),
            ))
            .child(dialog_field_with_desc(
                p,
                self.tr("本地监听地址（可选）", "Listeners (optional)"),
                self.tr(
                    "逗号分隔 URL，支持 tcp / udp / quic / ws / wss / wg / faketcp；留空不监听。",
                    "Comma-separated URLs (tcp/udp/quic/ws/wss/wg/faketcp); blank disables listening.",
                ),
                &self.mesh_form.et_listeners,
                FieldWidth::Full,
            ))
            .child(dialog_field_with_desc(
                p,
                self.tr("公网映射监听（可选）", "Mapped listeners (optional)"),
                self.tr(
                    "向对端宣告的公网可达地址（须先配置本地监听地址）。",
                    "Public URLs announced to peers (requires local listeners).",
                ),
                &self.mesh_form.et_mapped_listeners,
                FieldWidth::Full,
            ))
            .child(dialog_field_with_desc(
                p,
                self.tr("中继网络白名单（可选）", "Relay network whitelist"),
                self.tr(
                    "空格或逗号分隔通配符（例如 office-* homelab）；留空禁用。",
                    "Wildcard network names allowed for relaying (for example, office-*).",
                ),
                &self.mesh_form.et_relay_whitelist,
                FieldWidth::Full,
            ))
            .child(dialog_field_with_desc(
                p,
                self.tr("跨网中继限速（KiB/s）", "Foreign relay limit (KiB/s)"),
                self.tr(
                    "限制为其他网络中继流量的速率；留空不限速。",
                    "Maximum throughput relayed for foreign networks; leave blank for unlimited.",
                ),
                &self.mesh_form.et_relay_bps_limit,
                FieldWidth::Compact,
            ))
            .child(option!(
                device.disable_relay_data,
                "禁止中继转发数据",
                "Disable relay data forwarding",
                "禁止本机替其他节点转发组网数据流量。",
                "Prevent this node from relaying data traffic for other peers."
            ))
            .child(divider(p))
            .child(dialog_section_heading(
                p,
                self.tr("MagicDNS 与 VPN 门户", "MagicDNS and VPN portal"),
            ))
            .child(option!(
                magic_dns,
                "启用 MagicDNS",
                "Enable MagicDNS",
                "本地解析本网络设备名称，仅作用于下方指定域名后缀。",
                "Resolve local EasyTier peer hostnames within the configured suffix."
            ))
            .when(options.magic_dns, |d| {
                d.child(dialog_field_with_desc(
                    p,
                    self.tr("MagicDNS 域名后缀", "MagicDNS zone suffix"),
                    self.tr("留空默认使用 et.net。", "Defaults to et.net when blank."),
                    &self.mesh_form.et_magic_dns_zone,
                    FieldWidth::Medium,
                ))
            })
            .child(option!(
                vpn_portal.enabled,
                "启用 WireGuard VPN 门户",
                "Enable WireGuard VPN portal",
                "允许外部标准 WireGuard 客户端接入此 EasyTier 网络。",
                "Allow standard WireGuard clients to join this EasyTier network."
            ))
            .when(options.vpn_portal.enabled, |d| {
                d.child(dialog_field_with_desc(
                    p,
                    self.tr("WireGuard 门户监听", "WireGuard portal listen"),
                    self.tr(
                        "格式：IP:端口（例如 0.0.0.0:22022）。",
                        "Listen socket address (for example, 0.0.0.0:22022).",
                    ),
                    &self.mesh_form.et_portal_listen,
                    FieldWidth::Medium,
                ))
                .child(dialog_field_with_desc(
                    p,
                    self.tr("门户客户端网段", "Portal client CIDR"),
                    self.tr(
                        "为接入的 WireGuard 客户端分配地址（/8–/30 IPv4 CIDR，不可与组网网段重叠）。",
                        "IPv4 CIDR (/8–/30) assigned to portal WireGuard clients.",
                    ),
                    &self.mesh_form.et_portal_cidr,
                    FieldWidth::Medium,
                ))
            })
            .child(divider(p))
            .child(dialog_section_heading(
                p,
                self.tr("安全模式 (X25519)", "Secure mode (X25519)"),
            ))
            .child(option!(
                secure_mode.enabled,
                "启用 X25519 安全模式",
                "Enable X25519 secure mode",
                "校验节点 X25519 密钥身份并防伪造。",
                "Authenticate peer X25519 keys for tunnel handshakes."
            ))
            .when_some(
                self.mesh_form
                    .et_secure_public_key
                    .clone()
                    .filter(|_| options.secure_mode.enabled && !self.mesh_form.et_secure_clear_key),
                |d, pubkey| {
                    let copy_pk = pubkey.clone();
                    let copy_notice = self.tr("已复制本机 X25519 公钥", "X25519 public key copied");
                    let pk_row = div()
                        .w_full()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .px_2p5()
                                .py_1p5()
                                .rounded_md()
                                .border_1()
                                .border_color(p.border)
                                .bg(p.detail_surface(false))
                                .font_family(cx.theme().mono_font_family.clone())
                                .text_xs()
                                .text_color(p.fg)
                                .child(SelectableText::new("et-secure-pubkey", pubkey)),
                        )
                        .child(
                            Button::new("et-copy-secure-pubkey")
                                .compact()
                                .ghost()
                                .icon(IconName::Copy)
                                .label(self.tr("复制公钥", "Copy public key"))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(copy_pk.clone()));
                                    this.service
                                        .toast(ToastLevel::Success, copy_notice.clone());
                                })),
                        );
                    d.child(dialog_form_row(
                        p,
                        self.tr("本机 X25519 公钥", "Local X25519 public key"),
                        self.tr(
                            "可在其他节点的“对端节点公钥”中绑定此公钥。",
                            "Peers can pin this key in their peer public key list.",
                        ),
                        pk_row,
                        FieldWidth::Full.into(),
                    ))
                },
            )
            .when(options.secure_mode.enabled, |d| {
                d.child(dialog_form_row(
                    p,
                    secure_key_label,
                    secure_key_desc,
                    secure_key_control,
                    FieldWidth::Full.into(),
                ))
            })
            .child(dialog_field_with_desc(
                p,
                self.tr("对端节点公钥绑定（可选）", "Peer public keys (optional)"),
                self.tr(
                    "格式：入口地址=Base64公钥，多个用逗号分隔。",
                    "Comma-separated peer_uri=base64_public_key entries.",
                ),
                &self.mesh_form.et_peer_pubkeys,
                FieldWidth::Full,
            ))
            .child(divider(p))
            .child(dialog_section_heading(
                p,
                self.tr("访问控制 (ACL v1)", "Access control (ACL v1)"),
            ))
            .child(dialog_control_row(
                p,
                self.tr("入站默认策略", "Default inbound"),
                "",
                ChoiceGroup::new(
                    "et-acl-in",
                    vec![self.tr("允许", "Allow"), self.tr("丢弃", "Drop")],
                    acl_actions
                        .iter()
                        .position(|v| v == &options.acl.default_inbound),
                )
                .small()
                .on_change(cx.listener(move |this, index: &usize, _, cx| {
                    this.mesh_form.easytier.acl.default_inbound = acl_actions[*index];
                    cx.notify();
                })),
            ))
            .child(dialog_control_row(
                p,
                self.tr("出站默认策略", "Default outbound"),
                "",
                ChoiceGroup::new(
                    "et-acl-out",
                    vec![self.tr("允许", "Allow"), self.tr("丢弃", "Drop")],
                    acl_actions
                        .iter()
                        .position(|v| v == &options.acl.default_outbound),
                )
                .small()
                .on_change(cx.listener(move |this, index: &usize, _, cx| {
                    this.mesh_form.easytier.acl.default_outbound = acl_actions[*index];
                    cx.notify();
                })),
            ))
            .child(dialog_control_row(
                p,
                self.tr("转发默认策略", "Default forward"),
                "",
                ChoiceGroup::new(
                    "et-acl-fwd",
                    vec![self.tr("允许", "Allow"), self.tr("丢弃", "Drop")],
                    acl_actions
                        .iter()
                        .position(|v| v == &options.acl.default_forward),
                )
                .small()
                .on_change(cx.listener(move |this, index: &usize, _, cx| {
                    this.mesh_form.easytier.acl.default_forward = acl_actions[*index];
                    cx.notify();
                })),
            ))
            .child(dialog_field_with_desc(
                p,
                self.tr("ACL 分组定义（可选）", "ACL groups (optional)"),
                self.tr(
                    "格式：*分组名:密钥（* 表示本机加入该分组）；编辑已存分组可省略 :密钥。",
                    "Format: *name:secret (* joins the group). Existing secrets may omit :secret on edit.",
                ),
                &self.mesh_form.et_acl_groups,
                FieldWidth::Full,
            ))
            .when(!acl_rules.is_empty(), |d| {
                d.child(
                    div().flex().flex_col().gap_1p5().children(
                        acl_rules.into_iter().enumerate().map(|(index, rule)| {
                            let mut parts = vec![
                                chain_label(rule.chain).to_string(),
                                action_label(rule.action).to_string(),
                                proto_label(rule.protocol).to_string(),
                                format!("P{}", rule.priority),
                            ];
                            if !rule.ports.is_empty() {
                                parts.push(format!("port {}", rule.ports.join(",")));
                            }
                            if !rule.source_ips.is_empty() {
                                parts.push(format!("src {}", rule.source_ips.join(",")));
                            }
                            if !rule.destination_ips.is_empty() {
                                parts.push(format!("dst {}", rule.destination_ips.join(",")));
                            }
                            if !rule.source_groups.is_empty() {
                                parts.push(format!("srcGrp {}", rule.source_groups.join(",")));
                            }
                            if !rule.destination_groups.is_empty() {
                                parts.push(format!("dstGrp {}", rule.destination_groups.join(",")));
                            }
                            if rule.stateful {
                                parts.push("stateful".into());
                            }
                            let title = if rule.name.is_empty() {
                                format!("#{}", index + 1)
                            } else {
                                rule.name.clone()
                            };
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .px_3()
                                .py_1p5()
                                .rounded_md()
                                .border_1()
                                .border_color(p.border)
                                .bg(p.detail_surface(false))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(0.))
                                        .flex()
                                        .flex_col()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(p.fg)
                                                .truncate()
                                                .child(title),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(p.muted_fg)
                                                .truncate()
                                                .child(parts.join(" · ")),
                                        ),
                                )
                                .child(
                                    Button::new(SharedString::from(format!(
                                        "et-acl-rule-del-{index}"
                                    )))
                                    .ghost()
                                    .compact()
                                    .label(self.tr("删除", "Delete"))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if index < this.mesh_form.et_acl_rules.len() {
                                            this.mesh_form.et_acl_rules.remove(index);
                                            cx.notify();
                                        }
                                    })),
                                )
                        }),
                    ),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3()
                    .rounded_md()
                    .border_1()
                    .border_color(p.border)
                    .bg(p.detail_surface(false))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(
                                ChoiceGroup::new(
                                    "et-rule-chain",
                                    vec![
                                        self.tr("入站", "Inbound"),
                                        self.tr("出站", "Outbound"),
                                        self.tr("转发", "Forward"),
                                    ],
                                    acl_chains
                                        .iter()
                                        .position(|v| v == &self.mesh_form.et_rule_chain),
                                )
                                .small()
                                .on_change(cx.listener(move |this, idx: &usize, _, cx| {
                                    this.mesh_form.et_rule_chain = acl_chains[*idx];
                                    cx.notify();
                                })),
                            )
                            .child(
                                ChoiceGroup::new(
                                    "et-rule-action",
                                    vec![self.tr("允许", "Allow"), self.tr("丢弃", "Drop")],
                                    acl_actions
                                        .iter()
                                        .position(|v| v == &self.mesh_form.et_rule_action),
                                )
                                .small()
                                .on_change(cx.listener(move |this, idx: &usize, _, cx| {
                                    this.mesh_form.et_rule_action = acl_actions[*idx];
                                    cx.notify();
                                })),
                            )
                            .child(
                                ChoiceGroup::new(
                                    "et-rule-proto",
                                    vec![
                                        self.tr("全部", "Any"),
                                        "TCP".into(),
                                        "UDP".into(),
                                        "ICMP".into(),
                                        "ICMPv6".into(),
                                    ],
                                    acl_protos
                                        .iter()
                                        .position(|v| v == &self.mesh_form.et_rule_proto),
                                )
                                .small()
                                .on_change(cx.listener(move |this, idx: &usize, _, cx| {
                                    this.mesh_form.et_rule_proto = acl_protos[*idx];
                                    cx.notify();
                                })),
                            ),
                    )
                    .child(
                        div()
                            .grid()
                            .grid_cols(2)
                            .gap_2()
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(inline_field_label(p, self.tr("规则名称", "Rule name")))
                                    .child(Input::new(&self.mesh_form.et_rule_name)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(inline_field_label(p, self.tr("优先级", "Priority")))
                                    .child(Input::new(&self.mesh_form.et_rule_priority)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(inline_field_label(p, self.tr("目标端口", "Ports")))
                                    .child(Input::new(&self.mesh_form.et_rule_ports)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(inline_field_label(p, self.tr("源 IP/CIDR", "Source IPs")))
                                    .child(Input::new(&self.mesh_form.et_rule_src_ips)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(inline_field_label(p, self.tr("目标 IP/CIDR", "Dest IPs")))
                                    .child(Input::new(&self.mesh_form.et_rule_dst_ips)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(inline_field_label(p, self.tr("源分组", "Source groups")))
                                    .child(Input::new(&self.mesh_form.et_rule_src_groups)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(inline_field_label(p, self.tr("目标分组", "Dest groups")))
                                    .child(Input::new(&self.mesh_form.et_rule_dst_groups)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        Switch::new("et-rule-stateful")
                                            .checked(self.mesh_form.et_rule_stateful)
                                            .on_change(cx.listener(|this, v, _, cx| {
                                                this.mesh_form.et_rule_stateful = *v;
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(p.muted_fg)
                                            .child(self.tr("有状态跟踪", "Stateful")),
                                    ),
                            )
                            .child(
                                Button::new("et-acl-rule-add")
                                    .compact()
                                    .outline()
                                    .label(self.tr("添加规则", "Add rule"))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.mesh_form.append_acl_rule(window, cx);
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            .child(divider(p))
            .child(dialog_section_heading(
                p,
                self.tr("NAT 穿透与转发", "NAT traversal and forwarding"),
            ))
            .child(
                options_list()
                    .child(option!(
                        device.tcp_hole_punching,
                        "TCP 打洞",
                        "TCP hole punching",
                        "通过 TCP 尝试穿透 NAT。",
                        "Try to establish direct TCP links through NAT."
                    ))
                    .child(option!(
                        device.udp_hole_punching,
                        "UDP 打洞",
                        "UDP hole punching",
                        "通过 UDP 尝试穿透 NAT。",
                        "Try to establish direct UDP links through NAT."
                    ))
                    .child(option!(
                        device.symmetric_nat_punching,
                        "对称 NAT 打洞",
                        "Symmetric NAT traversal",
                        "对称 NAT 下尝试额外的 UDP 打洞。",
                        "Use additional UDP traversal techniques for symmetric NAT."
                    ))
                    .child(option!(
                        device.port_mapping,
                        "自动端口映射",
                        "Automatic port mapping",
                        "通过 UPnP / NAT-PMP 向路由器申请端口。",
                        "Request router port mappings via UPnP or NAT-PMP."
                    ))
                    .child(option!(
                        device.relay_peer_rpc,
                        "中继对端 RPC",
                        "Relay peer RPC",
                        "可为其他网络中继建立直连所需的控制消息。",
                        "Relay control messages to help other networks establish direct links."
                    ))
                    .child(option!(
                        device.system_forwarding,
                        "使用系统转发",
                        "Use system forwarding",
                        "用系统路由代替子网代理内置 NAT；须自行配置转发和回程路由。",
                        "Replace subnet proxy NAT with system routing. Configure forwarding and return routes on the host."
                    ))
                    .when(cfg!(windows), |g| {
                        g.child(option!(
                            device.udp_broadcast_relay,
                            "中继 UDP 广播",
                            "Relay UDP broadcasts",
                            "将物理网卡上的局域网广播转发给组网设备。",
                            "Forward LAN broadcasts from physical interfaces to mesh peers."
                        ))
                    }),
            )
    }

    pub(super) fn tailscale_advanced_settings(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let ssh = &self.mesh_form.tailscale;
        let options_list = || div().flex().flex_col().gap_2();
        macro_rules! ssh_option {
            ($field:ident, $zh:literal, $en:literal, $hint:literal, $tip:literal) => {{
                let title = self.tr($zh, $en);
                dialog_control_row(
                    p,
                    title.clone(),
                    self.tr($hint, $tip),
                    Switch::new(concat!("ts-", stringify!($field)))
                        .checked(ssh.$field)
                        .accessibility_label(title)
                        .on_change(cx.listener(|this, value, _, cx| {
                            this.mesh_form.tailscale.$field = *value;
                            cx.notify();
                        })),
                )
            }};
        }

        let auth_saved = self.mesh_form.editing
            && self.mesh_form.has_saved_auth_key
            && !self.mesh_form.clear_auth_key;
        let auth_label = if auth_saved {
            self.tr("Auth Key（留空保留）", "Auth Key (blank to keep)")
        } else {
            self.tr("Auth Key（可选）", "Auth Key (optional)")
        };
        let auth_desc = if self.mesh_form.clear_auth_key {
            self.tr(
                "保存时将清除已保存的 Auth Key；留空或重新输入新密钥均可。",
                "Saved Auth Key will be cleared on save.",
            )
        } else {
            self.tr(
                "填写预生成认证密钥可跳过浏览器授权。",
                "Pre-authentication key for non-interactive enrollment.",
            )
        };
        let auth_control = div()
            .w_full()
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .child(Input::new(&self.mesh_form.ts_auth_key).mask_toggle()),
            )
            .when(auth_saved, |d| {
                d.child(
                    Button::new("ts-clear-auth-key")
                        .ghost()
                        .compact()
                        .label(self.tr("清除已保存密钥", "Clear saved"))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.mesh_form.clear_auth_key = true;
                            this.mesh_form
                                .ts_auth_key
                                .update(cx, |s, cx| s.set_value("", window, cx));
                            cx.notify();
                        })),
                )
            });

        let proxy_saved = self.mesh_form.editing
            && self.mesh_form.has_saved_control_proxy
            && !self.mesh_form.clear_control_proxy;
        let proxy_label = if proxy_saved {
            self.tr(
                "控制面与中继代理（留空保留）",
                "Control & DERP proxy (blank to keep)",
            )
        } else {
            self.tr(
                "控制面与中继代理（可选）",
                "Control & DERP proxy (optional)",
            )
        };
        let proxy_desc = if self.mesh_form.clear_control_proxy {
            self.tr(
                "保存时将清除已保存的控制面代理。",
                "Saved control-plane proxy will be cleared on save.",
            )
        } else {
            self.tr(
                "支持 socks5://、http:// 或 https:// 地址，用于绕行访问控制面与 DERP。",
                "socks5://, http://, or https:// proxy URL for control-plane and DERP traffic.",
            )
        };
        let proxy_control = div()
            .w_full()
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .child(Input::new(&self.mesh_form.ts_control_proxy).mask_toggle()),
            )
            .when(proxy_saved, |d| {
                d.child(
                    Button::new("ts-clear-control-proxy")
                        .ghost()
                        .compact()
                        .label(self.tr("清除已保存代理", "Clear saved"))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.mesh_form.clear_control_proxy = true;
                            this.mesh_form
                                .ts_control_proxy
                                .update(cx, |s, cx| s.set_value("", window, cx));
                            cx.notify();
                        })),
                )
            });

        let ephemeral_title = self.tr("临时节点", "Ephemeral node");
        div()
            .flex()
            .flex_col()
            .flex_shrink_0()
            .gap_2()
            .min_w(px(0.))
            .pb_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(dialog_section_heading(
                        p,
                        self.tr("认证与节点策略", "Authentication and policy"),
                    ))
                    .child(
                        Button::new("ts-reset")
                            .ghost()
                            .compact()
                            .label(self.tr("恢复高级设置默认值", "Reset advanced settings"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.mesh_form.tailscale = TailscaleSshServerOptions::default();
                                this.mesh_form.ts_ephemeral = false;
                                this.mesh_form.clear_auth_key = this.mesh_form.has_saved_auth_key;
                                this.mesh_form.clear_control_proxy =
                                    this.mesh_form.has_saved_control_proxy;
                                for input in [
                                    &this.mesh_form.ts_auth_key,
                                    &this.mesh_form.ts_tags,
                                    &this.mesh_form.ts_taildrop_dir,
                                    &this.mesh_form.ts_listen_port,
                                    &this.mesh_form.ts_relay_port,
                                    &this.mesh_form.ts_relay_endpoints,
                                    &this.mesh_form.ts_control_proxy,
                                ] {
                                    input.update(cx, |s, cx| s.set_value("", window, cx));
                                }
                                this.mesh_form.error = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(dialog_form_row(
                p,
                auth_label,
                auth_desc,
                auth_control,
                FieldWidth::Full.into(),
            ))
            .child(dialog_control_row(
                p,
                ephemeral_title.clone(),
                self.tr(
                    "断开连接后从控制端设备列表中自动移除本节点。",
                    "Automatically remove this node from your tailnet when disconnected.",
                ),
                Switch::new("ts-ephemeral")
                    .checked(self.mesh_form.ts_ephemeral)
                    .accessibility_label(ephemeral_title)
                    .on_change(cx.listener(|this, value, _, cx| {
                        this.mesh_form.ts_ephemeral = *value;
                        cx.notify();
                    })),
            ))
            .child(dialog_field_with_desc(
                p,
                self.tr("设备标签（可选）", "Advertise tags (optional)"),
                self.tr(
                    "多个标签用逗号分隔，须以 tag: 开头（例如：tag:server）。",
                    "Comma-separated ACL tags starting with tag: (for example, tag:server).",
                ),
                &self.mesh_form.ts_tags,
                FieldWidth::Full,
            ))
            .child(divider(p))
            .child(dialog_section_heading(
                p,
                self.tr("本地服务", "Local services"),
            ))
            .child(
                options_list()
                    .child(ssh_option!(
                        enabled,
                        "启用 Tailscale SSH 服务端",
                        "Enable Tailscale SSH server",
                        "允许同网络设备按控制端 ACL 通过 SSH 连入本机。",
                        "Allow tailnet peers authorized by control-plane ACLs to connect via SSH."
                    ))
                    .when(ssh.enabled, |list| {
                        list.child(ssh_option!(
                            disable_pty,
                            "禁用交互式终端 (PTY)",
                            "Disable PTY",
                            "禁止远程 SSH 会话分配伪终端。",
                            "Prevent remote SSH sessions from allocating a PTY."
                        ))
                        .child(ssh_option!(
                            disable_sftp,
                            "禁用 SFTP 文件传输",
                            "Disable SFTP",
                            "禁止通过 Tailscale SSH 使用 SFTP 子系统。",
                            "Disable SFTP subsystem access over Tailscale SSH."
                        ))
                        .child(ssh_option!(
                            disable_forwarding,
                            "禁用 SSH 端口转发",
                            "Disable SSH port forwarding",
                            "禁止通过 SSH 会话转发 TCP 端口。",
                            "Disallow TCP port forwarding through Tailscale SSH."
                        ))
                    }),
            )
            .child(dialog_field_with_desc(
                p,
                self.tr("Taildrop 接收目录（可选）", "Taildrop directory (optional)"),
                self.tr(
                    "填写本机绝对路径以保存接收文件；留空默认保存到系统下载目录下的 Taildrop 文件夹。",
                    "Absolute local path for received files; blank defaults to Downloads/Taildrop.",
                ),
                &self.mesh_form.ts_taildrop_dir,
                FieldWidth::Full,
            ))
            .child(divider(p))
            .child(dialog_section_heading(
                p,
                self.tr("监听、中继与代理", "Listeners, relay & proxy"),
            ))
            .child(dialog_field_with_desc(
                p,
                self.tr(
                    "WireGuard 监听端口（可选）",
                    "WireGuard listen port (optional)",
                ),
                self.tr(
                    "留空或 0 表示随机端口（1–65535，不可为 53）。",
                    "Leave blank or 0 for automatic port selection (1–65535, excluding 53).",
                ),
                &self.mesh_form.ts_listen_port,
                FieldWidth::Compact,
            ))
            .child(dialog_field_with_desc(
                p,
                self.tr("Peer Relay 端口（可选）", "Peer Relay port (optional)"),
                self.tr(
                    "填写后可作为对等中继节点转发其他设备流量；留空禁用。",
                    "Optional UDP port to serve as a Peer Relay for other tailnet devices.",
                ),
                &self.mesh_form.ts_relay_port,
                FieldWidth::Compact,
            ))
            .child(dialog_field_with_desc(
                p,
                self.tr(
                    "Peer Relay 静态端点（可选）",
                    "Peer Relay static endpoints (optional)",
                ),
                self.tr(
                    "多个 IP:端口用逗号分隔；仅在启用 Peer Relay 端口时生效。",
                    "Comma-separated static IP:port endpoints (requires a Peer Relay port).",
                ),
                &self.mesh_form.ts_relay_endpoints,
                FieldWidth::Full,
            ))
            .child(dialog_form_row(
                p,
                proxy_label,
                proxy_desc,
                proxy_control,
                FieldWidth::Full.into(),
            ))
    }
}
