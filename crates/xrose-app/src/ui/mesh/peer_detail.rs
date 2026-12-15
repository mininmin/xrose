//! Inline expandable mesh peer detail panel: device metadata, link telemetry,
//! probe feedback, and quick actions mirroring `nodes::health_detail`.

use std::time::{SystemTime, UNIX_EPOCH};

use gpui_base::Disableable;
use gpui_kit::assets::IconName;
use gpui_kit::component::ActiveTheme;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use xrose_core::mesh::{MeshPeer, MeshProbe, MeshProvider};
use xrose_core::service::ToastLevel;
use xrose_core::settings::Language;
use xrose_core::util::format_bytes;

use crate::i18n::relative_time;
use crate::ui::menus::Command;
use crate::ui::mesh_sync::peer_connection_badge;
use crate::ui::theme::{Palette, SEMANTIC_ALPHA, latency_color_ms};
use crate::ui::widgets::pill;
use crate::ui::{AppView, tr};

pub(super) struct PeerDetailProps<'a> {
    pub profile_id: &'a str,
    pub peer: &'a MeshPeer,
    pub provider: MeshProvider,
    pub row_key: &'a str,
    pub subnets: &'a [String],
    pub active: bool,
    pub mesh_busy: bool,
    pub forward_busy: bool,
    pub tailremote_installed: bool,
    pub dns_suffix: Option<&'a str>,
    pub magic_dns_suffixes: &'a [&'a str],
    pub probe: Option<&'a MeshProbe>,
    pub hide_ips: bool,
    pub lang: Language,
}

#[derive(Clone, Debug, PartialEq)]
struct PeerInfoItem {
    label: SharedString,
    value: SharedString,
    mono: bool,
    color: Option<Hsla>,
}

pub(super) fn display_os(raw: &str) -> &str {
    match raw.trim() {
        "macos" | "darwin" => "macOS",
        "ios" => "iOS",
        "windows" => "Windows",
        "linux" => "Linux",
        "android" => "Android",
        other => other,
    }
}

pub(super) fn peer_os(peer: &MeshPeer) -> &str {
    let os = peer.os.trim();
    if !os.is_empty() {
        return os;
    }
    peer.xrose.as_ref().map(|x| x.os.trim()).unwrap_or_default()
}

pub(super) fn peer_primary_address_summary(
    peer: &MeshPeer,
    hide_ips: bool,
    lang: Language,
) -> String {
    let Some(first) = peer.addresses.first() else {
        return tr(lang, "暂无 IP 地址", "No IP address").to_string();
    };
    let head = if hide_ips {
        xrose_core::privacy::mask_ip_or_cidr(first)
    } else {
        first.clone()
    };
    if peer.addresses.len() > 1 {
        format!("{head} (+{})", peer.addresses.len() - 1)
    } else {
        head
    }
}

pub(super) fn peer_client_version_label(
    peer: &MeshPeer,
    provider: MeshProvider,
    lang: Language,
) -> String {
    let version = peer.client_version.trim();
    if version.is_empty() {
        format!(
            "{} · {}",
            provider.label(),
            tr(lang, "版本未知", "Version unknown")
        )
    } else {
        format!("{} {version}", provider.label())
    }
}

pub(super) fn peer_capabilities_summary(
    peer: &MeshPeer,
    provider: MeshProvider,
    subnets: &[String],
    lang: Language,
) -> String {
    let mut caps = Vec::new();
    if let Some(x) = &peer.xrose {
        caps.push(format!("Xrose {}", x.version));
    }
    if peer.offers_exit {
        caps.push(tr(lang, "出口节点", "Exit node").to_string());
    }
    if !subnets.is_empty() {
        caps.push(tr(lang, "子网路由", "Subnets").to_string());
    }
    if provider == MeshProvider::Tailscale && peer.tailscale_ssh {
        caps.push("Tailscale SSH".to_string());
    }
    if provider == MeshProvider::Tailscale && peer.can_receive_files {
        caps.push("Taildrop".to_string());
    }
    if peer
        .xrose
        .as_ref()
        .and_then(|x| x.tailremote_port)
        .is_some()
    {
        caps.push(tr(lang, "远程桌面", "Remote Desktop").to_string());
    }
    if caps.is_empty() {
        "—".to_string()
    } else {
        caps.join(" · ")
    }
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn build_device_items(
    peer: &MeshPeer,
    provider: MeshProvider,
    subnets: &[String],
    hide_ips: bool,
    now_unix: i64,
    lang: Language,
) -> Vec<PeerInfoItem> {
    let addresses_value = if peer.addresses.is_empty() {
        "—".to_string()
    } else if hide_ips {
        peer.addresses
            .iter()
            .map(|addr| xrose_core::privacy::mask_ip_or_cidr(addr))
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        peer.addresses.join(", ")
    };
    let os = display_os(peer_os(peer));
    let mut items = vec![
        PeerInfoItem {
            label: tr(lang, "虚拟地址", "Virtual addresses"),
            value: addresses_value.into(),
            mono: true,
            color: None,
        },
        PeerInfoItem {
            label: tr(lang, "客户端版本", "Client version"),
            value: peer_client_version_label(peer, provider, lang).into(),
            mono: false,
            color: None,
        },
        PeerInfoItem {
            label: tr(lang, "操作系统", "OS"),
            value: if os.is_empty() {
                "—".into()
            } else {
                os.to_string().into()
            },
            mono: false,
            color: None,
        },
    ];
    if !subnets.is_empty() {
        let subnet_value = if hide_ips {
            subnets
                .iter()
                .map(|s| xrose_core::privacy::mask_ip_or_cidr(s))
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            subnets.join(", ")
        };
        items.push(PeerInfoItem {
            label: tr(lang, "通告子网", "Advertised subnets"),
            value: subnet_value.into(),
            mono: true,
            color: None,
        });
    }
    items.push(PeerInfoItem {
        label: tr(lang, "设备能力", "Capabilities"),
        value: peer_capabilities_summary(peer, provider, subnets, lang).into(),
        mono: false,
        color: None,
    });
    if !peer.online
        && let Some(ts) = peer.last_seen
    {
        items.push(PeerInfoItem {
            label: tr(lang, "最后在线", "Last seen"),
            value: relative_time(lang, now_unix.saturating_sub(ts)).into(),
            mono: false,
            color: None,
        });
    }
    items
}

fn build_link_items(
    peer: &MeshPeer,
    hide_ips: bool,
    suffixes: &[&str],
    lang: Language,
    p: &Palette,
) -> Vec<PeerInfoItem> {
    let connection_value = peer_connection_badge(peer, lang, hide_ips, suffixes)
        .map(|(label, _)| label)
        .unwrap_or_else(|| {
            if !peer.online {
                tr(lang, "离线", "Offline").to_string()
            } else {
                "—".to_string()
            }
        });
    let endpoint_value = peer
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|ep| xrose_core::privacy::mask_mesh_endpoint(ep, suffixes, hide_ips))
        .unwrap_or_else(|| "—".to_string());
    let nat_value = peer
        .nat_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|nat| xrose_core::mesh::format_nat_type(nat, lang == Language::Zh))
        .unwrap_or("—");
    let (latency_value, latency_color) = match peer.latency_ms {
        Some(ms) => (
            format!("{ms:.1} ms"),
            Some(latency_color_ms(p, Some(ms.round().max(0.0) as u32))),
        ),
        None => ("—".to_string(), None),
    };
    let loss_value = peer
        .loss_rate
        .map(|loss| format!("{:.1}%", (loss * 100.0).clamp(0.0, 100.0)))
        .unwrap_or_else(|| "—".to_string());
    let traffic_value = if peer.tx_bytes.is_some() || peer.rx_bytes.is_some() {
        format!(
            "↑ {} · ↓ {}",
            format_bytes(peer.tx_bytes.unwrap_or(0)),
            format_bytes(peer.rx_bytes.unwrap_or(0)),
        )
    } else {
        "—".to_string()
    };

    vec![
        PeerInfoItem {
            label: tr(lang, "连接方式", "Connection"),
            value: connection_value.into(),
            mono: false,
            color: None,
        },
        PeerInfoItem {
            label: tr(lang, "物理端点", "Endpoint"),
            value: endpoint_value.into(),
            mono: true,
            color: None,
        },
        PeerInfoItem {
            label: tr(lang, "NAT 类型", "NAT type"),
            value: nat_value.into(),
            mono: false,
            color: None,
        },
        PeerInfoItem {
            label: tr(lang, "设备延迟", "Latency"),
            value: latency_value.into(),
            mono: true,
            color: latency_color,
        },
        PeerInfoItem {
            label: tr(lang, "丢包率", "Packet loss"),
            value: loss_value.into(),
            mono: true,
            color: None,
        },
        PeerInfoItem {
            label: tr(lang, "发送 / 接收", "TX / RX"),
            value: traffic_value.into(),
            mono: true,
            color: None,
        },
    ]
}

fn info_grid(
    id_prefix: &str,
    row_key: &str,
    items: Vec<PeerInfoItem>,
    p: &Palette,
    mono: &SharedString,
) -> Div {
    div()
        .grid()
        .grid_cols(3)
        .gap_x_4()
        .gap_y_2p5()
        .children(items.into_iter().enumerate().map(|(idx, item)| {
            let tip = item.value.clone();
            div()
                .flex()
                .flex_col()
                .gap_0p5()
                .min_w(px(0.))
                .child(div().text_xs().text_color(p.muted_fg).child(item.label))
                .child(
                    div()
                        .id(SharedString::from(format!("{id_prefix}-{row_key}-{idx}")))
                        .min_w(px(0.))
                        .truncate()
                        .text_xs()
                        .when(item.mono, |d| d.font_family(mono.clone()))
                        .text_color(item.color.unwrap_or(p.fg))
                        .tooltip(move |window, cx| Tooltip::new(tip.clone()).build(window, cx))
                        .child(item.value),
                )
        }))
}

pub(super) fn render_peer_detail_panel(
    props: PeerDetailProps<'_>,
    p: &Palette,
    cx: &mut Context<AppView>,
) -> Stateful<Div> {
    let lang = props.lang;
    let mono = cx.theme().mono_font_family.clone();
    let row_key = props.row_key.to_string();
    let nested_bg = p.detail_surface(false);

    let device_items = build_device_items(
        props.peer,
        props.provider,
        props.subnets,
        props.hide_ips,
        current_unix_secs(),
        lang,
    );
    let link_items = build_link_items(
        props.peer,
        props.hide_ips,
        props.magic_dns_suffixes,
        lang,
        p,
    );

    let connection_pill = if let Some((label, direct)) =
        peer_connection_badge(props.peer, lang, props.hide_ips, props.magic_dns_suffixes)
    {
        let color = if direct { p.ok_text } else { p.warn_text };
        Some(pill(
            SharedString::from(label),
            color,
            color.opacity(SEMANTIC_ALPHA),
        ))
    } else if !props.peer.online {
        Some(pill(tr(lang, "离线", "Offline"), p.muted_fg, p.panel_alt))
    } else {
        None
    };

    let mut link_section = div()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded_lg()
        .bg(nested_bg)
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.muted_fg)
                        .child(tr(lang, "链路状态", "Link status")),
                )
                .when_some(connection_pill, |d, badge| d.child(badge)),
        )
        .child(info_grid("mesh-peer-link", &row_key, link_items, p, &mono));

    if let Some(probe) = props.probe {
        let probe_color = if probe.success {
            p.ok_text
        } else {
            p.danger_text
        };
        let status_label = if probe.success {
            match probe.latency_ms {
                Some(ms) => format!("{} {ms:.1} ms", tr(lang, "设备延迟", "Device latency")),
                None => tr(lang, "设备可达", "Device reachable").to_string(),
            }
        } else {
            tr(lang, "探测失败", "Probe failed").to_string()
        };
        let detail_text = if props.hide_ips {
            status_label
        } else if probe.detail.trim().is_empty() {
            format!(
                "{status_label} · {}",
                xrose_core::privacy::mask_ip_or_cidr(&probe.ip)
            )
        } else {
            format!("{status_label} · {}", probe.detail)
        };
        link_section = link_section.child(
            div()
                .pt_1()
                .border_t_1()
                .border_color(p.hairline_border())
                .text_xs()
                .text_color(probe_color)
                .whitespace_normal()
                .child(detail_text),
        );
    }

    let profile_id = props.profile_id.to_owned();
    let peer_id = props.peer.id.clone();
    let can_probe = !props.peer.addresses.is_empty() && !props.mesh_busy;
    let can_forward = !props.mesh_busy
        && !props.forward_busy
        && props.peer.dial_address(props.provider).is_some();
    let can_ssh = props.active
        && props.peer.online
        && props
            .peer
            .ssh_host(props.provider, props.dns_suffix)
            .is_some();
    let can_taildrop =
        props.provider == MeshProvider::Tailscale && props.active && props.peer.online;
    let can_remote_desktop = props.active
        && props.peer.online
        && props
            .peer
            .remote_desktop_host(props.provider, props.dns_suffix)
            .is_some();
    let can_wake = !props.peer.online
        && (props.tailremote_installed
            || props
                .peer
                .xrose
                .as_ref()
                .and_then(|x| x.tailremote_port)
                .is_some());
    let can_receive = props.peer.online && props.peer.xrose.is_some();
    let copy_addresses = props.peer.addresses.join(", ");

    let mut actions = div()
        .flex()
        .items_center()
        .flex_wrap()
        .gap_2()
        .child({
            let pid = profile_id.clone();
            let peer = peer_id.clone();
            Button::new(SharedString::from(format!("peer-detail-probe-{row_key}")))
                .compact()
                .h(px(28.))
                .icon(IconName::Radar)
                .label(tr(lang, "探测设备", "Probe"))
                .disabled(!can_probe)
                .on_click(cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.run_command(
                        Command::ProbePeer(pid.clone(), peer.clone()),
                        false,
                        window,
                        cx,
                    );
                }))
        })
        .child({
            let pid = profile_id.clone();
            let peer = peer_id.clone();
            Button::new(SharedString::from(format!("peer-detail-forward-{row_key}")))
                .compact()
                .h(px(28.))
                .icon(IconName::Plus)
                .label(tr(lang, "添加转发", "Add forward"))
                .disabled(!can_forward)
                .on_click(cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.run_command(
                        Command::AddPeerForward(pid.clone(), peer.clone()),
                        false,
                        window,
                        cx,
                    );
                }))
        });

    if can_ssh {
        let pid = profile_id.clone();
        let peer = peer_id.clone();
        actions = actions.child(
            Button::new(SharedString::from(format!("peer-detail-ssh-{row_key}")))
                .compact()
                .h(px(28.))
                .icon(IconName::Terminal)
                .label(tr(lang, "终端 SSH", "SSH"))
                .on_click(cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.run_command(
                        Command::MeshSshConnect(pid.clone(), peer.clone()),
                        false,
                        window,
                        cx,
                    );
                })),
        );
    }
    if can_taildrop {
        let pid = profile_id.clone();
        let peer = peer_id.clone();
        actions = actions.child(
            Button::new(SharedString::from(format!("peer-detail-send-{row_key}")))
                .compact()
                .h(px(28.))
                .icon(IconName::Send)
                .label(tr(lang, "发送文件", "Send files"))
                .on_click(cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.run_command(
                        Command::MeshSendFiles(pid.clone(), peer.clone()),
                        false,
                        window,
                        cx,
                    );
                })),
        );
    }
    if can_remote_desktop {
        let pid = profile_id.clone();
        let peer = peer_id.clone();
        actions = actions.child(
            Button::new(SharedString::from(format!("peer-detail-rd-{row_key}")))
                .compact()
                .h(px(28.))
                .icon(IconName::Monitor)
                .label(tr(lang, "远程桌面", "Remote desktop"))
                .on_click(cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.run_command(
                        Command::MeshOpenRemoteDesktop(pid.clone(), peer.clone()),
                        false,
                        window,
                        cx,
                    );
                })),
        );
    }
    if can_wake {
        let pid = profile_id.clone();
        let peer = peer_id.clone();
        actions = actions.child(
            Button::new(SharedString::from(format!("peer-detail-wake-{row_key}")))
                .compact()
                .h(px(28.))
                .icon(IconName::Power)
                .label(tr(lang, "唤醒设备", "Wake (WOL)"))
                .on_click(cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.run_command(
                        Command::MeshWakePeer(pid.clone(), peer.clone()),
                        false,
                        window,
                        cx,
                    );
                })),
        );
    }
    if can_receive {
        let pid = profile_id.clone();
        let peer = peer_id.clone();
        actions = actions.child(
            Button::new(SharedString::from(format!("peer-detail-sync-{row_key}")))
                .compact()
                .h(px(28.))
                .icon(IconName::Download)
                .label(tr(lang, "接收配置", "Receive config"))
                .on_click(cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.run_command(
                        Command::ReceiveFromPeer(pid.clone(), peer.clone()),
                        false,
                        window,
                        cx,
                    );
                })),
        );
    }

    let copy_button = (!copy_addresses.is_empty()).then(|| {
        Button::new(SharedString::from(format!("peer-detail-copy-{row_key}")))
            .compact()
            .ghost()
            .h(px(28.))
            .icon(IconName::Copy)
            .label(tr(lang, "复制地址", "Copy address"))
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                cx.write_to_clipboard(ClipboardItem::new_string(copy_addresses.clone()));
                this.service
                    .toast(ToastLevel::Success, this.tr("已复制", "Copied"));
            }))
    });

    div()
        .id(SharedString::from(format!("mesh-peer-detail-{row_key}")))
        .on_click(|_, _, cx| cx.stop_propagation())
        .border_t_1()
        .border_color(p.hairline_border())
        .px_4()
        .pt_3()
        .pb_4()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(p.muted_fg)
                                .child(tr(lang, "设备信息", "Device information")),
                        )
                        .child(pill(props.provider.label(), p.muted_fg, p.panel_alt)),
                )
                .child(info_grid(
                    "mesh-peer-info",
                    &row_key,
                    device_items,
                    p,
                    &mono,
                )),
        )
        .child(link_section)
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(match copy_button {
                    Some(btn) => btn.into_any_element(),
                    None => div().into_any_element(),
                })
                .child(actions),
        )
}

#[cfg(test)]
mod tests {
    use super::{
        build_device_items, build_link_items, display_os, peer_capabilities_summary,
        peer_primary_address_summary,
    };
    use crate::ui::theme::{Palette, hsl, interaction, interaction_tint};
    use xrose_core::mesh::{MeshPeer, MeshProvider, sync::Hello};
    use xrose_core::settings::Language;

    fn test_palette() -> Palette {
        let (primary, primary_fg) = interaction(false);
        Palette {
            bg: hsl(200., 0.44, 0.958),
            panel: hsl(0., 0., 1.),
            panel_alt: hsl(200., 0.34, 0.932),
            fg: hsl(0., 0., 0.04),
            muted_fg: hsl(0., 0., 0.42),
            border: hsl(202., 0.26, 0.895),
            accent: interaction_tint(false),
            primary,
            primary_fg,
            danger: hsl(0., 0.84, 0.60),
            success: hsl(142., 0.71, 0.45),
            warning: hsl(45., 0.93, 0.47),
            info: hsl(188., 0.94, 0.43),
            data_down: hsl(221., 0.83, 0.53),
            data_up: hsl(262., 0.83, 0.58),
            ok_text: hsl(142., 0.72, 0.29),
            warn_text: hsl(26., 0.90, 0.37),
            danger_text: hsl(0., 0.74, 0.42),
            is_dark: false,
            mica: false,
        }
    }

    #[test]
    fn os_and_primary_address_summary_format_with_privacy_mask() {
        assert_eq!(display_os("darwin"), "macOS");
        assert_eq!(display_os("windows"), "Windows");

        let empty_peer = MeshPeer::default();
        assert_eq!(
            peer_primary_address_summary(&empty_peer, false, Language::Zh),
            "暂无 IP 地址"
        );

        let single_peer = MeshPeer {
            addresses: vec!["100.64.0.2".into()],
            ..Default::default()
        };
        assert_eq!(
            peer_primary_address_summary(&single_peer, false, Language::En),
            "100.64.0.2"
        );
        assert_eq!(
            peer_primary_address_summary(&single_peer, true, Language::En),
            "100.*.*.*"
        );

        let multi_peer = MeshPeer {
            addresses: vec!["100.64.0.2".into(), "fd7a:115c:a1e0::2".into()],
            ..Default::default()
        };
        assert_eq!(
            peer_primary_address_summary(&multi_peer, false, Language::Zh),
            "100.64.0.2 (+1)"
        );
        assert_eq!(
            peer_primary_address_summary(&multi_peer, true, Language::Zh),
            "100.*.*.* (+1)"
        );
    }

    #[test]
    fn device_and_link_items_cover_telemetry_capabilities_and_privacy_mask() {
        let peer = MeshPeer {
            id: "p1".into(),
            name: "peer-1".into(),
            addresses: vec!["100.64.0.10".into(), "fd7a:115c:a1e0::10".into()],
            online: true,
            offers_exit: true,
            subnets: vec!["192.168.50.0/24".into()],
            client_version: "1.80.0".into(),
            os: "linux".into(),
            tailscale_ssh: true,
            xrose: Some(Hello {
                version: "0.5.1".into(),
                os: "linux".into(),
                subnets: Vec::new(),
                open_share: false,
                tailremote_port: Some(8090),
                tailremote_direct: true,
            }),
            latency_ms: Some(12.4),
            connection: Some("direct".into()),
            tunnel_proto: Some("udp".into()),
            endpoint: Some("203.0.113.18:41641".into()),
            nat_type: Some("port_restricted".into()),
            loss_rate: Some(0.015),
            tx_bytes: Some(1536),
            rx_bytes: Some(4096),
            can_receive_files: true,
            ..Default::default()
        };
        let subnets = vec!["192.168.50.0/24".to_string()];

        let caps =
            peer_capabilities_summary(&peer, MeshProvider::Tailscale, &subnets, Language::Zh);
        assert!(caps.contains("Xrose 0.5.1"));
        assert!(caps.contains("出口节点"));
        assert!(caps.contains("子网路由"));
        assert!(caps.contains("Tailscale SSH"));
        assert!(caps.contains("Taildrop"));
        assert!(caps.contains("远程桌面"));

        let dev_clear = build_device_items(
            &peer,
            MeshProvider::Tailscale,
            &subnets,
            false,
            1_000,
            Language::Zh,
        );
        assert!(
            dev_clear
                .iter()
                .any(|i| i.value.contains("100.64.0.10, fd7a:115c:a1e0::10"))
        );
        assert!(
            dev_clear
                .iter()
                .any(|i| i.value.contains("192.168.50.0/24"))
        );

        let dev_masked = build_device_items(
            &peer,
            MeshProvider::Tailscale,
            &subnets,
            true,
            1_000,
            Language::Zh,
        );
        assert!(!dev_masked.iter().any(|i| i.value.contains("100.64.0.10")));
        assert!(
            !dev_masked
                .iter()
                .any(|i| i.value.contains("192.168.50.0/24"))
        );

        let p = test_palette();
        let link_clear = build_link_items(&peer, false, &[], Language::Zh, &p);
        assert!(link_clear.iter().any(|i| i.value == "直连 · UDP"));
        assert!(link_clear.iter().any(|i| i.value == "203.0.113.18:41641"));
        assert!(link_clear.iter().any(|i| i.value == "端口受限锥型"));
        assert!(link_clear.iter().any(|i| i.value == "12.4 ms"));
        assert!(link_clear.iter().any(|i| i.value == "1.5%"));
        assert!(
            link_clear
                .iter()
                .any(|i| i.value == "↑ 1.50 KiB · ↓ 4.00 KiB")
        );

        let link_masked = build_link_items(&peer, true, &[], Language::En, &p);
        assert!(link_masked.iter().any(|i| i.value == "203.*.*.*:41641"));
        assert!(!link_masked.iter().any(|i| i.value.contains("203.0.113.18")));

        let offline_peer = MeshPeer {
            id: "p2".into(),
            online: false,
            last_seen: Some(820),
            ..Default::default()
        };
        let offline_items = build_device_items(
            &offline_peer,
            MeshProvider::EasyTier,
            &[],
            false,
            1_000,
            Language::Zh,
        );
        assert!(offline_items.iter().any(|i| i.value == "3 分钟前"));
    }
}
