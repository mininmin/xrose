//! Shared menu descriptions for button and context-menu entry points.
use super::logs::LogAction;
use super::{AppView, tr};
use gpui_kit::component::WindowExt;
use gpui_kit::component::button::ButtonVariant;
use gpui_kit::component::menu::{PopupMenu, PopupMenuItem};
use gpui_kit::*;
use xrose_core::core::logs::LogPrivacy;
use xrose_core::diagnostics::{DiagnosticRuleKind, DiagnosticTarget};
use xrose_core::failed_connections::FailedConnectionRecord;
use xrose_core::mesh::{ForwardRule, MeshPeer, MeshProvider, PortForward, ServiceForward};
use xrose_core::model::{ChainHop, RouteAction, SwitchMode, WorkMode};
use xrose_core::route::transfer::ExportScope;
use xrose_core::service::{HttpTestTarget, ShareTarget, ToastLevel};

#[derive(Clone)]
pub(super) enum MenuTarget {
    Logs(LogAction),
    BatchTests(Vec<String>),
    Mesh(String),
    MeshPeer(String, String),
    Forward(String, PortForward),
    ServiceForward(String, ServiceForward),
    RoutingRules,
    RuleSetSources,
    RuleOutbound,
    DiagnosticOutbound,
    FailedBatchOutbound,
    OutboundGroup(String),
    GroupSwitchPolicy(String),
    ChainHop(usize),
    Node {
        id: String,
        group_id: Option<String>,
        row_key: String,
    },
    Exit(HttpTestTarget),
    Nodes,
    Rule(String, Option<String>),
    Group(String),
    Subscriptions,
    Subscription(String),
    Dns(String),
    Host(String),
    LiveConnections,
    RecordedConnections,
    TrafficStatistics,
    ConnectionRules(DiagnosticTarget),
    FailedConnectionRow(FailedConnectionRecord),
}

#[derive(Clone)]
pub(super) enum Command {
    ShareLogs(LogAction, LogPrivacy),
    BatchHttp(Vec<String>),
    BatchDownload(Vec<String>),
    ImportConfig,
    ImportRoute,
    ValidateConfig,
    SetRuleSetSource(xrose_core::model::RuleSetSource),
    EditRuleSetSource,
    ExportRoute(ExportScope),
    SelectNode(String, String),
    SelectWorkMode(WorkMode),
    SelectMeshExit(String, String),
    SetDefaultOutbound(String),
    SelectRuleOutbound(Option<String>),
    SelectDiagnosticOutbound(Option<String>),
    SelectFailedBatchOutbound(Option<String>),
    EditOutboundGroup(String),
    DeleteOutboundGroup(String),
    SetGroupSwitchMode(String, SwitchMode),
    OpenGroupSwitchSettings(String),
    NodeOutboundGroups(String),
    BuildChainFromNode(String),
    PickChainHop(usize, ChainHop),
    EditNode(String),
    TestNode(String),
    TestExit(HttpTestTarget),
    DownloadExit(HttpTestTarget),
    TestReachability(HttpTestTarget),
    HealthDetails(HttpTestTarget, String),
    BatchReachability(Vec<String>),
    CheckGroupReachability,
    SetNodeEnabled(String, bool),
    ExitDetails(HttpTestTarget),
    DownloadNode(String),
    CopyLink(ShareTarget),
    ShowQr(ShareTarget),
    DeleteNode(String),
    DeleteNodes(Vec<String>),
    BatchNodes,
    CleanNodes,
    EditRule(String, Option<String>),
    MoveRule(String, Option<String>, isize),
    AssignRule(String, Option<String>),
    DeleteRule(String),
    RenameGroup(String),
    EnableGroup(String),
    MoveGroup(String, isize),
    DeleteGroup(String),
    EditSubscription(String),
    DeleteSubscription(String),
    SubscriptionIntervalSettings,
    CleanExpiredSubscriptions,
    SetDefaultDns(String),
    DeleteDns(String),
    DeleteHost(String),
    BlockConnection(DiagnosticTarget, DiagnosticRuleKind),
    AddFailedSuffixRule(u64, RouteAction),
    AddFailedKindRule(u64, DiagnosticRuleKind, RouteAction),
    CopyFailedHost(String),
    TestFailedTarget(String),
    DismissFailedConnection(u64),
    CloseConnections,
    UninstallHelper,
    OpenRecordingDir,
    ClearRecording,
    ClearTrafficStatistics,
    ClearLogs,
    EditMesh(String),
    EditForward(String, PortForward),
    DeleteForward(String, PortForward),
    EditService(String, ServiceForward),
    DeleteService(String, ServiceForward),
    LoginMesh(String),
    LogoutMesh(String),
    ShareMesh(String),
    ShowVpnPortalConfig(String),
    ReceiveFromPeer(String, String),
    ProbePeer(String, String),
    AddPeerForward(String, String),
    MeshSshConnect(String, String),
    MeshSshSettings(String, String),
    MeshSendFiles(String, String),
    MeshOpenRemoteDesktop(String, String),
    MeshRemoteDesktopSettings(String, String),
    MeshWakePeer(String, String),
    DeleteMesh(String),
    DeleteVersion(xrose_core::model::CoreKind, String),
    DeleteMcpGrant(String),
}

pub(super) fn builder(
    view: WeakEntity<AppView>,
    target: MenuTarget,
) -> impl Fn(PopupMenu, &mut Window, &mut Context<PopupMenu>) -> PopupMenu + Clone {
    move |menu, window, cx| {
        let Some(view) = view.upgrade() else {
            return menu;
        };
        let handle = cx.entity().downgrade();
        view.update(cx, |this, cx| {
            if this.node_selector.is_some()
                || this
                    .action_menu
                    .as_ref()
                    .is_some_and(|old| old.entity_id() != handle.entity_id())
            {
                this.dismiss_action_menu(cx);
            }
            this.action_menu = Some(handle);
            this.build_menu(target.clone(), menu, window, cx)
        })
    }
}

fn item(
    view: &WeakEntity<AppView>,
    label: SharedString,
    enabled: bool,
    command: Command,
) -> PopupMenuItem {
    let view = view.clone();
    PopupMenuItem::new(label)
        .disabled(!enabled)
        .on_click(move |_, window, cx| {
            let _ = view.update(cx, |this, cx| {
                this.run_command(command.clone(), false, window, cx)
            });
        })
}

impl AppView {
    pub(super) fn mesh_peer(
        &self,
        profile_id: &str,
        peer_id: &str,
    ) -> Option<(MeshProvider, &MeshPeer)> {
        let network = self
            .snapshot
            .mesh
            .networks
            .iter()
            .find(|n| n.profile_id == profile_id)?;
        let peer = network.peers.iter().find(|p| p.id == peer_id)?;
        Some((network.provider, peer))
    }

    pub(super) fn dismiss_action_menu(&mut self, cx: &mut Context<Self>) {
        if self.node_selector.take().is_some() {
            cx.notify();
        }
        if std::mem::take(&mut self.traffic_popover_open) {
            cx.notify();
        }
        if self.header_mesh_popover.take().is_some() {
            cx.notify();
        }
        if std::mem::take(&mut self.nodes_policy_popover_open) {
            cx.notify();
        }
        if let Some(menu) = self.action_menu.take() {
            let _ = menu.update(cx, |_, cx| cx.emit(DismissEvent));
        }
    }

    fn build_menu(
        &mut self,
        target: MenuTarget,
        mut menu: PopupMenu,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> PopupMenu {
        self.refresh_snapshot();
        let view = cx.entity().downgrade();
        let lang = self.lang();
        let busy = |key: &str| self.snapshot.busy.iter().any(|s| s == key);
        let add = |zh, en, enabled, command: Command| {
            let available = !busy("core")
                || matches!(
                    &command,
                    Command::CopyLink(_)
                        | Command::ShowQr(_)
                        | Command::BatchNodes
                        | Command::ClearLogs
                        | Command::ShareLogs(..)
                        | Command::OpenRecordingDir
                        | Command::ClearRecording
                        | Command::ClearTrafficStatistics
                        | Command::CopyFailedHost(_)
                        | Command::DismissFailedConnection(_)
                        | Command::SelectFailedBatchOutbound(_)
                );
            item(&view, tr(lang, zh, en), enabled && available, command)
        };
        let share_items = |menu: PopupMenu, target: ShareTarget| {
            menu.separator()
                .item(add(
                    "复制链接",
                    "Copy link",
                    true,
                    Command::CopyLink(target.clone()),
                ))
                .item(add("二维码", "QR code", true, Command::ShowQr(target)))
        };
        match target {
            MenuTarget::Logs(action) => {
                let available = self.can_share_logs(action);
                let labels = match action {
                    LogAction::Copy => [
                        ("复制原始日志", "Copy original logs"),
                        ("复制脱敏日志", "Copy redacted logs"),
                    ],
                    LogAction::Export => [
                        ("导出原始日志", "Export original logs"),
                        ("导出脱敏日志", "Export redacted logs"),
                    ],
                };
                for ((zh, en), privacy) in labels
                    .into_iter()
                    .zip([LogPrivacy::Original, LogPrivacy::Redacted])
                {
                    menu = menu.item(add(zh, en, available, Command::ShareLogs(action, privacy)));
                }
            }
            MenuTarget::BatchTests(ids) => {
                let available = !ids.is_empty()
                    && !busy("latency")
                    && !busy("download")
                    && !busy("reachability")
                    && !busy("auto-probe");
                menu = menu
                    .item(add(
                        "HTTP 测速",
                        "HTTP test",
                        available,
                        Command::BatchHttp(ids.clone()),
                    ))
                    .item(add(
                        "下载测速",
                        "Download test",
                        available,
                        Command::BatchDownload(ids.clone()),
                    ))
                    .item(add(
                        "健康检查",
                        "Health check",
                        available,
                        Command::BatchReachability(ids),
                    ));
            }
            MenuTarget::Mesh(id) => {
                use xrose_core::mesh::{MeshPhase, MeshProvider};
                let Some(p) = self.snapshot.mesh.profiles.iter().find(|p| p.id == id) else {
                    return menu;
                };
                let state = self
                    .snapshot
                    .mesh
                    .networks
                    .iter()
                    .find(|n| n.profile_id == id);
                let active = state.is_some_and(|n| {
                    !matches!(n.phase, MeshPhase::Disconnected | MeshPhase::Failed)
                });
                let available = !busy("mesh");
                if state.and_then(|s| s.login_url.as_ref()).is_some() {
                    menu = menu.item(item(
                        &view,
                        tr(lang, "在浏览器登录", "Sign in with browser"),
                        true,
                        Command::LoginMesh(id.clone()),
                    ));
                }
                menu = menu
                    .item(item(
                        &view,
                        tr(lang, "共享配置…", "Share configuration…"),
                        state.is_some_and(|s| s.phase == MeshPhase::Connected),
                        Command::ShareMesh(id.clone()),
                    ))
                    .item(item(
                        &view,
                        tr(lang, "编辑", "Edit"),
                        !active && available,
                        Command::EditMesh(id.clone()),
                    ));
                if p.provider == MeshProvider::EasyTier && p.easytier.vpn_portal.enabled {
                    menu = menu.item(item(
                        &view,
                        tr(lang, "WireGuard 门户配置…", "WireGuard portal config…"),
                        true,
                        Command::ShowVpnPortalConfig(id.clone()),
                    ));
                }
                if active && p.provider == MeshProvider::Tailscale {
                    menu = menu.item(item(
                        &view,
                        tr(lang, "注销设备身份", "Log out device"),
                        available,
                        Command::LogoutMesh(id.clone()),
                    ));
                }
                menu = menu.separator().item(item(
                    &view,
                    tr(lang, "删除配置", "Delete profile"),
                    !active && available,
                    Command::DeleteMesh(id),
                ));
            }
            MenuTarget::Forward(id, rule) => {
                menu = menu
                    .item(item(
                        &view,
                        tr(lang, "编辑转发", "Edit forward"),
                        !busy("mesh"),
                        Command::EditForward(id.clone(), rule.clone()),
                    ))
                    .separator()
                    .item(item(
                        &view,
                        tr(lang, "删除转发", "Delete forward"),
                        !busy("mesh"),
                        Command::DeleteForward(id, rule),
                    ));
            }
            MenuTarget::ServiceForward(id, rule) => {
                let available = !busy("mesh");
                menu = menu
                    .item(item(
                        &view,
                        tr(lang, "编辑转发", "Edit forward"),
                        available,
                        Command::EditService(id.clone(), rule.clone()),
                    ))
                    .separator()
                    .item(item(
                        &view,
                        tr(lang, "删除转发", "Delete forward"),
                        available,
                        Command::DeleteService(id, rule),
                    ));
            }
            MenuTarget::MeshPeer(profile_id, peer_id) => {
                let Some((provider, peer)) = self.mesh_peer(&profile_id, &peer_id) else {
                    return menu;
                };
                let net_state = self
                    .snapshot
                    .mesh
                    .networks
                    .iter()
                    .find(|n| n.profile_id == profile_id);
                let active =
                    net_state.is_some_and(|n| n.phase == xrose_core::mesh::MeshPhase::Connected);
                let dns_suffix = net_state.and_then(|n| n.dns_suffix.as_deref());
                let can_ssh =
                    active && peer.online && peer.ssh_host(provider, dns_suffix).is_some();
                let can_rd = active
                    && peer.online
                    && peer.remote_desktop_host(provider, dns_suffix).is_some();
                if can_ssh {
                    menu = menu.item(item(
                        &view,
                        tr(lang, "在终端打开 SSH", "Open SSH in terminal"),
                        true,
                        Command::MeshSshConnect(profile_id.clone(), peer_id.clone()),
                    ));
                }
                menu = menu.item(item(
                    &view,
                    tr(lang, "SSH 连接设置…", "SSH settings…"),
                    true,
                    Command::MeshSshSettings(profile_id.clone(), peer_id.clone()),
                ));
                if provider == xrose_core::mesh::MeshProvider::Tailscale && active && peer.online {
                    menu = menu.item(item(
                        &view,
                        tr(lang, "发送文件 (Taildrop)…", "Send files (Taildrop)…"),
                        true,
                        Command::MeshSendFiles(profile_id.clone(), peer_id.clone()),
                    ));
                }
                if can_rd {
                    menu = menu.item(item(
                        &view,
                        tr(lang, "打开远程桌面", "Open remote desktop"),
                        true,
                        Command::MeshOpenRemoteDesktop(profile_id.clone(), peer_id.clone()),
                    ));
                }
                menu = menu.item(item(
                    &view,
                    tr(lang, "远程桌面地址设置…", "Remote desktop URL…"),
                    true,
                    Command::MeshRemoteDesktopSettings(profile_id.clone(), peer_id.clone()),
                ));
                if !peer.online
                    && (self.snapshot.tailremote.installed
                        || peer
                            .xrose
                            .as_ref()
                            .and_then(|x| x.tailremote_port)
                            .is_some())
                {
                    menu = menu.item(item(
                        &view,
                        tr(lang, "唤醒设备 (WOL)", "Wake peer (WOL)"),
                        true,
                        Command::MeshWakePeer(profile_id.clone(), peer_id.clone()),
                    ));
                }
                if peer.online && peer.xrose.is_some() {
                    menu = menu.item(item(
                        &view,
                        tr(lang, "接收配置", "Receive config"),
                        true,
                        Command::ReceiveFromPeer(profile_id.clone(), peer_id.clone()),
                    ));
                }
                menu = menu.item(item(
                    &view,
                    tr(lang, "探测设备", "Probe device"),
                    !peer.addresses.is_empty() && !busy("mesh"),
                    Command::ProbePeer(profile_id.clone(), peer_id.clone()),
                ));
                menu = menu.item(item(
                    &view,
                    tr(lang, "添加端口转发", "Add port forward"),
                    !busy("mesh") && !busy("mesh-forward") && peer.dial_address(provider).is_some(),
                    Command::AddPeerForward(profile_id, peer_id),
                ));
            }
            MenuTarget::RuleOutbound
            | MenuTarget::DiagnosticOutbound
            | MenuTarget::FailedBatchOutbound => {
                let selected = match target {
                    MenuTarget::DiagnosticOutbound => &self.diagnostic_rule_group,
                    MenuTarget::FailedBatchOutbound => &self.failed_batch_group,
                    _ => &self.rule_outbound_group,
                };
                let select = |id| match target {
                    MenuTarget::DiagnosticOutbound => Command::SelectDiagnosticOutbound(id),
                    MenuTarget::FailedBatchOutbound => Command::SelectFailedBatchOutbound(id),
                    _ => Command::SelectRuleOutbound(id),
                };
                menu = menu.item(
                    item(
                        &view,
                        tr(lang, "默认出站组", "Default outbound group"),
                        true,
                        select(None),
                    )
                    .checked(selected.is_none()),
                );
                for group in &self.snapshot.model.groups {
                    menu = menu.item(
                        item(
                            &view,
                            self.outbound_group_label(group),
                            group.enabled,
                            select(Some(group.id.clone())),
                        )
                        .checked(selected.as_ref() == Some(&group.id)),
                    );
                }
            }
            MenuTarget::GroupSwitchPolicy(id) => {
                let Some(group) = self.snapshot.model.group(&id) else {
                    return menu;
                };
                let current = match (group.switch_mode(), group.kind) {
                    (SwitchMode::GroupDefault, xrose_core::model::GroupKind::UrlTest) => {
                        SwitchMode::Latency
                    }
                    (mode, _) => mode,
                };
                let modes = [
                    (SwitchMode::Off, "手动选择", "Manual"),
                    (SwitchMode::Health, "健康评分", "Health score"),
                    (SwitchMode::Latency, "延迟优先", "Lowest latency"),
                    (SwitchMode::Failover, "仅故障切换", "Failover only"),
                    (SwitchMode::Throughput, "吞吐优先", "Highest throughput"),
                ];
                for (mode, zh, en) in modes {
                    menu = menu.item(
                        add(
                            zh,
                            en,
                            !busy("core"),
                            Command::SetGroupSwitchMode(id.clone(), mode),
                        )
                        .checked(current == mode),
                    );
                }
                menu = menu.separator().item(add(
                    "策略详细设置…",
                    "Policy details…",
                    true,
                    Command::OpenGroupSwitchSettings(id),
                ));
            }
            MenuTarget::OutboundGroup(id) => {
                let model = &self.snapshot.model;
                let Some(group) = model.group(&id) else {
                    return menu;
                };
                let reason = model.outbound_group_deletion_reason(&id);
                menu = menu
                    .item(add(
                        "编辑出站组…",
                        "Edit outbound group…",
                        true,
                        Command::EditOutboundGroup(id.clone()),
                    ))
                    .item(add(
                        "策略详细设置…",
                        "Policy details…",
                        true,
                        Command::OpenGroupSwitchSettings(id.clone()),
                    ))
                    .item(add(
                        "设为默认代理出站",
                        "Use as default proxy group",
                        model.default_group_id().as_ref() != Some(&id)
                            && group.enabled
                            && group.members.iter().any(|id| {
                                model.node(id).is_some_and(|n| {
                                    model.node_usable_with(n, self.snapshot.settings.core)
                                })
                            }),
                        Command::SetDefaultOutbound(id.clone()),
                    ))
                    .separator()
                    .item(add(
                        "删除出站组",
                        "Delete outbound group",
                        reason.is_none(),
                        Command::DeleteOutboundGroup(id),
                    ));
                if let Some(reason) = reason {
                    let reason = match reason {
                        "此组为默认代理出站，请先选择其他默认出站组" => self
                            .tr(
                                "请先选择其他默认出站组",
                                "Choose another default group first",
                            ),
                        "此组被代理链引用，请先修改或删除对应代理链" => self
                            .tr(
                                "请先修改或删除引用此组的代理链",
                                "Update or delete proxy chains referencing this group first",
                            ),
                        "此组被路由规则引用，请先修改规则的出站组" => self.tr(
                            "请先修改引用此组的路由规则",
                            "Update routing rules that reference this group first",
                        ),
                        _ => self.tr(
                            "请先修改引用此组的 DNS 设置",
                            "Update DNS settings that reference this group first",
                        ),
                    };
                    menu = menu.label(reason);
                }
            }
            MenuTarget::ChainHop(slot_index) => {
                let model = &self.snapshot.model;
                let current_choice = self
                    .chain_form
                    .hops
                    .get(slot_index)
                    .and_then(|s| s.as_ref());
                let other_chosen_nodes: std::collections::HashSet<&str> = self
                    .chain_form
                    .hops
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != slot_index)
                    .filter_map(|(_, slot)| match slot.as_ref() {
                        Some(ChainHop::Node(id)) => Some(id.as_str()),
                        _ => None,
                    })
                    .collect();
                let suffixes = self.snapshot.mesh.magic_dns_suffixes();
                let core = self.snapshot.settings.core;
                if slot_index == 0 {
                    let enabled_groups: Vec<_> = model
                        .groups
                        .iter()
                        .filter(|g| g.enabled && !g.members.is_empty())
                        .collect();
                    if !enabled_groups.is_empty() {
                        menu = menu
                            .label(self.tr("出站组（仅第 1 跳）", "Outbound groups (hop 1 only)"));
                        for group in enabled_groups {
                            let hop = ChainHop::Group(group.id.clone());
                            let is_checked = current_choice == Some(&hop);
                            let label = format!(
                                "{} · {}",
                                self.outbound_group_label(group),
                                self.tr("出站组", "Group")
                            );
                            menu = menu.item(
                                item(
                                    &view,
                                    label.into(),
                                    true,
                                    Command::PickChainHop(slot_index, hop),
                                )
                                .checked(is_checked),
                            );
                        }
                        menu = menu.separator();
                    }
                }
                let single_nodes: Vec<_> = model.nodes.iter().filter(|n| !n.is_chain()).collect();
                if single_nodes.is_empty() {
                    menu = menu.label(self.tr("暂无可选节点", "No nodes available"));
                } else {
                    for node in single_nodes {
                        let hop = ChainHop::Node(node.id.clone());
                        let is_checked = current_choice == Some(&hop);
                        let duplicate = other_chosen_nodes.contains(node.id.as_str());
                        let mesh_disallowed = slot_index > 0 && node.is_mesh_gateway();
                        let name = super::nodes::display_node_name(node, self.hide_ips, &suffixes);
                        let label = if !node.enabled {
                            format!("{name} ({})", self.tr("已禁用", "Disabled"))
                        } else if mesh_disallowed {
                            format!(
                                "{name} ({})",
                                self.tr("组网网关仅支持第 1 跳", "Mesh gateway: hop 1 only")
                            )
                        } else if !node.usable_with(core) {
                            format!("{name} ({})", self.tr("当前内核不支持", "Unsupported"))
                        } else if node.is_mesh_gateway() {
                            format!("{name} ({})", self.tr("组网网关", "Mesh gateway"))
                        } else {
                            name
                        };
                        menu = menu.item(
                            item(
                                &view,
                                label.into(),
                                !duplicate && !mesh_disallowed,
                                Command::PickChainHop(slot_index, hop),
                            )
                            .checked(is_checked),
                        );
                    }
                }
            }
            MenuTarget::Exit(target) => {
                let testing = busy("latency")
                    || busy("download")
                    || busy("reachability")
                    || busy("auto-probe")
                    || busy("core")
                    || busy("mesh");
                let exit_key = target.key();
                let is_expanded = self.expanded_node.as_deref() == Some(exit_key.as_str());
                match &target {
                    HttpTestTarget::Direct => {
                        let selected = self.snapshot.model.work_mode == WorkMode::Direct;
                        menu = menu
                            .item(
                                add(
                                    "切换为本机直连",
                                    "Switch to Direct",
                                    !selected && !busy("core"),
                                    Command::SelectWorkMode(WorkMode::Direct),
                                )
                                .checked(selected),
                            )
                            .separator();
                    }
                    HttpTestTarget::MeshExit { profile, peer } => {
                        let target_matches = self
                            .snapshot
                            .model
                            .mesh_mode
                            .target
                            .as_ref()
                            .is_some_and(|t| t.profile_id == *profile && t.peer_id == *peer);
                        let selected =
                            self.snapshot.model.work_mode == WorkMode::Mesh && target_matches;
                        let online = self
                            .snapshot
                            .mesh
                            .networks
                            .iter()
                            .find(|net| net.profile_id == *profile)
                            .and_then(|net| net.peers.iter().find(|p| p.id == *peer))
                            .is_some_and(|p| p.online);
                        let can_activate = !selected
                            && (online || target_matches)
                            && !busy("core")
                            && !busy("mesh")
                            && !busy("mesh-exit");
                        menu = menu
                            .item(
                                add(
                                    "激活此出口",
                                    "Activate exit",
                                    can_activate,
                                    Command::SelectMeshExit(profile.clone(), peer.clone()),
                                )
                                .checked(selected),
                            )
                            .separator();
                    }
                    HttpTestTarget::Node(_) => {}
                }
                menu = menu
                    .item(add(
                        "HTTP 测速",
                        "HTTP test",
                        !testing,
                        Command::TestExit(target.clone()),
                    ))
                    .item(add(
                        "下载测速",
                        "Download test",
                        !testing,
                        Command::DownloadExit(target.clone()),
                    ))
                    .item(add(
                        "检测可达性",
                        "Check reachability",
                        !testing,
                        Command::TestReachability(target.clone()),
                    ))
                    .item(add(
                        if is_expanded {
                            "收起节点详情"
                        } else {
                            "展开节点详情"
                        },
                        if is_expanded {
                            "Collapse node details"
                        } else {
                            "Expand node details"
                        },
                        true,
                        Command::HealthDetails(target.clone(), exit_key),
                    ))
                    .item(add(
                        "查看详情",
                        "View details",
                        true,
                        Command::ExitDetails(target.clone()),
                    ));
                if target == HttpTestTarget::Direct
                    && self
                        .snapshot
                        .model
                        .has_usable_default_group(self.snapshot.settings.core)
                {
                    menu = menu.item(add(
                        "恢复代理模式",
                        "Resume proxy mode",
                        !busy("core"),
                        Command::SelectWorkMode(WorkMode::Proxy),
                    ));
                }
            }
            MenuTarget::Node {
                id,
                group_id,
                row_key,
            } => {
                let Some(node) = self.snapshot.model.node(&id) else {
                    return menu;
                };
                let testing = busy("latency")
                    || busy("download")
                    || busy("reachability")
                    || busy("auto-probe")
                    || busy("core");
                let usable = self
                    .snapshot
                    .model
                    .node_usable_with(node, self.snapshot.settings.core);
                let chain_refs = self.snapshot.model.node_chain_references(&id);
                let is_chain = node.is_chain();
                let is_expanded = self.expanded_node.as_deref() == Some(row_key.as_str());
                let offline_exit = self.snapshot.mesh.exits().any(|(profile, peer, _)| {
                    peer.exit_selected && !peer.online && format!("mesh-exit-{}", profile.id) == id
                });
                let (activate_zh, activate_en, selected, can_activate, activate_group) =
                    if let Some(gid) = group_id.as_deref() {
                        let group = self.snapshot.model.group(gid);
                        let selected = self.snapshot.model.work_mode == WorkMode::Proxy
                            && self
                                .snapshot
                                .selected_node(Some(gid))
                                .is_some_and(|n| n.id == id);
                        let can_activate = !selected
                            && node.enabled
                            && usable
                            && !offline_exit
                            && group.is_some_and(|g| g.enabled && g.manually_selectable())
                            && !busy("core");
                        (
                            "设为本组选用节点",
                            "Use in this group",
                            selected,
                            can_activate,
                            gid.to_string(),
                        )
                    } else if node.is_mesh_gateway() {
                        let active_group = self.snapshot.model.default_group_id();
                        let selected = self.snapshot.model.work_mode == WorkMode::Mesh
                            && self
                                .snapshot
                                .selected_node(active_group.as_deref())
                                .is_some_and(|n| n.id == id);
                        let can_activate =
                            !selected && node.enabled && !offline_exit && !busy("core");
                        (
                            "激活此出口",
                            "Activate exit",
                            selected,
                            can_activate,
                            String::new(),
                        )
                    } else {
                        let active_group = self.snapshot.model.default_group_id();
                        let group = active_group
                            .as_deref()
                            .and_then(|gid| self.snapshot.model.group(gid));
                        let selected = self
                            .snapshot
                            .selected_node(active_group.as_deref())
                            .is_some_and(|n| n.id == id);
                        let can_activate = !selected
                            && node.enabled
                            && usable
                            && group.is_some_and(|g| {
                                g.enabled
                                    && g.manually_selectable()
                                    && g.members.iter().any(|m| m == &id)
                            })
                            && !busy("core");
                        (
                            "激活此节点",
                            "Activate node",
                            selected,
                            can_activate,
                            active_group.unwrap_or_default(),
                        )
                    };
                menu = menu
                    .item(
                        add(
                            activate_zh,
                            activate_en,
                            can_activate,
                            Command::SelectNode(activate_group, id.clone()),
                        )
                        .checked(selected),
                    )
                    .separator()
                    .item(add(
                        "编辑",
                        "Edit",
                        !busy("core"),
                        Command::EditNode(id.clone()),
                    ))
                    .item(add(
                        "所属出站组…",
                        "Outbound group membership…",
                        !busy("core"),
                        Command::NodeOutboundGroups(id.clone()),
                    ));
                if !is_chain {
                    menu = menu.item(add(
                        "以此构建代理链…",
                        "Build proxy chain…",
                        !busy("core"),
                        Command::BuildChainFromNode(id.clone()),
                    ));
                }
                menu = menu
                    .item(add(
                        "HTTP 测速",
                        "HTTP test",
                        usable && !testing,
                        Command::TestNode(id.clone()),
                    ))
                    .item(add(
                        "下载测速",
                        "Download test",
                        usable && !testing,
                        Command::DownloadNode(id.clone()),
                    ))
                    .item(add(
                        "检测可达性",
                        "Check reachability",
                        usable && !testing,
                        Command::TestReachability(HttpTestTarget::Node(id.clone())),
                    ))
                    .item(add(
                        if is_expanded {
                            "收起节点详情"
                        } else {
                            "展开节点详情"
                        },
                        if is_expanded {
                            "Collapse node details"
                        } else {
                            "Expand node details"
                        },
                        true,
                        Command::HealthDetails(HttpTestTarget::Node(id.clone()), row_key),
                    ));
                let running =
                    self.snapshot.runtime.running_proxy_node.as_deref() == Some(id.as_str());
                menu = menu.item(add(
                    if node.enabled {
                        "禁用节点"
                    } else {
                        "启用节点"
                    },
                    if node.enabled {
                        "Disable node"
                    } else {
                        "Enable node"
                    },
                    !busy("core") && !running,
                    Command::SetNodeEnabled(id.clone(), !node.enabled),
                ));
                if !is_chain {
                    menu = share_items(menu, ShareTarget::Node(id.clone()));
                }
                menu = menu.separator().item(add(
                    if is_chain {
                        "删除代理链"
                    } else {
                        "删除节点"
                    },
                    if is_chain {
                        "Delete chain"
                    } else {
                        "Delete node"
                    },
                    !busy("core") && chain_refs.is_empty(),
                    Command::DeleteNode(id),
                ));
                if !chain_refs.is_empty() {
                    menu = menu.label(self.tr(
                        "请先修改或删除引用此节点的代理链",
                        "Update or delete proxy chains referencing this node first",
                    ));
                }
            }
            MenuTarget::Nodes => {
                let failed = self.snapshot.latency.values().any(|e| e.delay_ms.is_none());
                let group_testing = busy("latency")
                    || busy("download")
                    || busy("reachability")
                    || busy("auto-probe")
                    || busy("core")
                    || busy("mesh");
                menu = menu
                    .item(add(
                        "导入配置文件…",
                        "Import configuration…",
                        !busy("config-import"),
                        Command::ImportConfig,
                    ))
                    .item(add(
                        "检测当前出站组可达性",
                        "Check active group reachability",
                        !group_testing && !self.snapshot.model.nodes.is_empty(),
                        Command::CheckGroupReachability,
                    ))
                    .item(add(
                        if self.batch_mode {
                            "退出批量管理"
                        } else {
                            "批量管理"
                        },
                        if self.batch_mode {
                            "Exit batch mode"
                        } else {
                            "Batch manage"
                        },
                        true,
                        Command::BatchNodes,
                    ))
                    .separator()
                    .item(add(
                        "清理超时节点",
                        "Remove timed-out nodes",
                        failed && !busy("latency"),
                        Command::CleanNodes,
                    ));
            }
            MenuTarget::RuleSetSources => {
                use xrose_core::model::RuleSetSource::*;
                let current = self.snapshot.model.routing.rule_set_source;
                let available = !busy("rulesets");
                menu = menu.label(self.tr("sing-box 规则源", "sing-box rule set source"));
                for (source, zh, en) in [
                    (Upstream, "默认上游", "Default upstream"),
                    (MetaCubeX, "MetaCubeX", "MetaCubeX"),
                    (JsDelivr, "jsDelivr 镜像", "jsDelivr mirror"),
                ] {
                    menu = menu.item(
                        add(zh, en, available, Command::SetRuleSetSource(source))
                            .checked(current == source),
                    );
                }
                if self
                    .snapshot
                    .model
                    .routing
                    .custom_rule_set_template
                    .is_empty()
                {
                    menu = menu.item(add(
                        "自定义规则源…",
                        "Custom source…",
                        available,
                        Command::EditRuleSetSource,
                    ));
                } else {
                    menu = menu
                        .item(
                            add(
                                "自定义",
                                "Custom",
                                available,
                                Command::SetRuleSetSource(Custom),
                            )
                            .checked(current == Custom),
                        )
                        .separator()
                        .item(add(
                            "编辑自定义规则源…",
                            "Edit custom source…",
                            available,
                            Command::EditRuleSetSource,
                        ));
                }
            }
            MenuTarget::RoutingRules => {
                let file_ready = !busy("route-file") && !busy("core");
                let validate_ready = !busy("validate") && !busy("core");
                menu = menu
                    .item(add(
                        "导入规则文件…",
                        "Import rule file…",
                        file_ready,
                        Command::ImportRoute,
                    ))
                    .separator()
                    .item(add(
                        "导出全部规则与规则集…",
                        "Export rules and rule sets…",
                        file_ready,
                        Command::ExportRoute(ExportScope::All),
                    ))
                    .item(add(
                        "仅导出规则集…",
                        "Export rule sets only…",
                        file_ready,
                        Command::ExportRoute(ExportScope::RuleSets),
                    ))
                    .separator()
                    .item(add(
                        "校验配置",
                        "Validate configuration",
                        validate_ready,
                        Command::ValidateConfig,
                    ));
            }
            MenuTarget::Rule(id, group) => {
                let rules = match &group {
                    Some(gid) => match self
                        .snapshot
                        .model
                        .routing
                        .rule_groups
                        .iter()
                        .find(|g| &g.id == gid)
                    {
                        Some(g) => &g.rules,
                        None => return menu,
                    },
                    None => &self.snapshot.model.routing.rules,
                };
                let Some(index) = rules.iter().position(|r| r.id == id) else {
                    return menu;
                };
                let can_edit = !busy("core");
                menu = menu
                    .item(add(
                        "编辑规则",
                        "Edit rule",
                        can_edit,
                        Command::EditRule(id.clone(), group.clone()),
                    ))
                    .separator()
                    .item(add(
                        "上移",
                        "Move up",
                        index > 0,
                        Command::MoveRule(id.clone(), group.clone(), -1),
                    ))
                    .item(add(
                        "下移",
                        "Move down",
                        index + 1 < rules.len(),
                        Command::MoveRule(id.clone(), group.clone(), 1),
                    ));
                let groups = self.snapshot.model.routing.rule_groups.clone();
                let sub_view = view.clone();
                let sub_id = id.clone();
                let submenu = PopupMenu::build(window, cx, move |mut sub, _, _| {
                    for g in &groups {
                        sub = sub.item(item(
                            &sub_view,
                            g.name.clone().into(),
                            can_edit && group.as_deref() != Some(&g.id),
                            Command::AssignRule(sub_id.clone(), Some(g.id.clone())),
                        ));
                    }
                    sub.separator().item(item(
                        &sub_view,
                        tr(lang, "未分组 / 预设", "Ungrouped / preset"),
                        can_edit && group.is_some(),
                        Command::AssignRule(sub_id.clone(), None),
                    ))
                });
                menu = menu
                    .item(PopupMenuItem::submenu(
                        tr(lang, "移动到分组", "Move to group"),
                        submenu,
                    ))
                    .item(add(
                        "导出规则…",
                        "Export rule…",
                        !busy("route-file"),
                        Command::ExportRoute(ExportScope::Rule(id.clone())),
                    ))
                    .separator()
                    .item(add(
                        "删除规则",
                        "Delete rule",
                        true,
                        Command::DeleteRule(id),
                    ));
            }
            MenuTarget::Group(id) => {
                let groups = &self.snapshot.model.routing.rule_groups;
                let Some(index) = groups.iter().position(|g| g.id == id) else {
                    return menu;
                };
                menu = menu
                    .item(add(
                        "重命名",
                        "Rename",
                        true,
                        Command::RenameGroup(id.clone()),
                    ))
                    .item(add(
                        if groups[index].enabled {
                            "禁用分组"
                        } else {
                            "启用分组"
                        },
                        if groups[index].enabled {
                            "Disable group"
                        } else {
                            "Enable group"
                        },
                        true,
                        Command::EnableGroup(id.clone()),
                    ))
                    .separator()
                    .item(add(
                        "上移",
                        "Move up",
                        index > 0,
                        Command::MoveGroup(id.clone(), -1),
                    ))
                    .item(add(
                        "下移",
                        "Move down",
                        index + 1 < groups.len(),
                        Command::MoveGroup(id.clone(), 1),
                    ))
                    .item(add(
                        "导出分组…",
                        "Export group…",
                        !busy("route-file"),
                        Command::ExportRoute(ExportScope::Group(id.clone())),
                    ))
                    .separator()
                    .item(add(
                        "解散分组",
                        "Ungroup rules",
                        true,
                        Command::DeleteGroup(id),
                    ));
            }
            MenuTarget::Subscriptions => {
                let expired: Vec<_> = self
                    .snapshot
                    .subscriptions
                    .iter()
                    .filter(|s| s.is_expired())
                    .collect();
                let expired_busy = expired.iter().any(|s| busy(&format!("sub:{}", s.id)));
                menu = menu
                    .item(add(
                        "默认更新间隔…",
                        "Default update interval…",
                        true,
                        Command::SubscriptionIntervalSettings,
                    ))
                    .separator()
                    .item(add(
                        "清理过期订阅",
                        "Remove expired subscriptions",
                        !expired.is_empty() && !expired_busy,
                        Command::CleanExpiredSubscriptions,
                    ));
            }
            MenuTarget::Subscription(id) => {
                if !self.snapshot.subscriptions.iter().any(|s| s.id == id) {
                    return menu;
                }
                let available = !busy(&format!("sub:{id}"));
                menu = menu.item(add(
                    "编辑订阅",
                    "Edit subscription",
                    available,
                    Command::EditSubscription(id.clone()),
                ));
                menu = share_items(menu, ShareTarget::Subscription(id.clone()))
                    .separator()
                    .item(add(
                        "删除订阅",
                        "Delete subscription",
                        available,
                        Command::DeleteSubscription(id),
                    ));
            }
            MenuTarget::Dns(id) => {
                let is_default =
                    self.snapshot.model.dns.final_server.as_deref() == Some(id.as_str());
                let reason = self.snapshot.dns_deletion_reason(&id);
                menu = menu
                    .item(add(
                        "设为默认服务器",
                        "Set as default server",
                        !is_default,
                        Command::SetDefaultDns(id.clone()),
                    ))
                    .separator();
                if reason.is_some() {
                    menu = menu.label(tr(
                        lang,
                        "请先选择其他默认服务器后再删除",
                        "Select another default server before deleting",
                    ));
                }
                menu = menu.item(add(
                    "删除服务器",
                    "Delete server",
                    reason.is_none(),
                    Command::DeleteDns(id),
                ));
            }
            MenuTarget::Host(id) => {
                menu = menu.item(add(
                    "删除静态解析",
                    "Delete host mapping",
                    true,
                    Command::DeleteHost(id),
                ))
            }
            MenuTarget::ConnectionRules(target) => {
                for (kind, zh, en) in [
                    (DiagnosticRuleKind::Domain, "阻止此域名", "Block domain"),
                    (DiagnosticRuleKind::Process, "阻止此进程", "Block process"),
                    (DiagnosticRuleKind::Ip, "阻止此 IP", "Block IP"),
                ] {
                    let blocked_protected = kind == DiagnosticRuleKind::Process
                        && xrose_core::flow::is_protected_process(target.value(kind));
                    menu = menu.item(add(
                        zh,
                        en,
                        !self.snapshot.busy.iter().any(|k| k == "firewall-rule")
                            && !target.value(kind).is_empty()
                            && !blocked_protected,
                        Command::BlockConnection(target.clone(), kind),
                    ));
                }
            }
            MenuTarget::FailedConnectionRow(record) => {
                let can_rule = !busy("failed-rule") && !busy("core");
                let id = record.id;
                let proxy_action = RouteAction {
                    kind: xrose_core::model::RouteActionKind::Proxy,
                    group: self.failed_batch_group.clone(),
                };
                if let Some(root) = &record.root_domain {
                    let expr = if self.hide_ips {
                        xrose_core::privacy::mask_magic_dns_name(
                            &format!("*.{root}"),
                            &self.snapshot.mesh.magic_dns_suffixes(),
                        )
                    } else {
                        format!("*.{root}")
                    };
                    menu = menu.label(SharedString::from(match lang {
                        xrose_core::settings::Language::Zh => format!("主域名后缀 · {expr}"),
                        xrose_core::settings::Language::En => format!("Root suffix · {expr}"),
                    }));
                    menu = menu
                        .item(item(
                            &view,
                            tr(lang, "按主域名走代理", "Proxy root domain"),
                            can_rule,
                            Command::AddFailedSuffixRule(id, proxy_action.clone()),
                        ))
                        .item(item(
                            &view,
                            tr(lang, "按主域名走直连", "Direct root domain"),
                            can_rule,
                            Command::AddFailedSuffixRule(id, RouteAction::direct()),
                        ))
                        .item(item(
                            &view,
                            tr(lang, "按主域名阻止", "Block root domain"),
                            can_rule,
                            Command::AddFailedSuffixRule(id, RouteAction::block()),
                        ));
                }
                if !record.domain.is_empty() {
                    if record.root_domain.is_some() {
                        menu = menu.separator();
                    }
                    menu = menu
                        .item(item(
                            &view,
                            tr(lang, "按精确域名走代理", "Proxy exact domain"),
                            can_rule,
                            Command::AddFailedKindRule(
                                id,
                                DiagnosticRuleKind::Domain,
                                proxy_action.clone(),
                            ),
                        ))
                        .item(item(
                            &view,
                            tr(lang, "按精确域名走直连", "Direct exact domain"),
                            can_rule,
                            Command::AddFailedKindRule(
                                id,
                                DiagnosticRuleKind::Domain,
                                RouteAction::direct(),
                            ),
                        ))
                        .item(item(
                            &view,
                            tr(lang, "按精确域名阻止", "Block exact domain"),
                            can_rule,
                            Command::AddFailedKindRule(
                                id,
                                DiagnosticRuleKind::Domain,
                                RouteAction::block(),
                            ),
                        ));
                }
                if !record.destination_ip.is_empty() || !record.process_name.is_empty() {
                    menu = menu.separator();
                }
                if !record.destination_ip.is_empty() {
                    menu = menu
                        .item(item(
                            &view,
                            tr(lang, "按目标 IP 走代理", "Proxy destination IP"),
                            can_rule,
                            Command::AddFailedKindRule(
                                id,
                                DiagnosticRuleKind::Ip,
                                proxy_action.clone(),
                            ),
                        ))
                        .item(item(
                            &view,
                            tr(lang, "按目标 IP 走直连", "Direct destination IP"),
                            can_rule,
                            Command::AddFailedKindRule(
                                id,
                                DiagnosticRuleKind::Ip,
                                RouteAction::direct(),
                            ),
                        ));
                }
                if !record.process_name.is_empty() {
                    let protected = xrose_core::flow::is_protected_process(&record.process_name);
                    menu = menu
                        .item(item(
                            &view,
                            tr(lang, "按进程走代理", "Proxy process"),
                            can_rule,
                            Command::AddFailedKindRule(
                                id,
                                DiagnosticRuleKind::Process,
                                proxy_action,
                            ),
                        ))
                        .item(item(
                            &view,
                            tr(lang, "按进程走直连", "Direct process"),
                            can_rule,
                            Command::AddFailedKindRule(
                                id,
                                DiagnosticRuleKind::Process,
                                RouteAction::direct(),
                            ),
                        ))
                        .item(item(
                            &view,
                            tr(lang, "阻止此进程联网", "Block process"),
                            can_rule && !protected,
                            Command::AddFailedKindRule(
                                id,
                                DiagnosticRuleKind::Process,
                                RouteAction::block(),
                            ),
                        ));
                }
                let host = record.host().to_owned();
                let domain_target = record.domain_test_target();
                let ip_target = record.ip_test_target();
                menu = menu.separator();
                match (ip_target, domain_target) {
                    (Some(ip_t), Some(dom_t)) if ip_t != dom_t => {
                        menu = menu
                            .item(item(
                                &view,
                                tr(lang, "链路测试（按原目标 IP）", "Link trace (original IP)"),
                                true,
                                Command::TestFailedTarget(ip_t),
                            ))
                            .item(item(
                                &view,
                                tr(lang, "链路测试（按域名）", "Link trace (by domain)"),
                                true,
                                Command::TestFailedTarget(dom_t),
                            ));
                    }
                    _ => {
                        if let Some(target) = record.test_target() {
                            menu = menu.item(item(
                                &view,
                                tr(lang, "链路测试", "Link trace"),
                                true,
                                Command::TestFailedTarget(target),
                            ));
                        }
                    }
                }
                menu = menu
                    .item(item(
                        &view,
                        tr(lang, "复制目标", "Copy target"),
                        !host.is_empty(),
                        Command::CopyFailedHost(host),
                    ))
                    .item(item(
                        &view,
                        tr(lang, "忽略此条", "Dismiss"),
                        true,
                        Command::DismissFailedConnection(id),
                    ));
            }
            MenuTarget::LiveConnections => {
                let available = self.snapshot.process.phase.is_alive()
                    && self
                        .snapshot
                        .process
                        .core
                        .is_some_and(|core| core.capabilities().clash_connections);
                menu = menu.item(add(
                    "全部断开",
                    "Close all connections",
                    available
                        && !self.snapshot.runtime.connections.is_empty()
                        && !self.service.is_busy("connection-close"),
                    Command::CloseConnections,
                ));
            }
            MenuTarget::RecordedConnections => {
                menu = menu
                    .item(add(
                        "打开录制数据目录",
                        "Open recording folder",
                        true,
                        Command::OpenRecordingDir,
                    ))
                    .separator()
                    .item(add(
                        "清空录制",
                        "Clear recording",
                        self.snapshot.recording.started_at.is_some(),
                        Command::ClearRecording,
                    ));
            }
            MenuTarget::TrafficStatistics => {
                menu = menu.item(add(
                    "清空统计",
                    "Clear statistics",
                    !busy("traffic-clear"),
                    Command::ClearTrafficStatistics,
                ));
            }
        }
        menu
    }

    pub(super) fn run_command(
        &mut self,
        command: Command,
        confirmed: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.refresh_snapshot();
        let command = if matches!(command, Command::CleanNodes) {
            Command::DeleteNodes(
                self.snapshot
                    .model
                    .nodes
                    .iter()
                    .filter(|n| {
                        self.snapshot
                            .latency
                            .get(&n.id)
                            .is_some_and(|e| e.delay_ms.is_none())
                    })
                    .map(|n| n.id.clone())
                    .collect(),
            )
        } else {
            command
        };
        let busy = |key: &str| self.snapshot.busy.iter().any(|s| s == key);
        let exists = match &command {
            Command::BatchHttp(_) | Command::BatchDownload(_) | Command::BatchReachability(_) => {
                self.batch_mode
                    && !busy("latency")
                    && !busy("download")
                    && !busy("reachability")
                    && !busy("auto-probe")
            }
            Command::CheckGroupReachability => {
                !busy("latency")
                    && !busy("download")
                    && !busy("reachability")
                    && !busy("auto-probe")
                    && !busy("core")
                    && !busy("mesh")
            }
            Command::TestReachability(target) => {
                let target_ready = match target {
                    HttpTestTarget::Node(id) => {
                        self.snapshot.model.node(id).is_some_and(|n| n.enabled)
                    }
                    HttpTestTarget::Direct | HttpTestTarget::MeshExit { .. } => !busy("mesh"),
                };
                target_ready
                    && !busy("latency")
                    && !busy("download")
                    && !busy("reachability")
                    && !busy("auto-probe")
                    && !busy("core")
            }
            Command::SelectNode(group_id, node_id) => {
                self.snapshot.model.node(node_id).is_some_and(|n| {
                    self.snapshot
                        .model
                        .node_usable_with(n, self.snapshot.settings.core)
                        && (n.is_mesh_gateway()
                            || self.snapshot.model.group(group_id).is_some_and(|g| {
                                g.enabled && g.manually_selectable() && g.members.contains(node_id)
                            }))
                })
            }
            Command::ClearTrafficStatistics => !busy("traffic-clear"),
            Command::UninstallHelper => self.snapshot.platform.helper_installed && !busy("helper"),
            Command::SetRuleSetSource(_) | Command::EditRuleSetSource => !busy("rulesets"),
            Command::DeleteVersion(core, version) => {
                !busy("install")
                    && self
                        .snapshot
                        .binaries
                        .iter()
                        .any(|b| &b.core == core && &b.version == version)
            }
            Command::EditForward(id, old) | Command::DeleteForward(id, old) => {
                !busy("mesh")
                    && self
                        .snapshot
                        .mesh
                        .profiles
                        .iter()
                        .any(|p| &p.id == id && p.port_forwards.contains(old))
            }
            Command::EditService(id, old) | Command::DeleteService(id, old) => {
                !busy("mesh")
                    && self
                        .snapshot
                        .mesh
                        .profiles
                        .iter()
                        .any(|p| &p.id == id && p.service_forwards.contains(old))
            }
            Command::DeleteMesh(id) => self.snapshot.mesh.profiles.iter().any(|p| &p.id == id),
            Command::EditNode(id)
            | Command::BuildChainFromNode(id)
            | Command::TestNode(id)
            | Command::SetNodeEnabled(id, _)
            | Command::DownloadNode(id)
            | Command::DeleteNode(id) => self.snapshot.model.node(id).is_some(),
            Command::PickChainHop(index, _) => *index < self.chain_form.hops.len(),
            Command::SetGroupSwitchMode(id, _) => {
                !busy("core") && self.snapshot.model.group(id).is_some()
            }
            Command::OpenGroupSwitchSettings(id) => self.snapshot.model.group(id).is_some(),
            Command::EditRule(id, _)
            | Command::DeleteRule(id)
            | Command::AssignRule(id, _)
            | Command::MoveRule(id, _, _) => self
                .snapshot
                .model
                .routing
                .rule_groups
                .iter()
                .flat_map(|g| &g.rules)
                .chain(self.snapshot.model.routing.rules.iter())
                .any(|r| &r.id == id),
            Command::RenameGroup(id)
            | Command::EnableGroup(id)
            | Command::MoveGroup(id, _)
            | Command::DeleteGroup(id) => self
                .snapshot
                .model
                .routing
                .rule_groups
                .iter()
                .any(|g| &g.id == id),
            Command::SetDefaultDns(id) => {
                self.snapshot.model.dns.final_server.as_deref() != Some(id.as_str())
                    && self
                        .snapshot
                        .model
                        .dns
                        .servers
                        .iter()
                        .any(|s| &s.tag == id && !s.is_fakeip())
            }
            Command::DeleteDns(id) => self.snapshot.model.dns.servers.iter().any(|s| &s.tag == id),
            Command::DeleteHost(id) => self.snapshot.model.dns.hosts.contains_key(id),
            Command::DeleteMcpGrant(id) => self.snapshot.mcp_grants.iter().any(|g| g.id == *id),
            Command::EditSubscription(id) | Command::DeleteSubscription(id) => {
                self.snapshot.subscriptions.iter().any(|s| &s.id == id)
                    && !busy(&format!("sub:{id}"))
            }
            Command::CleanExpiredSubscriptions => {
                let expired: Vec<_> = self
                    .snapshot
                    .subscriptions
                    .iter()
                    .filter(|s| s.is_expired())
                    .collect();
                !expired.is_empty() && !expired.iter().any(|s| busy(&format!("sub:{}", s.id)))
            }
            _ => true,
        };
        if !exists {
            return;
        }
        if !matches!(
            &command,
            Command::CopyLink(_)
                | Command::ShowQr(_)
                | Command::BatchNodes
                | Command::ClearLogs
                | Command::ShareLogs(..)
                | Command::OpenRecordingDir
                | Command::ClearRecording
                | Command::ClearTrafficStatistics
                | Command::EditForward(_, _)
                | Command::DeleteForward(_, _)
                | Command::EditService(_, _)
                | Command::DeleteService(_, _)
                | Command::ReceiveFromPeer(_, _)
                | Command::ProbePeer(_, _)
                | Command::AddPeerForward(_, _)
                | Command::MeshSshConnect(_, _)
                | Command::MeshSshSettings(_, _)
                | Command::MeshSendFiles(_, _)
                | Command::MeshOpenRemoteDesktop(_, _)
                | Command::MeshRemoteDesktopSettings(_, _)
                | Command::MeshWakePeer(_, _)
        ) && busy("core")
        {
            return;
        }
        if matches!(&command, Command::DeleteNodes(_))
            && (busy("latency") || busy("download") || busy("auto-probe"))
        {
            return;
        }
        if matches!(
            &command,
            Command::EditNode(_)
                | Command::DeleteNode(_)
                | Command::TestNode(_)
                | Command::SetNodeEnabled(_, _)
                | Command::DownloadNode(_)
        ) && busy("core")
        {
            return;
        }
        if matches!(
            &command,
            Command::TestNode(_)
                | Command::DownloadNode(_)
                | Command::TestExit(_)
                | Command::DownloadExit(_)
                | Command::TestReachability(_)
        ) && (busy("latency") || busy("download") || busy("reachability") || busy("auto-probe"))
        {
            return;
        }
        let confirmation = match &command {
            Command::DeleteOutboundGroup(_) => Some((
                self.tr("删除出站组", "Delete outbound group"),
                self.tr("删除此出站组及其成员关联。节点仍可在节点列表中使用。", "Delete this group and its memberships. Its nodes remain available in the node list."),
            )),
            Command::LogoutMesh(_) => Some((self.tr("注销设备身份","Log out device"),self.tr("断开此 Tailscale 组网并注销本机身份，下次连接需要重新授权。","Disconnect this Tailscale network and sign out this device. The next connection requires authorization."))),
            Command::DeleteService(_, _) => Some((self.tr("删除转发", "Delete forward"), self.tr("删除后将停止该端口的转发，组网连接保持。", "Forwarding on this port will stop. The mesh connection stays active."))),
            Command::DeleteForward(_, rule) => Some((
                self.tr("删除端口转发", "Delete port forward"),
                format!("{} {} · {}", rule.protocol.key().to_uppercase(), rule.listen.port(), self.tr("删除后将停止监听此端口。", "This port will stop accepting traffic.")).into()
            )),
            Command::DeleteMesh(_) => Some((self.tr("删除组网配置", "Delete mesh profile"), self.tr("删除此组网配置，并移除关联出口节点与启动选项。", "Remove this mesh profile, its exit node, and startup selection."))),
            Command::DeleteVersion(core, version) => Some((self.tr("删除内核版本", "Delete core version"), format!("{} {} {}", self.tr("删除本地安装的", "Remove the installed"), core.display_name(), version).into())),
            Command::DeleteNodes(ids) => Some((self.tr("删除节点", "Delete nodes"), format!("{} {} {}", self.tr("将删除", "Delete"), ids.len(), self.tr("个节点，并从出站组中移除。", "nodes and remove them from outbound groups.")).into())),
            Command::DeleteNode(_) => Some((self.tr("删除节点", "Delete node"), self.tr("删除后将从所有出站组中移除此节点。", "The node will be removed from every outbound group."))),
            Command::DeleteRule(_) => Some((self.tr("删除规则", "Delete rule"), self.tr("删除后该规则将不再参与匹配，应用配置后生效。", "This rule will no longer match after applying the configuration."))),
            Command::DeleteGroup(_) => Some((self.tr("解散分组", "Ungroup rules"), self.tr("规则将移至未分组列表末尾，并保留有效启用状态。", "Rules will move to the end of the ungrouped list and retain their effective enabled state."))),
            Command::DeleteSubscription(id) => {
                let count = self.snapshot.subscriptions.iter().find(|s| &s.id == id).map(|s| s.node_count).unwrap_or(0);
                Some((self.tr("删除订阅", "Delete subscription"), format!("{} {count} {}", self.tr("同时删除", "Also delete"), self.tr("个订阅节点。", "subscription nodes.")).into()))
            }
            Command::CleanExpiredSubscriptions => {
                let expired: Vec<_> = self
                    .snapshot
                    .subscriptions
                    .iter()
                    .filter(|s| s.is_expired())
                    .collect();
                let subs = expired.len();
                let nodes: usize = expired
                    .iter()
                    .map(|sub| self.snapshot.model.nodes_of_subscription(&sub.id).len())
                    .sum();
                Some((
                    self.tr("清理过期订阅", "Remove expired subscriptions"),
                    match self.lang() {
                        xrose_core::settings::Language::Zh => {
                            format!("将删除 {subs} 个已过期订阅及 {nodes} 个关联节点。").into()
                        }
                        xrose_core::settings::Language::En => format!(
                            "Delete {subs} expired subscription(s) and {nodes} associated node(s)."
                        )
                        .into(),
                    },
                ))
            }
            Command::DeleteDns(_) => Some((self.tr("删除服务器", "Delete server"), self.tr("删除此 DNS 服务器，应用配置后生效。", "Remove this DNS server after applying the configuration."))),
            Command::DeleteHost(_) => Some((self.tr("删除静态解析", "Delete host mapping"), self.tr("删除此域名的静态解析记录，应用配置后生效。", "Remove this static host mapping after applying the configuration."))),
            Command::UninstallHelper => Some((self.tr("卸载提权助手", "Uninstall privilege helper"), self.tr("卸载后，TUN 和异地组网需要重新安装助手才能使用。", "TUN and mesh networking will require the helper to be installed again."))),
            Command::CloseConnections => Some((self.tr("全部断开", "Close all connections"), self.tr("所有活动连接将立即断开，正在传输的数据可能中断。", "All active connections will close immediately; ongoing transfers may be interrupted."))),
            Command::ClearTrafficStatistics => Some((self.tr("清空统计", "Clear statistics"), self.tr("删除全部历史流量统计和本次累计，此操作无法撤销。统计开关保持当前状态。", "Delete all traffic history and session totals. This cannot be undone. The collection setting is retained."))),
            Command::ClearRecording => Some((self.tr("清空录制", "Clear recording"), self.tr("删除本次会话的连接与测试记录，此操作无法撤销。", "Delete this session's connection and test records. This cannot be undone."))),
            Command::ClearLogs => Some((self.tr("清空日志", "Clear logs"), self.tr("清空日志记录，此操作无法撤销。", "Clear the log records. This cannot be undone."))),
            Command::DeleteMcpGrant(_) => Some((
                self.tr("删除授权", "Delete grant"),
                self.tr(
                    "删除后该授权的凭据立即失效，且无法恢复。",
                    "This grant's credentials will stop working immediately and cannot be recovered.",
                ),
            )),
            _ => None,
        };
        if !confirmed {
            if let Some((title, description)) = confirmation {
                let view = cx.entity().downgrade();
                let cancel = self.tr("取消", "Cancel");
                let p = super::theme::palette(cx);
                window.open_alert_dialog(cx, move |dialog, _, _| {
                    let view = view.clone();
                    let command = command.clone();
                    dialog
                        .confirm()
                        .entrance(super::dialogs::DIALOG_ENTRANCE)
                        .centered()
                        .w(px(super::theme::DIALOG_WIDTH))
                        .bg(p.panel)
                        .text_color(p.fg)
                        .border_color(p.border)
                        .title(title.clone())
                        .description(description.clone())
                        .ok_text(title.clone())
                        .ok_variant(ButtonVariant::Danger)
                        .cancel_text(cancel.clone())
                        .on_ok(move |_, window, cx| {
                            let _ = view.update(cx, |this, cx| {
                                this.run_command(command.clone(), true, window, cx)
                            });
                            true
                        })
                });
                return;
            }
        }
        match command {
            Command::EditOutboundGroup(id) => self.open_outbound_group_editor(Some(id), window, cx),
            Command::NodeOutboundGroups(id) => self.open_node_outbound_groups(id, window, cx),
            Command::BuildChainFromNode(id) => self.open_chain_dialog(Some(id), window, cx),
            Command::PickChainHop(index, hop) => {
                if let Some(slot) = self.chain_form.hops.get_mut(index) {
                    *slot = Some(hop);
                    self.manual_error = None;
                    cx.notify();
                }
            }
            Command::DeleteOutboundGroup(id) => {
                if let Err(error) = self.service.delete_outbound_group(&id) {
                    self.service.toast(ToastLevel::Error, error.to_string());
                }
            }
            Command::SetGroupSwitchMode(id, mode) => self.set_group_switch_mode(&id, mode, cx),
            Command::OpenGroupSwitchSettings(id) => {
                self.open_node_switch_dialog(Some(id), window, cx)
            }
            Command::ImportConfig => self.open_config_import_dialog(window, cx),
            Command::ImportRoute => self.pick_route_import(cx),
            Command::ValidateConfig => self.service.validate_config(),
            Command::SetRuleSetSource(source) => {
                if let Err(error) = self.service.set_rule_set_source(source, None) {
                    self.service.toast(ToastLevel::Error, error.to_string());
                }
            }
            Command::EditRuleSetSource => self.open_rule_set_source_dialog(window, cx),
            Command::ExportRoute(scope) => self.pick_route_export(scope, cx),
            Command::SelectRuleOutbound(id) => {
                if id.as_ref().is_none_or(|id| {
                    self.snapshot
                        .model
                        .group(id)
                        .is_some_and(|group| group.enabled)
                }) {
                    self.rule_outbound_group = id;
                }
            }
            Command::SelectDiagnosticOutbound(id) => {
                if id.as_ref().is_none_or(|id| {
                    self.snapshot
                        .model
                        .group(id)
                        .is_some_and(|group| group.enabled)
                }) {
                    self.diagnostic_rule_group = id;
                }
            }
            Command::SelectFailedBatchOutbound(id) => {
                if id.as_ref().is_none_or(|id| {
                    self.snapshot
                        .model
                        .group(id)
                        .is_some_and(|group| group.enabled)
                }) {
                    self.failed_batch_group = id;
                }
            }
            Command::SetDefaultOutbound(id) => {
                if let Err(err) = self.service.set_default_outbound_group(&id) {
                    self.service.toast(ToastLevel::Error, err.to_string());
                }
            }
            Command::SelectWorkMode(mode) => {
                let result = match mode {
                    WorkMode::Direct => self.service.select_direct_mode(),
                    WorkMode::Proxy => self.service.select_proxy_mode(),
                    WorkMode::Mesh => self.service.select_mesh_mode(),
                };
                if let Err(error) = result {
                    self.service.toast(ToastLevel::Error, error.to_string());
                }
            }
            Command::SelectMeshExit(profile_id, peer_id) => {
                self.service.select_mesh_exit_mode(profile_id, peer_id);
            }
            Command::SelectNode(group_id, node_id) => {
                self.service.select_node(&group_id, &node_id);
                self.refresh_header_location();
            }
            Command::EditForward(id, old) => {
                self.open_forward_editor(id, Some(ForwardRule::ToMesh(old)), None, window, cx)
            }
            Command::EditService(id, old) => {
                self.open_forward_editor(id, Some(ForwardRule::ToHost(old)), None, window, cx)
            }
            Command::AddPeerForward(profile_id, peer_id) => {
                if !busy("mesh")
                    && !busy("mesh-forward")
                    && self
                        .snapshot
                        .mesh
                        .profiles
                        .iter()
                        .any(|p| p.id == profile_id)
                    && let Some((provider, peer)) = self.mesh_peer(&profile_id, &peer_id)
                    && let Some(ip) = peer.dial_address(provider)
                {
                    self.open_forward_editor(profile_id, None, Some(ip), window, cx);
                }
            }
            Command::MeshSshConnect(profile_id, peer_id) => {
                self.trigger_peer_ssh(profile_id, peer_id, window, cx);
            }
            Command::MeshSshSettings(profile_id, peer_id) => {
                self.open_ssh_connect_dialog(profile_id, peer_id, false, window, cx);
            }
            Command::MeshSendFiles(profile_id, peer_id) => {
                self.prompt_send_taildrop_files(profile_id, peer_id, window, cx);
            }
            Command::MeshOpenRemoteDesktop(profile_id, peer_id) => {
                self.service.mesh_open_remote_desktop(&profile_id, &peer_id);
            }
            Command::MeshRemoteDesktopSettings(profile_id, peer_id) => {
                self.open_remote_desktop_dialog(profile_id, peer_id, window, cx);
            }
            Command::MeshWakePeer(profile_id, peer_id) => {
                self.service.mesh_wake_peer(&profile_id, &peer_id);
            }
            Command::DeleteService(id, old) => {
                if let Err(e) = self.service.edit_mesh_service(&id, Some(&old), None) {
                    self.service.toast(ToastLevel::Error, e.to_string());
                }
            }
            Command::DeleteForward(id, old) => {
                if let Err(e) = self.service.edit_mesh_forward(&id, Some(&old), None) {
                    self.service.toast(ToastLevel::Error, e.to_string());
                }
            }
            Command::ShareMesh(id) => {
                self.open_mesh_share_dialog(id, window, cx);
            }
            Command::ShowVpnPortalConfig(id) => {
                self.open_vpn_portal_dialog(&id, window, cx);
            }
            Command::ReceiveFromPeer(profile_id, peer_id) => {
                if let Some((_, peer)) = self.mesh_peer(&profile_id, &peer_id)
                    && peer.online
                    && peer.xrose.is_some()
                {
                    let name = peer.name.clone();
                    self.open_mesh_receive_dialog(profile_id, peer_id, name, window, cx);
                }
            }
            Command::ProbePeer(profile_id, peer_id) => {
                if !busy("mesh")
                    && let Some((provider, peer)) = self.mesh_peer(&profile_id, &peer_id)
                    && let Some(ip) = peer.addresses.first()
                {
                    let ip = ip.clone();
                    self.mesh_probe_feedback.clear(&profile_id);
                    self.service.mesh_probe(provider, ip);
                }
            }
            Command::LoginMesh(id) => {
                if let Some(url) = self
                    .snapshot
                    .mesh
                    .networks
                    .iter()
                    .find(|n| n.profile_id == id)
                    .and_then(|n| n.login_url.as_deref())
                {
                    self.service.open_url(url);
                }
            }
            Command::EditMesh(id) => {
                if !self.snapshot.mesh.networks.iter().any(|n| {
                    n.profile_id == id
                        && !matches!(
                            n.phase,
                            xrose_core::mesh::MeshPhase::Failed
                                | xrose_core::mesh::MeshPhase::Disconnected
                        )
                }) && let Some(p) = self
                    .snapshot
                    .mesh
                    .profiles
                    .iter()
                    .find(|p| p.id == id)
                    .cloned()
                {
                    self.open_mesh_dialog(Some(p), window, cx);
                }
            }
            Command::LogoutMesh(id) => {
                if self.snapshot.mesh.networks.iter().any(|n| {
                    n.profile_id == id
                        && n.provider == xrose_core::mesh::MeshProvider::Tailscale
                        && !matches!(
                            n.phase,
                            xrose_core::mesh::MeshPhase::Disconnected
                                | xrose_core::mesh::MeshPhase::Failed
                        )
                }) {
                    self.service
                        .mesh_logout(xrose_core::mesh::MeshProvider::Tailscale);
                }
            }
            Command::DeleteMesh(id) => {
                if let Err(error) = self.service.delete_mesh_profile(&id) {
                    self.service.toast(ToastLevel::Error, error.to_string());
                }
            }
            Command::DeleteVersion(core, version) => self.service.remove_binary(core, &version),
            Command::EditNode(id) => {
                self.open_node_dialog(self.snapshot.model.node(&id).cloned(), true, window, cx)
            }
            Command::SetNodeEnabled(id, enabled) => self.service.set_node_enabled(&id, enabled),
            Command::TestExit(target) => self.service.test_http_target(target),
            Command::DownloadExit(target) => self.service.test_download_target(target),
            Command::TestReachability(target) => {
                self.service.test_reachability_target(target, true);
            }
            Command::HealthDetails(target, row_key) => {
                self.toggle_node_details_for_target(&target, &row_key, cx);
            }
            Command::BatchReachability(ids) => {
                self.service.test_reachability_nodes(ids, true);
            }
            Command::CheckGroupReachability => {
                self.service.test_default_group_reachability(true);
            }
            Command::ExitDetails(target) => {
                self.page = match target {
                    HttpTestTarget::MeshExit { .. } => super::Page::Mesh,
                    _ => super::Page::Diagnostics,
                };
            }
            Command::TestNode(id) => {
                if self.snapshot.model.node(&id).is_some_and(|n| n.enabled) {
                    self.latency_pending.clear();
                    self.latency_pending.insert(id.clone());
                    self.service.test_real_latency(&id);
                }
            }
            Command::BatchHttp(ids) => {
                self.latency_pending.extend(ids.iter().cloned());
                self.service.test_http_latency(ids);
            }
            Command::BatchDownload(ids) => self.service.test_downloads(&ids),
            Command::DownloadNode(id) => {
                if self.snapshot.model.node(&id).is_some_and(|n| n.enabled) {
                    self.service.test_download(&id);
                }
            }
            Command::CopyLink(ref target) | Command::ShowQr(ref target) => {
                let Some((name, link)) = self.snapshot.share_link(target) else {
                    let message = match target {
                        ShareTarget::Node(_) => self.tr(
                            "节点不存在或该协议不支持分享链接",
                            "The node is missing or its protocol cannot be shared",
                        ),
                        ShareTarget::Subscription(_) => {
                            self.tr("订阅已不存在", "The subscription no longer exists")
                        }
                    };
                    self.service.toast(ToastLevel::Warning, message.to_string());
                    return;
                };
                if matches!(command, Command::CopyLink(_)) {
                    cx.write_to_clipboard(ClipboardItem::new_string(link));
                    self.service.toast(
                        ToastLevel::Success,
                        self.tr("分享链接已复制到剪贴板", "Share link copied to clipboard")
                            .to_string(),
                    );
                } else {
                    let title = match target {
                        ShareTarget::Node(_) => self.tr("节点二维码", "Node QR code"),
                        ShareTarget::Subscription(_) => {
                            self.tr("订阅二维码", "Subscription QR code")
                        }
                    };
                    self.open_share_qr(title, name, link, window, cx);
                }
            }
            Command::DeleteNode(id) => self.service.delete_node(&id),
            Command::DeleteNodes(ids) => {
                self.service.delete_nodes(&ids);
                self.batch_selected.clear();
            }
            Command::BatchNodes => {
                self.batch_mode = !self.batch_mode;
                if !self.batch_mode {
                    self.batch_selected.clear();
                }
            }
            Command::CleanNodes => {}
            Command::EditRule(id, group) => {
                self.open_rule_editor(&id, group, window, cx);
            }
            Command::MoveRule(id, group, offset) => {
                self.service.move_rule(&id, group.as_deref(), offset)
            }
            Command::AssignRule(id, group) => self.service.assign_rule_group(&id, group.as_deref()),
            Command::DeleteRule(id) => self.service.delete_rule(&id),
            Command::RenameGroup(id) => {
                self.open_rule_group_dialog(id, window, cx);
            }
            Command::EnableGroup(id) => {
                if let Some(group) = self
                    .snapshot
                    .model
                    .routing
                    .rule_groups
                    .iter()
                    .find(|g| g.id == id)
                {
                    self.service.set_rule_group_enabled(&id, !group.enabled);
                }
            }
            Command::MoveGroup(id, offset) => self.service.move_rule_group(&id, offset),
            Command::DeleteGroup(id) => {
                self.service.delete_rule_group(&id);
                if self.rule_group_id.as_deref() == Some(&id) {
                    self.rule_group_id = None;
                    self.rule_show_all = true;
                }
            }
            Command::EditSubscription(id) => self.open_edit_subscription(&id, window, cx),
            Command::DeleteSubscription(id) => {
                if let Err(e) = self.service.delete_subscription(&id) {
                    self.service.toast(ToastLevel::Error, e.to_string());
                }
            }
            Command::SubscriptionIntervalSettings => {
                self.open_subscription_interval_dialog(window, cx);
            }
            Command::CleanExpiredSubscriptions => {
                match self.service.clean_expired_subscriptions() {
                    Ok((0, _)) => self.service.toast(
                        ToastLevel::Info,
                        self.tr("没有已过期的订阅", "No expired subscriptions")
                            .to_string(),
                    ),
                    Ok((subs, nodes)) => self.service.toast(
                        ToastLevel::Success,
                        match self.lang() {
                            xrose_core::settings::Language::Zh => {
                                format!("已清理 {subs} 个过期订阅及 {nodes} 个关联节点")
                            }
                            xrose_core::settings::Language::En => format!(
                                "Removed {subs} expired subscription(s) and {nodes} node(s)"
                            ),
                        },
                    ),
                    Err(e) => self.service.toast(ToastLevel::Error, e.to_string()),
                }
            }
            Command::SetDefaultDns(id) => self.select_default_dns(&id, cx),
            Command::DeleteDns(id) => {
                if let Err(e) = self.service.delete_dns_server(&id) {
                    self.service.toast(ToastLevel::Error, e.to_string());
                }
            }
            Command::DeleteHost(id) => {
                let mut hosts = self.snapshot.model.dns.hosts.clone();
                hosts.remove(&id);
                self.service.set_hosts(hosts);
            }
            Command::BlockConnection(target, kind) => {
                self.service.block_connection_target(target, kind)
            }
            Command::AddFailedSuffixRule(id, action) => {
                self.service.add_failed_connection_suffix_rule(id, action);
            }
            Command::AddFailedKindRule(id, kind, action) => {
                self.service.add_failed_connection_rule(id, kind, action);
            }
            Command::CopyFailedHost(host) => {
                cx.write_to_clipboard(ClipboardItem::new_string(host));
                self.service.toast(
                    ToastLevel::Success,
                    self.tr("目标地址已复制", "Target copied").to_string(),
                );
            }
            Command::TestFailedTarget(target) => {
                self.page = super::Page::Diagnostics;
                self.replay_connection(&target, window, cx);
            }
            Command::DismissFailedConnection(id) => {
                self.failed_selected.remove(&id);
                self.service.dismiss_failed_connection(id);
            }
            Command::UninstallHelper => self.service.uninstall_helper(),
            Command::CloseConnections => {
                if self.snapshot.process.phase.is_alive()
                    && self
                        .snapshot
                        .process
                        .core
                        .is_some_and(|core| core.capabilities().clash_connections)
                {
                    self.service.close_all_connections();
                }
            }
            Command::OpenRecordingDir => {
                self.service
                    .open_url(&format!("file://{}", self.snapshot.platform.log_dir));
            }
            Command::ClearRecording => self.service.clear_recording(),
            Command::ClearTrafficStatistics => self.service.clear_traffic_statistics(),
            Command::ClearLogs => {
                self.service.clear_logs();
                self.log_list.clear();
            }
            Command::ShareLogs(action, privacy) => self.share_logs(action, privacy, cx),
            Command::DeleteMcpGrant(id) => {
                if self
                    .mcp_issued_grant
                    .as_ref()
                    .is_some_and(|issued| issued.record.id == id)
                {
                    self.mcp_issued_grant = None;
                    self.mcp_copy_notice = None;
                }
                if let Err(err) = self.service.delete_mcp_grant(&id) {
                    self.service.toast(ToastLevel::Error, err.to_string());
                }
            }
        }
        self.sync(cx);
    }
}
