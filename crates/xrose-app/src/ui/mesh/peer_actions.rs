//! Peer-level SSH launch, Taildrop file picker, and TailRemote remote desktop controls.

use gpui_base::Disableable;
use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants};
use gpui_kit::component::input::InputState;
use gpui_kit::component::popover::Popover;
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{ActiveTheme, Icon, Sizable, WindowExt};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    Anchor, AppContext, ClipboardItem, Context, Entity, FontWeight, ParentElement,
    PathPromptOptions, SharedString, Styled, Window, div, px,
};
use xrose_core::mesh::{MeshPeerPrefs, MeshProvider, peer_pref_key};
use xrose_core::privacy::mask_magic_dns_name;
use xrose_core::service::ToastLevel;
use xrose_core::settings::Language;
use xrose_core::system::terminal::{effective_port, validate_ssh_user};
use xrose_core::tailremote::{DEFAULT_PORT, build_peer_url};

use crate::i18n::tr;
use crate::ui::AppView;
use crate::ui::dialogs::{dialog_footer, dialog_shell};
use crate::ui::theme::{CONTROL_HEIGHT, DIALOG_WIDTH, Palette, SEMANTIC_ALPHA, palette};
use crate::ui::widgets::{FieldWidth, dialog_field_with_desc, divider, pill};

const TAILREMOTE_POPOVER_WIDTH: f32 = 340.;

pub(crate) struct SshConnectDialogState {
    pub profile_id: String,
    pub peer_id: String,
    pub peer_name: String,
    pub host: String,
    pub tailscale_ssh: bool,
    pub connect_immediately: bool,
    pub user: Entity<InputState>,
    pub port: Entity<InputState>,
    pub remember: bool,
    pub error: Option<String>,
}

pub(crate) struct RemoteDesktopDialogState {
    pub profile_id: String,
    pub peer_id: String,
    pub peer_name: String,
    pub default_url: String,
    pub url: Entity<InputState>,
    pub error: Option<String>,
}

fn mask_url_for_display(raw: &str, hide_ips: bool, suffixes: &[&str]) -> String {
    if !hide_ips {
        return raw.to_owned();
    }
    if let Some((scheme, rest)) = raw.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let (host, port_suffix) = if let Some(after_bracket) = authority.strip_prefix('[') {
            match after_bracket.split_once(']') {
                Some((h, tail)) => (h, tail),
                None => (authority, ""),
            }
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            (h, p)
        } else {
            (authority, "")
        };
        let masked_host = mask_magic_dns_name(host, suffixes);
        let masked_host = if masked_host == host || masked_host.is_empty() {
            "•••".to_owned()
        } else {
            masked_host
        };
        if !port_suffix.is_empty() && port_suffix.chars().all(|c| c.is_ascii_digit() || c == ':') {
            let clean_port = port_suffix.trim_start_matches(':');
            return format!("{scheme}://{masked_host}:{clean_port}");
        }
        return format!("{scheme}://{masked_host}");
    }
    "•••".to_owned()
}

impl AppView {
    pub(crate) fn prompt_send_taildrop_files(
        &mut self,
        profile_id: String,
        peer_id: String,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let peer_name = self
            .mesh_peer(&profile_id, &peer_id)
            .map(|(_, p)| p.name.clone())
            .unwrap_or_default();
        let prompt_title: SharedString = if self.lang() == Language::Zh {
            if peer_name.is_empty() {
                "选择要通过 Taildrop 发送的文件".into()
            } else {
                format!("选择要发送到 {peer_name} 的文件").into()
            }
        } else if peer_name.is_empty() {
            "Select files to send via Taildrop".into()
        } else {
            format!("Select files to send to {peer_name}").into()
        };
        let prompt = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some(prompt_title),
        });
        let service = self.service.clone();
        let picker_error = self.tr(
            "无法打开文件选择器，请重试",
            "Could not open the file picker. Please retry.",
        );
        cx.spawn(async move |_, _| match prompt.await {
            Ok(Ok(Some(paths))) if !paths.is_empty() => {
                service.mesh_send_taildrop(&profile_id, &peer_id, paths);
            }
            Ok(Ok(_)) => {}
            _ => service.toast(ToastLevel::Error, picker_error.to_string()),
        })
        .detach();
    }

    pub(crate) fn trigger_peer_ssh(
        &mut self,
        profile_id: String,
        peer_id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = peer_pref_key(&profile_id, &peer_id);
        if self.snapshot.mesh_peer_prefs.contains_key(&key) {
            self.service.mesh_quick_ssh(&profile_id, &peer_id);
        } else {
            self.open_ssh_connect_dialog(profile_id, peer_id, true, window, cx);
        }
    }

    pub(crate) fn open_ssh_connect_dialog(
        &mut self,
        profile_id: String,
        peer_id: String,
        connect_immediately: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((provider, peer, dns_suffix)) = self
            .snapshot
            .mesh
            .networks
            .iter()
            .find(|n| n.profile_id == profile_id)
            .and_then(|n| {
                n.peers
                    .iter()
                    .find(|p| p.id == peer_id)
                    .map(|p| (n.provider, p.clone(), n.dns_suffix.clone()))
            })
        else {
            self.service.toast(
                ToastLevel::Error,
                self.tr("未找到目标设备", "Target device not found")
                    .to_string(),
            );
            return;
        };

        let Some(host) = peer.ssh_host(provider, dns_suffix.as_deref()) else {
            self.service.toast(
                ToastLevel::Error,
                self.tr(
                    "目标设备暂无可用的虚拟地址或域名",
                    "No virtual IP or hostname available for this peer",
                )
                .to_string(),
            );
            return;
        };

        let key = peer_pref_key(&profile_id, &peer_id);
        let prefs = self
            .snapshot
            .mesh_peer_prefs
            .get(&key)
            .cloned()
            .unwrap_or_default();

        let user_placeholder = self.tr("留空使用系统当前用户", "Blank uses current OS user");
        let user_input = cx.new(|cx| {
            let mut input = InputState::new(window, cx).placeholder(user_placeholder);
            if !prefs.ssh_user.is_empty() {
                input.set_value(prefs.ssh_user.clone(), window, cx);
            }
            input
        });
        let port_input = cx.new(|cx| {
            let mut input = InputState::new(window, cx).placeholder("22");
            input.set_value(effective_port(prefs.ssh_port).to_string(), window, cx);
            input
        });

        self.ssh_dialog = Some(SshConnectDialogState {
            profile_id,
            peer_id,
            peer_name: peer.name,
            host,
            tailscale_ssh: provider == MeshProvider::Tailscale && peer.tailscale_ssh,
            connect_immediately,
            user: user_input,
            port: port_input,
            remember: true,
            error: None,
        });

        let view = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let Some(view) = view.upgrade() else {
                return dialog;
            };
            view.update(cx, |this, cx| {
                let p = palette(cx);
                let lang = this.lang();
                let Some(state) = this.ssh_dialog.as_ref() else {
                    return dialog;
                };
                let connect_immediately = state.connect_immediately;
                let title = if connect_immediately {
                    tr(lang, "终端 SSH 连接", "Open SSH in terminal")
                } else {
                    tr(lang, "SSH 连接设置", "SSH connection settings")
                };
                let suffixes = this.snapshot.mesh.magic_dns_suffixes();
                let display_name = if this.hide_ips {
                    mask_magic_dns_name(&state.peer_name, &suffixes)
                } else {
                    state.peer_name.clone()
                };
                let display_host = if this.hide_ips {
                    mask_magic_dns_name(&state.host, &suffixes)
                } else {
                    state.host.clone()
                };
                let tailscale_ssh = state.tailscale_ssh;
                let remember = state.remember;
                let user_entity = state.user.clone();
                let port_entity = state.port.clone();
                let error = state.error.clone();

                let body = div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .pb_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .p_2p5()
                            .rounded_md()
                            .bg(p.row_bg())
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(p.fg)
                                    .truncate()
                                    .child(display_name),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .font_family(cx.theme().mono_font_family.clone())
                                    .text_color(p.muted_fg)
                                    .child(display_host),
                            ),
                    )
                    .when(tailscale_ssh, |d| {
                        d.child(
                            div()
                                .text_xs()
                                .text_color(p.info)
                                .whitespace_normal()
                                .child(tr(
                                    lang,
                                    "对端已启用 Tailscale SSH；若策略免密，留空用户名即可直接打开默认终端连接。",
                                    "Peer advertises Tailscale SSH; leave username blank if ACL allows passwordless login.",
                                )),
                        )
                    })
                    .child(dialog_field_with_desc(
                        &p,
                        tr(lang, "SSH 用户名（可选）", "SSH username (optional)"),
                        tr(
                            lang,
                            "仅支持标准用户名字符；留空则使用本机默认账户。",
                            "Standard username characters only; blank uses the local user.",
                        ),
                        &user_entity,
                        FieldWidth::Full,
                    ))
                    .child(dialog_field_with_desc(
                        &p,
                        tr(lang, "端口", "Port"),
                        tr(lang, "默认 SSH 端口为 22。", "Default SSH port is 22."),
                        &port_entity,
                        FieldWidth::Compact,
                    ))
                    .when(connect_immediately, |d| {
                        let toggle_view = cx.entity().downgrade();
                        d.child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_0p5()
                                        .flex_1()
                                        .child(
                                            div().text_sm().text_color(p.fg).child(tr(
                                                lang,
                                                "记住此设备设置",
                                                "Remember for this peer",
                                            )),
                                        )
                                        .child(
                                            div().text_xs().text_color(p.muted_fg).child(tr(
                                                lang,
                                                "下次点击设备行的终端图标时直接启动连接。",
                                                "Next click on the terminal button launches directly.",
                                            )),
                                        ),
                                )
                                .child(Switch::new("ssh-remember-toggle").checked(remember).on_click(
                                    move |checked, _, cx| {
                                        let _ = toggle_view.update(cx, |this, cx| {
                                            if let Some(s) = &mut this.ssh_dialog {
                                                s.remember = *checked;
                                                cx.notify();
                                            }
                                        });
                                    },
                                )),
                        )
                    });

                let close_view = cx.entity().downgrade();
                let cancel_view = cx.entity().downgrade();
                let submit_view = cx.entity().downgrade();

                dialog_shell(dialog, title, DIALOG_WIDTH, &p)
                    .on_close(move |_, _, cx| {
                        let _ = close_view.update(cx, |this, _| {
                            this.ssh_dialog = None;
                        });
                    })
                    .child(body)
                    .footer(dialog_footer(
                        &p,
                        error,
                        div()
                            .flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("ssh-dialog-cancel")
                                    .label(tr(lang, "取消", "Cancel"))
                                    .on_click(move |_, window, cx| {
                                        let _ = cancel_view.update(cx, |this, cx| {
                                            this.ssh_dialog = None;
                                            window.close_dialog(cx);
                                        });
                                    }),
                            )
                            .child(
                                Button::new("ssh-dialog-submit")
                                    .primary()
                                    .label(if connect_immediately {
                                        tr(lang, "连接", "Connect")
                                    } else {
                                        tr(lang, "保存", "Save")
                                    })
                                    .on_click(move |_, window, cx| {
                                        let _ = submit_view.update(cx, |this, cx| {
                                            this.submit_ssh_dialog(window, cx);
                                        });
                                    }),
                            ),
                    ))
            })
        });
        cx.notify();
    }

    fn submit_ssh_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let port_err = self
            .tr(
                "SSH 端口必须是 1 到 65535 之间的整数",
                "SSH port must be 1..65535",
            )
            .to_string();
        let Some(state) = self.ssh_dialog.as_mut() else {
            return;
        };
        let raw_user = state.user.read(cx).value().to_string();
        let validated_user = match validate_ssh_user(&raw_user) {
            Ok(user) => user.unwrap_or_default(),
            Err(err) => {
                state.error = Some(err.to_string());
                cx.notify();
                return;
            }
        };
        let port_raw = state.port.read(cx).value().trim().to_owned();
        let port = if port_raw.is_empty() {
            22
        } else {
            match port_raw.parse::<u16>().ok().filter(|&p| p > 0) {
                Some(p) => p,
                None => {
                    state.error = Some(port_err);
                    cx.notify();
                    return;
                }
            }
        };

        let profile_id = state.profile_id.clone();
        let peer_id = state.peer_id.clone();
        let remember = state.remember;
        let connect_immediately = state.connect_immediately;

        if connect_immediately {
            self.service
                .mesh_connect_ssh(&profile_id, &peer_id, validated_user, port, remember);
            self.ssh_dialog = None;
            window.close_dialog(cx);
            cx.notify();
            return;
        }

        let key = peer_pref_key(&profile_id, &peer_id);
        let existing_url = self
            .snapshot
            .mesh_peer_prefs
            .get(&key)
            .map(|p| p.tailremote_url.clone())
            .unwrap_or_default();
        if let Err(err) = self.service.save_mesh_peer_prefs(
            &profile_id,
            &peer_id,
            MeshPeerPrefs {
                ssh_user: validated_user,
                ssh_port: port,
                tailremote_url: existing_url,
            },
        ) {
            if let Some(s) = self.ssh_dialog.as_mut() {
                s.error = Some(err.to_string());
            }
            cx.notify();
            return;
        }
        self.ssh_dialog = None;
        self.refresh_snapshot();
        window.close_dialog(cx);
        cx.notify();
    }

    pub(crate) fn open_remote_desktop_dialog(
        &mut self,
        profile_id: String,
        peer_id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((provider, peer, dns_suffix)) = self
            .snapshot
            .mesh
            .networks
            .iter()
            .find(|n| n.profile_id == profile_id)
            .and_then(|n| {
                n.peers
                    .iter()
                    .find(|p| p.id == peer_id)
                    .map(|p| (n.provider, p.clone(), n.dns_suffix.clone()))
            })
        else {
            return;
        };

        let host = peer
            .remote_desktop_host(provider, dns_suffix.as_deref())
            .unwrap_or_else(|| "127.0.0.1".to_owned());
        let discovered_port = peer.xrose.as_ref().and_then(|x| x.tailremote_port);
        let discovered_direct = peer
            .xrose
            .as_ref()
            .map(|x| x.tailremote_direct)
            .unwrap_or(provider == MeshProvider::EasyTier);
        let default_url = build_peer_url("", &host, discovered_port, discovered_direct)
            .unwrap_or_else(|_| format!("https://{host}:{DEFAULT_PORT}"));

        let key = peer_pref_key(&profile_id, &peer_id);
        let saved_url = self
            .snapshot
            .mesh_peer_prefs
            .get(&key)
            .map(|p| p.tailremote_url.clone())
            .unwrap_or_default();

        let placeholder = default_url.clone();
        let url_input = cx.new(|cx| {
            let mut input = InputState::new(window, cx).placeholder(placeholder);
            if !saved_url.is_empty() {
                input.set_value(saved_url, window, cx);
            }
            input
        });

        self.remote_desktop_dialog = Some(RemoteDesktopDialogState {
            profile_id,
            peer_id,
            peer_name: peer.name,
            default_url,
            url: url_input,
            error: None,
        });

        let view = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let Some(view) = view.upgrade() else {
                return dialog;
            };
            view.update(cx, |this, cx| {
                let p = palette(cx);
                let lang = this.lang();
                let Some(state) = this.remote_desktop_dialog.as_ref() else {
                    return dialog;
                };
                let suffixes = this.snapshot.mesh.magic_dns_suffixes();
                let display_name = if this.hide_ips {
                    mask_magic_dns_name(&state.peer_name, &suffixes)
                } else {
                    state.peer_name.clone()
                };
                let display_default =
                    mask_url_for_display(&state.default_url, this.hide_ips, &suffixes);
                let url_entity = state.url.clone();
                let error = state.error.clone();

                let body = div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .pb_1()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .p_2p5()
                            .rounded_md()
                            .bg(p.row_bg())
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(p.fg)
                                    .child(display_name),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .font_family(cx.theme().mono_font_family.clone())
                                    .text_color(p.muted_fg)
                                    .child(format!(
                                        "{}: {display_default}",
                                        tr(lang, "默认推算地址", "Default URL")
                                    )),
                            ),
                    )
                    .child(dialog_field_with_desc(
                        &p,
                        tr(lang, "自定义访问地址（可选）", "Custom URL (optional)"),
                        tr(
                            lang,
                            "仅支持 http:// 或 https://；留空则自动使用组网域名/虚拟 IP 与默认端口。",
                            "http:// or https:// only; leave blank to derive automatically.",
                        ),
                        &url_entity,
                        FieldWidth::Full,
                    ));

                let close_view = cx.entity().downgrade();
                let reset_view = cx.entity().downgrade();
                let cancel_view = cx.entity().downgrade();
                let save_view = cx.entity().downgrade();

                dialog_shell(
                    dialog,
                    tr(lang, "远程桌面地址设置", "Remote desktop settings"),
                    DIALOG_WIDTH,
                    &p,
                )
                .on_close(move |_, _, cx| {
                    let _ = close_view.update(cx, |this, _| {
                        this.remote_desktop_dialog = None;
                    });
                })
                .child(body)
                .footer(dialog_footer(
                    &p,
                    error,
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .w_full()
                        .gap_2()
                        .child(
                            Button::new("remote-desktop-reset")
                                .ghost()
                                .label(tr(lang, "恢复默认", "Reset default"))
                                .on_click(move |_, window, cx| {
                                    let _ = reset_view.update(cx, |this, cx| {
                                        if let Some(s) = this.remote_desktop_dialog.as_ref() {
                                            s.url.update(cx, |input, cx| {
                                                input.set_value("", window, cx);
                                            });
                                        }
                                    });
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .child(
                                    Button::new("remote-desktop-cancel")
                                        .label(tr(lang, "取消", "Cancel"))
                                        .on_click(move |_, window, cx| {
                                            let _ = cancel_view.update(cx, |this, cx| {
                                                this.remote_desktop_dialog = None;
                                                window.close_dialog(cx);
                                            });
                                        }),
                                )
                                .child(
                                    Button::new("remote-desktop-save")
                                        .primary()
                                        .label(tr(lang, "保存", "Save"))
                                        .on_click(move |_, window, cx| {
                                            let _ = save_view.update(cx, |this, cx| {
                                                this.submit_remote_desktop_dialog(window, cx);
                                            });
                                        }),
                                ),
                        ),
                ))
            })
        });
        cx.notify();
    }

    fn submit_remote_desktop_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(state) = self.remote_desktop_dialog.as_ref() else {
            return;
        };
        let custom_url = state.url.read(cx).value().trim().to_owned();
        let profile_id = state.profile_id.clone();
        let peer_id = state.peer_id.clone();
        let key = peer_pref_key(&profile_id, &peer_id);
        let existing = self
            .snapshot
            .mesh_peer_prefs
            .get(&key)
            .cloned()
            .unwrap_or_default();

        if let Err(err) = self.service.save_mesh_peer_prefs(
            &profile_id,
            &peer_id,
            MeshPeerPrefs {
                ssh_user: existing.ssh_user,
                ssh_port: existing.ssh_port,
                tailremote_url: custom_url,
            },
        ) {
            if let Some(s) = self.remote_desktop_dialog.as_mut() {
                s.error = Some(err.to_string());
            }
            cx.notify();
            return;
        }
        self.remote_desktop_dialog = None;
        self.refresh_snapshot();
        window.close_dialog(cx);
        cx.notify();
    }

    pub(crate) fn mesh_tailremote_header_popover(&self, cx: &mut Context<Self>) -> Option<Popover> {
        let status = &self.snapshot.tailremote;
        if !status.host_supported && !status.installed {
            return None;
        }
        let p = palette(cx);
        let lang = self.lang();
        let busy = self.snapshot.busy.iter().any(|b| b == "tailremote");
        let open = self.mesh_tailremote_popover_open;

        let status_color = if status.running {
            p.ok_text
        } else if status.installed {
            p.fg
        } else {
            p.muted_fg
        };

        let trigger = Button::new("mesh-tailremote-trigger")
            .compact()
            .h(px(CONTROL_HEIGHT))
            .custom(
                ButtonCustomVariant::new(cx)
                    .color(if status.running {
                        p.accent
                    } else {
                        p.header_control_bg()
                    })
                    .foreground(if status.running {
                        p.primary
                    } else {
                        status_color
                    })
                    .hover(p.header_control_hover())
                    .active(p.neutral_active()),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .when(busy, |d| d.child(Spinner::new().small().color(p.primary)))
                    .when(!busy, |d| {
                        d.child(Icon::new(IconName::Monitor).size(px(14.)))
                    })
                    .child(tr(lang, "远程桌面", "Remote Desktop"))
                    .child(Icon::new(IconName::ChevronDown).size(px(13.)).opacity(0.75)),
            );

        let status_clone = status.clone();
        let hide_ips = self.hide_ips;
        let mesh_ips: Vec<String> = self
            .snapshot
            .mesh
            .networks
            .iter()
            .filter(|n| n.phase == xrose_core::mesh::MeshPhase::Connected)
            .flat_map(|n| n.addresses.iter())
            .filter_map(|addr| addr.split('/').next())
            .filter(|ip| !ip.is_empty())
            .map(str::to_owned)
            .collect();
        let suffixes: Vec<String> = self
            .snapshot
            .mesh
            .magic_dns_suffixes()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let view = cx.entity().downgrade();

        Some(
            Popover::new("mesh-tailremote-popover")
                .anchor(Anchor::TopRight)
                .bg(p.panel)
                .text_color(p.fg)
                .border_color(p.border)
                .open(open)
                .trigger(trigger)
                .on_open_change(cx.listener(|this, next_open, _, cx| {
                    this.mesh_tailremote_popover_open = *next_open;
                    if *next_open {
                        this.service.refresh_tailremote();
                    }
                    cx.notify();
                }))
                .content(move |_, _, cx| {
                    Self::tailremote_popover_content(
                        &status_clone,
                        busy,
                        lang,
                        hide_ips,
                        &mesh_ips,
                        &suffixes,
                        view.clone(),
                        &palette(cx),
                    )
                }),
        )
    }

    fn tailremote_popover_content(
        status: &xrose_core::tailremote::TailRemoteStatus,
        busy: bool,
        lang: Language,
        hide_ips: bool,
        mesh_ips: &[String],
        suffixes: &[String],
        view: gpui_kit::WeakEntity<Self>,
        p: &Palette,
    ) -> gpui_kit::Div {
        let direct_only = status.running && status.url.is_none() && status.direct_enabled;
        let (badge_label, badge_fg, badge_bg) = if direct_only {
            (
                tr(lang, "直连模式", "LAN / VPN"),
                p.ok_text,
                p.success.opacity(SEMANTIC_ALPHA),
            )
        } else if status.running {
            (
                tr(lang, "运行中", "Running"),
                p.ok_text,
                p.success.opacity(SEMANTIC_ALPHA),
            )
        } else if status.installed {
            (tr(lang, "已停止", "Stopped"), p.muted_fg, p.row_bg())
        } else {
            (tr(lang, "未安装", "Not installed"), p.muted_fg, p.row_bg())
        };
        let suffix_refs: Vec<&str> = suffixes.iter().map(String::as_str).collect();
        let preferred_direct_url = status
            .direct_urls
            .iter()
            .find(|url| mesh_ips.iter().any(|ip| url.contains(ip.as_str())))
            .map(String::as_str)
            .or(status.direct_url.as_deref());
        let active_url = if direct_only {
            preferred_direct_url.or(status.url.as_deref())
        } else {
            status.url.as_deref().or(preferred_direct_url)
        };
        let url_display = active_url.map(|u| mask_url_for_display(u, hide_ips, &suffix_refs));

        let view_refresh = view.clone();
        let view_toggle = view.clone();
        let view_panel = view.clone();
        let view_install = view.clone();
        let view_copy = view;

        let port = status.port.unwrap_or(if direct_only {
            xrose_core::tailremote::DEFAULT_DIRECT_PORT
        } else {
            DEFAULT_PORT
        });

        div()
            .w(px(TAILREMOTE_POPOVER_WIDTH))
            .flex()
            .flex_col()
            .gap_2p5()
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
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .child("TailRemote"),
                            )
                            .when_some(status.version.as_deref(), |d, ver| {
                                d.child(div().text_xs().text_color(p.muted_fg).child(format!("v{ver}")))
                            }),
                    )
                    .child(pill(badge_label, badge_fg, badge_bg)),
            )
            .child(divider(p))
            .child(
                div()
                    .text_xs()
                    .text_color(p.muted_fg)
                    .whitespace_normal()
                    .child(if !status.installed {
                        tr(
                            lang,
                            "可选远程桌面主机组件，按需从 GitHub Release 下载并独立运行，供同组网设备通过浏览器访问本机桌面。",
                            "Optional remote desktop host component downloaded on demand from GitHub Release and viewed in a browser.",
                        )
                        .to_string()
                    } else if status.needs_permission {
                        tr(
                            lang,
                            "系统辅助功能或屏幕录制权限未授权，请打开 TailRemote 控制面板完成授权。",
                            "Screen recording or accessibility permission required; open TailRemote panel to grant access.",
                        )
                        .to_string()
                    } else if direct_only {
                        if lang == Language::Zh {
                            format!(
                                "已通过 LAN / VPN 直连模式运行（端口 {port}）。TailRemote 的「Tailscale」页签仅检测官方 Tailscale 客户端，无法识别 Xrose 内置用户态 Tailscale；搭配 EasyTier 可直接跨网互通，也可复制下方直连地址在同网浏览器打开。"
                            )
                        } else {
                            format!(
                                "Running in LAN / VPN Direct mode (port {port}). TailRemote's Tailscale tab only detects the official Tailscale client, not Xrose's embedded Tailscale; use EasyTier for cross-network access or copy the direct URL below."
                            )
                        }
                    } else if status.running {
                        tr(
                            lang,
                            "本机远程桌面主机已在运行，可在组网设备列表通过监视器图标快速打开。",
                            "Host is running; open peers from their quick action icon or copy the host URL.",
                        )
                        .to_string()
                    } else {
                        tr(
                            lang,
                            "已就绪，点击下方“启动主机”以允许组网设备访问本机桌面。",
                            "Ready. Start the host so mesh peers can connect from their browser.",
                        )
                        .to_string()
                    }),
            )
            .when_some(url_display, |d, url_text| {
                let raw_copy = active_url.unwrap_or_default().to_owned();
                let toast_msg = tr(lang, "已复制访问地址", "Host URL copied");
                d.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .p_2()
                        .rounded_md()
                        .bg(p.row_bg())
                        .child(
                            div()
                                .text_xs()
                                .font_family(SharedString::from("monospace"))
                                .text_color(p.fg)
                                .truncate()
                                .flex_1()
                                .child(url_text),
                        )
                        .child(
                            Button::new("tailremote-copy-url")
                                .compact()
                                .small()
                                .ghost()
                                .icon(IconName::Copy)
                                .on_click(move |_, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(raw_copy.clone()));
                                    let _ = view_copy.update(cx, |this, _| {
                                        this.service.toast(ToastLevel::Success, toast_msg.to_string());
                                    });
                                }),
                        ),
                )
            })
            .when_some(status.error.as_deref(), |d, err| {
                d.child(
                    div()
                        .text_xs()
                        .text_color(p.danger_text)
                        .whitespace_normal()
                        .child(err.to_owned()),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_end()
                    .gap_2()
                    .when(!status.installed && status.download_supported, |d| {
                        d.child(
                            Button::new("tailremote-popover-install")
                                .compact()
                                .h(px(CONTROL_HEIGHT))
                                .primary()
                                .disabled(busy)
                                .label(tr(lang, "下载并安装", "Install"))
                                .on_click(move |_, _, cx| {
                                    let _ = view_install.update(cx, |this, cx| {
                                        this.service.install_tailremote();
                                        this.mesh_tailremote_popover_open = false;
                                        cx.notify();
                                    });
                                }),
                        )
                    })
                    .when(status.installed, |d| {
                        let running = status.running;
                        d.child(
                            Button::new("tailremote-popover-panel")
                                .compact()
                                .h(px(CONTROL_HEIGHT))
                                .disabled(busy)
                                .label(tr(lang, "打开面板", "Open panel"))
                                .on_click(move |_, _, cx| {
                                    let _ = view_panel.update(cx, |this, _| {
                                        this.service.open_tailremote_panel();
                                    });
                                }),
                        )
                        .child(
                            Button::new("tailremote-popover-toggle")
                                .compact()
                                .h(px(CONTROL_HEIGHT))
                                .when(!running, |b| b.primary())
                                .disabled(busy)
                                .label(if running {
                                    tr(lang, "停止主机", "Stop host")
                                } else {
                                    tr(lang, "启动主机", "Start host")
                                })
                                .on_click(move |_, _, cx| {
                                    let _ = view_toggle.update(cx, |this, _| {
                                        if running {
                                            this.service.stop_tailremote();
                                        } else {
                                            this.service.start_tailremote();
                                        }
                                    });
                                }),
                        )
                    })
                    .child(
                        Button::new("tailremote-popover-refresh")
                            .compact()
                            .h(px(CONTROL_HEIGHT))
                            .ghost()
                            .icon(IconName::RefreshCw)
                            .disabled(busy)
                            .on_click(move |_, _, cx| {
                                let _ = view_refresh.update(cx, |this, _| {
                                    this.service.refresh_tailremote();
                                });
                            }),
                    ),
            )
    }
}
