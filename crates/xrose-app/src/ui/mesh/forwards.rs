//! Profile-scoped port forwarding overview and single-rule editor.
use super::*;
use crate::ui::{text_input, theme::CONTROL_HEIGHT};
use gpui_kit::component::input::{Textarea, TextareaState};
use gpui_kit::component::switch::Switch;
use xrose_core::mesh::{ForwardProtocol, ForwardRule, HttpRewrite, PortForward, ServiceForward};

fn local_rule(rule: &ServiceForward) -> PortForward {
    PortForward {
        protocol: rule.protocol,
        listen: ([127, 0, 0, 1], rule.port).into(),
        target: rule.target,
        http: rule.http.clone(),
    }
}
fn service_rule(rule: &PortForward) -> ServiceForward {
    ServiceForward {
        protocol: rule.protocol,
        port: rule.listen.port(),
        target: rule.target,
        http: rule.http.clone(),
    }
}

fn http_rewrite_summary(http: &HttpRewrite, hide_host: bool, lang: Language) -> String {
    let mut parts = Vec::new();
    if http.upstream_tls {
        parts.push("HTTPS".to_owned());
        if http.tls_insecure {
            parts.push(tr(lang, "跳过校验", "Skip TLS verify").to_string());
        }
    } else {
        parts.push("HTTP".to_owned());
    }
    let host = http.host.trim();
    if !host.is_empty() {
        parts.push(format!("Host: {}", if hide_host { "•••" } else { host }));
    }
    if http.rewrite_origin {
        parts.push("Origin".to_owned());
    }
    if http.isolate_cookies {
        parts.push("Cookie".to_owned());
    }
    let custom_count = http.request_headers.len() + http.response_headers.len();
    if custom_count > 0 {
        parts.push(if lang == Language::En {
            format!("{custom_count} headers")
        } else {
            format!("{custom_count} 项 Header")
        });
    }
    parts.join(" · ")
}

pub(in crate::ui) struct ForwardEditor {
    profile_id: String,
    original: Option<PortForward>,
    service: bool,
    original_service: bool,
    network_scroll: ScrollHandle,
    protocol: ForwardProtocol,
    listen: Entity<InputState>,
    target: Entity<InputState>,
    http_enabled: bool,
    upstream_tls: bool,
    tls_insecure: bool,
    http_host: Entity<InputState>,
    rewrite_origin: bool,
    isolate_cookies: bool,
    req_headers: Entity<TextareaState>,
    resp_headers: Entity<TextareaState>,
    error: Option<String>,
}

impl AppView {
    pub(super) fn mesh_profile_forwards(
        &self,
        profile: &MeshProfileView,
        busy: bool,
        p: &Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let add_profile_id = profile.id.clone();
        let add_row = Button::new(SharedString::from(format!(
            "mesh-card-add-forward-{}",
            profile.id
        )))
        .compact()
        .ghost()
        .w_full()
        .h(px(CONTROL_HEIGHT))
        .justify_center()
        .border_1()
        .border_color(p.border)
        .icon(IconName::Plus)
        .label(self.tr("添加转发", "Add forward"))
        .disabled(busy)
        .on_click(cx.listener(move |this, _, window, cx| {
            this.open_forward_editor(add_profile_id.clone(), None, None, window, cx);
        }));
        let rules: Vec<(bool, PortForward)> = profile
            .port_forwards
            .iter()
            .cloned()
            .map(|r| (false, r))
            .chain(
                profile
                    .service_forwards
                    .iter()
                    .map(|r| (true, local_rule(r))),
            )
            .collect();
        if rules.is_empty() {
            return div()
                .flex()
                .flex_col()
                .gap_2()
                .w_full()
                .child(div().py_2().text_xs().text_color(p.muted_fg).child(self.tr(
                    "当前网络暂无端口转发规则，可转发至组网设备或向组网共享本机服务。",
                    "No port forwarding rules for this network. Forward to mesh devices or share host services.",
                )))
                .child(add_row);
        }
        let mut list = div().flex().flex_col();
        for (index, (service, rule)) in rules.into_iter().enumerate() {
            let id = format!(
                "mesh-{}-{}-{index}",
                if service { "service" } else { "forward" },
                profile.id
            );
            let menu = menus::builder(
                cx.entity().downgrade(),
                if service {
                    MenuTarget::ServiceForward(profile.id.clone(), service_rule(&rule))
                } else {
                    MenuTarget::Forward(profile.id.clone(), rule.clone())
                },
            );
            let endpoint = |addr: std::net::SocketAddr| {
                if self.hide_ips {
                    xrose_core::privacy::mask_socket_addr(addr)
                } else {
                    addr.to_string()
                }
            };
            let source = if service {
                let addresses = self
                    .snapshot
                    .mesh
                    .networks
                    .iter()
                    .find(|n| n.profile_id == profile.id)
                    .map(|n| {
                        n.addresses
                            .iter()
                            .filter_map(|v| v.split('/').next()?.parse::<std::net::IpAddr>().ok())
                            .map(|ip| endpoint((ip, rule.listen.port()).into()))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                if addresses.is_empty() {
                    format!(
                        "{}:{}",
                        self.tr("本机虚拟地址", "Device mesh address"),
                        rule.listen.port()
                    )
                } else {
                    addresses.join(", ")
                }
            } else {
                endpoint(rule.listen)
            };
            let rewrite_summary = rule
                .http
                .as_ref()
                .map(|http| http_rewrite_summary(http, self.hide_ips, self.lang()));
            list = list.child(
                div()
                    .id(SharedString::from(id.clone()))
                    .flex()
                    .items_center()
                    .gap_2()
                    .when(index > 0, |d| d.border_t_1().border_color(p.border))
                    .py_1p5()
                    .child(
                        div()
                            .w(px(56.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .child({
                                let (label, fg, bg) = if let Some(http) = &rule.http {
                                    (
                                        SharedString::from(if http.upstream_tls {
                                            "HTTPS"
                                        } else {
                                            "HTTP"
                                        }),
                                        p.primary,
                                        p.accent,
                                    )
                                } else {
                                    (
                                        SharedString::from(rule.protocol.key().to_uppercase()),
                                        p.fg,
                                        p.panel_alt,
                                    )
                                };
                                pill(label, fg, bg)
                            }),
                    )
                    .child(
                        div()
                            .w(px(96.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .child(pill(
                                if service {
                                    self.tr("组网 → 本机", "Mesh → Host")
                                } else {
                                    self.tr("本机 → 组网", "Host → Mesh")
                                },
                                p.muted_fg,
                                p.panel_alt,
                            )),
                    )
                    .child(
                        div()
                            .w(px(192.))
                            .flex_shrink_0()
                            .min_w(px(0.))
                            .text_sm()
                            .font_family(cx.theme().mono_font_family.clone())
                            .whitespace_normal()
                            .child(source),
                    )
                    .child(
                        div()
                            .w(px(24.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_sm()
                            .text_color(p.muted_fg)
                            .child("→"),
                    )
                    .child(
                        div()
                            .w(px(192.))
                            .flex_shrink_0()
                            .min_w(px(0.))
                            .text_sm()
                            .font_family(cx.theme().mono_font_family.clone())
                            .whitespace_normal()
                            .child(endpoint(rule.target)),
                    )
                    .child(if let Some(summary) = rewrite_summary {
                        div()
                            .id(SharedString::from(format!("{id}-rewrite")))
                            .flex_1()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .truncate()
                            .text_xs()
                            .text_color(p.muted_fg)
                            .child(summary.clone())
                            .tooltip(move |window, cx| {
                                Tooltip::new(summary.clone()).build(window, cx)
                            })
                            .into_any_element()
                    } else {
                        div().flex_1().min_w(px(0.)).into_any_element()
                    })
                    .child(
                        more_button(
                            SharedString::from(format!("{id}-menu")),
                            self.tr("转发操作", "Forward actions"),
                            cx,
                        )
                        .dropdown_menu(menu.clone()),
                    )
                    .context_menu(menu),
            );
        }
        div()
            .flex()
            .flex_col()
            .gap_2()
            .w_full()
            .child(list)
            .child(add_row)
    }

    pub(in crate::ui) fn open_forward_editor(
        &mut self,
        profile_id: String,
        original: Option<ForwardRule>,
        target_ip: Option<std::net::IpAddr>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (original, service) = match original {
            Some(ForwardRule::ToMesh(rule)) => (Some(rule), false),
            Some(ForwardRule::ToHost(rule)) => (Some(local_rule(&rule)), true),
            None => (None, false),
        };
        let listen = text_input(window, cx, if service { "8080" } else { "127.0.0.1:8080" });
        let target = text_input(window, cx, "192.0.2.2:80");
        if let Some(rule) = &original {
            listen.update(cx, |input, cx| {
                input.set_value(
                    if service {
                        rule.listen.port().to_string()
                    } else {
                        rule.listen.to_string()
                    },
                    window,
                    cx,
                )
            });
            target.update(cx, |input, cx| {
                input.set_value(rule.target.to_string(), window, cx)
            });
        } else if let Some(ip) = target_ip {
            let endpoint = match ip {
                std::net::IpAddr::V4(ip) => format!("{ip}:"),
                std::net::IpAddr::V6(ip) => format!("[{ip}]:"),
            };
            target.update(cx, |input, cx| input.set_value(endpoint, window, cx));
        }
        let existing_http = original.as_ref().and_then(|r| r.http.as_ref());
        let http_enabled = existing_http.is_some();
        let upstream_tls = existing_http.is_some_and(|h| h.upstream_tls);
        let tls_insecure = existing_http.is_some_and(|h| h.tls_insecure);
        let rewrite_origin = existing_http.map_or(true, |h| h.rewrite_origin);
        let isolate_cookies = existing_http.is_some_and(|h| h.isolate_cookies);
        let http_host = text_input(
            window,
            cx,
            &self.tr(
                "留空使用目标地址，如 app.internal",
                "Leave blank for target, e.g. app.internal",
            ),
        );
        if let Some(http) = existing_http
            && !http.host.is_empty()
        {
            http_host.update(cx, |input, cx| {
                input.set_value(http.host.clone(), window, cx)
            });
        }
        let req_text = existing_http
            .map(|h| HttpRewrite::format_headers_text(&h.request_headers))
            .unwrap_or_default();
        let resp_text = existing_http
            .map(|h| HttpRewrite::format_headers_text(&h.response_headers))
            .unwrap_or_default();
        let req_headers = cx.new(|cx| {
            let mut state = TextareaState::new(window, cx).rows(3);
            if !req_text.is_empty() {
                state.set_value(req_text, window, cx);
            }
            state
        });
        let resp_headers = cx.new(|cx| {
            let mut state = TextareaState::new(window, cx).rows(3);
            if !resp_text.is_empty() {
                state.set_value(resp_text, window, cx);
            }
            state
        });

        let protocol = original
            .as_ref()
            .map_or(ForwardProtocol::Tcp, |r| r.protocol);
        self.forward_editor = Some(ForwardEditor {
            profile_id,
            original,
            service,
            original_service: service,
            network_scroll: ScrollHandle::new(),
            protocol,
            listen,
            target,
            http_enabled,
            upstream_tls,
            tls_insecure,
            http_host,
            rewrite_origin,
            isolate_cookies,
            req_headers,
            resp_headers,
            error: None,
        });
        let view = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, window, cx| {
            let Some(view) = view.upgrade() else {
                return dialog;
            };
            view.update(cx, |this, cx| this.forward_dialog(dialog, window, cx))
        });
        cx.notify();
    }

    fn forward_dialog(&self, dialog: Dialog, window: &Window, cx: &mut Context<Self>) -> Dialog {
        let Some(editor) = self.forward_editor.as_ref() else {
            return dialog;
        };
        let p = palette(cx);
        let profiles = &self.snapshot.mesh.profiles;
        let selected = profiles.iter().position(|p| p.id == editor.profile_id);
        let service = editor.service;
        let network_label = |p: &MeshProfileView| format!("{} · {}", p.name, p.provider.label());
        let static_network = editor.original.is_some() || profiles.is_empty();
        let network_control = if !static_network {
            let ids: Vec<_> = profiles.iter().map(|p| p.id.clone()).collect();
            ChoiceGroup::new(
                "forward-network",
                profiles.iter().map(|p| network_label(p).into()).collect(),
                selected,
            )
            .cards()
            .scrollable(&editor.network_scroll, px(CONTROL_HEIGHT * 4.))
            .on_change(cx.listener(move |this, index, _, cx| {
                if let (Some(editor), Some(id)) = (&mut this.forward_editor, ids.get(*index)) {
                    editor.profile_id.clone_from(id);
                    editor.error = None;
                    cx.notify();
                }
            }))
            .into_any_element()
        } else if let Some(index) = selected {
            div()
                .block()
                .w_full()
                .min_w(px(0.))
                .text_sm()
                .text_color(p.fg)
                .whitespace_normal()
                .child(network_label(&profiles[index]))
                .into_any_element()
        } else {
            div()
                .block()
                .w_full()
                .min_w(px(0.))
                .text_sm()
                .text_color(p.muted_fg)
                .whitespace_normal()
                .child(self.tr("网络已移除", "Network removed"))
                .into_any_element()
        };
        let protocol = ChoiceGroup::new(
            "forward-protocol",
            vec!["TCP".into(), "UDP".into()],
            usize::from(editor.protocol == ForwardProtocol::Udp),
        )
        .small()
        .on_change(cx.listener(|this, index, _, cx| {
            if let Some(edit) = &mut this.forward_editor {
                edit.protocol = if *index == 0 {
                    ForwardProtocol::Tcp
                } else {
                    edit.http_enabled = false;
                    ForwardProtocol::Udp
                };
                cx.notify();
            }
        }));
        let direction = ChoiceGroup::new(
            "forward-direction",
            vec![
                self.tr("本机 → 组网", "Host → Mesh"),
                self.tr("组网 → 本机", "Mesh → Host"),
            ],
            usize::from(service),
        )
        .small()
        .on_change(cx.listener(|this, index, window, cx| {
            if let Some(editor) = &mut this.forward_editor {
                let service = *index == 1;
                if service == editor.service {
                    return;
                }
                let value = editor.listen.read(cx).value();
                let next = if service {
                    value
                        .trim()
                        .parse::<std::net::SocketAddr>()
                        .map(|a| a.port().to_string())
                        .unwrap_or_default()
                } else {
                    value
                        .trim()
                        .parse::<u16>()
                        .map(|port| format!("127.0.0.1:{port}"))
                        .unwrap_or_default()
                };
                editor.service = service;
                editor.error = None;
                editor.listen.update(cx, |input, cx| {
                    input.set_placeholder(
                        if service { "8080" } else { "127.0.0.1:8080" },
                        window,
                        cx,
                    );
                    input.set_value(next, window, cx);
                });
                cx.notify();
            }
        }));
        let body = div()
            .flex()
            .flex_col()
            .gap_2()
            .pb_1()
            .child(dialog_control_row(
                &p,
                self.tr("转发方向", "Direction"),
                "",
                direction,
            ))
            .child(dialog_form_row(
                &p,
                self.tr("所属网络", "Network"),
                "",
                network_control,
                if static_network {
                    RowWidth::Full
                } else {
                    RowWidth::Auto
                },
            ))
            .child(dialog_control_row(
                &p,
                self.tr("协议", "Protocol"),
                "",
                protocol,
            ))
            .child(dialog_field(
                &p,
                if service {
                    self.tr("组网服务端口", "Mesh service port")
                } else {
                    self.tr("本地监听地址和端口", "Local listen address and port")
                },
                &editor.listen,
                if service {
                    FieldWidth::Compact
                } else {
                    FieldWidth::Medium
                },
            ))
            .child(dialog_field_with_desc(
                &p,
                if service {
                    self.tr("本机服务地址和端口", "Host service address and port")
                } else {
                    self.tr("目标设备地址和端口", "Destination address and port")
                },
                if service {
                    self.tr(
                        "目标可填写回环或局域网 IP。组网成员通过本机虚拟地址访问此端口；连接期间保存立即生效。",
                        "Use a loopback or LAN IP as the target. Peers access this port on your mesh address. Changes apply immediately while connected.",
                    )
                } else {
                    self.tr(
                        "仅本机访问请监听 127.0.0.1；IPv6 地址请使用方括号。",
                        "Listen on 127.0.0.1 for local access only; enclose IPv6 addresses in brackets.",
                    )
                },
                &editor.target,
                FieldWidth::Medium,
            ))
            .when(editor.protocol == ForwardProtocol::Tcp, |d| {
                d.child(dialog_control_row(
                    &p,
                    self.tr("HTTP 重写", "HTTP rewrite"),
                    self.tr(
                        "按 HTTP/1.1 规则改写请求与响应头后转发至 HTTP 或 HTTPS 服务",
                        "Rewrite HTTP/1.1 request and response headers before forwarding to HTTP or HTTPS",
                    ),
                    Switch::new("forward-http-enabled")
                        .checked(editor.http_enabled)
                        .on_change(cx.listener(|this, checked, _, cx| {
                            if let Some(edit) = &mut this.forward_editor {
                                edit.http_enabled = *checked;
                                edit.error = None;
                                cx.notify();
                            }
                        })),
                ))
            })
            .when(
                editor.protocol == ForwardProtocol::Tcp && editor.http_enabled,
                |d| {
                    let mono = cx.theme().mono_font_family.clone();
                    d.child(divider(&p))
                        .child(dialog_control_row(
                            &p,
                            self.tr("上游使用 HTTPS", "Upstream HTTPS"),
                            "",
                            Switch::new("forward-http-tls")
                                .checked(editor.upstream_tls)
                                .on_change(cx.listener(|this, checked, _, cx| {
                                    if let Some(edit) = &mut this.forward_editor {
                                        edit.upstream_tls = *checked;
                                        cx.notify();
                                    }
                                })),
                        ))
                        .when(editor.upstream_tls, |d| {
                            d.child(dialog_control_row(
                                &p,
                                self.tr("跳过证书校验", "Skip TLS verify"),
                                self.tr(
                                    "适用于自签名证书的局域网或组网 HTTPS 服务",
                                    "For self-signed HTTPS certificates on LAN or mesh hosts",
                                ),
                                Switch::new("forward-http-tls-insecure")
                                    .checked(editor.tls_insecure)
                                    .on_change(cx.listener(|this, checked, _, cx| {
                                        if let Some(edit) = &mut this.forward_editor {
                                            edit.tls_insecure = *checked;
                                            cx.notify();
                                        }
                                    })),
                            ))
                        })
                        .child(dialog_field_with_desc(
                            &p,
                            self.tr("重写 Host", "Rewrite Host"),
                            self.tr(
                                "同时用作 HTTPS SNI（可带端口，如 app.internal:8443）",
                                "Also used as HTTPS SNI (optional port, e.g. app.internal:8443)",
                            ),
                            &editor.http_host,
                            FieldWidth::Medium,
                        ))
                        .child(dialog_control_row(
                            &p,
                            self.tr("同步 Origin / Referer", "Sync Origin / Referer"),
                            self.tr(
                                "同源请求自动同步 Origin、Referer 与 3xx Location 跳转",
                                "Synchronize same-origin Origin, Referer, and 3xx Location redirects",
                            ),
                            Switch::new("forward-http-origin")
                                .checked(editor.rewrite_origin)
                                .on_change(cx.listener(|this, checked, _, cx| {
                                    if let Some(edit) = &mut this.forward_editor {
                                        edit.rewrite_origin = *checked;
                                        cx.notify();
                                    }
                                })),
                        ))
                        .child(dialog_control_row(
                            &p,
                            self.tr("隔离 Cookie", "Isolate cookies"),
                            self.tr(
                                "在 127.0.0.1 不同端口转发多个 Web 服务时隔离登录态",
                                "Keep session cookies separated across multiple localhost ports",
                            ),
                            Switch::new("forward-http-cookie")
                                .checked(editor.isolate_cookies)
                                .on_change(cx.listener(|this, checked, _, cx| {
                                    if let Some(edit) = &mut this.forward_editor {
                                        edit.isolate_cookies = *checked;
                                        cx.notify();
                                    }
                                })),
                        ))
                        .child(dialog_form_row(
                            &p,
                            self.tr("自定义请求头", "Request headers"),
                            self.tr(
                                "每行一条：Header: Value 设置或覆盖，-Header 移除",
                                "One per line: Header: Value to set, -Header to remove",
                            ),
                            div()
                                .w_full()
                                .font_family(mono.clone())
                                .child(Textarea::new(&editor.req_headers).h(px(76.))),
                            RowWidth::Full,
                        ))
                        .child(dialog_form_row(
                            &p,
                            self.tr("自定义响应头", "Response headers"),
                            self.tr(
                                "每行一条：Header: Value 设置或覆盖，-Header 移除",
                                "One per line: Header: Value to set, -Header to remove",
                            ),
                            div()
                                .w_full()
                                .font_family(mono)
                                .child(Textarea::new(&editor.resp_headers).h(px(76.))),
                            RowWidth::Full,
                        ))
                },
            );
        let actions = div()
            .flex()
            .justify_end()
            .gap_2()
            .child(
                Button::new("forward-cancel")
                    .label(self.tr("取消", "Cancel"))
                    .on_click(cx.listener(|_, _, window, cx| window.close_dialog(cx))),
            )
            .child(
                Button::new("forward-save")
                    .primary()
                    .label(self.tr("保存", "Save"))
                    .disabled(selected.is_none() || self.snapshot.busy.iter().any(|s| s == "mesh"))
                    .on_click(cx.listener(|this, _, window, cx| {
                        let Some(editor) = &mut this.forward_editor else {
                            return;
                        };
                        let profile_id = editor.profile_id.clone();
                        let listen = editor.listen.read(cx).value();
                        let target = editor.target.read(cx).value();
                        let rule = PortForward::parse(&format!(
                            "{}://{}/{}",
                            editor.protocol.key(),
                            if editor.service {
                                format!("127.0.0.1:{}", listen.trim())
                            } else {
                                listen.trim().to_owned()
                            },
                            target.trim()
                        ))
                        .and_then(|mut rule| {
                            if editor.protocol == ForwardProtocol::Tcp && editor.http_enabled {
                                let request_headers = HttpRewrite::parse_headers_text(
                                    &editor.req_headers.read(cx).value(),
                                )?;
                                let response_headers = HttpRewrite::parse_headers_text(
                                    &editor.resp_headers.read(cx).value(),
                                )?;
                                let http = HttpRewrite {
                                    upstream_tls: editor.upstream_tls,
                                    tls_insecure: editor.tls_insecure,
                                    host: editor.http_host.read(cx).value().trim().to_owned(),
                                    rewrite_origin: editor.rewrite_origin,
                                    isolate_cookies: editor.isolate_cookies,
                                    request_headers,
                                    response_headers,
                                };
                                http.validate()?;
                                rule.http = Some(http);
                            }
                            Ok(rule)
                        });
                        match rule.and_then(|r| {
                            let old = editor.original.as_ref().map(|r| {
                                if editor.original_service {
                                    ForwardRule::ToHost(service_rule(r))
                                } else {
                                    ForwardRule::ToMesh(r.clone())
                                }
                            });
                            let rule = if editor.service {
                                ForwardRule::ToHost(service_rule(&r))
                            } else {
                                ForwardRule::ToMesh(r)
                            };
                            this.service.edit_mesh_forward_rule(
                                &profile_id,
                                old.as_ref(),
                                Some(rule),
                            )
                        }) {
                            Ok(()) => {
                                super::activate_mesh_forwards_tab(
                                    &mut this.mesh_card_tabs,
                                    &mut this.collapsed_mesh_sections,
                                    &profile_id,
                                );
                                window.close_dialog(cx);
                                this.sync(cx);
                            }
                            Err(e) => {
                                editor.error = Some(e.to_string());
                                cx.notify();
                            }
                        }
                    })),
            );
        crate::ui::dialogs::settings_dialog(
            dialog,
            if editor.original.is_some() {
                self.tr("编辑端口转发", "Edit port forward")
            } else {
                self.tr("添加端口转发", "Add port forward")
            },
            body,
            &p,
            window,
        )
        .overlay_closable(false)
        .footer(crate::ui::dialogs::dialog_footer(
            &p,
            editor.error.clone(),
            actions,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{http_rewrite_summary, local_rule, service_rule};
    use xrose_core::mesh::{ForwardProtocol, HttpHeaderEntry, HttpRewrite, PortForward};
    use xrose_core::settings::Language;

    #[test]
    fn http_rewrite_summary_and_service_conversion_preserve_rewrite() {
        let rewrite = HttpRewrite {
            upstream_tls: true,
            tls_insecure: true,
            host: "app.internal:8443".into(),
            rewrite_origin: true,
            isolate_cookies: true,
            request_headers: vec![HttpHeaderEntry {
                name: "X-Custom".into(),
                value: Some("1".into()),
            }],
            response_headers: Vec::new(),
        };
        let zh = http_rewrite_summary(&rewrite, false, Language::Zh);
        assert!(zh.contains("HTTPS"));
        assert!(zh.contains("跳过校验"));
        assert!(zh.contains("Host: app.internal:8443"));
        assert!(zh.contains("Origin"));
        assert!(zh.contains("Cookie"));
        assert!(zh.contains("1 项 Header"));

        let masked = http_rewrite_summary(&rewrite, true, Language::En);
        assert!(masked.contains("Host: •••"));
        assert!(masked.contains("1 headers"));

        let pf = PortForward {
            protocol: ForwardProtocol::Tcp,
            listen: "127.0.0.1:18080".parse().unwrap(),
            target: "127.0.0.1:8080".parse().unwrap(),
            http: Some(rewrite.clone()),
        };
        let sf = service_rule(&pf);
        assert_eq!(sf.http.as_ref(), Some(&rewrite));
        assert_eq!(local_rule(&sf).http.as_ref(), Some(&rewrite));
    }
}
