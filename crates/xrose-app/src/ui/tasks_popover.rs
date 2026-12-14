//! Titlebar Background Tasks summary trigger and Popover center.

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants};
use gpui_kit::component::popover::Popover;
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::{Icon, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    Anchor, App, Context, Div, FontWeight, InteractiveElement, IntoElement, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, div, px,
};
use xrose_core::settings::Language;
use xrose_core::tasks::{BackgroundTask, TaskAction, TaskKind, TaskPhase};
use xrose_core::util::{format_bytes, format_speed};

use crate::i18n::tr;

use super::widgets::{divider, icon_button, pill};
use super::{AppView, theme};

const TASKS_POPOVER_WIDTH: f32 = 360.;

fn task_kind_icon(kind: TaskKind) -> IconName {
    match kind {
        TaskKind::TaildropSend => IconName::Upload,
        TaskKind::TaildropReceive => IconName::Download,
        TaskKind::CoreDownload
        | TaskKind::GeoDownload
        | TaskKind::MeshComponentDownload
        | TaskKind::TailRemoteDownload => IconName::Download,
        TaskKind::RuleSetUpdate => IconName::RefreshCw,
    }
}

fn task_phase_badge(phase: TaskPhase, lang: Language) -> SharedString {
    match phase {
        TaskPhase::Running => tr(lang, "进行中", "Running"),
        TaskPhase::Completed => tr(lang, "已完成", "Done"),
        TaskPhase::Canceled => tr(lang, "已取消", "Canceled"),
        TaskPhase::Failed => tr(lang, "失败", "Failed"),
    }
}

pub(super) fn format_task_subtitle(task: &BackgroundTask, lang: Language) -> String {
    let mut parts = Vec::new();
    if let Some(total) = task.total_bytes.filter(|&b| b > 0) {
        parts.push(format!(
            "{} / {}",
            format_bytes(task.progress_bytes),
            format_bytes(total)
        ));
    } else if task.progress_bytes > 0 {
        parts.push(format_bytes(task.progress_bytes));
    }
    if task.is_active()
        && let Some(speed) = task.speed_bps.filter(|&s| s > 0)
    {
        parts.push(format_speed(speed));
    }
    if let Some(total_items) = task.items_total.filter(|&n| n > 1) {
        let done = task.items_done.unwrap_or(0).min(total_items);
        parts.push(format!(
            "{} {done}/{total_items}",
            tr(lang, "项目", "Items")
        ));
    }
    if !task.detail.trim().is_empty() {
        parts.push(task.detail.trim().to_owned());
    }
    if parts.is_empty() {
        return task_phase_badge(task.phase, lang).to_string();
    }
    parts.join(" · ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TasksTriggerSummary {
    pub active_count: usize,
    pub failed_count: usize,
    pub finished_count: usize,
}

pub(super) fn summarize_tasks(tasks: &[BackgroundTask]) -> TasksTriggerSummary {
    let mut summary = TasksTriggerSummary {
        active_count: 0,
        failed_count: 0,
        finished_count: 0,
    };
    for task in tasks {
        if task.is_active() {
            summary.active_count += 1;
        } else {
            summary.finished_count += 1;
            if task.phase == TaskPhase::Failed {
                summary.failed_count += 1;
            }
        }
    }
    summary
}

impl AppView {
    pub(super) fn header_tasks_popover(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::palette(cx);
        let lang = self.lang();
        let tasks = &self.snapshot.tasks;
        let summary = summarize_tasks(tasks);
        let open = self.tasks_popover_open;

        let trigger_style = if summary.active_count > 0 || open {
            ButtonCustomVariant::new(cx)
                .color(p.accent)
                .foreground(p.primary)
                .hover(p.primary.opacity(theme::SEMANTIC_ALPHA + 0.06))
                .active(p.primary.opacity(theme::SEMANTIC_ALPHA + 0.12))
        } else if summary.failed_count > 0 {
            ButtonCustomVariant::new(cx)
                .color(p.danger.opacity(theme::SEMANTIC_ALPHA))
                .foreground(p.danger_text)
                .hover(p.danger.opacity(theme::SEMANTIC_ALPHA + 0.08))
                .active(p.danger.opacity(theme::SEMANTIC_ALPHA + 0.14))
        } else {
            ButtonCustomVariant::new(cx)
                .foreground(p.muted_fg)
                .hover(p.neutral_hover())
                .active(p.neutral_active())
        };

        let tooltip: SharedString = if summary.active_count > 0 {
            if lang == Language::Zh {
                format!("后台任务：{} 项进行中", summary.active_count).into()
            } else {
                format!("Background tasks: {} running", summary.active_count).into()
            }
        } else if summary.failed_count > 0 {
            if lang == Language::Zh {
                format!("后台任务：{} 项失败", summary.failed_count).into()
            } else {
                format!("Background tasks: {} failed", summary.failed_count).into()
            }
        } else {
            tr(lang, "后台任务", "Background tasks")
        };

        let mut trigger = Button::new("header-tasks-trigger")
            .compact()
            .flex_shrink_0()
            .mr_1()
            .h(px(theme::ICON_BUTTON_SIZE))
            .custom(trigger_style)
            .toggled(open)
            .tooltip(tooltip.clone())
            .accessibility_label(tooltip);

        trigger = if summary.active_count > 0 {
            trigger.px_2().child(
                div()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .child(Spinner::new().small().color(p.primary))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .child(summary.active_count.to_string()),
                    ),
            )
        } else {
            trigger
                .w(px(theme::ICON_BUTTON_SIZE))
                .icon(IconName::ListChecks)
        };

        let suffixes: Vec<String> = self
            .snapshot
            .mesh
            .magic_dns_suffixes()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let tasks_for_content = tasks.clone();
        let view = cx.entity().downgrade();
        let hide_ips = self.hide_ips;

        Popover::new("header-tasks-popover")
            .anchor(Anchor::TopRight)
            .bg(p.panel)
            .text_color(p.fg)
            .border_color(p.border)
            .open(open)
            .trigger(trigger)
            .on_open_change(cx.listener(|this, next_open, _, cx| {
                if *next_open {
                    this.dismiss_action_menu(cx);
                    this.refresh_snapshot();
                    this.tasks_popover_open = true;
                } else {
                    this.tasks_popover_open = false;
                }
                cx.notify();
            }))
            .content(move |_, _, cx| {
                Self::tasks_popover_content(
                    &tasks_for_content,
                    summary,
                    lang,
                    hide_ips,
                    &suffixes,
                    view.clone(),
                    cx,
                )
            })
    }

    fn tasks_popover_content(
        tasks: &[BackgroundTask],
        summary: TasksTriggerSummary,
        lang: Language,
        hide_ips: bool,
        suffixes: &[String],
        view: gpui_kit::WeakEntity<Self>,
        cx: &App,
    ) -> Div {
        let p = theme::palette(cx);
        let clear_view = view.clone();

        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(p.fg)
                    .child(tr(lang, "后台任务", "Background tasks")),
            )
            .when(summary.finished_count > 0, |d| {
                d.child(
                    Button::new("tasks-clear-finished")
                        .compact()
                        .small()
                        .ghost()
                        .label(tr(lang, "清除已完成", "Clear finished"))
                        .on_click(move |_, _, cx| {
                            let _ = clear_view.update(cx, |this, cx| {
                                this.service.clear_finished_tasks();
                                this.refresh_snapshot();
                                cx.notify();
                            });
                        }),
                )
            });

        let body = if tasks.is_empty() {
            div()
                .py_6()
                .flex()
                .items_center()
                .justify_center()
                .child(div().text_xs().text_color(p.muted_fg).child(tr(
                    lang,
                    "暂无后台任务",
                    "No background tasks",
                )))
                .into_any_element()
        } else {
            let mut list = div()
                .id("tasks-popover-list")
                .flex()
                .flex_col()
                .gap_2()
                .max_h(px(420.))
                .overflow_y_scroll();
            for task in tasks {
                list = list.child(Self::task_row(
                    task,
                    lang,
                    hide_ips,
                    suffixes,
                    view.clone(),
                    &p,
                    cx,
                ));
            }
            list.into_any_element()
        };

        div()
            .w(px(TASKS_POPOVER_WIDTH))
            .flex()
            .flex_col()
            .gap_2p5()
            .child(header)
            .child(divider(&p))
            .child(body)
    }

    fn task_row(
        task: &BackgroundTask,
        lang: Language,
        hide_ips: bool,
        suffixes: &[String],
        view: gpui_kit::WeakEntity<Self>,
        p: &theme::Palette,
        cx: &App,
    ) -> Div {
        let task_id = task.id.clone();
        let active = task.is_active();
        let (badge_fg, badge_bg) = match task.phase {
            TaskPhase::Running => (p.primary, p.accent),
            TaskPhase::Completed => (p.ok_text, p.success.opacity(theme::SEMANTIC_ALPHA)),
            TaskPhase::Canceled => (p.muted_fg, p.panel_alt),
            TaskPhase::Failed => (p.danger_text, p.danger.opacity(theme::SEMANTIC_ALPHA)),
        };

        let suffix_refs: Vec<&str> = suffixes.iter().map(String::as_str).collect();
        let raw_title = if hide_ips {
            mask_task_text(&task.title, &suffix_refs)
        } else {
            task.title.clone()
        };
        let raw_subtitle = format_task_subtitle(task, lang);
        let subtitle = if hide_ips {
            mask_task_text(&raw_subtitle, &suffix_refs)
        } else {
            raw_subtitle
        };

        let fill_color = match task.phase {
            TaskPhase::Failed => p.danger,
            TaskPhase::Completed => p.success,
            _ => p.primary,
        };
        let fraction = task.fraction().unwrap_or(if active { 0.35 } else { 1.0 });

        let cancel_view = view.clone();
        let open_view = view;
        let open_path_target = match &task.action {
            Some(TaskAction::OpenDir { path }) if task.phase == TaskPhase::Completed => {
                Some(path.clone())
            }
            _ => None,
        };

        let mut actions = div().flex().items_center().gap_1().flex_shrink_0();
        if active && task.cancellable {
            let cancel_id = SharedString::from(format!("task-cancel-{}", task.id));
            actions = actions.child(
                icon_button(
                    cancel_id,
                    IconName::X,
                    tr(lang, "取消任务", "Cancel task"),
                    cx,
                )
                .on_click(move |_, _, cx| {
                    let _ = cancel_view.update(cx, |this, cx| {
                        this.service.cancel_task(&task_id);
                        this.refresh_snapshot();
                        cx.notify();
                    });
                }),
            );
        }
        if let Some(path) = open_path_target {
            let open_id = SharedString::from(format!("task-open-{}", task.id));
            actions = actions.child(
                icon_button(
                    open_id,
                    IconName::FolderOpen,
                    tr(lang, "打开目录", "Open folder"),
                    cx,
                )
                .on_click(move |_, _, cx| {
                    let _ = open_view.update(cx, |this, _| {
                        this.service.open_path(&path);
                    });
                }),
            );
        }

        div()
            .flex()
            .flex_col()
            .gap_1p5()
            .p_2p5()
            .rounded_md()
            .bg(p.row_bg())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .min_w(px(0.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .flex_1()
                            .min_w(px(0.))
                            .child(
                                Icon::new(task_kind_icon(task.kind))
                                    .size(px(14.))
                                    .flex_shrink_0()
                                    .text_color(if active { p.primary } else { p.muted_fg }),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(p.fg)
                                    .truncate()
                                    .child(raw_title),
                            ),
                    )
                    .child(pill(task_phase_badge(task.phase, lang), badge_fg, badge_bg))
                    .child(actions),
            )
            .when(active || task.fraction().is_some(), |d| {
                d.child(
                    div()
                        .w_full()
                        .h(px(4.))
                        .rounded_full()
                        .overflow_hidden()
                        .bg(p.border.opacity(0.6))
                        .child(
                            div()
                                .h_full()
                                .w(gpui_kit::relative(fraction.clamp(0.06, 1.0)))
                                .rounded_full()
                                .bg(fill_color),
                        ),
                )
            })
            .child(
                div()
                    .text_xs()
                    .text_color(if task.phase == TaskPhase::Failed {
                        p.danger_text
                    } else {
                        p.muted_fg
                    })
                    .whitespace_normal()
                    .child(if task.phase == TaskPhase::Failed {
                        task.error.clone().unwrap_or(subtitle)
                    } else {
                        subtitle
                    }),
            )
    }
}

fn mask_task_text(text: &str, suffixes: &[&str]) -> String {
    text.split(' ')
        .map(|token| {
            let masked = xrose_core::privacy::mask_magic_dns_name(token, suffixes);
            if masked.is_empty() {
                token.to_owned()
            } else {
                masked
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_tasks_counts_active_finished_and_failed() {
        let tasks = vec![
            BackgroundTask {
                id: "1".into(),
                phase: TaskPhase::Running,
                ..Default::default()
            },
            BackgroundTask {
                id: "2".into(),
                phase: TaskPhase::Completed,
                ..Default::default()
            },
            BackgroundTask {
                id: "3".into(),
                phase: TaskPhase::Failed,
                ..Default::default()
            },
        ];
        let s = summarize_tasks(&tasks);
        assert_eq!(s.active_count, 1);
        assert_eq!(s.finished_count, 2);
        assert_eq!(s.failed_count, 1);
    }

    #[test]
    fn format_task_subtitle_formats_bytes_speed_and_items() {
        let task = BackgroundTask {
            phase: TaskPhase::Running,
            progress_bytes: 512 * 1024,
            total_bytes: Some(1024 * 1024),
            items_done: Some(1),
            items_total: Some(3),
            speed_bps: Some(256 * 1024),
            detail: "geosite-cn".into(),
            ..Default::default()
        };
        let zh = format_task_subtitle(&task, Language::Zh);
        assert!(zh.contains("/"));
        assert!(zh.contains("项目 1/3"));
        assert!(zh.contains("geosite-cn"));
        let en = format_task_subtitle(&task, Language::En);
        assert!(en.contains("Items 1/3"));
    }
}
