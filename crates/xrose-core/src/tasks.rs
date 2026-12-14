//! Unified background task tracking for file transfers and resource downloads.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::util::now_unix;

const MAX_FINISHED_TASKS: usize = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    TaildropSend,
    TaildropReceive,
    #[default]
    CoreDownload,
    RuleSetUpdate,
    GeoDownload,
    MeshComponentDownload,
    TailRemoteDownload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TaskPhase {
    #[default]
    Running,
    Completed,
    Canceled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TaskAction {
    OpenDir { path: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BackgroundTask {
    pub id: String,
    pub kind: TaskKind,
    pub phase: TaskPhase,
    pub title: String,
    pub detail: String,
    pub progress_bytes: u64,
    pub total_bytes: Option<u64>,
    pub items_done: Option<u32>,
    pub items_total: Option<u32>,
    pub speed_bps: Option<u64>,
    pub cancellable: bool,
    pub action: Option<TaskAction>,
    pub error: Option<String>,
    pub started_at: i64,
    pub updated_at: i64,
    pub finished_at: Option<i64>,
}

impl BackgroundTask {
    pub fn is_active(&self) -> bool {
        self.phase == TaskPhase::Running
    }

    pub fn fraction(&self) -> Option<f32> {
        if let Some(total) = self.total_bytes.filter(|&t| t > 0) {
            return Some((self.progress_bytes as f32 / total as f32).clamp(0.0, 1.0));
        }
        if let Some(total) = self.items_total.filter(|&t| t > 0) {
            let done = self.items_done.unwrap_or(0);
            return Some((done as f32 / total as f32).clamp(0.0, 1.0));
        }
        None
    }
}

enum CancelEntry {
    Token(CancellationToken),
    Callback(Box<dyn FnOnce() + Send + Sync>),
}

#[derive(Default)]
struct State {
    seq: u64,
    tasks: BTreeMap<String, BackgroundTask>,
    cancels: HashMap<String, CancelEntry>,
}

impl State {
    fn prune_finished(&mut self) {
        let mut finished: Vec<(i64, String)> = self
            .tasks
            .iter()
            .filter(|(_, task)| !task.is_active())
            .map(|(id, task)| (task.finished_at.unwrap_or(task.updated_at), id.clone()))
            .collect();
        if finished.len() <= MAX_FINISHED_TASKS {
            return;
        }
        finished.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let remove_count = finished.len() - MAX_FINISHED_TASKS;
        for (_, id) in finished.into_iter().take(remove_count) {
            self.tasks.remove(&id);
            self.cancels.remove(&id);
        }
    }
}

#[derive(Default)]
pub struct TaskManager {
    state: Mutex<State>,
}

impl TaskManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn start(
        self: &Arc<Self>,
        kind: TaskKind,
        title: impl Into<String>,
        detail: impl Into<String>,
        cancellable: bool,
    ) -> TaskHandle {
        let now = now_unix();
        let cancel = CancellationToken::new();
        let id = {
            let mut state = self.state.lock();
            state.seq += 1;
            let id = format!("task-{}", state.seq);
            state.tasks.insert(
                id.clone(),
                BackgroundTask {
                    id: id.clone(),
                    kind,
                    phase: TaskPhase::Running,
                    title: title.into(),
                    detail: detail.into(),
                    cancellable,
                    started_at: now,
                    updated_at: now,
                    ..Default::default()
                },
            );
            if cancellable {
                state
                    .cancels
                    .insert(id.clone(), CancelEntry::Token(cancel.clone()));
            }
            id
        };
        TaskHandle {
            id,
            manager: self.clone(),
            cancel,
            finished: AtomicBool::new(false),
        }
    }

    pub fn start_with_cancel(
        &self,
        id: String,
        kind: TaskKind,
        title: String,
        detail: String,
        on_cancel: Box<dyn FnOnce() + Send + Sync>,
    ) {
        let now = now_unix();
        let mut state = self.state.lock();
        state.tasks.insert(
            id.clone(),
            BackgroundTask {
                id: id.clone(),
                kind,
                phase: TaskPhase::Running,
                title,
                detail,
                cancellable: true,
                started_at: now,
                updated_at: now,
                ..Default::default()
            },
        );
        state.cancels.insert(id, CancelEntry::Callback(on_cancel));
    }

    pub fn upsert_external(
        &self,
        mut task: BackgroundTask,
        on_cancel: Option<Box<dyn FnOnce() + Send + Sync>>,
    ) {
        let now = now_unix();
        let mut state = self.state.lock();
        if let Some(existing) = state.tasks.get(&task.id) {
            if existing.phase == TaskPhase::Canceled
                && task.phase == TaskPhase::Running
                && now.saturating_sub(existing.updated_at) < 15
            {
                return;
            }
            if task.started_at == 0 {
                task.started_at = existing.started_at;
            }
        }
        if task.started_at == 0 {
            task.started_at = now;
        }
        if task.updated_at == 0 {
            task.updated_at = now;
        }
        let id = task.id.clone();
        let active = task.is_active();
        if !active && task.finished_at.is_none() {
            task.finished_at = Some(now);
        }
        state.tasks.insert(id.clone(), task);
        if active {
            if let Some(cb) = on_cancel {
                state
                    .cancels
                    .entry(id)
                    .or_insert_with(|| CancelEntry::Callback(cb));
            }
        } else {
            state.cancels.remove(&id);
            state.prune_finished();
        }
    }

    pub fn get(&self, id: &str) -> Option<BackgroundTask> {
        self.state.lock().tasks.get(id).cloned()
    }

    pub fn cancel(&self, id: &str) -> bool {
        let cancel_entry = {
            let mut state = self.state.lock();
            let Some(task) = state.tasks.get_mut(id) else {
                return false;
            };
            if !task.is_active() || !task.cancellable {
                return false;
            }
            let now = now_unix();
            task.phase = TaskPhase::Canceled;
            task.cancellable = false;
            task.speed_bps = None;
            task.updated_at = now;
            task.finished_at = Some(now);
            if task.detail.is_empty() {
                task.detail = "已取消".into();
            }
            state.cancels.remove(id)
        };
        if let Some(entry) = cancel_entry {
            match entry {
                CancelEntry::Token(token) => token.cancel(),
                CancelEntry::Callback(cb) => cb(),
            }
        }
        true
    }

    pub fn clear_finished(&self) {
        let mut state = self.state.lock();
        state.tasks.retain(|_, task| task.is_active());
        let active_ids: Vec<String> = state.tasks.keys().cloned().collect();
        state.cancels.retain(|id, _| active_ids.contains(id));
    }

    pub fn snapshot(&self) -> Vec<BackgroundTask> {
        let state = self.state.lock();
        let mut active: Vec<BackgroundTask> = state
            .tasks
            .values()
            .filter(|t| t.is_active())
            .cloned()
            .collect();
        active.sort_by(|a, b| {
            b.started_at
                .cmp(&a.started_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        let mut finished: Vec<BackgroundTask> = state
            .tasks
            .values()
            .filter(|t| !t.is_active())
            .cloned()
            .collect();
        finished.sort_by(|a, b| {
            b.finished_at
                .unwrap_or(b.updated_at)
                .cmp(&a.finished_at.unwrap_or(a.updated_at))
                .then_with(|| b.id.cmp(&a.id))
        });
        active.extend(finished);
        active
    }

    fn update(&self, id: &str, f: impl FnOnce(&mut BackgroundTask)) {
        let mut state = self.state.lock();
        if let Some(task) = state.tasks.get_mut(id) {
            f(task);
            task.updated_at = now_unix();
        }
    }

    fn finish(
        &self,
        id: &str,
        phase: TaskPhase,
        detail: Option<String>,
        error: Option<String>,
        action: Option<TaskAction>,
    ) {
        let mut state = self.state.lock();
        if let Some(task) = state.tasks.get_mut(id) {
            let now = now_unix();
            task.phase = phase;
            task.cancellable = false;
            task.speed_bps = None;
            task.updated_at = now;
            task.finished_at = Some(now);
            if let Some(detail) = detail {
                task.detail = detail;
            }
            if error.is_some() {
                task.error = error;
            }
            if action.is_some() {
                task.action = action;
            }
        }
        state.cancels.remove(id);
        state.prune_finished();
    }
}

pub struct TaskHandle {
    id: String,
    manager: Arc<TaskManager>,
    cancel: CancellationToken,
    finished: AtomicBool,
}

impl TaskHandle {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn token(&self) -> &CancellationToken {
        &self.cancel
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub fn set_title(&self, title: impl Into<String>) {
        let title = title.into();
        self.manager.update(&self.id, |t| t.title = title);
    }

    pub fn set_detail(&self, detail: impl Into<String>) {
        let detail = detail.into();
        self.manager.update(&self.id, |t| t.detail = detail);
    }

    pub fn set_progress(
        &self,
        progress_bytes: u64,
        total_bytes: Option<u64>,
        speed_bps: Option<u64>,
    ) {
        self.manager.update(&self.id, |t| {
            t.progress_bytes = progress_bytes;
            t.total_bytes = total_bytes;
            t.speed_bps = speed_bps;
        });
    }

    pub fn set_items(&self, done: u32, total: u32, detail: impl Into<String>) {
        let detail = detail.into();
        self.manager.update(&self.id, |t| {
            t.items_done = Some(done);
            t.items_total = Some(total);
            t.detail = detail;
        });
    }

    pub fn complete(&self, detail: impl Into<String>, action: Option<TaskAction>) {
        if self.finished.swap(true, Ordering::AcqRel) {
            return;
        }
        let detail = detail.into();
        self.manager.update(&self.id, |t| {
            if let Some(total) = t.total_bytes {
                t.progress_bytes = total;
            }
            if let Some(total) = t.items_total {
                t.items_done = Some(total);
            }
        });
        self.manager
            .finish(&self.id, TaskPhase::Completed, Some(detail), None, action);
    }

    pub fn fail(&self, error: impl Into<String>) {
        if self.finished.swap(true, Ordering::AcqRel) {
            return;
        }
        let error = error.into();
        if self.cancel.is_cancelled() {
            self.manager.finish(
                &self.id,
                TaskPhase::Canceled,
                Some("已取消".into()),
                None,
                None,
            );
        } else {
            self.manager.finish(
                &self.id,
                TaskPhase::Failed,
                Some(error.clone()),
                Some(error),
                None,
            );
        }
    }

    pub fn mark_canceled(&self, detail: impl Into<String>) {
        if self.finished.swap(true, Ordering::AcqRel) {
            return;
        }
        self.manager.finish(
            &self.id,
            TaskPhase::Canceled,
            Some(detail.into()),
            None,
            None,
        );
    }
}

impl Drop for TaskHandle {
    fn drop(&mut self) {
        if !self.finished.load(Ordering::Acquire) {
            if self.cancel.is_cancelled() {
                self.mark_canceled("已取消");
            } else {
                self.fail("后台任务意外结束");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn fraction_prefers_bytes_then_items() {
        let mut task = BackgroundTask {
            progress_bytes: 50,
            total_bytes: Some(200),
            items_done: Some(1),
            items_total: Some(4),
            ..Default::default()
        };
        assert_eq!(task.fraction(), Some(0.25));
        task.total_bytes = None;
        assert_eq!(task.fraction(), Some(0.25));
        task.items_total = None;
        assert_eq!(task.fraction(), None);
    }

    #[test]
    fn cancel_triggers_token_and_callback_and_clears_finished() {
        let manager = TaskManager::new();
        let handle = manager.start(TaskKind::CoreDownload, "下载内核", "准备中", true);
        let id = handle.id().to_string();
        assert!(!handle.is_cancelled());
        assert!(manager.cancel(&id));
        assert!(handle.is_cancelled());
        assert_eq!(manager.get(&id).unwrap().phase, TaskPhase::Canceled);
        assert!(!manager.cancel(&id));

        let fired = Arc::new(AtomicUsize::new(0));
        let fired_clone = fired.clone();
        manager.start_with_cancel(
            "ext-1".into(),
            TaskKind::TaildropSend,
            "发送文件".into(),
            "传输中".into(),
            Box::new(move || {
                fired_clone.fetch_add(1, Ordering::SeqCst);
            }),
        );
        assert!(manager.cancel("ext-1"));
        assert_eq!(fired.load(Ordering::SeqCst), 1);

        let running = manager.start(TaskKind::RuleSetUpdate, "更新规则集", "下载中", true);
        manager.clear_finished();
        let snap = manager.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].id, running.id());
        running.complete("完成", None);
    }

    #[test]
    fn finished_tasks_are_capped() {
        let manager = TaskManager::new();
        for idx in 0..40 {
            let handle = manager.start(TaskKind::RuleSetUpdate, format!("t-{idx}"), "", false);
            handle.complete("ok", None);
        }
        assert_eq!(manager.snapshot().len(), MAX_FINISHED_TASKS);
    }
}
