//! Background task management for resource downloads and file transfers.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::{AppService, Error, Result, ToastLevel, updates};
use crate::mesh::{MeshPhase, MeshProvider, MeshRuntimeView, TaildropSendPhase};
use crate::tasks::{BackgroundTask, TaskAction, TaskKind, TaskPhase};

#[derive(Default)]
pub(crate) struct TaildropTracker {
    initialized_profiles: HashSet<String>,
    known_files: HashSet<(String, String, i64)>,
    active_receiving: HashMap<(String, String, String), ReceivingProgress>,
    send_rates: HashMap<String, (u64, Instant, Option<u64>)>,
    notified_sends: HashMap<String, TaildropSendPhase>,
}

struct ReceivingProgress {
    task_id: String,
    sender_name: String,
    size: Option<u64>,
    last_bytes: u64,
    last_at: Instant,
    speed_bps: Option<u64>,
}

fn sender_label(name: &str) -> &str {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        "对端设备"
    } else {
        trimmed
    }
}

fn file_list_summary(names: &[String]) -> String {
    match names {
        [] => "文件".into(),
        [only] => only.clone(),
        [first, ..] => format!("{first} 等 {} 个文件", names.len()),
    }
}

impl AppService {
    pub fn cancel_task(&self, id: &str) {
        if self.inner.tasks.cancel(id) {
            self.toast(ToastLevel::Info, "已请求取消后台任务");
        }
    }

    pub fn clear_finished_tasks(&self) {
        self.inner.tasks.clear_finished();
    }

    pub fn open_path(&self, path: &str) {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return;
        }
        let target = Path::new(trimmed).to_path_buf();
        let service = self.clone();
        self.spawn(async move {
            let valid = std::fs::metadata(&target).is_ok();
            if !valid {
                service.toast(ToastLevel::Warning, "目标路径不存在，可能已被移动或清理");
                return;
            }
            let open_target = if target.is_file() {
                target.parent().unwrap_or(&target).to_path_buf()
            } else {
                target
            };
            let Some(text) = open_target.to_str() else {
                service.toast(ToastLevel::Error, "路径编码不受支持");
                return;
            };
            if !crate::system::open_url(text).await {
                service.toast(ToastLevel::Error, "无法打开目标目录");
            }
        });
    }

    pub(super) async fn download_rule_sets_task(
        &self,
        sets: &[crate::model::RuleSet],
    ) -> Vec<updates::RuleSetUpdate> {
        if sets.is_empty() {
            return Vec::new();
        }
        let total = sets.len() as u32;
        let handle = self.inner.tasks.start(
            TaskKind::RuleSetUpdate,
            format!("更新规则集（0/{total}）"),
            "准备连接…",
            true,
        );
        let cancel = handle.token().clone();
        let results = updates::sync_rule_sets_with_progress(
            sets,
            &self.inner.paths.rule_sets_dir(),
            &self.resource_network(),
            &cancel,
            |result| {
                self.inner
                    .rule_set_updates
                    .write()
                    .insert(result.tag.clone(), result.clone());
            },
            |done, total_items, tag, bytes_done, bytes_total, speed| {
                handle.set_title(format!("更新规则集（{done}/{total_items}）"));
                handle.set_items(done, total_items, tag);
                handle.set_progress(bytes_done, bytes_total, speed);
            },
        )
        .await;
        if handle.is_cancelled() {
            handle.mark_canceled("规则集更新已取消");
        } else {
            let updated = results.iter().filter(|r| r.status == "updated").count();
            let failed = results.iter().filter(|r| r.status == "failed").count();
            let unchanged = results
                .iter()
                .filter(|r| r.status == "not-modified")
                .count();
            let summary = format!("更新 {updated} · 无变化 {unchanged} · 失败 {failed}");
            if failed > 0 && updated == 0 && unchanged == 0 {
                let first_err = results
                    .iter()
                    .find_map(|r| r.error.as_deref())
                    .unwrap_or("部分规则集更新失败");
                handle.fail(format!("{summary}：{first_err}"));
            } else {
                handle.complete(
                    summary,
                    Some(TaskAction::OpenDir {
                        path: self.inner.paths.rule_sets_dir().display().to_string(),
                    }),
                );
            }
        }
        results
    }

    pub(super) async fn ensure_xray_geo_task(
        &self,
        config: &serde_json::Value,
        dir: &Path,
    ) -> Result<()> {
        let missing = updates::missing_xray_geo_files(config, dir);
        if missing.is_empty() {
            return Ok(());
        }
        let total = missing.len() as u32;
        let handle = self.inner.tasks.start(
            TaskKind::GeoDownload,
            format!("下载 Xray 地理数据（0/{total}）"),
            missing.join(", "),
            true,
        );
        let cancel = handle.token().clone();
        let result = updates::ensure_xray_geo_with_progress(
            config,
            dir,
            &self.resource_network(),
            &cancel,
            |done, total_items, file, bytes_done, bytes_total, speed| {
                handle.set_title(format!("下载 Xray 地理数据（{done}/{total_items}）"));
                handle.set_items(done, total_items, file);
                handle.set_progress(bytes_done, bytes_total, speed);
            },
        )
        .await;
        match result {
            Ok(()) => {
                handle.complete("地理数据已就绪", None);
                Ok(())
            }
            Err(err) => {
                if handle.is_cancelled() {
                    handle.mark_canceled("地理数据下载已取消");
                    Err(Error::other("下载已取消"))
                } else {
                    handle.fail(err.to_string());
                    Err(err)
                }
            }
        }
    }

    pub(super) async fn install_tailscale_component_task(&self) -> Result<()> {
        let handle = self.inner.tasks.start(
            TaskKind::MeshComponentDownload,
            format!(
                "下载 Tailscale 组件 ({})",
                crate::mesh::TAILSCALE_CORE_VERSION
            ),
            "准备下载…",
            true,
        );
        let cancel = handle.token().clone();
        let result = self
            .inner
            .mesh
            .install_with_progress(&self.resource_network(), &cancel, |done, total, speed| {
                handle.set_detail("正在下载并校验 SHA-256…");
                handle.set_progress(done, total, speed);
            })
            .await;
        match result {
            Ok(()) => {
                handle.complete(
                    "已校验并安装",
                    Some(TaskAction::OpenDir {
                        path: self
                            .inner
                            .paths
                            .data_dir
                            .join("mesh-binaries")
                            .display()
                            .to_string(),
                    }),
                );
                Ok(())
            }
            Err(err) => {
                if handle.is_cancelled() {
                    handle.mark_canceled("组件下载已取消");
                    Err(Error::binary("下载已取消"))
                } else {
                    handle.fail(err.to_string());
                    Err(err)
                }
            }
        }
    }

    #[cfg(windows)]
    pub(super) async fn ensure_windows_driver_task(&self) -> Result<()> {
        if crate::mesh::driver::is_installed(&self.inner.paths) {
            return Ok(());
        }
        let target = crate::mesh::driver::archive_path(&self.inner.paths);
        let handle = self.inner.tasks.start(
            TaskKind::MeshComponentDownload,
            "下载 Wintun 虚拟网卡驱动",
            target
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("wintun.zip"),
            true,
        );
        let cancel = handle.token().clone();
        let result = crate::mesh::driver::install_with_progress(
            &self.inner.paths,
            &self.resource_network(),
            &cancel,
            |done, total, speed| {
                handle.set_detail("正在下载并校验 SHA-256…");
                handle.set_progress(done, total, speed);
            },
        )
        .await;
        match result {
            Ok(_) => {
                handle.complete("Wintun 驱动已就绪", None);
                Ok(())
            }
            Err(err) => {
                if handle.is_cancelled() {
                    handle.mark_canceled("驱动下载已取消");
                    Err(Error::binary("下载已取消"))
                } else {
                    handle.fail(err.to_string());
                    Err(err)
                }
            }
        }
    }

    pub fn mesh_send_taildrop(&self, profile_id: &str, peer_id: &str, files: Vec<PathBuf>) {
        if files.is_empty() {
            return;
        }
        if files.len() > 64 {
            self.toast(ToastLevel::Warning, "每次最多发送 64 个文件");
            return;
        }
        let mut names = Vec::with_capacity(files.len());
        let mut total_bytes: u64 = 0;
        for path in &files {
            let Ok(meta) = std::fs::metadata(path) else {
                self.toast(
                    ToastLevel::Error,
                    format!("无法读取待发送文件：{}", path.display()),
                );
                return;
            };
            if !meta.is_file() {
                self.toast(ToastLevel::Warning, "Taildrop 仅支持发送普通文件");
                return;
            }
            total_bytes = total_bytes.saturating_add(meta.len());
            if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                names.push(name.to_owned());
            }
        }
        let mesh = self.inner.mesh.snapshot();
        let peer_name = mesh
            .networks
            .iter()
            .find(|n| n.profile_id == profile_id && n.provider == MeshProvider::Tailscale)
            .and_then(|n| n.peers.iter().find(|p| p.id == peer_id))
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "对端设备".into());

        let transfer_id = uuid::Uuid::new_v4().simple().to_string();
        let task_id = format!("td-send-{transfer_id}");
        let title = format!("发送 {} → {peer_name}", file_list_summary(&names));
        let detail = "正在连接对端设备…".to_owned();
        let now = super::now_unix();
        let cancel_service = self.clone();
        let cancel_profile = profile_id.to_owned();
        let cancel_transfer = transfer_id.clone();
        self.inner.tasks.upsert_external(
            BackgroundTask {
                id: task_id.clone(),
                kind: TaskKind::TaildropSend,
                phase: TaskPhase::Running,
                title: title.clone(),
                detail,
                progress_bytes: 0,
                total_bytes: Some(total_bytes),
                items_done: Some(0),
                items_total: Some(names.len() as u32),
                speed_bps: None,
                cancellable: true,
                action: None,
                error: None,
                started_at: now,
                updated_at: now,
                finished_at: None,
            },
            Some(Box::new(move || {
                cancel_service.mesh_cancel_taildrop_send(&cancel_profile, &cancel_transfer);
            })),
        );

        let service = self.clone();
        let profile_id = profile_id.to_owned();
        let peer_id = peer_id.to_owned();
        self.spawn(async move {
            if let Err(err) = service
                .inner
                .mesh
                .send_taildrop(&profile_id, &transfer_id, &peer_id, files)
                .await
            {
                let msg = err.to_string();
                service.inner.tasks.upsert_external(
                    BackgroundTask {
                        id: task_id,
                        kind: TaskKind::TaildropSend,
                        phase: TaskPhase::Failed,
                        title,
                        detail: msg.clone(),
                        progress_bytes: 0,
                        total_bytes: Some(total_bytes),
                        items_done: Some(0),
                        items_total: Some(names.len() as u32),
                        speed_bps: None,
                        cancellable: false,
                        action: None,
                        error: Some(msg.clone()),
                        started_at: now,
                        updated_at: super::now_unix(),
                        finished_at: Some(super::now_unix()),
                    },
                    None,
                );
                service.notify(ToastLevel::Error, msg);
            }
        });
    }

    pub fn mesh_cancel_taildrop_send(&self, profile_id: &str, transfer_id: &str) {
        let service = self.clone();
        let profile_id = profile_id.to_owned();
        let transfer_id = transfer_id.to_owned();
        self.spawn(async move {
            let _ = service
                .inner
                .mesh
                .cancel_taildrop_send(&profile_id, &transfer_id)
                .await;
        });
    }

    pub fn mesh_cancel_taildrop_receive(&self, profile_id: &str, sender_id: &str, file_name: &str) {
        let service = self.clone();
        let profile_id = profile_id.to_owned();
        let sender_id = sender_id.to_owned();
        let file_name = file_name.to_owned();
        self.spawn(async move {
            if let Err(err) = service
                .inner
                .mesh
                .cancel_taildrop_receive(&profile_id, &sender_id, &file_name)
                .await
            {
                service.toast(ToastLevel::Error, err.to_string());
            }
        });
    }

    pub fn mesh_mark_taildrop_read(&self, profile_id: &str) {
        let service = self.clone();
        let profile_id = profile_id.to_owned();
        self.spawn(async move {
            if let Err(err) = service.inner.mesh.mark_taildrop_read(&profile_id).await {
                service.toast(ToastLevel::Error, err.to_string());
            }
        });
    }

    pub(super) fn reconcile_taildrop_tasks(&self, networks: &[MeshRuntimeView]) {
        let mut notifications: Vec<(ToastLevel, String)> = Vec::new();
        let now_instant = Instant::now();
        let now_ts = super::now_unix();
        let mut tracker = self.inner.taildrop_tracker.lock();

        let connected_ts: HashSet<String> = networks
            .iter()
            .filter(|n| n.provider == MeshProvider::Tailscale && n.phase == MeshPhase::Connected)
            .map(|n| n.profile_id.clone())
            .collect();

        // Clean up tracker state for disconnected Tailscale profiles.
        let stale_profiles: Vec<String> = tracker
            .initialized_profiles
            .iter()
            .filter(|id| !connected_ts.contains(*id))
            .cloned()
            .collect();
        for profile_id in stale_profiles {
            tracker.initialized_profiles.remove(&profile_id);
            tracker.known_files.retain(|(p, _, _)| p != &profile_id);
            let interrupted: Vec<_> = tracker
                .active_receiving
                .iter()
                .filter(|((p, _, _), _)| p == &profile_id)
                .map(|(k, v)| {
                    (
                        k.clone(),
                        v.task_id.clone(),
                        v.sender_name.clone(),
                        v.size,
                        v.last_bytes,
                    )
                })
                .collect();
            for (k, task_id, sender_name, size, last_bytes) in interrupted {
                tracker.active_receiving.remove(&k);
                self.inner.tasks.upsert_external(
                    BackgroundTask {
                        id: task_id,
                        kind: TaskKind::TaildropReceive,
                        phase: TaskPhase::Failed,
                        title: format!("接收 {} ← {}", k.2, sender_label(&sender_name)),
                        detail: "组网连接已断开".into(),
                        progress_bytes: last_bytes,
                        total_bytes: size,
                        items_done: None,
                        items_total: None,
                        speed_bps: None,
                        cancellable: false,
                        action: None,
                        error: Some("组网连接已断开".into()),
                        started_at: 0,
                        updated_at: now_ts,
                        finished_at: Some(now_ts),
                    },
                    None,
                );
            }
        }

        for net in networks
            .iter()
            .filter(|n| n.provider == MeshProvider::Tailscale && n.phase == MeshPhase::Connected)
        {
            let profile_id = &net.profile_id;
            if tracker.initialized_profiles.insert(profile_id.clone()) {
                for file in &net.taildrop_files {
                    tracker.known_files.insert((
                        profile_id.clone(),
                        file.name.clone(),
                        file.modified_at,
                    ));
                }
            } else {
                for file in &net.taildrop_files {
                    let key = (profile_id.clone(), file.name.clone(), file.modified_at);
                    if !tracker.known_files.insert(key) {
                        continue;
                    }
                    let matching_rec = tracker
                        .active_receiving
                        .iter()
                        .find(|((p, _, name), _)| p == profile_id && name == &file.name)
                        .map(|(k, _)| k.clone());
                    let task_id = matching_rec
                        .and_then(|k| tracker.active_receiving.remove(&k))
                        .map(|r| r.task_id)
                        .unwrap_or_else(|| {
                            format!("td-recv-{profile_id}-{}-{}", file.modified_at, file.name)
                        });
                    let sender = sender_label(&file.sender_name);
                    let action = net
                        .taildrop_dir
                        .as_ref()
                        .map(|dir| TaskAction::OpenDir { path: dir.clone() });
                    self.inner.tasks.upsert_external(
                        BackgroundTask {
                            id: task_id,
                            kind: TaskKind::TaildropReceive,
                            phase: TaskPhase::Completed,
                            title: format!("接收 {} ← {sender}", file.name),
                            detail: format!("已保存 {}", crate::util::format_bytes(file.size)),
                            progress_bytes: file.size,
                            total_bytes: Some(file.size),
                            items_done: Some(1),
                            items_total: Some(1),
                            speed_bps: None,
                            cancellable: false,
                            action,
                            error: None,
                            started_at: 0,
                            updated_at: now_ts,
                            finished_at: Some(now_ts),
                        },
                        None,
                    );
                    notifications.push((
                        ToastLevel::Success,
                        format!("已接收来自 {sender} 的文件：{}", file.name),
                    ));
                }
            }

            let mut current_rec_keys = HashSet::new();
            for rec in &net.taildrop_receiving_files {
                let key = (profile_id.clone(), rec.sender_id.clone(), rec.name.clone());
                current_rec_keys.insert(key.clone());
                let sender = sender_label(&rec.sender_name).to_owned();
                let (task_id, speed_bps) = match tracker.active_receiving.get_mut(&key) {
                    Some(prev) => {
                        let elapsed = now_instant.saturating_duration_since(prev.last_at);
                        let delta = rec.received_bytes.saturating_sub(prev.last_bytes);
                        if elapsed >= std::time::Duration::from_millis(400) {
                            prev.speed_bps = if delta > 0 {
                                Some((delta as f64 / elapsed.as_secs_f64()) as u64)
                            } else {
                                None
                            };
                            prev.last_bytes = rec.received_bytes;
                            prev.last_at = now_instant;
                        }
                        prev.size = rec.size;
                        (prev.task_id.clone(), prev.speed_bps)
                    }
                    None => {
                        let task_id =
                            format!("td-recv-{profile_id}-{}-{}", rec.sender_id, rec.name);
                        notifications.push((
                            ToastLevel::Info,
                            format!("正在接收来自 {sender} 的文件：{}", rec.name),
                        ));
                        tracker.active_receiving.insert(
                            key.clone(),
                            ReceivingProgress {
                                task_id: task_id.clone(),
                                sender_name: sender.clone(),
                                size: rec.size,
                                last_bytes: rec.received_bytes,
                                last_at: now_instant,
                                speed_bps: None,
                            },
                        );
                        (task_id, None)
                    }
                };
                let cancel_service = self.clone();
                let cancel_profile = profile_id.clone();
                let cancel_sender = rec.sender_id.clone();
                let cancel_name = rec.name.clone();
                self.inner.tasks.upsert_external(
                    BackgroundTask {
                        id: task_id,
                        kind: TaskKind::TaildropReceive,
                        phase: TaskPhase::Running,
                        title: format!("接收 {} ← {sender}", rec.name),
                        detail: "Taildrop 正在写入接收目录…".into(),
                        progress_bytes: rec.received_bytes,
                        total_bytes: rec.size,
                        items_done: None,
                        items_total: None,
                        speed_bps,
                        cancellable: true,
                        action: None,
                        error: None,
                        started_at: 0,
                        updated_at: now_ts,
                        finished_at: None,
                    },
                    Some(Box::new(move || {
                        cancel_service.mesh_cancel_taildrop_receive(
                            &cancel_profile,
                            &cancel_sender,
                            &cancel_name,
                        );
                    })),
                );
            }

            let gone_keys: Vec<_> = tracker
                .active_receiving
                .keys()
                .filter(|k| k.0 == *profile_id && !current_rec_keys.contains(*k))
                .cloned()
                .collect();
            for k in gone_keys {
                if let Some(prev) = tracker.active_receiving.remove(&k) {
                    let was_canceled = self
                        .inner
                        .tasks
                        .get(&prev.task_id)
                        .is_some_and(|t| t.phase == TaskPhase::Canceled);
                    if !was_canceled {
                        self.inner.tasks.upsert_external(
                            BackgroundTask {
                                id: prev.task_id,
                                kind: TaskKind::TaildropReceive,
                                phase: TaskPhase::Canceled,
                                title: format!("接收 {} ← {}", k.2, prev.sender_name),
                                detail: "传输已中止或取消".into(),
                                progress_bytes: prev.last_bytes,
                                total_bytes: prev.size,
                                items_done: None,
                                items_total: None,
                                speed_bps: None,
                                cancellable: false,
                                action: None,
                                error: None,
                                started_at: 0,
                                updated_at: now_ts,
                                finished_at: Some(now_ts),
                            },
                            None,
                        );
                    }
                }
            }

            for send in &net.taildrop_sends {
                let task_id = format!("td-send-{}", send.transfer_id);
                let title = format!(
                    "发送 {} → {}",
                    file_list_summary(&send.file_names),
                    send.peer_name
                );
                let total_items = send.file_names.len() as u32;
                let (phase, detail, speed_bps, cancellable, finished_at) = match send.phase {
                    TaildropSendPhase::Sending => {
                        let speed = match tracker.send_rates.get_mut(&send.transfer_id) {
                            Some((last_bytes, last_at, cached_speed)) => {
                                let elapsed = now_instant.saturating_duration_since(*last_at);
                                let delta = send.sent_bytes.saturating_sub(*last_bytes);
                                if elapsed >= std::time::Duration::from_millis(400) {
                                    *cached_speed = if delta > 0 {
                                        Some((delta as f64 / elapsed.as_secs_f64()) as u64)
                                    } else {
                                        None
                                    };
                                    *last_bytes = send.sent_bytes;
                                    *last_at = now_instant;
                                }
                                *cached_speed
                            }
                            None => {
                                tracker.send_rates.insert(
                                    send.transfer_id.clone(),
                                    (send.sent_bytes, now_instant, None),
                                );
                                None
                            }
                        };
                        let cur = if send.current_file_name.is_empty() {
                            "正在发送…".into()
                        } else {
                            send.current_file_name.clone()
                        };
                        (TaskPhase::Running, cur, speed, true, None)
                    }
                    TaildropSendPhase::Completed => {
                        tracker.send_rates.remove(&send.transfer_id);
                        if tracker.notified_sends.get(&send.transfer_id)
                            != Some(&TaildropSendPhase::Completed)
                        {
                            tracker
                                .notified_sends
                                .insert(send.transfer_id.clone(), TaildropSendPhase::Completed);
                            notifications.push((
                                ToastLevel::Success,
                                format!(
                                    "已向 {} 发送 {}",
                                    send.peer_name,
                                    file_list_summary(&send.file_names)
                                ),
                            ));
                        }
                        (
                            TaskPhase::Completed,
                            format!("已发送 {}", crate::util::format_bytes(send.total_bytes)),
                            None,
                            false,
                            Some(now_ts),
                        )
                    }
                    TaildropSendPhase::Canceled => {
                        tracker.send_rates.remove(&send.transfer_id);
                        (
                            TaskPhase::Canceled,
                            "已取消发送".into(),
                            None,
                            false,
                            Some(now_ts),
                        )
                    }
                    TaildropSendPhase::Failed => {
                        tracker.send_rates.remove(&send.transfer_id);
                        let msg = send
                            .error
                            .clone()
                            .unwrap_or_else(|| "Taildrop 发送失败".into());
                        if tracker.notified_sends.get(&send.transfer_id)
                            != Some(&TaildropSendPhase::Failed)
                        {
                            tracker
                                .notified_sends
                                .insert(send.transfer_id.clone(), TaildropSendPhase::Failed);
                            notifications.push((ToastLevel::Error, msg.clone()));
                        }
                        (TaskPhase::Failed, msg, None, false, Some(now_ts))
                    }
                };
                let cancel_cb = if cancellable {
                    let cancel_service = self.clone();
                    let cancel_profile = profile_id.clone();
                    let cancel_transfer = send.transfer_id.clone();
                    Some(Box::new(move || {
                        cancel_service.mesh_cancel_taildrop_send(&cancel_profile, &cancel_transfer);
                    }) as Box<dyn FnOnce() + Send + Sync>)
                } else {
                    None
                };
                let items_done = match phase {
                    TaskPhase::Completed => total_items,
                    _ => send.current_file_index.min(total_items),
                };
                self.inner.tasks.upsert_external(
                    BackgroundTask {
                        id: task_id,
                        kind: TaskKind::TaildropSend,
                        phase,
                        title,
                        detail,
                        progress_bytes: send.sent_bytes,
                        total_bytes: Some(send.total_bytes),
                        items_done: Some(items_done),
                        items_total: Some(total_items),
                        speed_bps,
                        cancellable,
                        action: None,
                        error: send.error.clone(),
                        started_at: 0,
                        updated_at: now_ts,
                        finished_at,
                    },
                    cancel_cb,
                );
            }
        }
        drop(tracker);
        for (level, msg) in notifications {
            self.notify(level, msg);
        }
    }
}
