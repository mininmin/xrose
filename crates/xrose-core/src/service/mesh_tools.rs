//! Mesh quick SSH terminal launch, per-device preferences, and TailRemote actions.

use std::collections::BTreeMap;

use super::{AppService, Error, Result, ToastLevel};
use crate::mesh::{MeshPeerPrefs, MeshPhase, MeshProvider, peer_pref_key};
use crate::tasks::{TaskAction, TaskKind};

impl AppService {
    fn resolve_peer_host(
        &self,
        profile_id: &str,
        peer_id: &str,
    ) -> Result<(MeshProvider, String, Option<u16>, bool, String)> {
        let mesh = self.inner.mesh.snapshot();
        let net = mesh
            .networks
            .iter()
            .find(|n| n.profile_id == profile_id && n.phase == MeshPhase::Connected)
            .ok_or_else(|| Error::other("请先连接对应组网后再操作"))?;
        let peer = net
            .peers
            .iter()
            .find(|p| p.id == peer_id)
            .ok_or_else(|| Error::config("未找到目标设备"))?;
        if !peer.online {
            return Err(Error::other("目标设备当前不在线"));
        }
        let host = peer
            .ssh_host(net.provider, net.dns_suffix.as_deref())
            .ok_or_else(|| Error::other("目标设备暂无可用的虚拟地址或域名"))?;
        let discovered_port = peer.xrose.as_ref().and_then(|x| x.tailremote_port);
        let discovered_direct = peer
            .xrose
            .as_ref()
            .map(|x| x.tailremote_direct)
            .unwrap_or(net.provider == MeshProvider::EasyTier);
        Ok((
            net.provider,
            host,
            discovered_port,
            discovered_direct,
            peer.name.clone(),
        ))
    }

    pub fn save_mesh_peer_prefs(
        &self,
        profile_id: &str,
        peer_id: &str,
        mut prefs: MeshPeerPrefs,
    ) -> Result<()> {
        let user = crate::system::terminal::validate_ssh_user(&prefs.ssh_user)?.unwrap_or_default();
        prefs.ssh_user = user;
        prefs.ssh_port = if prefs.ssh_port == 0 {
            22
        } else {
            prefs.ssh_port
        };
        if !prefs.tailremote_url.trim().is_empty() {
            prefs.tailremote_url =
                crate::tailremote::build_peer_url(&prefs.tailremote_url, "127.0.0.1", None, false)?;
        } else {
            prefs.tailremote_url.clear();
        }
        let key = peer_pref_key(profile_id, peer_id);
        let mut map = self.inner.mesh_peer_prefs.write();
        if prefs.ssh_user.is_empty() && prefs.ssh_port == 22 && prefs.tailremote_url.is_empty() {
            map.remove(&key);
        } else {
            map.insert(key, prefs);
        }
        self.inner.store.save_mesh_peer_prefs(&map)?;
        Ok(())
    }

    pub fn mesh_connect_ssh(
        &self,
        profile_id: &str,
        peer_id: &str,
        user: String,
        port: u16,
        remember: bool,
    ) {
        let profile_id = profile_id.to_owned();
        let peer_id = peer_id.to_owned();
        let service = self.clone();
        self.spawn(async move {
            let result: Result<()> = (|| {
                let (_, host, _, _, _) = service.resolve_peer_host(&profile_id, &peer_id)?;
                let validated_user = crate::system::terminal::validate_ssh_user(&user)?;
                let port = crate::system::terminal::effective_port(port);
                if remember {
                    let key = peer_pref_key(&profile_id, &peer_id);
                    let existing = service
                        .inner
                        .mesh_peer_prefs
                        .read()
                        .get(&key)
                        .cloned()
                        .unwrap_or_default();
                    let next = MeshPeerPrefs {
                        ssh_user: validated_user.clone().unwrap_or_default(),
                        ssh_port: port,
                        tailremote_url: existing.tailremote_url,
                    };
                    let mut map = service.inner.mesh_peer_prefs.write();
                    map.insert(key, next);
                    service.inner.store.save_mesh_peer_prefs(&map)?;
                }
                crate::system::terminal::launch_ssh_terminal(
                    &host,
                    validated_user.as_deref(),
                    port,
                    &service.inner.paths.runtime_dir,
                )
            })();
            if let Err(err) = result {
                service.toast(ToastLevel::Error, err.to_string());
            }
        });
    }

    pub fn mesh_quick_ssh(&self, profile_id: &str, peer_id: &str) {
        let key = peer_pref_key(profile_id, peer_id);
        let prefs = self
            .inner
            .mesh_peer_prefs
            .read()
            .get(&key)
            .cloned()
            .unwrap_or_default();
        self.mesh_connect_ssh(profile_id, peer_id, prefs.ssh_user, prefs.ssh_port, false);
    }

    pub fn refresh_tailremote(&self) {
        if !self.inner.busy.write().insert("tailremote".into()) {
            return;
        }
        let service = self.clone();
        self.spawn(async move {
            let status = crate::tailremote::query_status(&service.inner.paths).await;
            *service.inner.tailremote.write() = status;
            service.set_busy("tailremote", false);
        });
    }

    pub fn install_tailremote(&self) {
        if !self.inner.busy.write().insert("tailremote".into()) {
            return;
        }
        let service = self.clone();
        self.spawn(async move {
            let handle = service.inner.tasks.start(
                TaskKind::TailRemoteDownload,
                format!("下载 TailRemote ({})", crate::tailremote::VERSION),
                "准备下载并校验 SHA-256…",
                true,
            );
            let cancel = handle.token().clone();
            let result = crate::tailremote::install_with_progress(
                &service.inner.paths,
                &service.resource_network(),
                &cancel,
                |done, total, speed| {
                    handle.set_progress(done, total, speed);
                },
            )
            .await;
            match result {
                Ok(()) => {
                    let status = crate::tailremote::query_status(&service.inner.paths).await;
                    *service.inner.tailremote.write() = status;
                    handle.complete(
                        "TailRemote 安装完成",
                        Some(TaskAction::OpenDir {
                            path: service.inner.paths.tailremote_dir().display().to_string(),
                        }),
                    );
                    service.notify(ToastLevel::Success, "TailRemote 组件已安装并校验");
                }
                Err(err) => {
                    if handle.is_cancelled() {
                        handle.mark_canceled("TailRemote 下载已取消");
                    } else {
                        let msg = err.to_string();
                        handle.fail(msg.clone());
                        service.notify(ToastLevel::Error, msg);
                    }
                }
            }
            service.set_busy("tailremote", false);
        });
    }

    pub fn uninstall_tailremote(&self) {
        if !self.inner.busy.write().insert("tailremote".into()) {
            return;
        }
        let service = self.clone();
        self.spawn(async move {
            let res = tokio::task::spawn_blocking({
                let paths = service.inner.paths.clone();
                move || crate::tailremote::uninstall(&paths)
            })
            .await
            .map_err(|_| Error::other("卸载 TailRemote 失败"))
            .and_then(|r| r);
            match res {
                Ok(()) => {
                    *service.inner.tailremote.write() =
                        crate::tailremote::query_status(&service.inner.paths).await;
                    service.toast(ToastLevel::Success, "已卸载托管的 TailRemote 组件");
                }
                Err(err) => service.toast(ToastLevel::Error, err.to_string()),
            }
            service.set_busy("tailremote", false);
        });
    }

    pub fn start_tailremote(&self) {
        if !self.inner.busy.write().insert("tailremote".into()) {
            return;
        }
        let service = self.clone();
        self.spawn(async move {
            match crate::tailremote::start_host(&service.inner.paths).await {
                Ok(status) => {
                    *service.inner.tailremote.write() = status;
                    service.toast(ToastLevel::Success, "本机 TailRemote 远程桌面已启动");
                }
                Err(err) => service.toast(ToastLevel::Error, err.to_string()),
            }
            service.set_busy("tailremote", false);
        });
    }

    pub fn stop_tailremote(&self) {
        if !self.inner.busy.write().insert("tailremote".into()) {
            return;
        }
        let service = self.clone();
        self.spawn(async move {
            match crate::tailremote::stop_host(&service.inner.paths).await {
                Ok(status) => {
                    *service.inner.tailremote.write() = status;
                    service.toast(ToastLevel::Info, "本机 TailRemote 远程桌面已停止");
                }
                Err(err) => service.toast(ToastLevel::Error, err.to_string()),
            }
            service.set_busy("tailremote", false);
        });
    }

    pub fn open_tailremote_panel(&self) {
        if let Err(err) = crate::tailremote::open_panel(&self.inner.paths) {
            self.toast(ToastLevel::Error, err.to_string());
        }
    }

    pub fn mesh_open_remote_desktop(&self, profile_id: &str, peer_id: &str) {
        let profile_id = profile_id.to_owned();
        let peer_id = peer_id.to_owned();
        let service = self.clone();
        self.spawn(async move {
            let result: Result<String> = (|| {
                let (_, host, discovered_port, discovered_direct, _) =
                    service.resolve_peer_host(&profile_id, &peer_id)?;
                let key = peer_pref_key(&profile_id, &peer_id);
                let custom_url = service
                    .inner
                    .mesh_peer_prefs
                    .read()
                    .get(&key)
                    .map(|p| p.tailremote_url.clone())
                    .unwrap_or_default();
                crate::tailremote::build_peer_url(
                    &custom_url,
                    &host,
                    discovered_port,
                    discovered_direct,
                )
            })();
            match result {
                Ok(url) => {
                    if !crate::system::open_url(&url).await {
                        service.toast(ToastLevel::Error, "无法打开默认浏览器访问远程桌面");
                    }
                }
                Err(err) => service.toast(ToastLevel::Error, err.to_string()),
            }
        });
    }

    pub fn mesh_wake_peer(&self, profile_id: &str, peer_id: &str) {
        let profile_id = profile_id.to_owned();
        let peer_id = peer_id.to_owned();
        let service = self.clone();
        self.spawn(async move {
            let target = match service.resolve_peer_host(&profile_id, &peer_id) {
                Ok((_, _, _, _, name)) if !name.trim().is_empty() => name,
                Ok((_, host, _, _, _)) => host,
                Err(_) => {
                    let mesh = service.inner.mesh.snapshot();
                    let fallback = mesh
                        .networks
                        .iter()
                        .find(|n| n.profile_id == profile_id)
                        .and_then(|n| n.peers.iter().find(|p| p.id == peer_id))
                        .map(|p| p.name.clone())
                        .unwrap_or_default();
                    if fallback.is_empty() {
                        service.toast(ToastLevel::Error, "未找到目标设备");
                        return;
                    }
                    fallback
                }
            };
            match crate::tailremote::wake_peer(&service.inner.paths, &target).await {
                Ok(()) => service.toast(ToastLevel::Success, format!("已发送唤醒请求：{target}")),
                Err(err) => service.toast(ToastLevel::Error, err.to_string()),
            }
        });
    }

    /// Expose a sanitized view of peer prefs for UI editing without dropping `tailremote_url`
    /// while ensuring logs never record it.
    pub(super) fn peer_prefs_snapshot(&self) -> BTreeMap<String, MeshPeerPrefs> {
        self.inner.mesh_peer_prefs.read().clone()
    }
}
