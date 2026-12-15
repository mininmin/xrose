//! Mesh quick SSH terminal launch, per-device preferences, and TailRemote actions.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::{AppService, Error, Result, ToastLevel};
use crate::mesh::{HttpRewrite, MeshPeerPrefs, MeshPhase, MeshProvider, peer_pref_key};
use crate::tasks::{TaskAction, TaskKind};
use parking_lot::Mutex;
use tokio::net::TcpListener;
use tokio_util::task::AbortOnDropHandle;

const MAX_TAILREMOTE_BRIDGES: usize = 32;

struct ActiveTailRemoteBridge {
    local_port: u16,
    host_header: String,
    created_seq: u64,
    _task: AbortOnDropHandle<()>,
}

/// Manages on-demand local `127.0.0.1` HTTP bridges for non-TLS TailRemote peers
/// so browsers open them in a Secure Context without multi-peer cookie collisions.
#[derive(Default)]
pub(super) struct TailRemoteBridgeManager {
    bridges: Mutex<HashMap<(String, String, SocketAddr), ActiveTailRemoteBridge>>,
    seq: std::sync::atomic::AtomicU64,
}

impl TailRemoteBridgeManager {
    pub(super) async fn ensure_bridge(
        &self,
        profile_id: &str,
        peer_id: &str,
        target: SocketAddr,
        host_header: String,
    ) -> Result<u16> {
        let key = (profile_id.to_owned(), peer_id.to_owned(), target);
        if let Some(existing) = self.bridges.lock().get(&key)
            && existing.host_header == host_header
        {
            return Ok(existing.local_port);
        }

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| Error::other("无法创建本地远程桌面桥接端口"))?;
        let local_port = listener
            .local_addr()
            .map_err(|_| Error::other("无法读取本地远程桌面桥接端口"))?
            .port();

        let mut bridges = self.bridges.lock();
        if let Some(existing) = bridges.get(&key)
            && existing.host_header == host_header
        {
            return Ok(existing.local_port);
        }
        if !bridges.contains_key(&key) && bridges.len() >= MAX_TAILREMOTE_BRIDGES {
            if let Some(oldest_key) = bridges
                .iter()
                .min_by_key(|(_, entry)| entry.created_seq)
                .map(|(k, _)| k.clone())
            {
                bridges.remove(&oldest_key);
            }
        }
        let rewrite = HttpRewrite {
            upstream_tls: false,
            tls_insecure: false,
            host: host_header.clone(),
            rewrite_origin: true,
            isolate_cookies: true,
            ..Default::default()
        };
        let scope = format!("tr:{profile_id}:{peer_id}");
        let task = tokio::spawn(crate::mesh::http_rewrite::serve_http_bridge(
            listener, target, rewrite, scope,
        ));
        let created_seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        bridges.insert(
            key,
            ActiveTailRemoteBridge {
                local_port,
                host_header,
                created_seq,
                _task: AbortOnDropHandle::new(task),
            },
        );
        Ok(local_port)
    }

    pub(super) fn clear_all(&self) {
        self.bridges.lock().clear();
    }
}

fn is_loopback_url(parsed: &url::Url) -> bool {
    match parsed.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        None => false,
    }
}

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
            let resolved_url = service
                .prepare_remote_desktop_url(&profile_id, &peer_id)
                .await;
            match resolved_url {
                Ok(url) => {
                    if !crate::system::open_url(&url).await {
                        service.toast(ToastLevel::Error, "无法打开默认浏览器访问远程桌面");
                    }
                }
                Err(err) => service.toast(ToastLevel::Error, err.to_string()),
            }
        });
    }

    async fn resolve_remote_desktop_target(
        &self,
        profile_id: &str,
        peer_id: &str,
        host: &url::Host<&str>,
        port: u16,
    ) -> Result<SocketAddr> {
        match host {
            url::Host::Ipv4(v4) => Ok(SocketAddr::new(IpAddr::V4(*v4), port)),
            url::Host::Ipv6(v6) => Ok(SocketAddr::new(IpAddr::V6(*v6), port)),
            url::Host::Domain(domain) => {
                let mesh_ip = {
                    let mesh = self.inner.mesh.snapshot();
                    mesh.networks
                        .iter()
                        .find(|n| n.profile_id == profile_id)
                        .and_then(|n| {
                            n.peers
                                .iter()
                                .find(|p| p.id == peer_id)
                                .and_then(|p| p.dial_address(n.provider))
                        })
                };
                if let Some(ip) = mesh_ip {
                    return Ok(SocketAddr::new(ip, port));
                }
                tokio::net::lookup_host((*domain, port))
                    .await
                    .ok()
                    .and_then(|mut addrs| addrs.next())
                    .ok_or_else(|| Error::other("无法解析远程桌面目标地址"))
            }
        }
    }

    async fn prepare_remote_desktop_url(&self, profile_id: &str, peer_id: &str) -> Result<String> {
        let raw_url = {
            let (_, host, discovered_port, discovered_direct, _) =
                self.resolve_peer_host(profile_id, peer_id)?;
            let key = peer_pref_key(profile_id, peer_id);
            let custom_url = self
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
            )?
        };
        let parsed =
            url::Url::parse(&raw_url).map_err(|_| Error::config("远程桌面地址格式无效"))?;
        if parsed.scheme() != "http" || is_loopback_url(&parsed) {
            return Ok(raw_url);
        }
        let Some(host) = parsed.host() else {
            return Ok(raw_url);
        };
        let port = parsed
            .port_or_known_default()
            .unwrap_or(crate::tailremote::DEFAULT_DIRECT_PORT);
        let target = self
            .resolve_remote_desktop_target(profile_id, peer_id, &host, port)
            .await?;
        let local_port = self
            .inner
            .tailremote_bridges
            .ensure_bridge(profile_id, peer_id, target, target.to_string())
            .await?;
        let mut local = parsed.clone();
        local
            .set_host(Some("127.0.0.1"))
            .map_err(|_| Error::other("无法生成本地远程桌面地址"))?;
        local
            .set_port(Some(local_port))
            .map_err(|_| Error::other("无法设置本地远程桌面端口"))?;
        Ok(local.to_string())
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn tailremote_bridge_rewrites_origin_isolates_cookies_and_reuses_port() {
        async fn spawn_echo_peer(cookie_val: &'static str) -> (SocketAddr, AbortOnDropHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let mut reader = BufReader::new(&mut sock);
                    let mut head = String::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap() == 0 {
                            break;
                        }
                        head.push_str(&line);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    assert!(head.contains(&format!("Host: {addr}\r\n")));
                    assert!(head.contains(&format!("Origin: http://{addr}\r\n")));
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: tr_auth={cookie_val}; HttpOnly; SameSite=Strict\r\nContent-Length: {}\r\n\r\n{cookie_val}",
                        cookie_val.len()
                    );
                    reader.get_mut().write_all(resp.as_bytes()).await.unwrap();
                }
            });
            (addr, AbortOnDropHandle::new(task))
        }

        let (peer1, _g1) = spawn_echo_peer("tok1").await;
        let (peer2, _g2) = spawn_echo_peer("tok2").await;
        let manager = TailRemoteBridgeManager::default();

        let p1_a = manager
            .ensure_bridge("prof", "peer-1", peer1, peer1.to_string())
            .await
            .unwrap();
        let p1_b = manager
            .ensure_bridge("prof", "peer-1", peer1, peer1.to_string())
            .await
            .unwrap();
        assert_eq!(p1_a, p1_b);
        let p2 = manager
            .ensure_bridge("prof", "peer-2", peer2, peer2.to_string())
            .await
            .unwrap();
        assert_ne!(p1_a, p2);

        let mut c1 = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, p1_a))
            .await
            .unwrap();
        c1.write_all(
            format!(
                "POST /api/offer HTTP/1.1\r\nHost: 127.0.0.1:{p1_a}\r\nOrigin: http://127.0.0.1:{p1_a}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp1 = String::new();
        c1.read_to_string(&mut resp1).await.unwrap();
        assert!(resp1.contains("Set-Cookie: xrf_"));
        assert!(resp1.contains("tok1"));

        let mut c2 = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, p2))
            .await
            .unwrap();
        c2.write_all(
            format!(
                "POST /api/offer HTTP/1.1\r\nHost: 127.0.0.1:{p2}\r\nOrigin: http://127.0.0.1:{p2}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp2 = String::new();
        c2.read_to_string(&mut resp2).await.unwrap();
        let sc1 = resp1
            .lines()
            .find(|l| l.starts_with("Set-Cookie:"))
            .unwrap();
        let sc2 = resp2
            .lines()
            .find(|l| l.starts_with("Set-Cookie:"))
            .unwrap();
        let name1 = sc1.split('=').next().unwrap();
        let name2 = sc2.split('=').next().unwrap();
        assert_ne!(name1, name2);

        assert!(
            TcpListener::bind((Ipv4Addr::LOCALHOST, p1_a))
                .await
                .is_err(),
            "bridge listener should still own p1_a before clear_all"
        );
        manager.clear_all();
        let rebound = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                match TcpListener::bind((Ipv4Addr::LOCALHOST, p1_a)).await {
                    Ok(listener) => break listener,
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .expect("bridge listener remained open after clear_all");
        drop(rebound);
    }
}
