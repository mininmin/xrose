//! Pinned sing-box mesh runtime and its typed, authenticated gRPC API.
use super::{MeshPeer, MeshPhase, MeshProfile, MeshProvider, MeshRuntimeView};
use crate::{Error, Result};
use parking_lot::Mutex;
use prost::Message;
use std::{
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tonic::{Request, client::Grpc, transport::Channel};
use tonic_prost::ProstCodec;

pub(crate) fn release() -> Result<(&'static str, &'static str)> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Ok((
            "sing-box-1.14.9-windows-amd64.zip",
            "51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1",
        )),
        ("windows", "aarch64") => Ok((
            "sing-box-1.14.9-windows-arm64.zip",
            "6b7e7f617d02b80d62ea6c8feac940cfa476fd6c3006d75365caa38014a07d2d",
        )),
        ("macos", "x86_64") => Ok((
            "sing-box-1.14.9-darwin-amd64.tar.gz",
            "fd04b6a862e146e63d0669d2f94d390e128023a6a0290f25a16f243457d1a4c6",
        )),
        ("macos", "aarch64") => Ok((
            "sing-box-1.14.9-darwin-arm64.tar.gz",
            "eabde74438348b7e4566515eb76a7b575578fd38578189ecbd98586e50c462b5",
        )),
        ("linux", "x86_64") => Ok((
            "sing-box-1.14.9-linux-amd64.tar.gz",
            "24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33",
        )),
        ("linux", "aarch64") => Ok((
            "sing-box-1.14.9-linux-arm64.tar.gz",
            "4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505",
        )),
        _ => Err(Error::binary(
            "Tailscale 组网组件支持 Windows、macOS、Linux 的 x64/ARM64 平台",
        )),
    }
}

pub fn archive_path(paths: &crate::paths::AppPaths) -> PathBuf {
    paths.data_dir.join("mesh-binaries").join(if cfg!(windows) {
        "sing-box-1.14.9.zip"
    } else {
        release().map(|r| r.0).unwrap_or("unsupported")
    })
}
fn verified_bytes(path: &Path) -> Result<Vec<u8>> {
    use sha2::{Digest, Sha256};
    let data = std::fs::read(path).map_err(|_| Error::binary("Tailscale 组网组件尚未安装"))?;
    if hex::encode(Sha256::digest(&data)) != release()?.1 {
        return Err(Error::binary("Tailscale 组件摘要不匹配，请重新下载"));
    }
    Ok(data)
}
pub fn verify_binary(path: &Path) -> Result<()> {
    verified_bytes(path).map(|_| ())
}
pub async fn install(
    paths: &crate::paths::AppPaths,
    network: &crate::updates::UpdateNetwork,
) -> Result<()> {
    let cancel = tokio_util::sync::CancellationToken::new();
    install_with_progress(paths, network, &cancel, |_, _, _| {}).await
}

pub(crate) async fn install_with_progress(
    paths: &crate::paths::AppPaths,
    network: &crate::updates::UpdateNetwork,
    cancel: &tokio_util::sync::CancellationToken,
    on_progress: impl FnMut(u64, Option<u64>, Option<u64>),
) -> Result<()> {
    let (asset, hash) = release()?;
    let client = network.client(std::time::Duration::from_secs(180))?;
    let url = format!("https://github.com/SagerNet/sing-box/releases/download/v1.14.9/{asset}");
    let response = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(Error::binary("下载已取消")),
        resp = client.get(url).send() => resp?,
    }
    .error_for_status()?;
    let data = crate::updates::download_bytes_with_progress(response, cancel, on_progress).await?;
    use sha2::{Digest, Sha256};
    if hex::encode(Sha256::digest(&data)) != hash {
        return Err(Error::binary("下载的组网组件未通过 SHA-256 校验"));
    }
    let target = archive_path(paths);
    std::fs::create_dir_all(target.parent().unwrap())
        .map_err(|_| Error::binary("无法创建组网组件目录"))?;
    crate::util::atomic_write(&target, &data)
}
pub(crate) fn unpack(archive: &Path, directory: &Path) -> Result<PathBuf> {
    let data = verified_bytes(archive)?;
    let executable = directory.join(if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    });
    let mut bytes = Vec::new();
    if cfg!(windows) {
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(data))
            .map_err(|_| Error::binary("组网组件压缩包无效"))?;
        for i in 0..zip.len() {
            let mut f = zip
                .by_index(i)
                .map_err(|_| Error::binary("读取组网组件失败"))?;
            if f.name().is_ok_and(|name| name.ends_with("/sing-box.exe")) {
                f.read_to_end(&mut bytes)
                    .map_err(|_| Error::binary("解压组网组件失败"))?;
                break;
            }
        }
    } else {
        let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(std::io::Cursor::new(data)));
        for entry in tar
            .entries()
            .map_err(|_| Error::binary("组网组件压缩包无效"))?
        {
            let mut entry = entry.map_err(|_| Error::binary("读取组网组件失败"))?;
            if entry.header().entry_type().is_file()
                && entry.path()?.file_name().is_some_and(|n| n == "sing-box")
            {
                entry.read_to_end(&mut bytes)?;
                break;
            }
        }
    }
    if !bytes.is_empty() {
        crate::util::atomic_write(&executable, &bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))?;
        }
        return Ok(executable);
    }
    Err(Error::binary("组网组件缺少可执行文件"))
}

/// Syntax validation only: check never starts an endpoint or interface.
pub async fn check_configuration(paths: &crate::paths::AppPaths) -> Result<()> {
    let directory = paths.runtime_dir.join("mesh-check");
    super::platform::secure_directory(&directory)?;
    let binary = unpack(&archive_path(paths), &directory)?;
    #[cfg(windows)]
    super::driver::unpack(&super::driver::archive_path(paths), &directory)?;
    let profile = MeshProfile {
        provider: MeshProvider::Tailscale,
        ..Default::default()
    };
    let config = crate::adapters::singbox::compile_mesh(
        &profile,
        &directory,
        19090,
        "offline-test-secret",
        (19091, "fixture-forward"),
    )?;
    let path = directory.join("config.json");
    crate::util::atomic_write_json(&path, &config)?;
    let report = crate::adapters::validate(crate::model::CoreKind::SingBox, &binary, &path).await?;
    if !report.ok {
        return Err(Error::config(format!(
            "组网配置校验失败：{}",
            report.summary()
        )));
    }
    for publish in [false, true] {
        let mut profile = profile.clone();
        profile.remote_subnets = vec!["192.168.50.0/24".into()];
        profile.advertised_subnets = vec!["192.168.60.0/24".into()];
        profile.advertise_exit_node = publish;
        if !publish {
            profile.exit_node = "100.64.1.1".into();
            profile.outbound_port = 19081;
            profile.outbound_secret = super::MeshSecret("offline-test-outbound".into());
        }
        profile.port_forwards = vec![
            super::PortForward::parse("tcp://127.0.0.1:18080/100.64.1.2:80")?,
            super::PortForward::parse("udp://127.0.0.1:15353/100.64.1.2:53")?,
        ];
        profile.service_forwards = vec![
            super::ServiceForward {
                protocol: super::ForwardProtocol::Tcp,
                port: 28080,
                target: "127.0.0.1:8080".parse().unwrap(),
                http: None,
            },
            super::ServiceForward {
                protocol: super::ForwardProtocol::Udp,
                port: 25353,
                target: "[::1]:5353".parse().unwrap(),
                http: None,
            },
        ];
        let mut config = crate::adapters::singbox::compile_mesh(
            &profile,
            &directory,
            19090,
            "offline-test-secret",
            (19091, "fixture-forward"),
        )?;
        crate::adapters::singbox::allow_mesh_services(
            &mut config,
            "127.0.0.1:19092".parse().unwrap(),
            "fixture-services",
        );
        crate::adapters::singbox::allow_mesh_discovery(
            &mut config,
            (19093, &uuid::Uuid::new_v4().simple().to_string()),
        );
        let path = directory.join(if publish {
            "publish.json"
        } else {
            "exit-forward.json"
        });
        crate::util::atomic_write_json(&path, &config)?;
        let report =
            crate::adapters::validate(crate::model::CoreKind::SingBox, &binary, &path).await?;
        if !report.ok {
            return Err(Error::config(format!(
                "组网出口或转发配置校验失败：{}",
                report.summary()
            )));
        }
    }
    let mut full = profile.clone();
    full.tailscale = super::TailscaleOptions {
        auth_key: super::MeshSecret("tskey-auth-offline-fixture".into()),
        ephemeral: true,
        advertise_tags: vec!["tag:server".into()],
        ssh_server: super::TailscaleSshServerOptions {
            enabled: true,
            disable_pty: true,
            disable_sftp: false,
            disable_forwarding: true,
        },
        taildrop_directory: directory.join("taildrop").to_string_lossy().into_owned(),
        listen_port: 41641,
        relay_server_port: Some(40000),
        relay_server_static_endpoints: vec!["203.0.113.10:40000".into()],
        control_proxy: super::MeshSecret("socks5://127.0.0.1:1080".into()),
        ..Default::default()
    };
    let full_config = crate::adapters::singbox::compile_mesh(
        &full,
        &directory,
        19090,
        "offline-test-secret",
        (19091, "fixture-forward"),
    )?;
    let full_path = directory.join("tailscale-options.json");
    crate::util::atomic_write_json(&full_path, &full_config)?;
    let report =
        crate::adapters::validate(crate::model::CoreKind::SingBox, &binary, &full_path).await?;
    if !report.ok {
        return Err(Error::config(format!(
            "Tailscale 高级配置校验失败：{}",
            report.summary()
        )));
    }
    // Validate the proxy side of coexistence too, without starting a TUN.
    use crate::{
        adapters::CompileContext,
        model::{AppModel, CoreKind, InboundKind, Node, Protocol},
        settings::Settings,
    };
    let mut model = AppModel::default();
    model.add_nodes(vec![Node::new(
        "offline-test",
        Protocol::Socks,
        "127.0.0.1",
        19081,
    )]);
    let tun = model
        .inbounds
        .iter_mut()
        .find(|i| i.kind == InboundKind::Tun)
        .expect("default TUN");
    tun.enabled = true;
    tun.tun.strict_route = true;
    let settings = Settings::default();
    let mut ctx = CompileContext::new(&settings, paths.data_dir.clone(), directory.clone());
    ctx.mesh = super::coexist::CoexistencePlan {
        active: true,
        routes: vec![super::coexist::MeshRoute {
            cidr: "100.64.0.0/10".into(),
            interface: "xrose-mesh-offline-test".into(),
        }],
        dns: vec![super::coexist::MeshDns {
            suffix: "offline.ts.net".into(),
            address: "127.0.0.153".into(),
        }],
    };
    let compiled =
        crate::adapters::adapter_for(CoreKind::SingBox).compile(&model, &settings, &ctx)?;
    let proxy_path = directory.join("proxy-coexistence.json");
    crate::util::atomic_write_json(&proxy_path, &compiled.json)?;
    let report = crate::adapters::validate(CoreKind::SingBox, &binary, &proxy_path).await?;
    if !report.ok {
        return Err(Error::config(format!(
            "代理共存配置校验失败：{}",
            report.summary()
        )));
    }
    Ok(())
}

/// Verify gRPC authentication and a login-ready state without TUN or DNS changes.
pub async fn check_api(paths: &crate::paths::AppPaths) -> Result<()> {
    let directory = paths.runtime_dir.join("mesh-api-check");
    super::platform::secure_directory(&directory)?;
    let profile = MeshProfile {
        provider: MeshProvider::Tailscale,
        hostname: "xrose-api-check".into(),
        ..Default::default()
    };
    let backend = Backend::start_inner(
        profile,
        &directory,
        &archive_path(paths),
        false,
        (0, ""),
        None,
        None,
    )
    .await?;
    let denied = Client {
        channel: backend.client.channel.clone(),
        secret: "invalid-test-credential".into(),
    };
    if denied.verify_version().await.is_ok() {
        return Err(Error::other("组网 API 未拒绝无效凭证，已停止验证"));
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    while tokio::time::Instant::now() < deadline {
        let state = backend.state.lock().clone();
        if matches!(state.phase, MeshPhase::Connected | MeshPhase::NeedsApproval)
            || (state.phase == MeshPhase::NeedsLogin && state.login_url.is_some())
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    if backend.state.lock().updated_at == 0 {
        Err(Error::other("组网 API 状态订阅超时"))
    } else {
        Err(Error::other(
            "Tailscale 登录链接获取超时，请检查控制服务器连接和当前 VPN 路由",
        ))
    }
}

// Wire field numbers are pinned to sing-box v1.14.9 daemon/started_service.proto.
// Unknown fields are intentionally ignored for forward-compatible reads.
#[derive(Clone, PartialEq, Message)]
struct Empty {}
#[derive(Clone, PartialEq, Message)]
struct Version {
    #[prost(string, tag = "1")]
    version: String,
    #[prost(int32, tag = "2")]
    api_version: i32,
}
#[derive(Clone, PartialEq, Message)]
struct StatusUpdate {
    #[prost(message, repeated, tag = "1")]
    endpoints: Vec<EndpointStatus>,
}
#[derive(Clone, PartialEq, Message)]
struct EndpointStatus {
    #[prost(string, tag = "1")]
    tag: String,
    #[prost(string, tag = "2")]
    state: String,
    #[prost(string, tag = "4")]
    auth_url: String,
    #[prost(string, tag = "6")]
    suffix: String,
    #[prost(message, optional, tag = "7")]
    self_peer: Option<Peer>,
    #[prost(message, repeated, tag = "8")]
    groups: Vec<Group>,
    #[prost(bool, tag = "10")]
    key_auth: bool,
    #[prost(bool, tag = "11")]
    can_share_files: bool,
    #[prost(int32, tag = "12")]
    waiting_file_count: i32,
    #[prost(int32, tag = "13")]
    receiving_file_count: i32,
    #[prost(int32, tag = "14")]
    unread_file_count: i32,
}

impl EndpointStatus {
    fn apply_status(self, view: &mut MeshRuntimeView) {
        self.update_auth(view);
        let cached: std::collections::HashMap<
            String,
            (
                Option<f64>,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<String>,
            ),
        > = view
            .peers
            .iter()
            .filter(|p| p.online)
            .map(|p| {
                (
                    p.id.clone(),
                    (
                        p.latency_ms,
                        p.connection.clone(),
                        p.tunnel_proto.clone(),
                        p.endpoint.clone(),
                        p.relay_region.clone(),
                    ),
                )
            })
            .collect();
        let local_id = self.self_peer.as_ref().map(|peer| peer.id.as_str());
        view.peers = self
            .groups
            .into_iter()
            .flat_map(|g| g.peers)
            .filter(|peer| Some(peer.id.as_str()) != local_id)
            .take(1024)
            .map(|p| {
                let mut peer = MeshPeer::from(p);
                if peer.online
                    && let Some((lat, conn, proto, ep, region)) = cached.get(&peer.id)
                {
                    peer.latency_ms = *lat;
                    peer.connection = conn.clone();
                    peer.tunnel_proto = proto.clone();
                    peer.endpoint = ep.clone();
                    peer.relay_region = region.clone();
                }
                peer
            })
            .collect();
        let local = self.self_peer.unwrap_or_default();
        view.local_hostname = if local.hostname.trim().is_empty() {
            local.dns_name.trim_end_matches('.').to_string()
        } else {
            local.hostname
        };
        view.addresses = local.ips;
        view.dns_suffix =
            (!self.suffix.is_empty()).then(|| self.suffix.trim_end_matches('.').to_string());
        view.dns_address = Some(super::DNS_ADDRESS.into());
        view.can_share_files = self.can_share_files;
        view.taildrop_waiting = self.waiting_file_count.max(0) as u32;
        view.taildrop_receiving = self.receiving_file_count.max(0) as u32;
        view.taildrop_unread = self.unread_file_count.max(0) as u32;
    }

    fn update_auth(&self, view: &mut MeshRuntimeView) {
        view.login_url = None;
        view.phase = match self.state.as_str() {
            "Running" => MeshPhase::Connected,
            "NeedsMachineAuth" => MeshPhase::NeedsApproval,
            "NeedsLogin" | "NoState" => {
                view.login_url = url::Url::parse(&self.auth_url)
                    .ok()
                    .filter(|u| {
                        u.scheme() == "https"
                            && u.has_host()
                            && u.username().is_empty()
                            && u.password().is_none()
                    })
                    .map(|u| u.to_string());
                if view.login_url.is_some() || (!self.key_auth && self.state == "NeedsLogin") {
                    MeshPhase::NeedsLogin
                } else {
                    MeshPhase::Starting
                }
            }
            _ => MeshPhase::Starting,
        };
    }
}
#[derive(Clone, PartialEq, Message)]
struct Group {
    #[prost(message, repeated, tag = "5")]
    peers: Vec<Peer>,
}
#[derive(Clone, PartialEq, Message)]
struct Peer {
    #[prost(string, tag = "1")]
    hostname: String,
    #[prost(string, tag = "2")]
    dns_name: String,
    #[prost(string, tag = "3")]
    os: String,
    #[prost(string, repeated, tag = "4")]
    ips: Vec<String>,
    #[prost(bool, tag = "5")]
    online: bool,
    #[prost(bool, tag = "6")]
    exit_selected: bool,
    #[prost(bool, tag = "7")]
    offers_exit: bool,
    #[prost(bool, tag = "8")]
    active: bool,
    #[prost(int64, tag = "9")]
    rx_bytes: i64,
    #[prost(int64, tag = "10")]
    tx_bytes: i64,
    #[prost(int64, tag = "11")]
    key_expiry: i64,
    #[prost(string, tag = "12")]
    id: String,
    #[prost(bool, tag = "13")]
    expired: bool,
    #[prost(string, repeated, tag = "14")]
    ssh_host_keys: Vec<String>,
    #[prost(int64, tag = "16")]
    last_seen: i64,
    #[prost(bool, tag = "17")]
    can_receive_files: bool,
}
impl From<Peer> for MeshPeer {
    fn from(p: Peer) -> Self {
        let has_traffic = p.rx_bytes > 0 || p.tx_bytes > 0 || p.active;
        Self {
            id: p.id,
            name: if p.dns_name.is_empty() {
                p.hostname
            } else {
                p.dns_name.trim_end_matches('.').into()
            },
            addresses: p.ips,
            os: p.os,
            tailscale_ssh: !p.expired && !p.ssh_host_keys.is_empty(),
            online: p.online,
            offers_exit: p.offers_exit && !p.expired,
            exit_selected: p.exit_selected,
            active: p.active,
            rx_bytes: has_traffic.then_some(p.rx_bytes.max(0) as u64),
            tx_bytes: has_traffic.then_some(p.tx_bytes.max(0) as u64),
            key_expiry: (p.key_expiry > 0).then_some(p.key_expiry),
            last_seen: (p.last_seen > 0).then_some(p.last_seen),
            can_receive_files: !p.expired && p.can_receive_files,
            ..Default::default()
        }
    }
}
#[derive(Clone, PartialEq, Message)]
struct EndpointRequest {
    #[prost(string, tag = "1")]
    tag: String,
}
#[derive(Clone, PartialEq, Message)]
struct PingRequest {
    #[prost(string, tag = "1")]
    tag: String,
    #[prost(string, tag = "2")]
    ip: String,
}
#[derive(Clone, PartialEq, Message)]
struct PingResponse {
    #[prost(double, tag = "1")]
    latency: f64,
    #[prost(bool, tag = "2")]
    direct: bool,
    #[prost(string, tag = "3")]
    endpoint: String,
    #[prost(int32, tag = "4")]
    derp_region_id: i32,
    #[prost(string, tag = "5")]
    derp_region_code: String,
    #[prost(string, tag = "6")]
    error: String,
    #[prost(string, tag = "7")]
    peer_relay: String,
}

#[derive(Clone, PartialEq, Message)]
struct SubscribeTaildropInboxRequest {
    #[prost(string, tag = "1")]
    endpoint_tag: String,
}

#[derive(Clone, PartialEq, Message)]
struct MarkTaildropInboxReadRequest {
    #[prost(string, tag = "1")]
    endpoint_tag: String,
}

#[derive(Clone, PartialEq, Message)]
struct CancelTaildropReceivingRequest {
    #[prost(string, tag = "1")]
    endpoint_tag: String,
    #[prost(string, tag = "2")]
    sender_id: String,
    #[prost(string, tag = "3")]
    name: String,
}

#[derive(Clone, PartialEq, Message)]
struct TaildropInboxProto {
    #[prost(string, tag = "1")]
    endpoint_tag: String,
    #[prost(message, repeated, tag = "2")]
    files: Vec<TaildropFileProto>,
    #[prost(message, repeated, tag = "3")]
    receiving: Vec<TaildropReceivingFileProto>,
}

#[derive(Clone, PartialEq, Message)]
struct TaildropFileProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(int64, tag = "2")]
    size: i64,
    #[prost(string, tag = "3")]
    sender_name: String,
    #[prost(int64, tag = "4")]
    modified_at: i64,
}

#[derive(Clone, PartialEq, Message)]
struct TaildropReceivingFileProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(int64, tag = "2")]
    size: i64,
    #[prost(int64, tag = "3")]
    received_bytes: i64,
    #[prost(string, tag = "4")]
    sender_id: String,
    #[prost(string, tag = "5")]
    sender_name: String,
}

#[derive(Clone, PartialEq, Message)]
struct TaildropSendClientMessage {
    #[prost(oneof = "TaildropSendClientBody", tags = "1, 2, 3")]
    message: Option<TaildropSendClientBody>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
enum TaildropSendClientBody {
    #[prost(message, tag = "1")]
    Start(TaildropSendStart),
    #[prost(message, tag = "2")]
    Chunk(TaildropFileChunk),
    #[prost(message, tag = "3")]
    FileDone(TaildropFileDone),
}

#[derive(Clone, PartialEq, Message)]
struct TaildropSendStart {
    #[prost(string, tag = "1")]
    endpoint_tag: String,
    #[prost(string, tag = "2")]
    peer_stable_id: String,
    #[prost(message, repeated, tag = "3")]
    files: Vec<TaildropOutgoingFile>,
}

#[derive(Clone, PartialEq, Message)]
struct TaildropOutgoingFile {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(int64, tag = "2")]
    size: i64,
}

#[derive(Clone, PartialEq, Message)]
struct TaildropFileChunk {
    #[prost(bytes = "vec", tag = "1")]
    data: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
struct TaildropFileDone {}

#[derive(Clone, PartialEq, Message)]
struct TaildropSendServerMessage {
    #[prost(oneof = "TaildropSendServerBody", tags = "1, 2")]
    message: Option<TaildropSendServerBody>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
enum TaildropSendServerBody {
    #[prost(message, tag = "1")]
    Progress(TaildropSendProgressProto),
    #[prost(int64, tag = "2")]
    ReceivedBytes(i64),
}

#[derive(Clone, PartialEq, Message)]
struct TaildropSendProgressProto {
    #[prost(int32, tag = "1")]
    file_index: i32,
    #[prost(int64, tag = "2")]
    sent_bytes: i64,
    #[prost(bool, tag = "3")]
    file_completed: bool,
}

struct ChannelStream<T>(tokio::sync::mpsc::Receiver<T>);

impl<T> futures_util::Stream for ChannelStream<T> {
    type Item = T;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

fn sanitize_endpoint(raw: &str) -> Option<String> {
    let addr = raw.trim().parse::<std::net::SocketAddr>().ok()?;
    let valid_ip = match addr.ip() {
        std::net::IpAddr::V4(v4) => {
            !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast()
        }
        std::net::IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
    };
    (addr.port() > 0 && valid_ip).then(|| addr.to_string())
}

fn apply_ping_response(peer: &mut MeshPeer, p: &PingResponse) {
    peer.latency_ms = Some(p.latency);
    if p.direct {
        peer.connection = Some("direct".into());
        peer.tunnel_proto = Some("udp".into());
        peer.endpoint = sanitize_endpoint(&p.endpoint);
        peer.relay_region = None;
    } else if let Some(ep) = sanitize_endpoint(&p.peer_relay) {
        peer.connection = Some("relay".into());
        peer.tunnel_proto = Some("peer-relay".into());
        peer.endpoint = Some(ep);
        peer.relay_region = None;
    } else {
        peer.connection = Some("relay".into());
        peer.tunnel_proto = Some("derp".into());
        peer.endpoint = None;
        let code = p.derp_region_code.trim();
        peer.relay_region = if !code.is_empty() {
            Some(code.to_ascii_lowercase())
        } else if p.derp_region_id > 0 {
            Some(format!("#{}", p.derp_region_id))
        } else {
            None
        };
    }
}
#[derive(Clone)]
struct Client {
    channel: Channel,
    secret: String,
}
impl Client {
    async fn verify_version(&self) -> Result<()> {
        let mut g = Grpc::new(self.channel.clone());
        g.ready()
            .await
            .map_err(|_| Error::other("组网 API 不可用"))?;
        let response: tonic::Response<Version> = g
            .unary(
                self.request(Empty {})?,
                tonic::codegen::http::uri::PathAndQuery::from_static(
                    "/daemon.StartedService/GetVersion",
                ),
                ProstCodec::default(),
            )
            .await
            .map_err(|_| Error::other("组网 API 版本协商失败"))?;
        if response.get_ref().version != super::TAILSCALE_CORE_VERSION {
            return Err(Error::other("Tailscale 组件版本不匹配，请重新安装组件"));
        }
        Ok(())
    }
    fn request<T>(&self, message: T) -> Result<Request<T>> {
        let mut r = Request::new(message);
        r.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", self.secret)
                .parse()
                .map_err(|_| Error::other("组网 API 凭证无效"))?,
        );
        Ok(r)
    }
    async fn status(&self) -> Result<tonic::Streaming<StatusUpdate>> {
        let mut g = Grpc::new(self.channel.clone());
        g.ready()
            .await
            .map_err(|_| Error::other("组网 API 尚未就绪"))?;
        g.server_streaming(
            self.request(Empty {})?,
            tonic::codegen::http::uri::PathAndQuery::from_static(
                "/daemon.StartedService/SubscribeTailscaleStatus",
            ),
            ProstCodec::default(),
        )
        .await
        .map(|r| r.into_inner())
        .map_err(|_| Error::other("订阅 Tailscale 状态失败，请检查组件版本"))
    }
    async fn logout(&self) -> Result<()> {
        let mut g = Grpc::new(self.channel.clone());
        g.ready()
            .await
            .map_err(|_| Error::other("组网 API 不可用"))?;
        let _: tonic::Response<Empty> = g
            .unary(
                self.request(EndpointRequest {
                    tag: "mesh-ts".into(),
                })?,
                tonic::codegen::http::uri::PathAndQuery::from_static(
                    "/daemon.StartedService/TailscaleLogout",
                ),
                ProstCodec::default(),
            )
            .await
            .map_err(|_| Error::other("Tailscale 注销失败"))?;
        Ok(())
    }
    async fn ping(&self, ip: String) -> Result<PingResponse> {
        let mut g = Grpc::new(self.channel.clone());
        g.ready()
            .await
            .map_err(|_| Error::other("组网 API 不可用"))?;
        let r: tonic::Response<tonic::Streaming<PingResponse>> = g
            .server_streaming(
                self.request(PingRequest {
                    tag: "mesh-ts".into(),
                    ip,
                })?,
                tonic::codegen::http::uri::PathAndQuery::from_static(
                    "/daemon.StartedService/StartTailscalePing",
                ),
                ProstCodec::default(),
            )
            .await
            .map_err(|_| Error::other("组网探测失败"))?;
        r.into_inner()
            .message()
            .await
            .map_err(|_| Error::other("组网探测失败"))?
            .ok_or_else(|| Error::other("组网探测没有结果"))
    }
    async fn subscribe_taildrop_inbox(&self) -> Result<tonic::Streaming<TaildropInboxProto>> {
        let mut g = Grpc::new(self.channel.clone());
        g.ready()
            .await
            .map_err(|_| Error::other("组网 API 尚未就绪"))?;
        g.server_streaming(
            self.request(SubscribeTaildropInboxRequest {
                endpoint_tag: "mesh-ts".into(),
            })?,
            tonic::codegen::http::uri::PathAndQuery::from_static(
                "/daemon.StartedService/SubscribeTaildropInbox",
            ),
            ProstCodec::default(),
        )
        .await
        .map(|r| r.into_inner())
        .map_err(|_| Error::other("订阅 Taildrop 接收状态失败"))
    }
    async fn mark_taildrop_inbox_read(&self) -> Result<()> {
        let mut g = Grpc::new(self.channel.clone());
        g.ready()
            .await
            .map_err(|_| Error::other("组网 API 不可用"))?;
        let _: tonic::Response<Empty> = g
            .unary(
                self.request(MarkTaildropInboxReadRequest {
                    endpoint_tag: "mesh-ts".into(),
                })?,
                tonic::codegen::http::uri::PathAndQuery::from_static(
                    "/daemon.StartedService/MarkTaildropInboxRead",
                ),
                ProstCodec::default(),
            )
            .await
            .map_err(|_| Error::other("标记 Taildrop 已读失败"))?;
        Ok(())
    }
    async fn cancel_taildrop_receiving(&self, sender_id: String, name: String) -> Result<()> {
        let mut g = Grpc::new(self.channel.clone());
        g.ready()
            .await
            .map_err(|_| Error::other("组网 API 不可用"))?;
        let _: tonic::Response<Empty> = g
            .unary(
                self.request(CancelTaildropReceivingRequest {
                    endpoint_tag: "mesh-ts".into(),
                    sender_id,
                    name,
                })?,
                tonic::codegen::http::uri::PathAndQuery::from_static(
                    "/daemon.StartedService/CancelTaildropReceiving",
                ),
                ProstCodec::default(),
            )
            .await
            .map_err(|_| Error::other("取消接收 Taildrop 文件失败"))?;
        Ok(())
    }
    async fn send_taildrop_files(
        &self,
        rx: tokio::sync::mpsc::Receiver<TaildropSendClientMessage>,
    ) -> Result<tonic::Streaming<TaildropSendServerMessage>> {
        let mut g = Grpc::new(self.channel.clone());
        g.ready()
            .await
            .map_err(|_| Error::other("组网 API 不可用"))?;
        g.streaming(
            self.request(ChannelStream(rx))?,
            tonic::codegen::http::uri::PathAndQuery::from_static(
                "/daemon.StartedService/SendTaildropFiles",
            ),
            ProstCodec::default(),
        )
        .await
        .map(|r| r.into_inner())
        .map_err(|status| Error::other(format!("发送 Taildrop 文件失败：{}", status.message())))
    }
}
pub struct Backend {
    pub(super) forwards: super::forwards::Forwards,
    services: super::service_gateway::Gateway,
    child: Child,
    client: Client,
    state: Arc<Mutex<MeshRuntimeView>>,
    notify: Arc<tokio::sync::Notify>,
    active_sends:
        Arc<Mutex<std::collections::HashMap<String, tokio_util::sync::CancellationToken>>>,
    task: tokio::task::JoinHandle<()>,
    inbox_task: tokio::task::JoinHandle<()>,
    ping_task: tokio::task::JoinHandle<()>,
    profile: MeshProfile,
}

/// Only fixed diagnoses leave the stderr reader. Never expose login URLs,
/// identity keys, control URLs or arbitrary upstream error text to logs/UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StartupFailure {
    DnsPort,
    ForwardPort,
    ApiPort,
    Driver,
    DriverPermission,
    DriverPrivilege,
    DriverConflict,
    DriverParameter,
    DriverMissing,
    Permission,
    Identity,
    Network,
}
impl StartupFailure {
    fn classify(line: &str) -> Option<Self> {
        if line.contains("mesh-forward-") || line.contains("mesh-exit") {
            return Some(Self::ForwardPort);
        }
        let line = line.to_ascii_lowercase();
        if line.contains("bind") || line.contains("listen") {
            if line.contains("127.0.0.153:53") || line.contains("inbound/direct[mesh-dns]") {
                return Some(Self::DnsPort);
            }
            if line.contains("service/api") {
                return Some(Self::ApiPort);
            }
        }
        if line.contains("wintun") || line.contains("inbound/tun[mesh-tun]") {
            if line.contains("access is denied")
                || line.contains("access denied")
                || line.contains("permission denied")
                || line.contains("拒绝访问")
            {
                return Some(Self::DriverPermission);
            }
            if line.contains("privilege") || line.contains("特权") {
                return Some(Self::DriverPrivilege);
            }
            if line.contains("already exists")
                || line.contains("already in use")
                || line.contains("已经存在")
                || line.contains("已存在")
            {
                return Some(Self::DriverConflict);
            }
            if line.contains("parameter is incorrect")
                || line.contains("invalid argument")
                || line.contains("参数错误")
                || line.contains("参数不正确")
            {
                return Some(Self::DriverParameter);
            }
            if line.contains("cannot find") || line.contains("not found") || line.contains("找不到")
            {
                return Some(Self::DriverMissing);
            }
            return Some(Self::Driver);
        }
        if line.contains("access is denied") || line.contains("permission denied") {
            return Some(Self::Permission);
        }
        if line.contains("state") || line.contains("identity") || line.contains("file is locked") {
            return Some(Self::Identity);
        }
        if line.contains("timeout")
            || line.contains("no such host")
            || line.contains("network is unreachable")
        {
            return Some(Self::Network);
        }
        None
    }
    fn message(self) -> &'static str {
        match self {
            Self::DnsPort => "本地 DNS 端口 53 监听失败，请检查端口占用",
            Self::ForwardPort => {
                "组网转发或出口端口监听失败，请检查监听地址是否属于本机以及端口占用"
            }
            Self::ApiPort => "本地管理 API 端口监听失败，请重试连接",
            Self::Driver => "虚拟网卡初始化失败，请检查系统网卡支持和提权助手权限",
            Self::DriverPermission => "Windows 拒绝虚拟网卡访问，请检查助手权限和驱动访问策略",
            Self::DriverPrivilege => "创建虚拟网卡所需的 Windows 特权不可用，请重新安装提权助手",
            Self::DriverConflict => "虚拟网卡、地址或路由已存在，请先断开重复运行的组网实例",
            Self::DriverParameter => "Windows 拒绝虚拟网卡参数，请检查接口地址及系统网络驱动状态",
            Self::DriverMissing => "Windows 无法找到虚拟网卡驱动或接口，请重新初始化 Wintun",
            Self::Permission => "访问被拒绝，请检查助手权限及组网身份目录权限",
            Self::Identity => "设备身份状态无法打开，请检查目录权限或是否有重复运行的实例",
            Self::Network => "连接控制服务器失败，请检查当前联网和控制服务器地址",
        }
    }
}

fn read_startup_failure(input: impl Read) -> Option<StartupFailure> {
    let mut reader = BufReader::new(input);
    let mut failure = None;
    loop {
        let mut line = Vec::new();
        if reader
            .by_ref()
            .take(4097)
            .read_until(b'\n', &mut line)
            .unwrap_or(0)
            == 0
        {
            return failure;
        }
        if let Some(next) = StartupFailure::classify(&String::from_utf8_lossy(&line)) {
            failure = Some(next);
        }
    }
}

impl Backend {
    pub async fn start(
        p: MeshProfile,
        directory: &Path,
        archive: &Path,
        discovery_relay: (u16, &str),
        exit_bridge: Option<&super::ExitBridge>,
        taildrop_directory: Option<&Path>,
    ) -> Result<Self> {
        Self::start_inner(
            p,
            directory,
            archive,
            true,
            discovery_relay,
            exit_bridge,
            taildrop_directory,
        )
        .await
    }

    pub fn notify_handle(&self) -> Arc<tokio::sync::Notify> {
        self.notify.clone()
    }

    async fn start_inner(
        mut p: MeshProfile,
        directory: &Path,
        archive: &Path,
        with_interface: bool,
        discovery_relay: (u16, &str),
        exit_bridge: Option<&super::ExitBridge>,
        taildrop_directory: Option<&Path>,
    ) -> Result<Self> {
        if p.tailscale.taildrop_directory.trim().is_empty()
            && let Some(default_dir) = taildrop_directory
            && let Some(raw) = default_dir.to_str()
            && super::tailscale_options::is_safe_taildrop_path(raw)
        {
            p.tailscale.taildrop_directory = raw.to_owned();
        }
        let configured_taildrop_dir = (!p.tailscale.taildrop_directory.trim().is_empty())
            .then(|| p.tailscale.taildrop_directory.trim().to_owned());
        if with_interface && let Some(dir) = &configured_taildrop_dir {
            let _ = std::fs::create_dir_all(dir);
        }
        let executable = unpack(archive, directory)?;
        let reserve = || {
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .map_err(|_| Error::other("无法分配本地组网端口"))
        };
        let api_listener = reserve()?;
        let bridge_listener = reserve()?;
        let port = api_listener.local_addr()?.port();
        let bridge = bridge_listener.local_addr()?;
        let password = super::MeshSecret(uuid::Uuid::new_v4().simple().to_string());
        let secret = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let mut config = crate::adapters::singbox::compile_mesh(
            &p,
            directory,
            port,
            &secret,
            (bridge.port(), &password.0),
        )?;
        let services = super::service_gateway::Gateway::start(&p.service_forwards).await?;
        crate::adapters::singbox::allow_mesh_services(
            &mut config,
            services.address,
            &services.password.0,
        );
        crate::adapters::singbox::allow_mesh_discovery(&mut config, discovery_relay);
        if p.advertise_exit_node && p.exit_routing == super::ExitRoutingMode::Rules {
            let bridge =
                exit_bridge.ok_or_else(|| Error::config("出口分流服务未就绪，请重新连接组网"))?;
            bridge.validate()?;
            crate::adapters::singbox::route_mesh_exit(&mut config, bridge);
        }
        if !with_interface {
            config["inbounds"] = serde_json::json!([]);
            config["route"]["rules"] = serde_json::json!([]);
        }
        let path = directory.join("config.json");
        crate::util::atomic_write_json(&path, &config)?;
        let report =
            crate::adapters::validate(crate::model::CoreKind::SingBox, &executable, &path).await?;
        if !report.ok {
            return Err(Error::config(
                "Tailscale 组网配置校验失败，组件需包含 Tailscale 和 gVisor 支持",
            ));
        }
        let mut cmd = Command::new(&executable);
        cmd.args(["run", "-c"])
            .arg(&path)
            .current_dir(directory)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let mut forwards = super::forwards::Forwards::new(bridge, password);
        forwards.apply(&p.port_forwards).await?;
        drop((api_listener, bridge_listener));
        let mut child = cmd
            .spawn()
            .map_err(|_| Error::other("Tailscale 组网进程启动失败"))?;
        let stderr = child.stderr.take().expect("piped stderr");
        let diagnostics = std::thread::spawn(move || read_startup_failure(stderr));
        let stdout = child.stdout.take().expect("piped stdout");
        let output_diagnostics = std::thread::spawn(move || read_startup_failure(stdout));
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            if crate::core::job::adopt(child.as_raw_handle()).is_err() {
                let _ = child.kill();
                return Err(Error::other("无法保护 Tailscale 进程生命周期"));
            }
        }
        let endpoint = Channel::from_shared(format!("http://127.0.0.1:{port}"))
            .map_err(|_| Error::other("组网 API 地址无效"))?
            .connect_timeout(Duration::from_secs(2));
        let mut channel = None;
        let mut exited = None;
        // Windows may spend several seconds installing the first Wintun
        // adapter. A fixed nine-second window misreports this as an API fault.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while tokio::time::Instant::now() < deadline {
            if let Some(status) = child.try_wait().ok().flatten() {
                exited = Some(status);
                break;
            }
            if let Ok(c) = endpoint.connect().await {
                channel = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let Some(channel) = channel else {
            let _ = child.kill();
            let _ = child.wait();
            let detail = diagnostics
                .join()
                .ok()
                .flatten()
                .or_else(|| output_diagnostics.join().ok().flatten())
                .map(StartupFailure::message);
            return Err(Error::other(match (exited, detail) {
                (Some(status), Some(detail)) => {
                    format!("Tailscale 进程启动失败（{status}）：{detail}")
                }
                (Some(status), None) => {
                    format!("Tailscale 进程在 API 就绪前退出（{status}），请检查组件完整性并重试")
                }
                (None, Some(detail)) => format!("Tailscale API 启动超时：{detail}"),
                (None, None) => "Tailscale 进程仍在运行，但管理 API 未就绪，请重试连接".into(),
            }));
        };
        let client = Client { channel, secret };
        if let Err(error) = client.verify_version().await {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        let state = Arc::new(Mutex::new(MeshRuntimeView {
            profile_id: p.id.clone(),
            provider: MeshProvider::Tailscale,
            phase: MeshPhase::Starting,
            interface: p.interface_name(),
            taildrop_dir: configured_taildrop_dir,
            ..Default::default()
        }));
        let notify = Arc::new(tokio::sync::Notify::new());
        let active_sends: Arc<
            Mutex<std::collections::HashMap<String, tokio_util::sync::CancellationToken>>,
        > = Default::default();
        let observed = state.clone();
        let watcher = client.clone();
        let status_notify = notify.clone();
        let task = tokio::spawn(async move {
            loop {
                if let Ok(mut stream) = watcher.status().await {
                    while let Ok(Some(update)) = stream.message().await {
                        if let Some(e) = update.endpoints.into_iter().find(|e| e.tag == "mesh-ts") {
                            let mut s = observed.lock();
                            e.apply_status(&mut s);
                            s.updated_at = crate::util::now_unix();
                            s.error = None;
                            status_notify.notify_one();
                        }
                    }
                }
                {
                    let mut state = observed.lock();
                    state.login_url = None;
                    // Keep known addresses for the active TUN bypass plan.
                    for peer in &mut state.peers {
                        peer.offers_exit = false;
                        peer.exit_selected = false;
                    }
                    state.error = Some("Tailscale 状态连接中断，正在重试".into());
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
        let inbox_state = state.clone();
        let inbox_client = client.clone();
        let inbox_notify = notify.clone();
        let inbox_task = tokio::spawn(async move {
            loop {
                if let Ok(mut stream) = inbox_client.subscribe_taildrop_inbox().await {
                    while let Ok(Some(inbox)) = stream.message().await {
                        let mut view = inbox_state.lock();
                        view.taildrop_files = inbox
                            .files
                            .into_iter()
                            .map(|f| super::TaildropInboxFile {
                                name: f.name,
                                size: f.size.max(0) as u64,
                                sender_name: f.sender_name,
                                modified_at: f.modified_at,
                            })
                            .collect();
                        view.taildrop_receiving_files = inbox
                            .receiving
                            .into_iter()
                            .map(|r| super::TaildropReceivingItem {
                                name: r.name,
                                size: (r.size >= 0).then_some(r.size as u64),
                                received_bytes: r.received_bytes.max(0) as u64,
                                sender_id: r.sender_id,
                                sender_name: r.sender_name,
                            })
                            .collect();
                        view.taildrop_receiving = view.taildrop_receiving_files.len() as u32;
                        view.updated_at = crate::util::now_unix();
                        inbox_notify.notify_one();
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
        let ping_state = state.clone();
        let ping_client = client.clone();
        let ping_task = tokio::spawn(async move {
            let start = tokio::time::Instant::now() + Duration::from_secs(3);
            let mut interval = tokio::time::interval_at(start, Duration::from_secs(20));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let targets: Vec<(String, String)> = {
                    let view = ping_state.lock();
                    if view.phase != MeshPhase::Connected {
                        continue;
                    }
                    let mut candidates: Vec<&MeshPeer> = view
                        .peers
                        .iter()
                        .filter(|p| p.online && p.dial_address(MeshProvider::Tailscale).is_some())
                        .collect();
                    candidates
                        .sort_by_key(|p| (!p.exit_selected, !p.active, p.latency_ms.is_some()));
                    candidates
                        .into_iter()
                        .take(8)
                        .filter_map(|p| {
                            p.dial_address(MeshProvider::Tailscale)
                                .map(|ip| (p.id.clone(), ip.to_string()))
                        })
                        .collect()
                };
                for (peer_id, ip) in targets {
                    if let Ok(Ok(resp)) =
                        tokio::time::timeout(Duration::from_secs(3), ping_client.ping(ip)).await
                        && resp.error.is_empty()
                    {
                        let mut view = ping_state.lock();
                        if view.phase == MeshPhase::Connected
                            && let Some(peer) = view.peers.iter_mut().find(|p| p.id == peer_id)
                        {
                            apply_ping_response(peer, &resp);
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            }
        });
        Ok(Self {
            forwards,
            services,
            child,
            client,
            state,
            notify,
            active_sends,
            task,
            inbox_task,
            ping_task,
            profile: p,
        })
    }
    pub(super) fn set_services(&self, rules: &[super::ServiceForward]) -> Result<()> {
        let addresses = &self.state.lock().addresses;
        if rules.iter().any(|r| {
            addresses
                .iter()
                .any(|a| a.parse::<std::net::IpAddr>().ok() == Some(r.target.ip()))
                && rules
                    .iter()
                    .any(|other| other.port == r.target.port() && other.protocol == r.protocol)
        }) {
            return Err(Error::config("服务转发不能指向本机组网监听地址"));
        }
        self.services.apply(rules);
        Ok(())
    }
    pub fn snapshot(&mut self) -> Result<MeshRuntimeView> {
        if self
            .child
            .try_wait()
            .map_err(|_| Error::other("读取 Tailscale 进程失败"))?
            .is_some()
        {
            return Err(Error::other("Tailscale 组网进程已退出"));
        }
        let mut s = self.state.lock().clone();
        s.routes = s
            .addresses
            .iter()
            .filter_map(|a| a.parse::<std::net::IpAddr>().ok())
            .map(|a| format!("{a}/{}", if a.is_ipv4() { 32 } else { 128 }))
            .collect();
        for p in &s.peers {
            s.routes.extend(
                p.addresses
                    .iter()
                    .filter_map(|a| a.parse::<std::net::IpAddr>().ok())
                    .map(|a| format!("{a}/{}", if a.is_ipv4() { 32 } else { 128 })),
            );
        }
        s.routes.extend(self.profile.remote_subnets.clone());
        s.routes.sort();
        s.routes.dedup();
        Ok(s)
    }
    pub async fn logout(&self) -> Result<()> {
        self.client.logout().await
    }
    pub async fn probe(&self, ip: String) -> Result<Option<f64>> {
        let p = tokio::time::timeout(Duration::from_secs(12), self.client.ping(ip.clone()))
            .await
            .map_err(|_| Error::other("组网探测超时"))??;
        if !p.error.is_empty() {
            return Err(Error::other("组网设备不可达"));
        }
        if let Some(peer) = self
            .state
            .lock()
            .peers
            .iter_mut()
            .find(|peer| peer.addresses.contains(&ip))
        {
            apply_ping_response(peer, &p);
        }
        Ok(Some(p.latency))
    }
    pub async fn send_taildrop(
        &self,
        transfer_id: String,
        peer_id: String,
        files: Vec<PathBuf>,
    ) -> Result<()> {
        let record_early_failure =
            |peer_name: String, file_names: Vec<String>, err: Error| -> Error {
                let now = crate::util::now_unix();
                {
                    let mut view = self.state.lock();
                    view.taildrop_sends.retain(|s| {
                        s.phase == super::TaildropSendPhase::Sending
                            || now.saturating_sub(s.updated_at) < 120
                    });
                    view.taildrop_sends.push(super::TaildropSendStatus {
                        transfer_id: transfer_id.clone(),
                        peer_id: peer_id.clone(),
                        peer_name,
                        file_names,
                        current_file_index: 0,
                        current_file_name: String::new(),
                        sent_bytes: 0,
                        total_bytes: 0,
                        phase: super::TaildropSendPhase::Failed,
                        error: Some(err.to_string()),
                        updated_at: now,
                    });
                }
                self.notify.notify_one();
                err
            };

        if files.is_empty() || files.len() > 64 {
            return Err(record_early_failure(
                String::new(),
                Vec::new(),
                Error::config("每次最多发送 1 至 64 个文件"),
            ));
        }
        let mut items = Vec::with_capacity(files.len());
        let mut total_bytes: u64 = 0;
        for path in files {
            let meta = match std::fs::metadata(&path) {
                Ok(m) => m,
                Err(_) => {
                    return Err(record_early_failure(
                        String::new(),
                        Vec::new(),
                        Error::config(format!("无法读取待发送文件：{}", path.display())),
                    ));
                }
            };
            if !meta.is_file() {
                return Err(record_early_failure(
                    String::new(),
                    Vec::new(),
                    Error::config(format!("Taildrop 仅支持发送普通文件：{}", path.display())),
                ));
            }
            let Some(name) = path
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|n| {
                    !n.is_empty()
                        && *n != "."
                        && *n != ".."
                        && !n.contains('/')
                        && !n.contains('\\')
                        && !n.contains('\0')
                        && n.len() <= 255
                })
                .map(str::to_owned)
            else {
                return Err(record_early_failure(
                    String::new(),
                    Vec::new(),
                    Error::config("待发送文件名无效"),
                ));
            };
            let size = meta.len();
            total_bytes = total_bytes.saturating_add(size);
            items.push((path, name, size));
        }
        let file_names: Vec<String> = items.iter().map(|(_, n, _)| n.clone()).collect();
        let peer_name = {
            let view = self.state.lock();
            if view.phase != MeshPhase::Connected {
                return Err(record_early_failure(
                    String::new(),
                    file_names,
                    Error::other("请先连接 Tailscale 网络后再发送文件"),
                ));
            }
            let Some(peer) = view.peers.iter().find(|p| p.id == peer_id) else {
                return Err(record_early_failure(
                    String::new(),
                    file_names,
                    Error::config("未找到目标设备"),
                ));
            };
            if !peer.online {
                return Err(record_early_failure(
                    peer.name.clone(),
                    file_names,
                    Error::other("目标设备当前不在线"),
                ));
            }
            if !peer.can_receive_files {
                return Err(record_early_failure(
                    peer.name.clone(),
                    file_names,
                    Error::other("目标设备当前不支持接收 Taildrop 文件"),
                ));
            }
            peer.name.clone()
        };

        let file_sizes: Vec<u64> = items.iter().map(|(_, _, s)| *s).collect();
        let first_name = file_names.first().cloned().unwrap_or_default();
        let now = crate::util::now_unix();
        {
            let mut view = self.state.lock();
            view.taildrop_sends.retain(|s| {
                s.phase == super::TaildropSendPhase::Sending
                    || now.saturating_sub(s.updated_at) < 120
            });
            if view.taildrop_sends.len() >= 16 {
                if let Some(pos) = view
                    .taildrop_sends
                    .iter()
                    .position(|s| s.phase != super::TaildropSendPhase::Sending)
                {
                    view.taildrop_sends.remove(pos);
                }
            }
            view.taildrop_sends.push(super::TaildropSendStatus {
                transfer_id: transfer_id.clone(),
                peer_id: peer_id.clone(),
                peer_name,
                file_names,
                current_file_index: 0,
                current_file_name: first_name,
                sent_bytes: 0,
                total_bytes,
                phase: super::TaildropSendPhase::Sending,
                error: None,
                updated_at: now,
            });
        }
        self.notify.notify_one();

        let cancel = tokio_util::sync::CancellationToken::new();
        self.active_sends
            .lock()
            .insert(transfer_id.clone(), cancel.clone());

        let client = self.client.clone();
        let state = self.state.clone();
        let notify = self.notify.clone();
        let active_sends = self.active_sends.clone();
        tokio::spawn(async move {
            let outcome = Self::run_taildrop_send(
                client,
                state.clone(),
                notify.clone(),
                transfer_id.clone(),
                peer_id,
                items,
                file_sizes,
                total_bytes,
                cancel.clone(),
            )
            .await;
            active_sends.lock().remove(&transfer_id);
            let mut view = state.lock();
            if let Some(entry) = view
                .taildrop_sends
                .iter_mut()
                .find(|s| s.transfer_id == transfer_id)
            {
                entry.updated_at = crate::util::now_unix();
                match outcome {
                    Ok(()) => {
                        entry.phase = super::TaildropSendPhase::Completed;
                        entry.sent_bytes = entry.total_bytes;
                        entry.error = None;
                    }
                    Err(err) => {
                        if cancel.is_cancelled() {
                            entry.phase = super::TaildropSendPhase::Canceled;
                            entry.error = None;
                        } else {
                            entry.phase = super::TaildropSendPhase::Failed;
                            entry.error = Some(err.to_string());
                        }
                    }
                }
            }
            notify.notify_one();
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_taildrop_send(
        client: Client,
        state: Arc<Mutex<MeshRuntimeView>>,
        notify: Arc<tokio::sync::Notify>,
        transfer_id: String,
        peer_id: String,
        items: Vec<(PathBuf, String, u64)>,
        file_sizes: Vec<u64>,
        total_bytes: u64,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::io::AsyncReadExt;

        const CHUNK_SIZE: usize = 16 * 1024 - 64;
        const MAX_IN_FLIGHT: u64 = 4 * 1024 * 1024;

        let (tx, rx) = tokio::sync::mpsc::channel::<TaildropSendClientMessage>(32);
        let outgoing_files = items
            .iter()
            .map(|(_, name, size)| TaildropOutgoingFile {
                name: name.clone(),
                size: i64::try_from(*size).unwrap_or(i64::MAX),
            })
            .collect();

        let acked = Arc::new(AtomicU64::new(0));
        let ack_notify = Arc::new(tokio::sync::Notify::new());
        let writer_stop = tokio_util::sync::CancellationToken::new();

        // Spawn the request-body writer before awaiting `send_taildrop_files(rx)`:
        // sing-box's SendTaildropFiles handler reads `Start` and file chunks
        // before sending any server message (which flushes HTTP/2 response headers).
        let writer_handle = tokio::spawn({
            let state = state.clone();
            let notify = notify.clone();
            let transfer_id = transfer_id.clone();
            let acked = acked.clone();
            let ack_notify = ack_notify.clone();
            let writer_stop = writer_stop.clone();
            let cancel = cancel.clone();
            async move {
                let start_sent = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(Error::other("已取消发送")),
                    _ = writer_stop.cancelled() => return Ok(()),
                    res = tx.send(TaildropSendClientMessage {
                        message: Some(TaildropSendClientBody::Start(TaildropSendStart {
                            endpoint_tag: "mesh-ts".into(),
                            peer_stable_id: peer_id,
                            files: outgoing_files,
                        })),
                    }) => res,
                };
                if start_sent.is_err() {
                    return Err(Error::other("Taildrop 发送流已关闭"));
                }

                let mut pushed_bytes: u64 = 0;
                let mut buf = vec![0u8; CHUNK_SIZE];

                for (idx, (path, name, _size)) in items.iter().enumerate() {
                    if writer_stop.is_cancelled() {
                        break;
                    }
                    {
                        let mut view = state.lock();
                        if let Some(entry) = view
                            .taildrop_sends
                            .iter_mut()
                            .find(|s| s.transfer_id == transfer_id)
                        {
                            entry.current_file_index = idx as u32;
                            entry.current_file_name = name.clone();
                            entry.updated_at = crate::util::now_unix();
                        }
                    }
                    notify.notify_one();

                    let mut file = tokio::fs::File::open(path)
                        .await
                        .map_err(|err| Error::other(format!("无法打开待发送文件 {name}：{err}")))?;
                    loop {
                        while pushed_bytes.saturating_sub(acked.load(Ordering::Acquire))
                            >= MAX_IN_FLIGHT
                        {
                            if writer_stop.is_cancelled() {
                                return Ok(());
                            }
                            tokio::select! {
                                biased;
                                _ = cancel.cancelled() => return Err(Error::other("已取消发送")),
                                _ = writer_stop.cancelled() => return Ok(()),
                                _ = ack_notify.notified() => {}
                                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                            }
                        }
                        if writer_stop.is_cancelled() {
                            return Ok(());
                        }
                        let n = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return Err(Error::other("已取消发送")),
                            _ = writer_stop.cancelled() => return Ok(()),
                            res = file.read(&mut buf) => res
                                .map_err(|err| Error::other(format!("读取文件 {name} 失败：{err}")))?,
                        };
                        if n == 0 {
                            break;
                        }
                        pushed_bytes = pushed_bytes.saturating_add(n as u64);
                        let msg = TaildropSendClientMessage {
                            message: Some(TaildropSendClientBody::Chunk(TaildropFileChunk {
                                data: buf[..n].to_vec(),
                            })),
                        };
                        let sent = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return Err(Error::other("已取消发送")),
                            _ = writer_stop.cancelled() => return Ok(()),
                            res = tx.send(msg) => res,
                        };
                        if sent.is_err() {
                            return Ok(());
                        }
                    }
                    let done_sent = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Err(Error::other("已取消发送")),
                        _ = writer_stop.cancelled() => return Ok(()),
                        res = tx.send(TaildropSendClientMessage {
                            message: Some(TaildropSendClientBody::FileDone(TaildropFileDone {})),
                        }) => res,
                    };
                    if done_sent.is_err() {
                        return Ok(());
                    }
                }
                Ok(())
            }
        });

        let open_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(Error::other("已取消发送")),
            res = client.send_taildrop_files(rx) => res,
        };
        let reader_res = match open_res {
            Ok(mut response_stream) => loop {
                let msg = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break Err(Error::other("已取消发送")),
                    next = response_stream.message() => next,
                };
                match msg {
                    Ok(Some(server_msg)) => match server_msg.message {
                        Some(TaildropSendServerBody::ReceivedBytes(n)) => {
                            acked.store(n.max(0) as u64, Ordering::Release);
                            ack_notify.notify_waiters();
                        }
                        Some(TaildropSendServerBody::Progress(progress)) => {
                            let idx = progress.file_index.max(0) as usize;
                            let prior: u64 = file_sizes.iter().take(idx).sum();
                            let current = progress.sent_bytes.max(0) as u64;
                            let total_sent = prior.saturating_add(current).min(total_bytes);
                            let mut view = state.lock();
                            if let Some(entry) = view
                                .taildrop_sends
                                .iter_mut()
                                .find(|s| s.transfer_id == transfer_id)
                            {
                                entry.current_file_index = idx as u32;
                                if let Some(name) = entry.file_names.get(idx) {
                                    entry.current_file_name = name.clone();
                                }
                                entry.sent_bytes = total_sent;
                                entry.updated_at = crate::util::now_unix();
                            }
                            notify.notify_one();
                        }
                        None => {}
                    },
                    Ok(None) => break Ok(()),
                    Err(status) => {
                        break Err(Error::other(format!(
                            "Taildrop 发送失败：{}",
                            status.message()
                        )));
                    }
                }
            },
            Err(err) => Err(err),
        };

        writer_stop.cancel();
        ack_notify.notify_waiters();
        let writer_res = writer_handle
            .await
            .map_err(|_| Error::other("Taildrop 发送任务异常退出"))?;
        reader_res?;
        writer_res
    }

    pub fn cancel_taildrop_send(&self, transfer_id: &str) {
        if let Some(token) = self.active_sends.lock().get(transfer_id).cloned() {
            token.cancel();
        }
        let mut view = self.state.lock();
        if let Some(entry) = view
            .taildrop_sends
            .iter_mut()
            .find(|s| s.transfer_id == transfer_id)
            && entry.phase == super::TaildropSendPhase::Sending
        {
            entry.phase = super::TaildropSendPhase::Canceled;
            entry.updated_at = crate::util::now_unix();
        }
        self.notify.notify_one();
    }

    pub async fn cancel_taildrop_receive(&self, sender_id: String, name: String) -> Result<()> {
        self.client.cancel_taildrop_receiving(sender_id, name).await
    }

    pub async fn mark_taildrop_read(&self) -> Result<()> {
        self.client.mark_taildrop_inbox_read().await
    }

    pub fn shutdown(&mut self) {
        for token in self.active_sends.lock().values() {
            token.cancel();
        }
        self.task.abort();
        self.inbox_task.abort();
        self.ping_task.abort();
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
impl Drop for Backend {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_uses_self_for_the_local_hostname_and_keeps_remote_peers_separate() {
        let local = Peer {
            id: "local".into(),
            hostname: "demo-laptop".into(),
            dns_name: "laptop.mesh.example.".into(),
            ..Default::default()
        };
        let remote = Peer {
            id: "peer".into(),
            hostname: "demo-tablet".into(),
            ..Default::default()
        };
        let mut view = MeshRuntimeView::default();
        for (hostname, expected) in [("demo-laptop", "demo-laptop"), ("", "laptop.mesh.example")] {
            EndpointStatus {
                self_peer: Some(Peer {
                    hostname: hostname.into(),
                    ..local.clone()
                }),
                groups: vec![Group {
                    peers: vec![local.clone(), remote.clone()],
                }],
                ..Default::default()
            }
            .apply_status(&mut view);
            assert_eq!(view.local_hostname, expected);
            assert_eq!(view.peers.len(), 1);
            assert_eq!(view.peers[0].id, remote.id);
        }
        EndpointStatus {
            groups: vec![Group {
                peers: vec![remote],
            }],
            ..Default::default()
        }
        .apply_status(&mut view);
        assert!(view.local_hostname.is_empty());
    }

    #[test]
    fn authentication_follows_backend_state_and_retires_old_links() {
        let mut view = MeshRuntimeView::default();
        let mut endpoint = EndpointStatus {
            state: "NeedsLogin".into(),
            ..Default::default()
        };
        endpoint.update_auth(&mut view);
        assert_eq!(view.phase, MeshPhase::NeedsLogin);
        assert!(view.login_url.is_none());
        endpoint.auth_url = "https://example.test/sign-in".into();
        for state in ["NoState", "NeedsLogin"] {
            endpoint.state = state.into();
            endpoint.update_auth(&mut view);
            assert_eq!(view.phase, MeshPhase::NeedsLogin);
            assert_eq!(view.login_url.as_ref(), Some(&endpoint.auth_url));
        }
        endpoint.state = "NeedsMachineAuth".into();
        endpoint.update_auth(&mut view);
        assert_eq!(view.phase, MeshPhase::NeedsApproval);
        assert!(view.login_url.is_none());
        endpoint.state = "Running".into();
        endpoint.update_auth(&mut view);
        assert_eq!(view.phase, MeshPhase::Connected);
        assert!(view.login_url.is_none());
        endpoint.state = "NeedsLogin".into();
        endpoint.auth_url = "http://example.test/sign-in".into();
        endpoint.update_auth(&mut view);
        assert!(view.login_url.is_none());
    }

    #[test]
    fn decoded_peer_distinguishes_offered_selected_and_expired_exits() {
        // Pinned wire fields 5, 6, 7, 12 and 13. A connected device alone is not an exit.
        let mut wire = vec![0x28, 1, 0x62, 1, b'p'];
        assert!(!MeshPeer::from(Peer::decode(&*wire).unwrap()).offers_exit);
        wire.extend([
            0x1a, 5, b'l', b'i', b'n', b'u', b'x', 0x72, 1, b'k', 0x38, 1,
        ]);
        let peer = MeshPeer::from(Peer::decode(&*wire).unwrap());
        assert!(peer.online && peer.offers_exit && !peer.exit_selected);
        assert_eq!(peer.os, "linux");
        assert!(peer.tailscale_ssh);
        wire.extend([0x30, 1]);
        assert!(MeshPeer::from(Peer::decode(&*wire).unwrap()).exit_selected);
        wire.extend([0x68, 1]);
        assert!(!MeshPeer::from(Peer::decode(&*wire).unwrap()).offers_exit);
    }

    #[test]
    fn startup_diagnostics_expose_only_fixed_messages() {
        let sensitive = "https://example.test/auth?token=fake-private-key";
        let log = format!(
            "login at {sensitive}\nFATAL start inbound/direct[mesh-dns]: listen udp 127.0.0.153:53: bind failed {sensitive}\n"
        );
        let failure = read_startup_failure(log.as_bytes()).unwrap();
        assert_eq!(failure, StartupFailure::DnsPort);
        assert!(!failure.message().contains("fake-private-key"));
        assert!(!failure.message().contains("example.test"));
        assert_eq!(read_startup_failure(sensitive.as_bytes()), None);
        assert_eq!(
            read_startup_failure(
                "FATAL start inbound/tun[mesh-tun]: create Wintun adapter: Access is denied.\n"
                    .as_bytes()
            ),
            Some(StartupFailure::DriverPermission)
        );
        assert_eq!(
            read_startup_failure("FATAL start inbound/tun[mesh-tun]: create adapter: A required privilege is not held by the client.\n".as_bytes()),
            Some(StartupFailure::DriverPrivilege)
        );
        assert_eq!(
            read_startup_failure("FATAL start inbound/tun[mesh-tun]: configure interface: The object already exists.\n".as_bytes()),
            Some(StartupFailure::DriverConflict)
        );
    }

    #[test]
    fn startup_diagnostics_drain_long_lines_and_keep_the_final_cause() {
        let log = format!(
            "{}\nFATAL start inbound/tun[mesh-tun]: Wintun initialization failed\n",
            "x".repeat(100_000)
        );
        assert_eq!(
            read_startup_failure(log.as_bytes()),
            Some(StartupFailure::Driver)
        );
    }

    #[test]
    fn telemetry_wire_decoding_and_cached_ping_retention() {
        let mut peer_wire = vec![
            0x62, 2, b'p', b'1', 0x28, 1, 0x40, 1, 0x48, 100, 0x50, 50, 0x58, 120,
        ];
        peer_wire.extend([0x80, 0x01, 99, 0x88, 0x01, 0x01]);
        let decoded_peer = Peer::decode(&*peer_wire).unwrap();
        let mesh_peer = MeshPeer::from(decoded_peer.clone());
        assert!(mesh_peer.active && mesh_peer.can_receive_files);
        assert_eq!(mesh_peer.rx_bytes, Some(100));
        assert_eq!(mesh_peer.tx_bytes, Some(50));
        assert_eq!(mesh_peer.key_expiry, Some(120));
        assert_eq!(mesh_peer.last_seen, Some(99));

        let mut ep_wire = vec![0x50, 1, 0x58, 1, 0x60, 2, 0x68, 1, 0x70, 3];
        let ep_bytes_len = peer_wire.len() as u8;
        let group_bytes_len = ep_bytes_len + 2;
        ep_wire.extend([0x42, group_bytes_len, 0x2a, ep_bytes_len]);
        ep_wire.extend(peer_wire);
        let status = EndpointStatus::decode(&*ep_wire).unwrap();
        assert!(status.key_auth);

        let mut view = MeshRuntimeView {
            peers: vec![MeshPeer {
                id: "p1".into(),
                online: true,
                latency_ms: Some(14.5),
                connection: Some("direct".into()),
                tunnel_proto: Some("udp".into()),
                endpoint: Some("203.0.113.18:41641".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        status.apply_status(&mut view);
        assert!(view.can_share_files);
        assert_eq!(
            (
                view.taildrop_waiting,
                view.taildrop_receiving,
                view.taildrop_unread
            ),
            (2, 1, 3)
        );
        assert_eq!(view.peers[0].latency_ms, Some(14.5));
        assert_eq!(
            view.peers[0].endpoint.as_deref(),
            Some("203.0.113.18:41641")
        );

        let mut offline_peer = decoded_peer;
        offline_peer.online = false;
        EndpointStatus {
            groups: vec![Group {
                peers: vec![offline_peer],
            }],
            ..Default::default()
        }
        .apply_status(&mut view);
        assert!(view.peers[0].latency_ms.is_none());
        assert!(view.peers[0].endpoint.is_none());

        let mut ping_derp = vec![0x09];
        ping_derp.extend(28.0_f64.to_le_bytes());
        ping_derp.extend([0x10, 0, 0x20, 21, 0x2a, 3, b'h', b'k', b'g']);
        let resp = PingResponse::decode(&*ping_derp).unwrap();
        apply_ping_response(&mut view.peers[0], &resp);
        assert_eq!(view.peers[0].connection.as_deref(), Some("relay"));
        assert_eq!(view.peers[0].tunnel_proto.as_deref(), Some("derp"));
        assert_eq!(view.peers[0].relay_region.as_deref(), Some("hkg"));
        assert!(view.peers[0].endpoint.is_none());

        apply_ping_response(
            &mut view.peers[0],
            &PingResponse {
                latency: 11.2,
                direct: false,
                peer_relay: "203.0.113.10:40000".into(),
                ..Default::default()
            },
        );
        assert_eq!(view.peers[0].tunnel_proto.as_deref(), Some("peer-relay"));
        assert_eq!(
            view.peers[0].endpoint.as_deref(),
            Some("203.0.113.10:40000")
        );
        assert!(view.peers[0].relay_region.is_none());

        apply_ping_response(
            &mut view.peers[0],
            &PingResponse {
                latency: 6.4,
                direct: true,
                endpoint: "[2001:db8::5]:41641".into(),
                ..Default::default()
            },
        );
        assert_eq!(view.peers[0].connection.as_deref(), Some("direct"));
        assert_eq!(view.peers[0].tunnel_proto.as_deref(), Some("udp"));
        assert_eq!(
            view.peers[0].endpoint.as_deref(),
            Some("[2001:db8::5]:41641")
        );
    }

    #[test]
    fn taildrop_protobuf_messages_round_trip() {
        let inbox = TaildropInboxProto {
            endpoint_tag: "mesh-ts".into(),
            files: vec![TaildropFileProto {
                name: "archive.tar.gz".into(),
                size: 4096,
                sender_name: "laptop.example.ts.net".into(),
                modified_at: 1_700_000_000,
            }],
            receiving: vec![TaildropReceivingFileProto {
                name: "photo.png".into(),
                size: 1024,
                received_bytes: 512,
                sender_id: "node-1".into(),
                sender_name: "phone.example.ts.net".into(),
            }],
        };
        let encoded = inbox.encode_to_vec();
        let decoded = TaildropInboxProto::decode(&*encoded).unwrap();
        assert_eq!(decoded, inbox);

        let send_start = TaildropSendClientMessage {
            message: Some(TaildropSendClientBody::Start(TaildropSendStart {
                endpoint_tag: "mesh-ts".into(),
                peer_stable_id: "peer-1".into(),
                files: vec![TaildropOutgoingFile {
                    name: "doc.pdf".into(),
                    size: 2048,
                }],
            })),
        };
        let decoded_start =
            TaildropSendClientMessage::decode(&*send_start.encode_to_vec()).unwrap();
        assert_eq!(decoded_start, send_start);

        let progress = TaildropSendServerMessage {
            message: Some(TaildropSendServerBody::Progress(
                TaildropSendProgressProto {
                    file_index: 0,
                    sent_bytes: 1024,
                    file_completed: false,
                },
            )),
        };
        let decoded_progress =
            TaildropSendServerMessage::decode(&*progress.encode_to_vec()).unwrap();
        assert_eq!(decoded_progress, progress);
    }

    #[tokio::test]
    async fn taildrop_send_does_not_deadlock_when_server_reads_before_headers() {
        use std::future::Future;
        use std::pin::Pin;
        use std::task::{Context as TaskContext, Poll};
        use tonic::codegen::{Service, http};
        use tonic::server::{Grpc, NamedService, StreamingService};

        #[derive(Clone)]
        struct MockSendTaildropSvc {
            received: Arc<Mutex<Vec<u8>>>,
        }

        impl StreamingService<TaildropSendClientMessage> for MockSendTaildropSvc {
            type Response = TaildropSendServerMessage;
            type ResponseStream = futures_util::stream::Iter<
                std::vec::IntoIter<std::result::Result<TaildropSendServerMessage, tonic::Status>>,
            >;
            type Future = Pin<
                Box<
                    dyn Future<
                            Output = std::result::Result<
                                tonic::Response<Self::ResponseStream>,
                                tonic::Status,
                            >,
                        > + Send,
                >,
            >;

            fn call(
                &mut self,
                req: tonic::Request<tonic::Streaming<TaildropSendClientMessage>>,
            ) -> Self::Future {
                let received = self.received.clone();
                Box::pin(async move {
                    // Mimic sing-box StartedService.SendTaildropFiles: read Start + Chunks + FileDone
                    // completely BEFORE returning Response (which flushes HTTP/2 response headers).
                    let mut stream = req.into_inner();
                    let first = stream.message().await?.unwrap();
                    let Some(TaildropSendClientBody::Start(start)) = first.message else {
                        return Err(tonic::Status::invalid_argument("missing start"));
                    };
                    assert_eq!(start.peer_stable_id, "peer-1");
                    assert_eq!(start.files.len(), 1);
                    let mut file_bytes = Vec::new();
                    loop {
                        let msg = stream.message().await?.unwrap();
                        match msg.message {
                            Some(TaildropSendClientBody::Chunk(chunk)) => {
                                file_bytes.extend_from_slice(&chunk.data);
                            }
                            Some(TaildropSendClientBody::FileDone(_)) => break,
                            _ => return Err(tonic::Status::invalid_argument("unexpected msg")),
                        }
                    }
                    let total = file_bytes.len() as i64;
                    *received.lock() = file_bytes;
                    let responses = vec![
                        Ok(TaildropSendServerMessage {
                            message: Some(TaildropSendServerBody::ReceivedBytes(total)),
                        }),
                        Ok(TaildropSendServerMessage {
                            message: Some(TaildropSendServerBody::Progress(
                                TaildropSendProgressProto {
                                    file_index: 0,
                                    sent_bytes: total,
                                    file_completed: true,
                                },
                            )),
                        }),
                    ];
                    Ok(tonic::Response::new(futures_util::stream::iter(responses)))
                })
            }
        }

        #[derive(Clone)]
        struct MockStartedService {
            received: Arc<Mutex<Vec<u8>>>,
        }

        impl NamedService for MockStartedService {
            const NAME: &'static str = "daemon.StartedService";
        }

        impl Service<http::Request<tonic::body::Body>> for MockStartedService {
            type Response = http::Response<tonic::body::Body>;
            type Error = std::convert::Infallible;
            type Future = Pin<
                Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>,
            >;

            fn poll_ready(
                &mut self,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<std::result::Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
                let svc = MockSendTaildropSvc {
                    received: self.received.clone(),
                };
                Box::pin(async move {
                    let mut grpc = Grpc::new(ProstCodec::<
                        TaildropSendServerMessage,
                        TaildropSendClientMessage,
                    >::default());
                    Ok(grpc.streaming(svc, req).await)
                })
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_svc = MockStartedService {
            received: received.clone(),
        };
        let server_task = tokio::spawn(async move {
            let incoming = tonic::transport::server::TcpIncoming::from(listener);
            tonic::transport::Server::builder()
                .add_service(server_svc)
                .serve_with_incoming_shutdown(incoming, async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });

        let temp_dir = tempfile::tempdir().unwrap();
        let file_path = temp_dir.path().join("payload.bin");
        let payload = vec![0xABu8; 64 * 1024 + 123];
        std::fs::write(&file_path, &payload).unwrap();

        let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let client = Client {
            channel,
            secret: "fixture-secret".into(),
        };
        let state = Arc::new(Mutex::new(MeshRuntimeView {
            taildrop_sends: vec![crate::mesh::TaildropSendStatus {
                transfer_id: "tx-1".into(),
                peer_id: "peer-1".into(),
                peer_name: "peer-one".into(),
                file_names: vec!["payload.bin".into()],
                current_file_index: 0,
                current_file_name: "payload.bin".into(),
                sent_bytes: 0,
                total_bytes: payload.len() as u64,
                phase: crate::mesh::TaildropSendPhase::Sending,
                error: None,
                updated_at: 0,
            }],
            ..Default::default()
        }));
        let notify = Arc::new(tokio::sync::Notify::new());
        let cancel = tokio_util::sync::CancellationToken::new();

        tokio::time::timeout(
            Duration::from_secs(5),
            Backend::run_taildrop_send(
                client,
                state.clone(),
                notify,
                "tx-1".into(),
                "peer-1".into(),
                vec![(file_path, "payload.bin".into(), payload.len() as u64)],
                vec![payload.len() as u64],
                payload.len() as u64,
                cancel,
            ),
        )
        .await
        .expect("Taildrop send must not deadlock")
        .unwrap();

        assert_eq!(*received.lock(), payload);
        assert_eq!(
            state.lock().taildrop_sends[0].sent_bytes,
            payload.len() as u64
        );

        let _ = shutdown_tx.send(());
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn taildrop_send_unblocks_writer_when_server_errors_mid_large_stream() {
        use std::future::Future;
        use std::pin::Pin;
        use std::task::{Context as TaskContext, Poll};
        use tonic::codegen::{Service, http};
        use tonic::server::{Grpc, NamedService, StreamingService};

        #[derive(Clone)]
        struct ErrorAfterStartSvc;

        impl StreamingService<TaildropSendClientMessage> for ErrorAfterStartSvc {
            type Response = TaildropSendServerMessage;
            type ResponseStream = futures_util::stream::Iter<
                std::vec::IntoIter<std::result::Result<TaildropSendServerMessage, tonic::Status>>,
            >;
            type Future = Pin<
                Box<
                    dyn Future<
                            Output = std::result::Result<
                                tonic::Response<Self::ResponseStream>,
                                tonic::Status,
                            >,
                        > + Send,
                >,
            >;

            fn call(
                &mut self,
                req: tonic::Request<tonic::Streaming<TaildropSendClientMessage>>,
            ) -> Self::Future {
                Box::pin(async move {
                    let mut stream = req.into_inner();
                    let first = stream.message().await?.unwrap();
                    assert!(matches!(
                        first.message,
                        Some(TaildropSendClientBody::Start(_))
                    ));
                    Err(tonic::Status::unavailable("peer unreachable"))
                })
            }
        }

        #[derive(Clone)]
        struct ErrorStartedService;

        impl NamedService for ErrorStartedService {
            const NAME: &'static str = "daemon.StartedService";
        }

        impl Service<http::Request<tonic::body::Body>> for ErrorStartedService {
            type Response = http::Response<tonic::body::Body>;
            type Error = std::convert::Infallible;
            type Future = Pin<
                Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>,
            >;

            fn poll_ready(
                &mut self,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<std::result::Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
                let svc = ErrorAfterStartSvc;
                Box::pin(async move {
                    let mut grpc = Grpc::new(ProstCodec::<
                        TaildropSendServerMessage,
                        TaildropSendClientMessage,
                    >::default());
                    Ok(grpc.streaming(svc, req).await)
                })
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let incoming = tonic::transport::server::TcpIncoming::from(listener);
            tonic::transport::Server::builder()
                .add_service(ErrorStartedService)
                .serve_with_incoming_shutdown(incoming, async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });

        let temp_dir = tempfile::tempdir().unwrap();
        let file_path = temp_dir.path().join("large-payload.bin");
        let payload = vec![0xCDu8; 1024 * 1024];
        std::fs::write(&file_path, &payload).unwrap();

        let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let client = Client {
            channel,
            secret: "fixture-secret".into(),
        };
        let state = Arc::new(Mutex::new(MeshRuntimeView {
            taildrop_sends: vec![crate::mesh::TaildropSendStatus {
                transfer_id: "tx-err".into(),
                peer_id: "peer-1".into(),
                peer_name: "peer-one".into(),
                file_names: vec!["large-payload.bin".into()],
                current_file_index: 0,
                current_file_name: "large-payload.bin".into(),
                sent_bytes: 0,
                total_bytes: payload.len() as u64,
                phase: crate::mesh::TaildropSendPhase::Sending,
                error: None,
                updated_at: 0,
            }],
            ..Default::default()
        }));
        let notify = Arc::new(tokio::sync::Notify::new());
        let cancel = tokio_util::sync::CancellationToken::new();

        let err = tokio::time::timeout(
            Duration::from_secs(5),
            Backend::run_taildrop_send(
                client,
                state,
                notify,
                "tx-err".into(),
                "peer-1".into(),
                vec![(file_path, "large-payload.bin".into(), payload.len() as u64)],
                vec![payload.len() as u64],
                payload.len() as u64,
                cancel,
            ),
        )
        .await
        .expect("Taildrop send must unblock writer on server error")
        .unwrap_err();
        assert!(
            err.to_string().contains("peer unreachable"),
            "unexpected error: {err}"
        );

        let _ = shutdown_tx.send(());
        let _ = server_task.await;
    }
}
