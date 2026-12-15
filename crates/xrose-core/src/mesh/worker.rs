//! Private worker entry point. Credentials arrive through an inherited pipe.
use super::{
    MeshPhase, MeshProvider, MeshRuntimeView,
    ipc::{Bootstrap, WorkerCommand},
    platform::NetworkBaseline,
};
use crate::{Error, Result};
use std::io::{BufRead, Read, Write};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

fn publish(state: &MeshRuntimeView) {
    if let Ok(json) = serde_json::to_string(state) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "XROSE_MESH:{json}");
        let _ = out.flush();
    }
}
pub fn main() -> Result<()> {
    if !crate::system::privilege::is_elevated() {
        return Err(Error::other("组网工作进程需要特权助手启动"));
    }
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .take(262145)
        .read_line(&mut line)
        .map_err(|_| Error::other("读取组网启动请求失败"))?;
    if line.len() > 262144 {
        return Err(Error::other("组网请求过大"));
    }
    let boot: Bootstrap =
        serde_json::from_str(&line).map_err(|_| Error::other("组网启动请求无效"))?;
    drop(line);
    boot.profile.validate()?;
    let (sender, mut receiver) = tokio::sync::mpsc::channel(8);
    let stopping = CancellationToken::new();
    let reader_stop = stopping.clone();
    std::thread::spawn(move || read_commands(std::io::stdin().lock(), sender, reader_stop));
    let mut builder = if boot.profile.provider == MeshProvider::EasyTier
        && !boot.profile.easytier.device.multi_thread
    {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(2);
        builder
    };
    let runtime = builder
        .enable_all()
        .build()
        .map_err(|_| Error::other("组网运行时初始化失败"))?;
    let mut final_state = MeshRuntimeView {
        profile_id: boot.profile.id.clone(),
        provider: boot.profile.provider,
        phase: MeshPhase::Starting,
        ..Default::default()
    };
    publish(&final_state);
    let result=runtime.block_on(async {
        let Some(started) = stopping.run_until_cancelled(Backend::start(&boot)).await else {
            return Ok::<(), Error>(());
        };
        let mut backend = started?;
        let backend_notify = backend.notify_handle();
        let mut interval=tokio::time::interval(std::time::Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut dns_suffix=None;
        let mut dns_warning=None;
        let mut probe=None;
        let mut current_profile = boot.profile.clone();
        let baselines = BaselineReader::new(boot.baseline.proxy_tun_addresses.clone());
        let notify_throttle = std::time::Duration::from_millis(200);
        let mut last_notify_publish = std::time::Instant::now() - std::time::Duration::from_secs(1);
        let mut pending_notify_publish = false;
        loop {tokio::select!{
            command=receiver.recv()=> match command {
                Some(WorkerCommand::Stop)|None=>break,
                Some(WorkerCommand::Logout)=>{backend.logout().await?;break;}
                Some(WorkerCommand::SetForwards { id, rules }) => {
                    let result = backend.update_forwards(&mut current_profile, rules).await;
                    final_state.forward_update = Some(super::ForwardUpdate {
                        id,
                        error: result.err().map(|e| e.to_string()),
                    });
                    publish(&final_state);
                }
                Some(WorkerCommand::Probe{ip})=>{
                    let Some(result) = stopping.run_until_cancelled(backend.probe(ip.clone())).await else {
                        continue;
                    };
                    probe=Some(match result {Ok(latency_ms)=>super::MeshProbe{ip,success:true,latency_ms,detail:"设备可达".into()},Err(error)=>super::MeshProbe{ip,success:false,latency_ms:None,detail:error.to_string()}});
                    final_state.probe=probe.clone();publish(&final_state);
                }
                Some(WorkerCommand::SendTaildrop { transfer_id, peer_id, files }) => {
                    let _ = backend.send_taildrop(transfer_id, peer_id, files).await;
                    if let Ok(mut state) = backend.snapshot().await {
                        state.probe = probe.clone();
                        state.forward_update = final_state.forward_update.clone();
                        state.routes = final_state.routes.clone();
                        if state.error.is_none() { state.error = dns_warning.clone(); }
                        final_state = state;
                        publish(&final_state);
                        last_notify_publish = std::time::Instant::now();
                        pending_notify_publish = false;
                    }
                }
                Some(WorkerCommand::CancelTaildropSend { transfer_id }) => {
                    backend.cancel_taildrop_send(&transfer_id);
                }
                Some(WorkerCommand::CancelTaildropReceive { sender_id, file_name }) => {
                    let _ = backend.cancel_taildrop_receive(sender_id, file_name).await;
                }
                Some(WorkerCommand::MarkTaildropRead) => {
                    let _ = backend.mark_taildrop_read().await;
                }
            },
            _ = backend_notify.notified(), if !stopping.is_cancelled() => {
                if last_notify_publish.elapsed() >= notify_throttle {
                    pending_notify_publish = false;
                    if let Ok(mut state) = backend.snapshot().await {
                        state.probe = probe.clone();
                        state.forward_update = final_state.forward_update.clone();
                        state.routes = final_state.routes.clone();
                        if state.error.is_none() { state.error = dns_warning.clone(); }
                        final_state = state;
                        publish(&final_state);
                        last_notify_publish = std::time::Instant::now();
                    }
                } else {
                    pending_notify_publish = true;
                }
            },
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(last_notify_publish + notify_throttle)), if pending_notify_publish && !stopping.is_cancelled() => {
                pending_notify_publish = false;
                if let Ok(mut state) = backend.snapshot().await {
                    state.probe = probe.clone();
                    state.forward_update = final_state.forward_update.clone();
                    state.routes = final_state.routes.clone();
                    if state.error.is_none() { state.error = dns_warning.clone(); }
                    final_state = state;
                    publish(&final_state);
                    last_notify_publish = std::time::Instant::now();
                }
            },
            _ = interval.tick(), if !stopping.is_cancelled() => {
                let Some(result) = stopping.run_until_cancelled(backend.snapshot()).await else {
                    continue;
                };
                let mut state = result?;
                let Some(result) = stopping.run_until_cancelled(baselines.read()).await else {
                    continue;
                };
                let current = result?;
                state.probe=probe.clone();
                state.forward_update=final_state.forward_update.clone();
                if let Some(change)=current.connectivity_change(&boot.baseline){return Err(Error::other(format!("检测到{change}，已停止组网以保护现有联网通道")));}
                super::coexist::check_networks(&state.routes,&boot.baseline.protected)?;
                let other_routes=current.mesh_routes.iter().filter(|route| route.interface!=state.interface)
                    .filter(|route| route.cidr.parse::<ipnet::IpNet>().is_ok_and(|n| !n.addr().is_multicast() && n.addr()!=std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST) && !is_link_local(n.addr())))
                    .map(|route|route.cidr.clone()).collect::<Vec<_>>();
                super::coexist::check_networks(&state.routes,&other_routes)?;
                if !state.interface.is_empty(){
                    let installed=current.installed_routes(&state.interface)?;
                    for route in installed {
                        let Ok(net)=route.parse::<ipnet::IpNet>() else{continue;};
                        if net.prefix_len()==0{return Err(Error::other("组网尝试接管默认路由，已停止"));}
                        if net.addr().is_multicast() || net.addr()==std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST) || is_link_local(net.addr()){continue;}
                        super::coexist::check_networks(&[route.clone()],&boot.baseline.protected)?;
                        if state.provider==MeshProvider::Tailscale {
                            let mesh_space=["100.64.0.0/10".parse::<ipnet::IpNet>().unwrap(),"fd7a:115c:a1e0::/48".parse().unwrap(),super::TAILSCALE_TUN_NETWORK.parse().unwrap(),super::TAILSCALE_TUN_IPV6_NETWORK.parse().unwrap()];
                            let allowed=mesh_space.iter().chain(boot.profile.remote_subnets.iter().filter_map(|v|v.parse().ok()).collect::<Vec<ipnet::IpNet>>().iter()).any(|n|n.contains(&net.network())&&n.prefix_len()<=net.prefix_len());
                            if !allowed{return Err(Error::other("Tailscale 下发了未批准的远端网段，已断开；请在配置中明确添加该网段"));}
                        }
                        state.routes.push(net.trunc().to_string());
                    }
                }
                state.routes.sort();state.routes.dedup();
                if state.phase==MeshPhase::Connected && state.dns_suffix!=dns_suffix {
                    super::platform::cleanup_dns(&boot.directory)?;
                    dns_warning=None;
                    if let(Some(suffix),Some(address))=(&state.dns_suffix,&state.dns_address){
                        if let Err(error)=super::platform::set_dns(&boot.directory,&boot.profile.id,&state.interface,suffix,address) {
                            super::platform::cleanup_dns(&boot.directory)?;
                            dns_warning=Some(format!("系统组网域名解析未启用：{error}；可继续通过 IP 或应用代理访问"));
                        }
                    }
                    dns_suffix=state.dns_suffix.clone();
                }
                if state.error.is_none() { state.error=dns_warning.clone(); }
                final_state=state;publish(&final_state);
            }
        }}
        backend.shutdown().await;
        drop(backend);
        Ok::<(),Error>(())
    });
    let cleanup = super::platform::cleanup_dns(&boot.directory);
    let error = result.and(cleanup).err();
    final_state.finish(error.map(|e| e.to_string()));
    publish(&final_state);
    // Bound runtime teardown so stray blocking tasks inside third-party backends
    // cannot stall the worker until the helper's hard kill timeout.
    runtime.shutdown_timeout(std::time::Duration::from_millis(100));
    Ok(())
}

// This thread only reads network state. In particular, a Windows TUN query
// can still be waiting on the helper while StopAll is waiting for us to exit.
struct BaselineReader {
    requests: std::sync::mpsc::Sender<oneshot::Sender<Result<NetworkBaseline>>>,
}

impl BaselineReader {
    fn new(mut proxy_addresses: Vec<String>) -> Self {
        let (requests, incoming) = std::sync::mpsc::channel::<oneshot::Sender<_>>();
        std::thread::spawn(move || {
            for reply in incoming {
                if reply
                    .send(super::platform::worker_baseline(&mut proxy_addresses))
                    .is_err()
                {
                    break;
                }
            }
        });
        Self { requests }
    }

    async fn read(&self) -> Result<NetworkBaseline> {
        let (reply, result) = oneshot::channel();
        // A closed request channel also drops the reply sender.
        let _ = self.requests.send(reply);
        result
            .await
            .map_err(|_| Error::other("组网网络状态查询异常，请重新连接"))?
    }
}

fn read_commands(
    mut input: impl BufRead,
    sender: tokio::sync::mpsc::Sender<WorkerCommand>,
    stopping: CancellationToken,
) {
    loop {
        let mut line = String::new();
        if input
            .by_ref()
            .take(131_073)
            .read_line(&mut line)
            .unwrap_or(0)
            == 0
            || line.len() > 131_072
        {
            break;
        }
        match serde_json::from_str(&line) {
            Ok(WorkerCommand::Stop) => break,
            Ok(command) => {
                if sender.blocking_send(command).is_err() {
                    return;
                }
            }
            Err(_) => {}
        }
    }
    // Wake an in-flight status read or probe. Dropping the sender lets the
    // command loop finish any queued mutations before it closes the backend.
    stopping.cancel();
}
fn is_link_local(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(a) => a.is_link_local(),
        std::net::IpAddr::V6(a) => (a.segments()[0] & 0xffc0) == 0xfe80,
    }
}
enum Backend {
    EasyTier(super::easytier::Backend),
    Tailscale(super::tailscale::Backend),
}
impl Backend {
    async fn start(b: &Bootstrap) -> Result<Self> {
        #[cfg(windows)]
        {
            super::driver::load(&b.directory.join("wintun.dll"))?;
        }
        match b.profile.provider {
            MeshProvider::EasyTier => Ok(Self::EasyTier(
                super::easytier::Backend::start_with_exit(b.profile.clone(), b.exit_bridge.clone())
                    .await?,
            )),
            MeshProvider::Tailscale => Ok(Self::Tailscale(
                super::tailscale::Backend::start(
                    b.profile.clone(),
                    &b.directory,
                    b.tailscale_binary
                        .as_deref()
                        .ok_or_else(|| Error::binary("缺少组网组件"))?,
                    (b.sync_port, &b.sync_password.0),
                    b.exit_bridge.as_ref(),
                    b.taildrop_directory.as_deref(),
                )
                .await?,
            )),
        }
    }
    fn notify_handle(&self) -> std::sync::Arc<tokio::sync::Notify> {
        match self {
            Self::EasyTier(_) => std::sync::Arc::new(tokio::sync::Notify::new()),
            Self::Tailscale(t) => t.notify_handle(),
        }
    }
    async fn update_forwards(
        &mut self,
        current: &mut super::MeshProfile,
        rules: super::ForwardRules,
    ) -> Result<()> {
        let mut next = current.clone();
        rules.assign(&mut next);
        next.validate()?;
        if let Err(error) = self.set_forwards(&rules).await {
            self.set_forwards(&super::ForwardRules::from_profile(current))
                .await
                .map_err(|_| Error::other("未能恢复原转发监听，请释放冲突端口后重试"))?;
            return Err(error);
        }
        *current = next;
        Ok(())
    }
    async fn set_forwards(&mut self, rules: &super::ForwardRules) -> Result<()> {
        match self {
            Self::EasyTier(e) => e.set_forward_rules(rules).await,
            Self::Tailscale(t) => {
                t.forwards.apply(&rules.local).await?;
                t.set_services(&rules.services)
            }
        }
    }
    async fn shutdown(&mut self) {
        match self {
            Self::EasyTier(e) => e.shutdown().await,
            Self::Tailscale(t) => t.shutdown(),
        }
    }
    async fn snapshot(&mut self) -> Result<MeshRuntimeView> {
        match self {
            Self::EasyTier(e) => e.snapshot().await,
            Self::Tailscale(t) => t.snapshot(),
        }
    }
    async fn logout(&mut self) -> Result<()> {
        match self {
            Self::EasyTier(_) => Err(Error::other("EasyTier 使用共享网络密钥，请断开或删除配置")),
            Self::Tailscale(t) => t.logout().await,
        }
    }
    async fn probe(&mut self, ip: String) -> Result<Option<f64>> {
        match self {
            Self::EasyTier(_) => {
                let target = ip
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| Error::config("设备地址无效"))?;
                #[cfg(windows)]
                let mut command = {
                    let mut c = tokio::process::Command::new("ping.exe");
                    c.args(["-n", "1", "-w", "3000"]).creation_flags(0x08000000);
                    c
                };
                #[cfg(unix)]
                let mut command = {
                    let mut c = tokio::process::Command::new("ping");
                    c.args(["-n", "-c", "1"]);
                    c
                };
                command.arg(target.to_string()).kill_on_drop(true);
                let output =
                    tokio::time::timeout(std::time::Duration::from_secs(4), command.output())
                        .await
                        .map_err(|_| Error::other("设备探测超时"))?
                        .map_err(|_| Error::other("启动设备探测失败"))?;
                if output.status.success() {
                    let text = String::from_utf8_lossy(&output.stdout);
                    let latency = parse_ping_latency(&text);
                    Ok(latency)
                } else {
                    Err(Error::other("设备没有响应 ICMP，可能被对端防火墙阻止"))
                }
            }
            Self::Tailscale(t) => t.probe(ip).await,
        }
    }
    async fn send_taildrop(
        &self,
        transfer_id: String,
        peer_id: String,
        files: Vec<std::path::PathBuf>,
    ) -> Result<()> {
        match self {
            Self::EasyTier(_) => Err(Error::other("EasyTier 暂不支持 Taildrop 文件传输")),
            Self::Tailscale(t) => t.send_taildrop(transfer_id, peer_id, files).await,
        }
    }
    fn cancel_taildrop_send(&self, transfer_id: &str) {
        if let Self::Tailscale(t) = self {
            t.cancel_taildrop_send(transfer_id);
        }
    }
    async fn cancel_taildrop_receive(&self, sender_id: String, file_name: String) -> Result<()> {
        match self {
            Self::EasyTier(_) => Ok(()),
            Self::Tailscale(t) => t.cancel_taildrop_receive(sender_id, file_name).await,
        }
    }
    async fn mark_taildrop_read(&self) -> Result<()> {
        match self {
            Self::EasyTier(_) => Ok(()),
            Self::Tailscale(t) => t.mark_taildrop_read().await,
        }
    }
}

/// Parse per-packet RTT without confusing fractional replies with timeouts.
fn parse_ping_latency(output: &str) -> Option<f64> {
    let regex =
        regex::Regex::new(r"(?i)(?:time|时间|時間)\s*[=<]\s*(\d+(?:[.,]\d+)?)\s*(?:ms|毫秒)")
            .unwrap();
    regex
        .captures(output)
        .and_then(|capture| capture[1].replace(',', ".").parse::<f64>().ok())
        .filter(|latency| latency.is_finite() && *latency >= 0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_latency_accepts_fractional_integer_and_localized_replies() {
        for (output, expected) in [
            (
                "64 bytes from 192.0.2.1: icmp_seq=0 ttl=64 time=1.234 ms",
                1.234,
            ),
            ("Reply from 192.0.2.1: bytes=32 time=12ms TTL=64", 12.0),
            ("Reply from 192.0.2.1: bytes=32 time<1ms TTL=64", 1.0),
            ("来自 192.0.2.1 的回复: 字节=32 时间=2.5ms TTL=64", 2.5),
            ("64 bytes: time=0,123 ms", 0.123),
        ] {
            assert_eq!(parse_ping_latency(output), Some(expected));
        }
        for output in [
            "Request timeout",
            "100% packet loss",
            "time=-1 ms",
            "time=NaN ms",
        ] {
            assert_eq!(parse_ping_latency(output), None);
        }
    }

    #[tokio::test]
    async fn stop_and_pipe_close_interrupt_reads_and_preserve_queued_logout() {
        for ending in ["{\"action\":\"stop\"}\n{\"action\":\"logout\"}\n", ""] {
            let (sender, mut receiver) = tokio::sync::mpsc::channel(8);
            let stopping = CancellationToken::new();
            let (requests, incoming) = std::sync::mpsc::channel();
            let baselines = BaselineReader { requests };
            let read = stopping.run_until_cancelled(baselines.read());
            tokio::pin!(read);
            assert!(futures_util::poll!(&mut read).is_pending());
            let pending_reply = incoming.try_recv().unwrap();

            let commands = format!("{{\"action\":\"logout\"}}\n{ending}");
            let reader_stop = stopping.clone();
            std::thread::spawn(move || read_commands(commands.as_bytes(), sender, reader_stop))
                .join()
                .unwrap();
            assert!(matches!(
                futures_util::poll!(read),
                std::task::Poll::Ready(None)
            ));
            assert!(matches!(receiver.recv().await, Some(WorkerCommand::Logout)));
            assert!(receiver.recv().await.is_none());
            assert!(pending_reply.is_closed());
        }
    }
}
