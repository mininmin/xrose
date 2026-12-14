//! User-initiated UDP reachability and NAT classification, independent of the running core.
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use easytier::common::stun::StunInfoCollector;
use easytier_core::{
    connectivity::stun::UdpNatTypeDetector,
    host::dns::{DnsQuery, DnsRecordResolver, DnsResolver, DnsSrvRecord},
    socket::{
        SocketContext,
        tcp::{TcpConnectOptions, VirtualTcpSocket, VirtualTcpSocketFactory},
        udp::{UdpBindOptions, VirtualUdpSocket, VirtualUdpSocketFactory},
    },
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::settings::Language;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NatProbe {
    pub responding_servers: usize,
    pub classification: String,
    pub mapped_addresses: Vec<IpAddr>,
}

impl NatProbe {
    pub(crate) fn visible(&self, private: bool) -> Self {
        let mut result = self.clone();
        if private {
            result.mapped_addresses.clear();
        }
        result
    }

    pub fn summary(&self, lang: Language) -> String {
        if self.responding_servers == 0 {
            return match lang {
                Language::Zh => "未收到 STUN 响应，请检查 UDP 连通性后重试",
                Language::En => "No STUN reply. Check UDP connectivity and try again.",
            }
            .into();
        }
        let mut summary = match lang {
            Language::Zh => format!(
                "UDP 可达 · {} 个 STUN 服务响应 · NAT {}",
                self.responding_servers, self.classification
            ),
            Language::En => format!(
                "UDP reachable · {} STUN servers replied · NAT {}",
                self.responding_servers, self.classification
            ),
        };
        for address in &self.mapped_addresses {
            summary.push_str(&format!(" · {address}"));
        }
        summary
    }
}

struct TokioStunUdpSocket(tokio::net::UdpSocket);

#[async_trait]
impl VirtualUdpSocket for TokioStunUdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        self.0.send_to(data, addr).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.0.recv_from(buf).await
    }
}

struct StubTcpSocket;

impl AsyncRead for StubTcpSocket {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TCP STUN unsupported",
        )))
    }
}

impl AsyncWrite for StubTcpSocket {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TCP STUN unsupported",
        )))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl VirtualTcpSocket for StubTcpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TCP STUN unsupported",
        ))
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TCP STUN unsupported",
        ))
    }
}

#[derive(Default)]
struct TokioStunRuntime;

#[async_trait]
impl VirtualUdpSocketFactory for TokioStunRuntime {
    type Socket = TokioStunUdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        let addr = options
            .local_addr
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let socket = tokio::net::UdpSocket::bind(addr).await?;
        Ok(Arc::new(TokioStunUdpSocket(socket)))
    }
}

#[async_trait]
impl VirtualTcpSocketFactory for TokioStunRuntime {
    type Socket = StubTcpSocket;

    async fn connect_tcp(&self, _options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        anyhow::bail!("TCP STUN unsupported")
    }
}

#[async_trait]
impl DnsResolver for TokioStunRuntime {
    async fn resolve(&self, query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
        let ips = tokio::net::lookup_host((query.host.as_str(), 0))
            .await?
            .map(|addr| addr.ip())
            .collect();
        Ok(ips)
    }
}

#[async_trait]
impl DnsRecordResolver for TokioStunRuntime {
    async fn resolve_txt(&self, _query: DnsQuery) -> anyhow::Result<String> {
        anyhow::bail!("TXT DNS record resolution unsupported")
    }

    async fn resolve_srv(&self, _query: DnsQuery) -> anyhow::Result<Vec<DnsSrvRecord>> {
        anyhow::bail!("SRV DNS record resolution unsupported")
    }
}

pub async fn probe() -> NatProbe {
    let runtime = Arc::new(TokioStunRuntime);
    let detector = UdpNatTypeDetector::new(
        runtime.clone(),
        runtime,
        SocketContext::default(),
        StunInfoCollector::get_default_servers(),
        1,
    );
    match tokio::time::timeout(Duration::from_secs(8), detector.detect_nat_type(0)).await {
        Ok(Ok(result)) => NatProbe {
            classification: format!("{:?}", result.nat_type()),
            responding_servers: result.collect_available_stun_server().len(),
            mapped_addresses: result.public_ips(),
        },
        _ => NatProbe::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_summary_hides_observed_addresses() {
        let probe = NatProbe {
            responding_servers: 2,
            classification: "FullCone".into(),
            mapped_addresses: vec!["192.0.2.3".parse().unwrap(), "2001:db8::7".parse().unwrap()],
        };
        let private = probe.visible(true).summary(Language::Zh);
        assert!(private.contains("FullCone"));
        for ip in probe.mapped_addresses.iter() {
            assert!(!private.contains(&ip.to_string()));
            assert!(
                probe
                    .visible(false)
                    .summary(Language::En)
                    .contains(&ip.to_string())
            );
        }
    }
}
