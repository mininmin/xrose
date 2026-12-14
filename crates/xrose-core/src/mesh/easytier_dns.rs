//! Embedded scoped MagicDNS responder for EasyTier virtual networks.
use crate::{Error, Result};
use easytier::instance::factory::NativeCoreInstance;
use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{
        RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
};
use tokio_util::task::AbortOnDropHandle;

const DNS_TTL_SECS: u32 = 10;
const MAX_TCP_CLIENTS: usize = 32;
const TCP_READ_TIMEOUT: Duration = Duration::from_secs(3);

pub(super) struct MagicDnsServer {
    _udp: AbortOnDropHandle<()>,
    _tcp: AbortOnDropHandle<()>,
}

impl MagicDnsServer {
    pub(super) async fn start(
        listen: SocketAddr,
        zone: String,
        instance: Arc<NativeCoreInstance>,
    ) -> Result<Self> {
        let normalized_zone = normalize_zone(&zone);
        if !super::coexist::valid_suffix(&normalized_zone) {
            return Err(Error::config("EasyTier MagicDNS 域名后缀无效"));
        }
        let udp = UdpSocket::bind(listen)
            .await
            .map_err(|_| Error::other("EasyTier MagicDNS 端口已被占用"))?;
        let tcp = TcpListener::bind(listen)
            .await
            .map_err(|_| Error::other("EasyTier MagicDNS TCP 端口已被占用"))?;

        let udp_instance = instance.clone();
        let udp_zone = normalized_zone.clone();
        let udp_task = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, client)) = udp.recv_from(&mut buf).await else {
                    break;
                };
                let hosts = collect_hosts(&udp_instance).await;
                if let Some(reply) = resolve_query(&buf[..n], &udp_zone, &hosts) {
                    let _ = udp.send_to(&reply, client).await;
                }
            }
        }));

        let tcp_instance = instance;
        let tcp_zone = normalized_zone;
        let tcp_task = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    _ = clients.join_next(), if !clients.is_empty() => {}
                    accepted = tcp.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        if clients.len() >= MAX_TCP_CLIENTS {
                            continue;
                        }
                        let instance = tcp_instance.clone();
                        let zone = tcp_zone.clone();
                        clients.spawn(async move {
                            let _ = handle_tcp_client(stream, instance, zone).await;
                        });
                    }
                }
            }
        }));

        Ok(Self {
            _udp: udp_task,
            _tcp: tcp_task,
        })
    }
}

async fn handle_tcp_client(
    mut stream: TcpStream,
    instance: Arc<NativeCoreInstance>,
    zone: String,
) -> std::io::Result<()> {
    let len = tokio::time::timeout(TCP_READ_TIMEOUT, stream.read_u16())
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "dns timeout"))??;
    if len == 0 || len > 4096 {
        return Ok(());
    }
    let mut query = vec![0u8; usize::from(len)];
    tokio::time::timeout(TCP_READ_TIMEOUT, stream.read_exact(&mut query))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "dns timeout"))??;
    let hosts = collect_hosts(&instance).await;
    if let Some(reply) = resolve_query(&query, &zone, &hosts)
        && let Ok(reply_len) = u16::try_from(reply.len())
    {
        stream.write_all(&reply_len.to_be_bytes()).await?;
        stream.write_all(&reply).await?;
        stream.flush().await?;
    }
    Ok(())
}

type HostRecord = (String, Vec<Ipv4Addr>, Vec<Ipv6Addr>);

async fn collect_hosts(instance: &Arc<NativeCoreInstance>) -> Vec<HostRecord> {
    let node = instance.node_snapshot().await;
    let mut records = Vec::new();
    let self_v4 = node.ipv4_addr.map(|ip| ip.address()).into_iter().collect();
    let self_v6 = node.ipv6_addr.map(|ip| ip.address()).into_iter().collect();
    records.push((node.hostname, self_v4, self_v6));

    let my_peer_id = instance.peer_id();
    for raw_route in instance.route_snapshots().await {
        let route: easytier::proto::api::instance::Route = raw_route.into();
        if route.cost <= 0 || route.peer_id == my_peer_id {
            continue;
        }
        let v4 = route
            .ipv4_addr
            .and_then(|a| a.address)
            .map(Ipv4Addr::from)
            .into_iter()
            .collect();
        let v6 = route
            .ipv6_addr
            .and_then(|a| a.address)
            .map(Ipv6Addr::from)
            .into_iter()
            .collect();
        records.push((route.hostname, v4, v6));
    }
    records
}

fn normalize_zone(zone: &str) -> String {
    zone.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn sanitize_label(raw: &str) -> String {
    let label: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    label.trim_matches('-').to_ascii_lowercase()
}

pub(crate) fn resolve_query(
    request_bytes: &[u8],
    zone: &str,
    hosts: &[HostRecord],
) -> Option<Vec<u8>> {
    let request = Message::from_vec(request_bytes).ok()?;
    if request.message_type != MessageType::Query {
        return None;
    }

    let mut response = Message::response(request.id, request.op_code);
    response.metadata.authoritative = true;
    response.metadata.recursion_desired = request.recursion_desired;
    response.metadata.recursion_available = true;

    if request.queries.is_empty() {
        response.metadata.response_code = ResponseCode::FormErr;
        return response.to_vec().ok();
    }

    let query = request.queries[0].clone();
    response.add_query(query.clone());

    let qname = query
        .name()
        .to_ascii()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let zone = normalize_zone(zone);

    if qname == zone {
        response.metadata.response_code = ResponseCode::NoError;
        return response.to_vec().ok();
    }
    let Some(prefix) = qname.strip_suffix(&format!(".{zone}")) else {
        response.metadata.response_code = ResponseCode::Refused;
        return response.to_vec().ok();
    };
    if prefix.is_empty() || prefix.contains('.') {
        response.metadata.response_code = ResponseCode::NXDomain;
        return response.to_vec().ok();
    }

    let mut matched = Vec::new();
    for (hostname, v4s, v6s) in hosts {
        let raw_lower = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        let clean = sanitize_label(hostname);
        if (!raw_lower.is_empty() && raw_lower == prefix) || (!clean.is_empty() && clean == prefix)
        {
            matched.push((v4s, v6s));
        }
    }

    if matched.is_empty() {
        response.metadata.response_code = ResponseCode::NXDomain;
        return response.to_vec().ok();
    }

    response.metadata.response_code = ResponseCode::NoError;
    match query.query_type() {
        RecordType::A => {
            for (v4s, _) in matched {
                for &ip in v4s {
                    response.add_answer(Record::from_rdata(
                        query.name().clone(),
                        DNS_TTL_SECS,
                        RData::A(A(ip)),
                    ));
                }
            }
        }
        RecordType::AAAA => {
            for (_, v6s) in matched {
                for &ip in v6s {
                    response.add_answer(Record::from_rdata(
                        query.name().clone(),
                        DNS_TTL_SECS,
                        RData::AAAA(AAAA(ip)),
                    ));
                }
            }
        }
        _ => {}
    }

    response.to_vec().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{OpCode, Query};
    use hickory_proto::rr::Name;

    fn build_query(name: &str, rtype: RecordType) -> Vec<u8> {
        let mut msg = Message::new(0x4242, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_ascii(name).unwrap(), rtype));
        msg.to_vec().unwrap()
    }

    #[test]
    fn resolves_a_aaaa_nodata_nxdomain_and_refused_queries() {
        let hosts = vec![(
            "Edge Node_01".to_string(),
            vec![Ipv4Addr::new(10, 126, 126, 2)],
            vec![Ipv6Addr::new(0xfd00, 0x126, 0, 0, 0, 0, 0, 2)],
        )];

        let a_reply = Message::from_vec(
            &resolve_query(
                &build_query("edge-node-01.et.net.", RecordType::A),
                "et.net",
                &hosts,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(a_reply.response_code, ResponseCode::NoError);
        assert_eq!(
            a_reply.answers[0].data.ip_addr(),
            Some(std::net::IpAddr::V4(Ipv4Addr::new(10, 126, 126, 2)))
        );

        let aaaa_reply = Message::from_vec(
            &resolve_query(
                &build_query("EDGE-NODE-01.et.net.", RecordType::AAAA),
                "et.net",
                &hosts,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(aaaa_reply.response_code, ResponseCode::NoError);
        assert_eq!(
            aaaa_reply.answers[0].data.ip_addr(),
            Some(std::net::IpAddr::V6(Ipv6Addr::new(
                0xfd00, 0x126, 0, 0, 0, 0, 0, 2
            )))
        );

        let https_reply = Message::from_vec(
            &resolve_query(
                &build_query("edge-node-01.et.net.", RecordType::HTTPS),
                "et.net",
                &hosts,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(https_reply.response_code, ResponseCode::NoError);
        assert!(https_reply.answers.is_empty());

        let nx_reply = Message::from_vec(
            &resolve_query(
                &build_query("missing.et.net.", RecordType::A),
                "et.net",
                &hosts,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(nx_reply.response_code, ResponseCode::NXDomain);

        let deep_nx = Message::from_vec(
            &resolve_query(
                &build_query("sub.edge-node-01.et.net.", RecordType::A),
                "et.net",
                &hosts,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(deep_nx.response_code, ResponseCode::NXDomain);

        let refused = Message::from_vec(
            &resolve_query(
                &build_query("example.com.", RecordType::A),
                "et.net",
                &hosts,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(refused.response_code, ResponseCode::Refused);
    }

    #[tokio::test]
    async fn live_udp_and_tcp_magic_dns_server_resolves_local_hostname() {
        use crate::mesh::{MeshProfile, MeshSecret, easytier::configuration};
        use easytier::{common::config::ConfigLoader, instance::factory::create_native_instance};

        let profile = MeshProfile {
            hostname: "gw-alpha".into(),
            network_name: "fixture".into(),
            network_secret: MeshSecret("fixture".into()),
            peers: vec!["tcp://192.0.2.254:11010".into()],
            ipv4: "10.126.126.9/24".into(),
            ..Default::default()
        };
        let config = configuration(&profile).unwrap();
        config.set_peers(vec![]);
        config.set_listeners(vec![]);
        config.set_stun_servers(Some(vec![]));
        config.set_tcp_stun_servers(Some(vec![]));
        config.set_stun_servers_v6(Some(vec![]));
        let mut flags = config.get_flags();
        flags.no_tun = true;
        flags.disable_p2p = true;
        flags.disable_udp_hole_punching = true;
        flags.disable_tcp_hole_punching = true;
        flags.disable_upnp = true;
        config.set_flags(flags);
        let instance = create_native_instance(config).unwrap();
        instance.start().await.unwrap();

        let probe_udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = probe_udp.local_addr().unwrap().port();
        drop(probe_udp);
        let listen: SocketAddr = (Ipv4Addr::LOCALHOST, port).into();

        let _server = MagicDnsServer::start(listen, "corp.et.net".into(), instance.clone())
            .await
            .unwrap();

        let req = build_query("gw-alpha.corp.et.net.", RecordType::A);
        let client_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        client_udp.send_to(&req, listen).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = client_udp.recv_from(&mut buf).await.unwrap();
        let msg = Message::from_vec(&buf[..n]).unwrap();
        assert_eq!(msg.response_code, ResponseCode::NoError);
        assert_eq!(
            msg.answers[0].data.ip_addr(),
            Some(std::net::IpAddr::V4(Ipv4Addr::new(10, 126, 126, 9)))
        );

        let mut tcp = TcpStream::connect(listen).await.unwrap();
        tcp.write_all(&(req.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tcp.write_all(&req).await.unwrap();
        let reply_len = tcp.read_u16().await.unwrap();
        let mut tcp_buf = vec![0u8; usize::from(reply_len)];
        tcp.read_exact(&mut tcp_buf).await.unwrap();
        let tcp_msg = Message::from_vec(&tcp_buf).unwrap();
        assert_eq!(
            tcp_msg.answers[0].data.ip_addr(),
            Some(std::net::IpAddr::V4(Ipv4Addr::new(10, 126, 126, 9)))
        );
        instance.stop().await;
    }
}
