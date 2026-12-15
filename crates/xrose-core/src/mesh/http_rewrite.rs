//! Streaming HTTP/1.1 header-rewriting proxy for TCP port forwards and TailRemote bridges.

use super::HttpRewrite;
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader,
    },
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tokio_rustls::rustls;

const MAX_HEAD_BYTES: usize = 64 * 1024;
const STREAM_BUF_BYTES: usize = 16 * 1024;
const MAX_BRIDGE_CLIENTS: usize = 128;
const BRIDGE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct InsecureCertVerifier {
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl InsecureCertVerifier {
    fn new() -> Self {
        Self {
            supported: crate::ring_crypto_provider().signature_verification_algorithms,
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported.supported_schemes()
    }
}

async fn connect_upstream_tls(
    stream: TcpStream,
    target: SocketAddr,
    rewrite: &HttpRewrite,
) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let builder =
        rustls::ClientConfig::builder_with_provider(Arc::new(crate::ring_crypto_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| io::Error::other("TLS initialization failed"))?;
    let mut config = if rewrite.tls_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier::new()))
            .with_no_client_auth()
    } else {
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let sni = rewrite.sni_host(target);
    let server_name = rustls::pki_types::ServerName::try_from(sni)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS SNI"))?;
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(server_name, stream)
        .await
}

pub(crate) async fn proxy_http_tcp(
    client: TcpStream,
    remote: TcpStream,
    target: SocketAddr,
    rewrite: &HttpRewrite,
    cookie_scope: &str,
) -> io::Result<()> {
    if rewrite.upstream_tls {
        let tls = connect_upstream_tls(remote, target, rewrite).await?;
        proxy_http_stream(client, tls, target, rewrite, cookie_scope).await
    } else {
        proxy_http_stream(client, remote, target, rewrite, cookie_scope).await
    }
}

pub(crate) async fn serve_http_bridge(
    listener: TcpListener,
    target: SocketAddr,
    rewrite: HttpRewrite,
    cookie_scope: String,
) {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((client, _)) = accepted else { break; };
                let rewrite = rewrite.clone();
                let scope = cookie_scope.clone();
                clients.spawn(async move {
                    if let Ok(Ok(remote)) = tokio::time::timeout(
                        BRIDGE_CONNECT_TIMEOUT,
                        TcpStream::connect(target),
                    )
                    .await
                    {
                        let _ = proxy_http_tcp(client, remote, target, &rewrite, &scope).await;
                    }
                });
            }
        }
        while clients.len() >= MAX_BRIDGE_CLIENTS {
            if clients.join_next().await.is_none() {
                break;
            }
        }
    }
}

pub(crate) async fn proxy_http_stream<C, U>(
    client: C,
    upstream: U,
    target: SocketAddr,
    rewrite: &HttpRewrite,
    cookie_scope: &str,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    U: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut client_reader = BufReader::with_capacity(8192, client);
    let mut upstream_reader = BufReader::with_capacity(8192, upstream);
    let prefix = cookie_prefix(cookie_scope);
    let effective_host = rewrite.effective_host(target);
    let effective_origin = rewrite.effective_origin(target);

    loop {
        let Some(raw_req_head) = read_http_head(&mut client_reader).await? else {
            return Ok(());
        };
        let Ok(mut req) = parse_http_head(&raw_req_head) else {
            write_bad_request(client_reader.get_mut()).await?;
            return Ok(());
        };
        let Ok(req_framing) = parse_body_framing(&req.headers) else {
            write_bad_request(client_reader.get_mut()).await?;
            return Ok(());
        };

        let (method, version) = parse_request_line(&req.start_line);
        let client_close = wants_close(version, &req.headers);
        let is_upgrade =
            has_header_ci(&req.headers, "upgrade") && has_connection_token(&req.headers, "upgrade");

        if header_eq_ci(&req.headers, "expect", "100-continue") {
            client_reader
                .get_mut()
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await?;
            client_reader.get_mut().flush().await?;
            remove_header(&mut req.headers, "expect");
        }

        let incoming_host = first_header(&req.headers, "host").unwrap_or_default();
        rewrite_request_headers(
            &mut req.headers,
            rewrite,
            &incoming_host,
            &effective_host,
            &effective_origin,
            &prefix,
            is_upgrade,
        );

        let encoded_req = serialize_http_head(&req);
        upstream_reader.get_mut().write_all(&encoded_req).await?;
        match req_framing {
            BodyFraming::None => {}
            BodyFraming::ContentLength(len) if len > 0 => {
                stream_exact(&mut client_reader, upstream_reader.get_mut(), len).await?;
            }
            BodyFraming::ContentLength(_) => {}
            BodyFraming::Chunked => {
                stream_chunked(&mut client_reader, upstream_reader.get_mut()).await?;
            }
        }
        upstream_reader.get_mut().flush().await?;

        let (mut resp, server_close, raw_final_status, resp_framing) = loop {
            let Some(raw_resp_head) = read_http_head(&mut upstream_reader).await? else {
                return Ok(());
            };
            let resp = parse_http_head(&raw_resp_head)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP response"))?;
            let (resp_version, status) = parse_status_line(&resp.start_line)?;
            if (100..200).contains(&status) && status != 101 {
                client_reader.get_mut().write_all(&raw_resp_head).await?;
                client_reader.get_mut().flush().await?;
                continue;
            }
            let server_close = wants_close(resp_version, &resp.headers);
            let framing = parse_body_framing(&resp.headers).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid response framing")
            })?;
            break (resp, server_close, status, framing);
        };

        rewrite_response_headers(
            &mut resp.headers,
            rewrite,
            raw_final_status,
            &incoming_host,
            &effective_origin,
            &prefix,
        );

        let encoded_resp = serialize_http_head(&resp);
        client_reader.get_mut().write_all(&encoded_resp).await?;

        if raw_final_status == 101 && is_upgrade {
            client_reader.get_mut().flush().await?;
            let client_leftover = client_reader.buffer().to_vec();
            let upstream_leftover = upstream_reader.buffer().to_vec();
            let mut client_inner = client_reader.into_inner();
            let mut upstream_inner = upstream_reader.into_inner();
            if !client_leftover.is_empty() {
                upstream_inner.write_all(&client_leftover).await?;
                upstream_inner.flush().await?;
            }
            if !upstream_leftover.is_empty() {
                client_inner.write_all(&upstream_leftover).await?;
                client_inner.flush().await?;
            }
            let _ = tokio::io::copy_bidirectional(&mut client_inner, &mut upstream_inner).await;
            return Ok(());
        }

        let no_body = method.eq_ignore_ascii_case("HEAD")
            || raw_final_status == 204
            || raw_final_status == 304
            || (100..200).contains(&raw_final_status);
        if !no_body {
            match resp_framing {
                BodyFraming::None => {
                    tokio::io::copy(&mut upstream_reader, client_reader.get_mut()).await?;
                    client_reader.get_mut().flush().await?;
                    return Ok(());
                }
                BodyFraming::ContentLength(len) if len > 0 => {
                    stream_exact(&mut upstream_reader, client_reader.get_mut(), len).await?;
                }
                BodyFraming::ContentLength(_) => {}
                BodyFraming::Chunked => {
                    stream_chunked(&mut upstream_reader, client_reader.get_mut()).await?;
                }
            }
        }
        client_reader.get_mut().flush().await?;

        if client_close || server_close {
            return Ok(());
        }
    }
}

struct ParsedHttpHead {
    start_line: String,
    headers: Vec<(String, String)>,
}

enum BodyFraming {
    None,
    ContentLength(u64),
    Chunked,
}

async fn write_bad_request<W: AsyncWrite + Unpin>(writer: &mut W) -> io::Result<()> {
    writer
        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await?;
    writer.flush().await
}

async fn read_http_head<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(1024);
    loop {
        let prev_len = buf.len();
        let n = reader.read_until(b'\n', &mut buf).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete HTTP headers",
            ));
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header section exceeds limit",
            ));
        }
        let line = &buf[prev_len..];
        if line == b"\r\n" || line == b"\n" {
            if prev_len == 0 {
                // Skip optional leading empty CRLF per RFC 9112.
                buf.clear();
                continue;
            }
            return Ok(Some(buf));
        }
    }
}

fn parse_http_head(raw: &[u8]) -> std::result::Result<ParsedHttpHead, ()> {
    let text = std::str::from_utf8(raw).map_err(|_| ())?;
    let mut lines = text.lines();
    let start_line = lines.next().ok_or(())?.trim_end_matches('\r').to_owned();
    if start_line.is_empty() {
        return Err(());
    }
    let mut headers = Vec::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(());
        };
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(());
        }
        headers.push((trimmed_name.to_owned(), value.trim().to_owned()));
    }
    Ok(ParsedHttpHead {
        start_line,
        headers,
    })
}

fn serialize_http_head(head: &ParsedHttpHead) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.start_line.len() + head.headers.len() * 32 + 4);
    out.extend_from_slice(head.start_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in &head.headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn parse_request_line(start_line: &str) -> (&str, &str) {
    let mut parts = start_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let _target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");
    (method, version)
}

fn parse_status_line(start_line: &str) -> io::Result<(&str, u16)> {
    let mut parts = start_line.split_whitespace();
    let version = parts.next().unwrap_or("HTTP/1.1");
    let code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code"))?;
    Ok((version, code))
}

fn parse_body_framing(headers: &[(String, String)]) -> std::result::Result<BodyFraming, ()> {
    let mut chunked = false;
    let mut content_length: Option<u64> = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("transfer-encoding")
            && value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            let parsed = value.trim().parse::<u64>().map_err(|_| ())?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(());
            }
            content_length = Some(parsed);
        }
    }
    if chunked && content_length.is_some() {
        return Err(());
    }
    if chunked {
        Ok(BodyFraming::Chunked)
    } else if let Some(len) = content_length {
        Ok(BodyFraming::ContentLength(len))
    } else {
        Ok(BodyFraming::None)
    }
}

fn first_header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

fn has_header_ci(headers: &[(String, String)], name: &str) -> bool {
    headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
}

fn header_eq_ci(headers: &[(String, String)], name: &str, expected: &str) -> bool {
    headers
        .iter()
        .any(|(n, v)| n.eq_ignore_ascii_case(name) && v.trim().eq_ignore_ascii_case(expected))
}

fn has_connection_token(headers: &[(String, String)], token: &str) -> bool {
    headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("connection")
            && v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
    })
}

fn wants_close(version: &str, headers: &[(String, String)]) -> bool {
    if has_connection_token(headers, "close") {
        return true;
    }
    version.eq_ignore_ascii_case("HTTP/1.0") && !has_connection_token(headers, "keep-alive")
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
    headers.push((name.to_owned(), value));
}

fn remove_header(headers: &mut Vec<(String, String)>, name: &str) {
    headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
}

fn apply_custom_headers(headers: &mut Vec<(String, String)>, entries: &[super::HttpHeaderEntry]) {
    for entry in entries {
        let name = entry.name.trim();
        if name.is_empty() {
            continue;
        }
        match &entry.value {
            Some(value) => set_header(headers, name, value.clone()),
            None => remove_header(headers, name),
        }
    }
}

fn cookie_prefix(scope: &str) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in scope.as_bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("xrf_{hash:08x}_")
}

fn rewrite_url_authority(
    url_val: &str,
    expected_host: &str,
    target_origin: &str,
) -> Option<String> {
    let trimmed = url_val.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))
        .or_else(|| trimmed.strip_prefix("HTTPS://"))?;
    let split_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(split_idx);
    authority
        .eq_ignore_ascii_case(expected_host)
        .then(|| format!("{target_origin}{suffix}"))
}

fn rewrite_request_headers(
    headers: &mut Vec<(String, String)>,
    rewrite: &HttpRewrite,
    incoming_host: &str,
    effective_host: &str,
    effective_origin: &str,
    prefix: &str,
    is_upgrade: bool,
) {
    remove_header(headers, "proxy-connection");
    if !is_upgrade {
        remove_header(headers, "keep-alive");
    }
    set_header(headers, "Host", effective_host.to_owned());

    if rewrite.rewrite_origin && !incoming_host.is_empty() {
        for (name, value) in headers.iter_mut() {
            if name.eq_ignore_ascii_case("origin") {
                if let Some(rewritten) =
                    rewrite_url_authority(value, incoming_host, effective_origin)
                    && rewritten == effective_origin
                {
                    *value = rewritten;
                }
            } else if name.eq_ignore_ascii_case("referer") {
                if let Some(rewritten) =
                    rewrite_url_authority(value, incoming_host, effective_origin)
                {
                    *value = rewritten;
                }
            }
        }
    }

    if rewrite.isolate_cookies {
        for (name, value) in headers.iter_mut() {
            if name.eq_ignore_ascii_case("cookie") {
                let mut filtered = Vec::new();
                for pair in value.split(';') {
                    let pair = pair.trim();
                    if let Some((cname, cval)) = pair.split_once('=') {
                        let cname = cname.trim();
                        if let Some(stripped) = cname.strip_prefix(prefix)
                            && !stripped.is_empty()
                        {
                            filtered.push(format!("{stripped}={cval}"));
                        }
                    }
                }
                *value = filtered.join("; ");
            }
        }
        headers.retain(|(name, value)| !(name.eq_ignore_ascii_case("cookie") && value.is_empty()));
    }

    apply_custom_headers(headers, &rewrite.request_headers);
}

fn strip_secure_cookie_attr(raw: &str) -> String {
    let mut parts = raw.split(';');
    let Some(first) = parts.next() else {
        return String::new();
    };
    let mut kept = vec![first.trim().to_owned()];
    for attr in parts {
        let trimmed = attr.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("secure") {
            continue;
        }
        kept.push(trimmed.to_owned());
    }
    kept.join("; ")
}

fn rewrite_response_headers(
    headers: &mut Vec<(String, String)>,
    rewrite: &HttpRewrite,
    status: u16,
    incoming_host: &str,
    effective_origin: &str,
    prefix: &str,
) {
    remove_header(headers, "keep-alive");

    if rewrite.isolate_cookies || rewrite.upstream_tls {
        for (name, value) in headers.iter_mut() {
            if !name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            if rewrite.upstream_tls {
                *value = strip_secure_cookie_attr(value);
            }
            if rewrite.isolate_cookies {
                if let Some((first, rest)) = value.split_once(';') {
                    if let Some((cname, cval)) = first.split_once('=') {
                        *value = format!("{prefix}{}={cval};{rest}", cname.trim());
                    }
                } else if let Some((cname, cval)) = value.split_once('=') {
                    *value = format!("{prefix}{}={cval}", cname.trim());
                }
            }
        }
    }

    if rewrite.rewrite_origin && (300..400).contains(&status) && !incoming_host.is_empty() {
        let local_origin = format!("http://{incoming_host}");
        for (name, value) in headers.iter_mut() {
            if name.eq_ignore_ascii_case("location") {
                if let Some(rewritten) =
                    rewrite_location_prefix(value, effective_origin, &local_origin)
                {
                    *value = rewritten;
                }
            }
        }
    }

    apply_custom_headers(headers, &rewrite.response_headers);
}

fn rewrite_location_prefix(
    location: &str,
    effective_origin: &str,
    local_origin: &str,
) -> Option<String> {
    let trimmed = location.trim();
    if trimmed.len() < effective_origin.len() {
        return None;
    }
    let (head, tail) = trimmed.split_at(effective_origin.len());
    if !head.eq_ignore_ascii_case(effective_origin) {
        return None;
    }
    if tail.is_empty() || tail.starts_with(['/', '?', '#']) {
        Some(format!("{local_origin}{tail}"))
    } else {
        None
    }
}

async fn stream_exact<R, W>(reader: &mut R, writer: &mut W, mut remaining: u64) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; STREAM_BUF_BYTES];
    while remaining > 0 {
        let max_read = (remaining as usize).min(buf.len());
        let n = reader.read(&mut buf[..max_read]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in HTTP body",
            ));
        }
        writer.write_all(&buf[..n]).await?;
        remaining -= n as u64;
    }
    Ok(())
}

async fn stream_chunked<R, W>(reader: &mut R, writer: &mut W) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let mut size_line = Vec::new();
        let n = reader.read_until(b'\n', &mut size_line).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in chunk size",
            ));
        }
        let line_str = std::str::from_utf8(&size_line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk header"))?;
        let hex_part = line_str.split(';').next().unwrap_or("").trim();
        let chunk_size = u64::from_str_radix(hex_part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        writer.write_all(&size_line).await?;

        if chunk_size == 0 {
            loop {
                let mut trailer = Vec::new();
                let t = reader.read_until(b'\n', &mut trailer).await?;
                if t == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF in chunk trailers",
                    ));
                }
                writer.write_all(&trailer).await?;
                if trailer == b"\r\n" || trailer == b"\n" {
                    return Ok(());
                }
            }
        }

        stream_exact(reader, writer, chunk_size).await?;
        let mut term = Vec::with_capacity(2);
        let b1 = reader.read_u8().await?;
        term.push(b1);
        if b1 == b'\r' {
            let b2 = reader.read_u8().await?;
            if b2 != b'\n' {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid chunk terminator",
                ));
            }
            term.push(b2);
        } else if b1 != b'\n' {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid chunk terminator",
            ));
        }
        writer.write_all(&term).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::HttpHeaderEntry;

    #[tokio::test]
    async fn rewrites_headers_origin_location_and_preserves_keepalive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let rewrite = HttpRewrite {
            upstream_tls: false,
            tls_insecure: false,
            host: "app.internal:8080".into(),
            rewrite_origin: true,
            isolate_cookies: false,
            request_headers: vec![
                HttpHeaderEntry {
                    name: "X-Added".into(),
                    value: Some("yes".into()),
                },
                HttpHeaderEntry {
                    name: "X-Drop-Req".into(),
                    value: None,
                },
            ],
            response_headers: vec![
                HttpHeaderEntry {
                    name: "X-Resp-Add".into(),
                    value: Some("ok".into()),
                },
                HttpHeaderEntry {
                    name: "Server".into(),
                    value: None,
                },
            ],
        };

        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut sock);

            // Request 1: same-origin Origin & Referer -> rewritten, 302 Location -> rewritten
            let head1 =
                String::from_utf8(read_http_head(&mut reader).await.unwrap().unwrap()).unwrap();
            assert!(head1.contains("Host: app.internal:8080\r\n"));
            assert!(head1.contains("Origin: http://app.internal:8080\r\n"));
            assert!(head1.contains("Referer: http://app.internal:8080/login?next=1\r\n"));
            assert!(head1.contains("X-Added: yes\r\n"));
            assert!(!head1.contains("X-Drop-Req"));

            reader
                .get_mut()
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: http://app.internal:8080/home\r\nServer: mock\r\nContent-Length: 0\r\n\r\n",
                )
                .await
                .unwrap();

            // Request 2 on same keep-alive connection: foreign Origin preserved (CSRF safety)
            let head2 =
                String::from_utf8(read_http_head(&mut reader).await.unwrap().unwrap()).unwrap();
            assert!(head2.contains("Origin: https://evil.example\r\n"));
            let mut body = [0u8; 5];
            reader.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"hello");

            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let bridge = tokio::spawn(serve_http_bridge(
            proxy_listener,
            target,
            rewrite,
            "scope-a".into(),
        ));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req1 = format!(
            "GET /a HTTP/1.1\r\nHost: {proxy_addr}\r\nOrigin: http://{proxy_addr}\r\nReferer: http://{proxy_addr}/login?next=1\r\nX-Drop-Req: bye\r\n\r\n"
        );
        client.write_all(req1.as_bytes()).await.unwrap();
        let mut client_reader = BufReader::new(&mut client);
        let resp1 =
            String::from_utf8(read_http_head(&mut client_reader).await.unwrap().unwrap()).unwrap();
        assert!(resp1.contains(&format!("Location: http://{proxy_addr}/home\r\n")));
        assert!(resp1.contains("X-Resp-Add: ok\r\n"));
        assert!(!resp1.contains("Server:"));

        let req2 = format!(
            "POST /b HTTP/1.1\r\nHost: {proxy_addr}\r\nOrigin: https://evil.example\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
        );
        client_reader
            .get_mut()
            .write_all(req2.as_bytes())
            .await
            .unwrap();
        let resp2 =
            String::from_utf8(read_http_head(&mut client_reader).await.unwrap().unwrap()).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 200 OK"));
        let mut resp_body = [0u8; 2];
        client_reader.read_exact(&mut resp_body).await.unwrap();
        assert_eq!(&resp_body, b"ok");

        upstream_task.await.unwrap();
        bridge.abort();
    }

    #[tokio::test]
    async fn streams_chunked_request_and_chunked_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut sock);
            let _head = read_http_head(&mut reader).await.unwrap().unwrap();
            let mut forwarded = Vec::new();
            stream_chunked(&mut reader, &mut forwarded).await.unwrap();
            let text = String::from_utf8(forwarded).unwrap();
            assert!(text.contains("5\r\nhello\r\n0\r\n\r\n"));
            reader
                .get_mut()
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nworld!\r\n0\r\nX-Trailer: 1\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let (client_end, proxy_client) = tokio::io::duplex(4096);
        let upstream_stream = TcpStream::connect(target).await.unwrap();
        let proxy_task = tokio::spawn(async move {
            proxy_http_stream(
                proxy_client,
                upstream_stream,
                target,
                &HttpRewrite::default(),
                "chunked",
            )
            .await
            .unwrap();
        });

        let mut client = client_end;
        client
            .write_all(
                b"POST /up HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        let reply_str = String::from_utf8(reply).unwrap();
        assert!(reply_str.contains("6\r\nworld!\r\n0\r\nX-Trailer: 1\r\n\r\n"));
        upstream_task.await.unwrap();
        proxy_task.await.unwrap();
    }

    #[tokio::test]
    async fn isolates_cookies_per_scope_and_strips_secure_for_tls() {
        let (client_a, proxy_a) = tokio::io::duplex(4096);
        let (up_a, mut srv_a) = tokio::io::duplex(4096);
        let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let rewrite = HttpRewrite {
            upstream_tls: true,
            isolate_cookies: true,
            ..Default::default()
        };
        let rewrite_a = rewrite.clone();
        let task_a = tokio::spawn(async move {
            proxy_http_stream(client_a, up_a, target, &rewrite_a, "peer-a")
                .await
                .unwrap();
        });

        let prefix_a = cookie_prefix("peer-a");
        let prefix_b = cookie_prefix("peer-b");
        assert_ne!(prefix_a, prefix_b);

        let srv_task = tokio::spawn(async move {
            let mut reader = BufReader::new(&mut srv_a);
            let head =
                String::from_utf8(read_http_head(&mut reader).await.unwrap().unwrap()).unwrap();
            assert!(head.contains("Cookie: sid=alpha\r\n"));
            assert!(!head.contains("beta"));
            reader
                .get_mut()
                .write_all(
                    b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=alpha; Path=/; Secure; HttpOnly\r\nContent-Length: 0\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let mut c = proxy_a;
        c.write_all(
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nCookie: {prefix_a}sid=alpha; {prefix_b}sid=beta\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).await.unwrap();
        let resp_text = String::from_utf8(resp).unwrap();
        assert!(resp_text.contains(&format!(
            "Set-Cookie: {prefix_a}sid=alpha; Path=/; HttpOnly\r\n"
        )));
        assert!(!resp_text.contains("Secure"));
        srv_task.await.unwrap();
        task_a.await.unwrap();
    }

    #[tokio::test]
    async fn passes_through_101_websocket_upgrade_bidirectionally() {
        let (mut client_end, proxy_client) = tokio::io::duplex(4096);
        let (proxy_up, mut server_end) = tokio::io::duplex(4096);
        let target: SocketAddr = "192.0.2.2:8080".parse().unwrap();
        let rewrite = HttpRewrite {
            host: "ws.internal".into(),
            rewrite_origin: true,
            ..Default::default()
        };
        let proxy_task = tokio::spawn(async move {
            proxy_http_stream(proxy_client, proxy_up, target, &rewrite, "ws")
                .await
                .unwrap();
        });

        let server_task = tokio::spawn(async move {
            let mut reader = BufReader::new(&mut server_end);
            let head =
                String::from_utf8(read_http_head(&mut reader).await.unwrap().unwrap()).unwrap();
            assert!(head.contains("Host: ws.internal\r\n"));
            assert!(head.contains("Origin: http://ws.internal\r\n"));
            assert!(head.contains("Upgrade: websocket\r\n"));
            reader
                .get_mut()
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                )
                .await
                .unwrap();
            let mut frame = [0u8; 4];
            reader.read_exact(&mut frame).await.unwrap();
            assert_eq!(&frame, b"PING");
            reader.get_mut().write_all(b"PONG").await.unwrap();
        });

        client_end
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nOrigin: http://127.0.0.1:9000\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        let mut client_reader = BufReader::new(&mut client_end);
        let resp =
            String::from_utf8(read_http_head(&mut client_reader).await.unwrap().unwrap()).unwrap();
        assert!(resp.starts_with("HTTP/1.1 101 Switching Protocols"));
        client_reader.get_mut().write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        client_reader.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"PONG");
        drop(client_end);
        server_task.await.unwrap();
        proxy_task.await.unwrap();
    }

    #[tokio::test]
    async fn answers_100_continue_and_strips_expect_upstream() {
        let (mut client_end, proxy_client) = tokio::io::duplex(4096);
        let (proxy_up, mut server_end) = tokio::io::duplex(4096);
        let target: SocketAddr = "192.0.2.3:80".parse().unwrap();
        let proxy_task = tokio::spawn(async move {
            proxy_http_stream(
                proxy_client,
                proxy_up,
                target,
                &HttpRewrite::default(),
                "exp",
            )
            .await
            .unwrap();
        });

        let server_task = tokio::spawn(async move {
            let mut reader = BufReader::new(&mut server_end);
            let head =
                String::from_utf8(read_http_head(&mut reader).await.unwrap().unwrap()).unwrap();
            assert!(!head.contains("Expect:"));
            let mut body = [0u8; 6];
            reader.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"upload");
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });

        client_end
            .write_all(
                b"PUT /file HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nContent-Length: 6\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut client_reader = BufReader::new(&mut client_end);
        let interim =
            String::from_utf8(read_http_head(&mut client_reader).await.unwrap().unwrap()).unwrap();
        assert!(interim.starts_with("HTTP/1.1 100 Continue"));
        client_reader.get_mut().write_all(b"upload").await.unwrap();
        let final_resp =
            String::from_utf8(read_http_head(&mut client_reader).await.unwrap().unwrap()).unwrap();
        assert!(final_resp.starts_with("HTTP/1.1 201 Created"));
        server_task.await.unwrap();
        proxy_task.await.unwrap();
    }
}
