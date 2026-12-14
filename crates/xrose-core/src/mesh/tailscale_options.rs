//! Tailscale node options, control-plane proxy spec, and redacted UI summary.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TailscaleSshServerOptions {
    pub enabled: bool,
    pub disable_pty: bool,
    pub disable_sftp: bool,
    pub disable_forwarding: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TailscaleOptions {
    pub auth_key: super::MeshSecret,
    pub ephemeral: bool,
    pub advertise_tags: Vec<String>,
    pub ssh_server: TailscaleSshServerOptions,
    pub taildrop_directory: String,
    pub listen_port: u16,
    pub relay_server_port: Option<u16>,
    pub relay_server_static_endpoints: Vec<String>,
    pub control_proxy: super::MeshSecret,
    #[serde(default, skip_serializing)]
    pub clear_auth_key: bool,
    #[serde(default, skip_serializing)]
    pub clear_control_proxy: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TailscaleOptionsView {
    pub has_auth_key: bool,
    pub ephemeral: bool,
    pub advertise_tags: Vec<String>,
    pub ssh_server: TailscaleSshServerOptions,
    pub taildrop_directory: String,
    pub listen_port: u16,
    pub relay_server_port: Option<u16>,
    pub relay_server_static_endpoints: Vec<String>,
    pub has_control_proxy: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ControlProxySpec {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for ControlProxySpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlProxySpec")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "has_auth",
                &(!self.username.is_empty() || !self.password.is_empty()),
            )
            .finish()
    }
}

pub(crate) fn is_safe_taildrop_path(dir: &str) -> bool {
    let path = Path::new(dir);
    if !path.is_absolute() {
        return false;
    }
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::ParentDir => return false,
            Component::Normal(_) => has_normal = true,
            _ => {}
        }
    }
    if !has_normal {
        return false;
    }
    let normalized = dir.replace('\\', "/").to_ascii_lowercase();
    let trimmed = normalized.trim_end_matches('/');
    const UNIX_FORBIDDEN: &[&str] = &[
        "/etc", "/bin", "/sbin", "/usr", "/boot", "/proc", "/sys", "/dev", "/lib", "/lib64",
    ];
    for prefix in UNIX_FORBIDDEN {
        if trimmed == *prefix || trimmed.starts_with(&format!("{prefix}/")) {
            return false;
        }
    }
    let mut chars = trimmed.chars();
    if let (Some(drive), Some(':'), Some('/')) = (chars.next(), chars.next(), chars.next())
        && drive.is_ascii_alphabetic()
    {
        let rest = chars.as_str();
        for win_prefix in ["windows", "program files", "program files (x86)"] {
            if rest == win_prefix || rest.starts_with(&format!("{win_prefix}/")) {
                return false;
            }
        }
    }
    true
}

pub fn default_taildrop_directory(paths: &crate::paths::AppPaths) -> std::path::PathBuf {
    if std::env::var_os("XROSE_HOME").is_none()
        && !paths.is_portable_data()
        && let Some(downloads) =
            directories::UserDirs::new().and_then(|u| u.download_dir().map(|d| d.join("Taildrop")))
        && downloads.to_str().is_some_and(is_safe_taildrop_path)
    {
        return downloads;
    }
    paths.data_dir.join("taildrop")
}

impl TailscaleOptions {
    pub fn effective_taildrop_directory(
        &self,
        paths: &crate::paths::AppPaths,
    ) -> std::path::PathBuf {
        let trimmed = self.taildrop_directory.trim();
        if !trimmed.is_empty() {
            std::path::PathBuf::from(trimmed)
        } else {
            default_taildrop_directory(paths)
        }
    }

    pub fn summary(&self) -> TailscaleOptionsView {
        TailscaleOptionsView {
            has_auth_key: !self.auth_key.0.is_empty(),
            ephemeral: self.ephemeral,
            advertise_tags: self.advertise_tags.clone(),
            ssh_server: self.ssh_server.clone(),
            taildrop_directory: self.taildrop_directory.clone(),
            listen_port: self.listen_port,
            relay_server_port: self.relay_server_port,
            relay_server_static_endpoints: self.relay_server_static_endpoints.clone(),
            has_control_proxy: !self.control_proxy.0.is_empty(),
        }
    }

    pub(crate) fn parse_control_proxy(&self) -> Result<Option<ControlProxySpec>> {
        if self.control_proxy.0.is_empty() {
            return Ok(None);
        }
        let raw = self.control_proxy.0.trim();
        if raw.is_empty() || self.control_proxy.0.len() > 1024 {
            return Err(Error::config(
                "控制面代理地址无效，支持 socks5://、http:// 或 https://",
            ));
        }
        let u = url::Url::parse(raw).map_err(|_| {
            Error::config("控制面代理地址无效，支持 socks5://、http:// 或 https://")
        })?;
        let scheme = u.scheme();
        if !matches!(scheme, "socks5" | "socks5h" | "socks" | "http" | "https") {
            return Err(Error::config("控制面代理仅支持 socks5、http 或 https 协议"));
        }
        if !matches!(u.path(), "" | "/") || u.query().is_some() || u.fragment().is_some() {
            return Err(Error::config("控制面代理地址不能包含路径、查询参数或锚点"));
        }
        let raw_host = u
            .host_str()
            .map(|h| h.trim_matches(['[', ']']))
            .filter(|h| !h.is_empty())
            .ok_or_else(|| Error::config("控制面代理缺少主机地址"))?;
        if let Ok(ip) = raw_host.parse::<IpAddr>() {
            let invalid = match ip {
                IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
                IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
            };
            if invalid {
                return Err(Error::config("控制面代理主机地址无效"));
            }
        }
        let port = u
            .port_or_known_default()
            .or_else(|| matches!(scheme, "socks" | "socks5" | "socks5h").then_some(1080))
            .filter(|&p| p > 0)
            .ok_or_else(|| Error::config("控制面代理端口无效"))?;
        let username = percent_encoding::percent_decode_str(u.username())
            .decode_utf8()
            .map_err(|_| Error::config("控制面代理用户名编码无效"))?
            .into_owned();
        let password = match u.password() {
            Some(pw) => percent_encoding::percent_decode_str(pw)
                .decode_utf8()
                .map_err(|_| Error::config("控制面代理密码编码无效"))?
                .into_owned(),
            None => String::new(),
        };
        Ok(Some(ControlProxySpec {
            scheme: scheme.to_owned(),
            host: raw_host.to_owned(),
            port,
            username,
            password,
        }))
    }

    pub(super) fn validate(&self) -> Result<()> {
        if !self.auth_key.0.is_empty()
            && (self.auth_key.0.len() > 512
                || self.auth_key.0.trim() != self.auth_key.0
                || self
                    .auth_key
                    .0
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(Error::config(
                "Tailscale Auth Key 格式无效，不能包含空白或控制字符",
            ));
        }
        if self.advertise_tags.len() > 32 {
            return Err(Error::config("Tailscale 设备标签数量过多（最多 32 个）"));
        }
        for tag in &self.advertise_tags {
            let Some(rest) = tag.strip_prefix("tag:") else {
                return Err(Error::config(
                    "Tailscale 设备标签格式无效，必须以 tag: 开头且仅包含字母、数字和连字符",
                ));
            };
            if !(5..=64).contains(&tag.len())
                || !rest.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                || !rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                return Err(Error::config(
                    "Tailscale 设备标签格式无效，必须以 tag: 开头且仅包含字母、数字和连字符",
                ));
            }
        }
        if !self.taildrop_directory.is_empty() {
            let dir = &self.taildrop_directory;
            if dir.len() > 1024
                || dir.contains('$')
                || dir.contains('\0')
                || dir.chars().any(char::is_control)
                || !is_safe_taildrop_path(dir)
            {
                return Err(Error::config(
                    "Taildrop 接收目录必须是安全的本机绝对路径，不能包含环境变量或系统目录",
                ));
            }
        }
        if self.relay_server_port == Some(0) {
            return Err(Error::config("Peer Relay 监听端口必须大于 0"));
        }
        if self.listen_port == 53 || self.relay_server_port == Some(53) {
            return Err(Error::config(
                "Tailscale 监听或中继端口不能占用 DNS 端口 53",
            ));
        }
        if self.listen_port != 0 && self.relay_server_port == Some(self.listen_port) {
            return Err(Error::config(
                "Tailscale 监听端口与 Peer Relay 端口不能相同",
            ));
        }
        if self.relay_server_static_endpoints.len() > 32 {
            return Err(Error::config("Peer Relay 静态端点数量过多（最多 32 个）"));
        }
        if !self.relay_server_static_endpoints.is_empty() && self.relay_server_port.is_none() {
            return Err(Error::config(
                "配置 Peer Relay 静态端点时必须填写 Peer Relay 端口",
            ));
        }
        for endpoint in &self.relay_server_static_endpoints {
            let addr = endpoint.parse::<SocketAddr>().map_err(|_| {
                Error::config("Peer Relay 静态端点必须是有效的公网或局域网 IP:端口")
            })?;
            let valid_ip = match addr.ip() {
                IpAddr::V4(v4) => {
                    !v4.is_unspecified()
                        && !v4.is_loopback()
                        && !v4.is_multicast()
                        && !v4.is_broadcast()
                }
                IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_loopback() && !v6.is_multicast(),
            };
            if addr.port() == 0 || !valid_ip {
                return Err(Error::config(
                    "Peer Relay 静态端点必须是有效的公网或局域网 IP:端口",
                ));
            }
        }
        let _ = self.parse_control_proxy()?;
        Ok(())
    }
}
