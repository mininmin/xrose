//! Optional external TailRemote host integration (downloaded on demand, never statically linked).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::paths::AppPaths;
use crate::{Error, Result};

pub const VERSION: &str = "2.1.0";
pub const DEFAULT_PORT: u16 = 7443;
pub const DEFAULT_DIRECT_PORT: u16 = 7444;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TailRemoteStatus {
    pub host_supported: bool,
    pub download_supported: bool,
    pub installed: bool,
    pub managed: bool,
    pub version: Option<String>,
    pub running: bool,
    pub direct_enabled: bool,
    pub url: Option<String>,
    pub direct_url: Option<String>,
    pub direct_urls: Vec<String>,
    pub port: Option<u16>,
    pub needs_permission: bool,
    pub detail: Option<String>,
    pub error: Option<String>,
}

pub fn release_asset() -> Option<(&'static str, &'static str)> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Some((
            "TailRemote-2.1.0-windows-x64.zip",
            "67fe36f4b7b845783349549b4cbf426e1db182439bc975a5def16dafd417dab6",
        )),
        ("macos", "aarch64") => Some((
            "TailRemote-2.1.0-arm64.zip",
            "3f8b22affcfd2f000ec3422c2941770bf74dd6f224bb820fd319bad13418ad12",
        )),
        _ => None,
    }
}

pub fn host_supported() -> bool {
    release_asset().is_some()
        || (cfg!(target_os = "linux")
            && cfg!(target_arch = "x86_64")
            && find_system_binary().is_some())
}

fn find_in_dir_recursive(dir: &Path, names: &[&str], depth: usize) -> Option<PathBuf> {
    if depth > 4 || !dir.is_dir() {
        return None;
    }
    let entries = std::fs::read_dir(dir).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            if let Some(file_name) = path.file_name().and_then(|s| s.to_str())
                && names.iter().any(|n| n.eq_ignore_ascii_case(file_name))
            {
                return Some(path);
            }
        } else if path.is_dir() {
            subdirs.push(path);
        }
    }
    for sub in subdirs {
        if let Some(found) = find_in_dir_recursive(&sub, names, depth + 1) {
            return Some(found);
        }
    }
    None
}

fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn find_system_binary() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(found) = find_in_path(&["tailremote.com", "tailremote.exe", "TailRemote.exe"]) {
            return Some(found);
        }
        if let Some(local_app) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            let dir = local_app.join("Programs").join("TailRemote");
            for name in ["tailremote.com", "TailRemote.exe"] {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        if let Some(pf) = std::env::var_os("ProgramFiles").map(PathBuf::from) {
            let dir = pf.join("TailRemote");
            for name in ["tailremote.com", "TailRemote.exe"] {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(found) = find_in_path(&["tailremote", "TailRemote"]) {
            return Some(found);
        }
        for root in [
            PathBuf::from("/Applications/TailRemote.app/Contents/MacOS/TailRemote"),
            directories::UserDirs::new()
                .map(|u| {
                    u.home_dir()
                        .join("Applications/TailRemote.app/Contents/MacOS/TailRemote")
                })
                .unwrap_or_default(),
        ] {
            if root.is_file() {
                return Some(root);
            }
        }
        None
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        find_in_path(&["tailremote"])
    }
}

pub fn resolve_binary(paths: &AppPaths) -> Option<(PathBuf, bool)> {
    let dir = paths.tailremote_dir();
    #[cfg(windows)]
    let managed = find_in_dir_recursive(
        &dir,
        &["tailremote.com", "TailRemote.exe", "tailremote.exe"],
        0,
    );
    #[cfg(target_os = "macos")]
    let managed = {
        let app_bin = dir.join("TailRemote.app/Contents/MacOS/TailRemote");
        if app_bin.is_file() {
            Some(app_bin)
        } else {
            find_in_dir_recursive(&dir, &["TailRemote", "tailremote"], 0)
        }
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let managed = find_in_dir_recursive(&dir, &["tailremote", "TailRemote"], 0);

    if let Some(bin) = managed {
        return Some((bin, true));
    }
    find_system_binary().map(|bin| (bin, false))
}

pub(crate) fn extract_zip_safely(bytes: &[u8], dest_dir: &Path) -> Result<()> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|_| Error::binary("TailRemote 压缩包格式无效"))?;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|_| Error::binary("读取 TailRemote 压缩包条目失败"))?;
        let Some(rel_path) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
            return Err(Error::binary("TailRemote 压缩包包含不安全的路径"));
        };
        let target = dest_dir.join(&rel_path);
        if entry.is_dir() {
            std::fs::create_dir_all(&target).map_err(|e| crate::error::io_context(&target, e))?;
            continue;
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| crate::error::io_context(parent, e))?;
        }
        let mut content = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut content)
            .map_err(|_| Error::binary("解压 TailRemote 文件失败"))?;
        crate::util::atomic_write(&target, &content)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_name = target.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let in_macos_bin = target
                .components()
                .any(|c| c.as_os_str() == std::ffi::OsStr::new("MacOS"));
            if in_macos_bin
                || file_name.eq_ignore_ascii_case("tailremote")
                || entry.unix_mode().is_some_and(|m| m & 0o111 != 0)
            {
                let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755));
            }
        }
    }
    Ok(())
}

pub(crate) async fn install_with_progress(
    paths: &AppPaths,
    network: &crate::updates::UpdateNetwork,
    cancel: &tokio_util::sync::CancellationToken,
    on_progress: impl FnMut(u64, Option<u64>, Option<u64>),
) -> Result<()> {
    let (asset, expected_sha) =
        release_asset().ok_or_else(|| Error::binary("当前平台暂不提供 TailRemote 官方下载包"))?;
    let url =
        format!("https://github.com/LewisOrton/tailremote/releases/download/v{VERSION}/{asset}");
    let client = network.client(Duration::from_secs(180))?;
    let response = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(Error::binary("下载已取消")),
        resp = client.get(&url).send() => resp?,
    }
    .error_for_status()?;
    let bytes = crate::updates::download_bytes_with_progress(response, cancel, on_progress).await?;
    let actual_sha = hex::encode(Sha256::digest(&bytes));
    if !actual_sha.eq_ignore_ascii_case(expected_sha) {
        return Err(Error::binary("TailRemote 安装包未通过 SHA-256 校验"));
    }

    let install_dir = paths.tailremote_dir();
    if let Some(parent) = install_dir.parent() {
        std::fs::create_dir_all(parent).map_err(|e| crate::error::io_context(parent, e))?;
    }
    let stage_dir =
        install_dir.with_file_name(format!("tailremote.stage-{}", crate::util::now_unix()));
    if stage_dir.exists() {
        let _ = std::fs::remove_dir_all(&stage_dir);
    }
    std::fs::create_dir_all(&stage_dir).map_err(|e| crate::error::io_context(&stage_dir, e))?;
    if let Err(err) = extract_zip_safely(&bytes, &stage_dir) {
        let _ = std::fs::remove_dir_all(&stage_dir);
        return Err(err);
    }
    if install_dir.exists() {
        std::fs::remove_dir_all(&install_dir)
            .map_err(|e| crate::error::io_context(&install_dir, e))?;
    }
    std::fs::rename(&stage_dir, &install_dir)
        .map_err(|e| crate::error::io_context(&install_dir, e))?;
    if resolve_binary(paths).is_none() {
        return Err(Error::binary("解压后未找到 TailRemote 可执行文件"));
    }
    Ok(())
}

pub fn uninstall(paths: &AppPaths) -> Result<()> {
    let _ = stop_host_blocking(paths);
    let dir = paths.tailremote_dir();
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| crate::error::io_context(&dir, e))?;
    }
    Ok(())
}

fn configure_cmd(cmd: &mut Command) {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
}

async fn run_cli_raw(bin: &Path, args: &[&str], timeout_secs: u64) -> Result<(bool, String)> {
    let bin = bin.to_path_buf();
    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let handle = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(&bin);
        cmd.args(&owned_args);
        configure_cmd(&mut cmd);
        let mut child = cmd
            .spawn()
            .map_err(|e| Error::other(format!("无法执行 TailRemote：{e}")))?;
        let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
        loop {
            if let Some(status) = child
                .try_wait()
                .map_err(|e| Error::other(format!("等待 TailRemote 进程失败：{e}")))?
            {
                let mut stdout = String::new();
                let mut stderr = String::new();
                if let Some(mut out) = child.stdout.take() {
                    let _ = std::io::Read::read_to_string(&mut out, &mut stdout);
                }
                if let Some(mut err) = child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut err, &mut stderr);
                }
                let combined = if stdout.trim().is_empty() {
                    stderr
                } else {
                    stdout
                };
                return Ok((status.success(), combined));
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::other("TailRemote 命令执行超时"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    handle
        .await
        .map_err(|_| Error::other("TailRemote 命令任务异常中止"))?
}

async fn run_cli(bin: &Path, args: &[&str], timeout_secs: u64) -> Result<String> {
    let (ok, output) = run_cli_raw(bin, args, timeout_secs).await?;
    if ok {
        Ok(output)
    } else {
        let detail = output.trim();
        Err(Error::other(if detail.is_empty() {
            "TailRemote 返回非零状态".to_owned()
        } else {
            detail.to_owned()
        }))
    }
}

fn extract_http_url(raw: &str) -> Option<String> {
    raw.split_whitespace()
        .find(|token| token.starts_with("https://") || token.starts_with("http://"))
        .map(|token| token.trim_end_matches([',', ';', ')']).to_owned())
}

fn extract_paren_port(raw: &str) -> Option<u16> {
    let after = raw.to_ascii_lowercase().split("port ").nth(1)?.to_owned();
    let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u16>().ok().filter(|&p| p >= 1024)
}

fn push_direct_url(status: &mut TailRemoteStatus, url: String) {
    status.direct_enabled = true;
    if status.port.is_none()
        && let Ok(parsed) = url::Url::parse(&url)
        && let Some(port) = parsed.port()
    {
        status.port = Some(port);
    }
    if status.direct_url.is_none() {
        status.direct_url = Some(url.clone());
    }
    if !status.direct_urls.contains(&url) {
        status.direct_urls.push(url);
    }
}

pub fn parse_status_output(text: &str, managed: bool) -> TailRemoteStatus {
    let mut status = TailRemoteStatus {
        host_supported: host_supported(),
        download_supported: release_asset().is_some(),
        installed: true,
        managed,
        version: managed.then(|| VERSION.to_owned()),
        ..Default::default()
    };
    let mut saw_explicit_state = false;
    let mut action_required = false;
    let mut in_action_section = false;
    let mut in_direct_section = false;
    let mut action_items = Vec::new();
    let mut detail_parts = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            in_action_section = false;
            in_direct_section = false;
            continue;
        }
        if in_action_section && let Some(item) = trimmed.strip_prefix("- ") {
            let item = item.trim();
            if !item.is_empty() {
                action_items.push(item.to_owned());
            }
            continue;
        }
        if in_direct_section && let Some(item) = trimmed.strip_prefix("- ") {
            if let Some(url) = extract_http_url(item) {
                push_direct_url(&mut status, url);
            }
            continue;
        }
        let Some((key, val)) = trimmed.split_once(':') else {
            continue;
        };
        let key_lc = key.trim().to_ascii_lowercase();
        let val = val.trim();
        in_action_section = key_lc == "action required";
        in_direct_section = matches!(key_lc.as_str(), "direct" | "direct url" | "direct_url");
        match key_lc.as_str() {
            "version" => {
                if !val.is_empty() {
                    status.version = Some(val.trim_start_matches('v').to_owned());
                }
            }
            "state" | "status" => {
                saw_explicit_state = true;
                let v = val.to_ascii_lowercase();
                if v.contains("not running")
                    || v.contains("stopped")
                    || v.contains("inactive")
                    || v.contains("down")
                {
                    status.running = false;
                } else if v.contains("running")
                    || v.contains("listening")
                    || v.contains("ready")
                    || v.contains("active")
                    || v == "up"
                    || v.contains("action required")
                {
                    status.running = true;
                    if v.contains("action required") {
                        action_required = true;
                    }
                }
                detail_parts.push(val.to_owned());
            }
            "url" => {
                if let Some(url) = extract_http_url(val) {
                    if let Ok(parsed) = url::Url::parse(&url)
                        && let Some(port) = parsed.port()
                    {
                        status.port = Some(port);
                    }
                    status.url = Some(url);
                }
            }
            "direct" | "direct url" | "direct_url" => {
                let v = val.to_ascii_lowercase();
                if v.starts_with("enabled") {
                    status.direct_enabled = true;
                    if status.port.is_none()
                        && let Some(port) = extract_paren_port(val)
                    {
                        status.port = Some(port);
                    }
                }
                if let Some(url) = extract_http_url(val) {
                    push_direct_url(&mut status, url);
                }
            }
            "permissions" => {
                let v = val.to_ascii_lowercase();
                if v.contains("denied") || v.contains("required") || v.contains("missing") {
                    status.needs_permission = true;
                }
            }
            "lasterror" | "last_error" | "error" => {
                let v = val.to_ascii_lowercase();
                if !val.is_empty() && v != "none" && v != "-" {
                    status.error = Some(val.to_owned());
                }
            }
            "displays" | "sessions" => {
                if !val.is_empty() {
                    detail_parts.push(format!("{}: {val}", key.trim()));
                }
            }
            _ => {}
        }
    }
    if !saw_explicit_state && (status.url.is_some() || status.direct_url.is_some()) {
        status.running = true;
    }
    if status.running && status.port.is_none() && !action_required {
        status.port = Some(if status.direct_enabled && status.url.is_none() {
            DEFAULT_DIRECT_PORT
        } else {
            DEFAULT_PORT
        });
    }
    if status.running
        && status.error.is_none()
        && status.url.is_none()
        && status.direct_url.is_none()
        && !action_items.is_empty()
    {
        status.error = Some(action_items.join("；"));
    }
    if !detail_parts.is_empty() {
        status.detail = Some(detail_parts.join(" · "));
    }
    status
}

pub async fn query_status(paths: &AppPaths) -> TailRemoteStatus {
    let base = TailRemoteStatus {
        host_supported: host_supported(),
        download_supported: release_asset().is_some(),
        ..Default::default()
    };
    let Some((bin, managed)) = resolve_binary(paths) else {
        return base;
    };
    match run_cli_raw(&bin, &["status"], 8).await {
        Ok((ok, output)) => {
            let trimmed = output.trim();
            if ok
                || trimmed.lines().any(|l| {
                    let lc = l.trim_start().to_ascii_lowercase();
                    lc.starts_with("status:") || lc.starts_with("state:")
                })
            {
                parse_status_output(trimmed, managed)
            } else {
                TailRemoteStatus {
                    installed: true,
                    managed,
                    version: managed.then(|| VERSION.to_owned()),
                    error: Some(if trimmed.is_empty() {
                        "TailRemote 返回非零状态".to_owned()
                    } else {
                        trimmed.to_owned()
                    }),
                    ..base
                }
            }
        }
        Err(err) => TailRemoteStatus {
            installed: true,
            managed,
            version: managed.then(|| VERSION.to_owned()),
            error: Some(err.to_string()),
            ..base
        },
    }
}

pub async fn start_host(paths: &AppPaths) -> Result<TailRemoteStatus> {
    let (bin, _) =
        resolve_binary(paths).ok_or_else(|| Error::binary("尚未安装 TailRemote 组件"))?;
    #[cfg(all(unix, not(target_os = "macos")))]
    let args: &[&str] = &["up"];
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    let args: &[&str] = &["start", "--headless"];
    let _ = run_cli(&bin, args, 15).await?;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let status = query_status(paths).await;
    if status.url.is_none() && !status.direct_enabled {
        // When only Xrose's embedded mesh is active (no official tailscaled),
        // enable TailRemote's LAN / VPN Direct Network listener automatically.
        let _ = run_cli(&bin, &["direct", "on"], 10).await;
        return Ok(query_status(paths).await);
    }
    Ok(status)
}

pub async fn stop_host(paths: &AppPaths) -> Result<TailRemoteStatus> {
    let (bin, _) =
        resolve_binary(paths).ok_or_else(|| Error::binary("尚未安装 TailRemote 组件"))?;
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("systemctl")
            .args(["--user", "stop", "tailremote-host.service"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = run_cli(&bin, &["stop"], 10).await;
    Ok(query_status(paths).await)
}

fn stop_host_blocking(paths: &AppPaths) -> Result<()> {
    let Some((bin, _)) = resolve_binary(paths) else {
        return Ok(());
    };
    let mut cmd = Command::new(&bin);
    cmd.arg("stop");
    configure_cmd(&mut cmd);
    let _ = cmd.status();
    Ok(())
}

pub fn open_panel(paths: &AppPaths) -> Result<()> {
    let (bin, _) =
        resolve_binary(paths).ok_or_else(|| Error::binary("尚未安装 TailRemote 组件"))?;
    #[cfg(target_os = "macos")]
    {
        if let Some(app_bundle) = bin.ancestors().nth(3)
            && app_bundle
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        {
            Command::new("/usr/bin/open")
                .args(["-a"])
                .arg(app_bundle)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map(|_| ())
                .map_err(|e| Error::other(format!("无法打开 TailRemote 面板：{e}")))?;
            return Ok(());
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut cmd = Command::new(&bin);
        cmd.arg("panel");
        configure_cmd(&mut cmd);
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| Error::other(format!("无法打开 TailRemote 面板：{e}")))?;
        return Ok(());
    }
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    {
        let gui_bin = {
            #[cfg(windows)]
            {
                let exe = bin.with_file_name("TailRemote.exe");
                if exe.is_file() { exe } else { bin }
            }
            #[cfg(not(windows))]
            {
                bin
            }
        };
        let mut cmd = Command::new(&gui_bin);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| Error::other(format!("无法打开 TailRemote 面板：{e}")))
    }
}

pub async fn wake_peer(paths: &AppPaths, target: &str) -> Result<()> {
    let trimmed = target.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.len() > 253
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(Error::config("唤醒目标格式无效"));
    }
    let (bin, _) =
        resolve_binary(paths).ok_or_else(|| Error::binary("请先安装 TailRemote 组件再执行唤醒"))?;
    let _ = run_cli(&bin, &["wake", trimmed], 12).await?;
    Ok(())
}

pub fn build_peer_url(
    custom_url: &str,
    host: &str,
    discovered_port: Option<u16>,
    direct: bool,
) -> Result<String> {
    let custom = custom_url.trim();
    if !custom.is_empty() {
        if custom.len() > 1024 || custom.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(Error::config("远程桌面地址格式无效"));
        }
        let parsed = url::Url::parse(custom)
            .map_err(|_| Error::config("远程桌面地址无效，请填写 http:// 或 https:// 链接"))?;
        if !matches!(parsed.scheme(), "http" | "https") || !parsed.has_host() {
            return Err(Error::config("远程桌面地址仅支持 http:// 或 https:// 协议"));
        }
        return Ok(parsed.to_string());
    }
    let inner_host = host.trim().trim_start_matches('[').trim_end_matches(']');
    let validated = crate::system::terminal::validate_ssh_host(inner_host)?;
    let bracketed = if validated
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_ipv6())
    {
        format!("[{validated}]")
    } else {
        validated
    };
    let (scheme, default_port) = if direct {
        ("http", DEFAULT_DIRECT_PORT)
    } else {
        ("https", DEFAULT_PORT)
    };
    let port = discovered_port
        .filter(|&p| p >= 1024)
        .unwrap_or(default_port);
    Ok(format!("{scheme}://{bracketed}:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parses_tailremote_status_output() {
        let output = "\
State: Running
Version: 2.0.0
URL: https://demo-host.example.ts.net:7443
Direct: http://192.0.2.10:7444/?token=fixture-only
Displays: 1
Permissions: Screen Recording granted
LastError: none
";
        let status = parse_status_output(output, true);
        assert!(status.installed && status.managed && status.running);
        assert_eq!(status.version.as_deref(), Some("2.0.0"));
        assert_eq!(status.port, Some(7443));
        assert_eq!(
            status.url.as_deref(),
            Some("https://demo-host.example.ts.net:7443")
        );
        assert!(status.direct_url.is_some());
        assert!(!status.needs_permission);
        assert!(status.error.is_none());

        let stopped = parse_status_output(
            "State: Stopped\nPermissions: Screen Recording required\n",
            false,
        );
        assert!(!stopped.running);
        assert!(stopped.needs_permission);

        let win_stopped = parse_status_output(
            "Status:   Not running\nPeers:    unavailable (Install Tailscale for Windows)\n\nAction required:\n  - TailRemote is not running. Run `tailremote start`.\n",
            true,
        );
        assert!(win_stopped.installed && !win_stopped.running);
        assert!(win_stopped.error.is_none());

        let win_action = parse_status_output(
            "Device:   demo-host\nVersion:  2.0.0\nStatus:   Action required\nURL:      (unavailable)\nDirect:   disabled\n\nAction required:\n  - Install Tailscale for Windows\n",
            true,
        );
        assert!(win_action.running);
        assert_eq!(win_action.port, None);
        assert_eq!(
            win_action.error.as_deref(),
            Some("Install Tailscale for Windows")
        );

        let win_direct = parse_status_output(
            "Device:   demo-host\nVersion:  2.1.0\nStatus:   Ready\nURL:      (unavailable)\nDirect:   enabled (port 7444)\n  - http://192.0.2.10:7444/?token=fixture-a\n  - http://10.126.126.2:7444/?token=fixture-b\nDisplays:\n  - DISPLAY1\nSessions: none\nPeers:    unavailable (Install Tailscale for Windows)\n",
            true,
        );
        assert!(win_direct.running);
        assert!(win_direct.direct_enabled);
        assert_eq!(win_direct.version.as_deref(), Some("2.1.0"));
        assert_eq!(win_direct.port, Some(7444));
        assert_eq!(
            win_direct.direct_url.as_deref(),
            Some("http://192.0.2.10:7444/?token=fixture-a")
        );
        assert_eq!(win_direct.direct_urls.len(), 2);
        assert!(win_direct.error.is_none());
    }

    #[test]
    fn builds_and_validates_peer_urls() {
        assert_eq!(
            build_peer_url("", "dev.example.ts.net", None, false).unwrap(),
            "https://dev.example.ts.net:7443"
        );
        assert_eq!(
            build_peer_url("", "10.126.126.5", None, true).unwrap(),
            "http://10.126.126.5:7444"
        );
        assert_eq!(
            build_peer_url("", "[fd7a:115c:a1e0::5]", Some(8443), false).unwrap(),
            "https://[fd7a:115c:a1e0::5]:8443"
        );
        assert_eq!(
            build_peer_url(
                "http://100.64.0.12:7444/?token=abc",
                "100.64.0.12",
                None,
                false
            )
            .unwrap(),
            "http://100.64.0.12:7444/?token=abc"
        );
        assert!(build_peer_url("file:///etc/passwd", "100.64.0.12", None, false).is_err());
        assert!(build_peer_url("javascript:alert(1)", "100.64.0.12", None, true).is_err());
    }

    #[test]
    fn extract_zip_rejects_path_traversal() {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut cursor);
            let options = zip::write::SimpleFileOptions::default();
            zip.start_file("../evil.exe", options).unwrap();
            zip.write_all(b"nope").unwrap();
            zip.finish().unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        assert!(extract_zip_safely(cursor.get_ref(), dir.path()).is_err());
    }
}
