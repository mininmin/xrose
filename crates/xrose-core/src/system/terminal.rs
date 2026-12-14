//! Safe, shell-free OS terminal launcher for mesh SSH connections.

use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::{Error, Result};

pub fn effective_port(port: u16) -> u16 {
    if port == 0 { 22 } else { port }
}

pub fn validate_ssh_host(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(Error::config("SSH 目标主机名或 IP 地址无效"));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(Error::config("SSH 目标 IP 地址无效"));
        }
        return Ok(ip.to_string());
    }
    let valid_labels = trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    if !valid_labels {
        return Err(Error::config("SSH 目标主机名格式无效"));
    }
    Ok(trimmed.to_owned())
}

pub fn validate_ssh_user(raw: &str) -> Result<Option<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 64
        || trimmed.starts_with('-')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(Error::config(
            "SSH 用户名仅支持字母、数字及 ._ -（且不能以 - 开头）",
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

pub fn build_ssh_args(host: &str, user: Option<&str>, port: u16) -> Result<Vec<String>> {
    let host = validate_ssh_host(host)?;
    let user = match user {
        Some(u) => validate_ssh_user(u)?,
        None => None,
    };
    let dest = match user {
        Some(u) => format!("{u}@{host}"),
        None => host,
    };
    let port = effective_port(port);
    let mut args = Vec::new();
    if port != 22 {
        args.push("-p".into());
        args.push(port.to_string());
    }
    args.push("--".into());
    args.push(dest);
    Ok(args)
}

pub(crate) fn launch_ssh_terminal(
    host: &str,
    user: Option<&str>,
    port: u16,
    runtime_dir: &Path,
) -> Result<()> {
    let args = build_ssh_args(host, user, port)?;
    let dest = args.last().cloned().unwrap_or_default();
    launch_platform(&args, &dest, runtime_dir)
}

#[cfg(target_os = "windows")]
fn find_in_path(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn launch_platform(args: &[String], dest: &str, _runtime_dir: &Path) -> Result<()> {
    let ssh_exe = {
        let system_root = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
        let sys_ssh = system_root.join("System32").join("OpenSSH").join("ssh.exe");
        if sys_ssh.is_file() {
            Some(sys_ssh)
        } else {
            find_in_path("ssh.exe")
        }
    }
    .ok_or_else(|| {
        Error::other("未找到 OpenSSH 客户端（ssh.exe），请在 Windows 可选功能中启用 OpenSSH 客户端")
    })?;

    let wt_exe = find_in_path("wt.exe").or_else(|| {
        std::env::var_os("LOCALAPPDATA")
            .map(std::path::PathBuf::from)
            .map(|d| d.join("Microsoft").join("WindowsApps").join("wt.exe"))
            .filter(|p| p.is_file())
    });

    if let Some(wt) = wt_exe {
        let mut cmd = Command::new(&wt);
        cmd.arg("new-tab")
            .arg("--title")
            .arg(format!("SSH {dest}"))
            .arg("--")
            .arg(&ssh_exe)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if cmd.spawn().is_ok() {
            return Ok(());
        }
    }

    use std::os::windows::process::CommandExt;
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    let mut cmd = Command::new(&ssh_exe);
    cmd.args(args).creation_flags(CREATE_NEW_CONSOLE);
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| Error::other(format!("无法启动 SSH 终端：{e}")))
}

#[cfg(target_os = "macos")]
fn launch_platform(args: &[String], _dest: &str, runtime_dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(runtime_dir).map_err(|e| crate::error::io_context(runtime_dir, e))?;
    let script = runtime_dir.join(format!("ssh-{}.command", uuid::Uuid::new_v4().simple()));
    let quoted_args: Vec<String> = args.iter().map(|a| format!("'{a}'")).collect();
    let content = format!(
        "#!/bin/sh\nrm -f -- \"$0\"\nexec /usr/bin/ssh {}\n",
        quoted_args.join(" ")
    );
    crate::util::atomic_write_private(&script, content.as_bytes())?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| crate::error::io_context(&script, e))?;
    Command::new("/usr/bin/open")
        .arg(&script)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| Error::other(format!("无法启动默认终端：{e}")))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn find_in_path_unix(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(all(unix, not(target_os = "macos")))]
fn launch_platform(args: &[String], _dest: &str, _runtime_dir: &Path) -> Result<()> {
    let mut candidates: Vec<(std::path::PathBuf, &'static str)> = Vec::new();
    if let Ok(term) = std::env::var("TERMINAL") {
        let trimmed = term.trim();
        if !trimmed.is_empty() && !trimmed.chars().any(char::is_whitespace) {
            let p = std::path::PathBuf::from(trimmed);
            if p.is_file() {
                candidates.push((p, "-e"));
            } else if let Some(found) = find_in_path_unix(trimmed) {
                candidates.push((found, "-e"));
            }
        }
    }
    for (bin, flag) in [
        ("xdg-terminal-exec", ""),
        ("x-terminal-emulator", "-e"),
        ("kgx", "--"),
        ("gnome-terminal", "--"),
        ("konsole", "-e"),
        ("xfce4-terminal", "-e"),
        ("kitty", "--"),
        ("alacritty", "-e"),
        ("wezterm", "start --"),
        ("foot", "--"),
        ("xterm", "-e"),
    ] {
        if let Some(path) = find_in_path_unix(bin) {
            candidates.push((path, flag));
        }
    }
    for (bin, flag) in candidates {
        let mut cmd = Command::new(&bin);
        for part in flag.split_whitespace() {
            cmd.arg(part);
        }
        cmd.arg("ssh")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if cmd.spawn().is_ok() {
            return Ok(());
        }
    }
    Err(Error::other(
        "未找到可用的系统终端模拟器，请设置 $TERMINAL 环境变量后重试",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_hosts_and_users_and_builds_safe_args() {
        assert_eq!(
            build_ssh_args("100.64.0.12", None, 22).unwrap(),
            vec!["--", "100.64.0.12"]
        );
        assert_eq!(
            build_ssh_args("dev-box.example.ts.net.", Some("alice"), 2222).unwrap(),
            vec!["-p", "2222", "--", "alice@dev-box.example.ts.net"]
        );
        assert_eq!(
            build_ssh_args("fd7a:115c:a1e0::1", Some("ops_1"), 0).unwrap(),
            vec!["--", "ops_1@fd7a:115c:a1e0::1"]
        );

        for bad_host in [
            "",
            "-oProxyCommand=calc",
            "host;whoami",
            "host name",
            "0.0.0.0",
            "224.0.0.1",
            "bad..host",
        ] {
            assert!(validate_ssh_host(bad_host).is_err(), "{bad_host}");
        }
        for bad_user in ["-oPermitLocalCommand=yes", "a b", "alice;id", "user`id`"] {
            assert!(validate_ssh_user(bad_user).is_err(), "{bad_user}");
        }
    }
}
