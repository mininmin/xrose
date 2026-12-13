use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use super::error::McpErrorCode;
use super::grants::{McpComponent, McpScope};
use super::ipc::{IpcRequest, McpIpcClient};
use super::owner::{InstanceLease, count_live_instances};
use crate::mesh::{MeshProfile, MeshProvider, MeshSecret};
use crate::model::{CoreKind, Matchers, NodeDraft, Protocol, RouteAction, RouteRule};
use crate::paths::AppPaths;
use crate::service::{AppService, ConfigSubdomain};
use crate::subscription::Subscription;

fn make_service() -> (AppService, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(dir.path());
    let service = AppService::with_paths(paths).unwrap();
    (service, dir)
}

fn all_scopes() -> BTreeSet<McpScope> {
    McpScope::ALL.into_iter().collect()
}

fn all_components() -> BTreeSet<McpComponent> {
    McpComponent::ALL.into_iter().collect()
}

fn dispatch(
    rt: &tokio::runtime::Runtime,
    service: &AppService,
    token: &str,
    method: &str,
    params: Value,
) -> super::ipc::IpcResponse {
    rt.block_on(service.mcp().dispatch_request(
        service,
        IpcRequest {
            token: token.to_string(),
            method: method.to_string(),
            params,
        },
    ))
}

fn add_test_node(service: &AppService, name: &str, server: &str, port: u16, uuid: &str) -> String {
    let mut draft = NodeDraft::default();
    draft.name = name.to_string();
    draft.protocol = Protocol::Vless;
    draft.server = server.to_string();
    draft.port = port;
    draft.uuid = uuid.to_string();
    service.add_manual_node(draft).unwrap()
}

fn add_secret_trojan_node(
    service: &AppService,
    name: &str,
    server: &str,
    port: u16,
    password: &str,
) -> String {
    let mut draft = NodeDraft::default();
    draft.name = name.to_string();
    draft.protocol = Protocol::Trojan;
    draft.server = server.to_string();
    draft.port = port;
    draft.password = password.to_string();
    service.add_manual_node(draft).unwrap()
}

fn mock_core_executable(fail_check: bool) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().unwrap();
        let kept = dir.keep();
        let path = kept.join(if fail_check {
            "mock-fail-sing-box.sh"
        } else {
            "mock-sing-box.sh"
        });
        use std::os::unix::fs::PermissionsExt;
        let check_exit = if fail_check { 1 } else { 0 };
        let body = format!(
            "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then\n  echo \"sing-box version 1.12.0\"\n  exit 0\nfi\nif [ \"$1\" = \"check\" ]; then\n  exit {check_exit}\nfi\nsleep 30\n"
        );
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
    #[cfg(windows)]
    {
        use std::sync::OnceLock;
        static MOCK_DIR: OnceLock<tempfile::TempDir> = OnceLock::new();
        let dir = MOCK_DIR.get_or_init(|| tempfile::tempdir().unwrap());
        let name = if fail_check {
            "mock-fail-sing-box.exe"
        } else {
            "mock-sing-box-v2.exe"
        };
        let exe = dir.path().join(name);
        if !exe.exists() {
            let src = dir.path().join(if fail_check {
                "mock_fail_v2.rs"
            } else {
                "mock_ok_v2.rs"
            });
            let check_body = if fail_check {
                "eprintln!(\"invalid test config\"); std::process::exit(1);"
            } else {
                "return;"
            };
            std::fs::write(
                &src,
                format!(
                    r#"
fn main() {{
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("version") {{
        println!("sing-box version 1.12.0");
        return;
    }}
    if args.get(1).map(String::as_str) == Some("check") {{
        {check_body}
    }}
    let mut listeners = Vec::new();
    if let Some(pos) = args.iter().position(|a| a == "-c") {{
        if let Some(cfg_path) = args.get(pos + 1) {{
            if let Ok(text) = std::fs::read_to_string(cfg_path) {{
                for part in text.split("\"listen_port\"").skip(1) {{
                    if let Some(after_colon) = part.split(':').nth(1) {{
                        let digits: String = after_colon
                            .trim_start()
                            .chars()
                            .take_while(|c| c.is_ascii_digit())
                            .collect();
                        if let Ok(port) = digits.parse::<u16>() {{
                            if port > 0 {{
                                if let Ok(listener) = std::net::TcpListener::bind(("127.0.0.1", port)) {{
                                    listeners.push(listener);
                                }}
                            }}
                        }}
                    }}
                }}
            }}
        }}
    }}
    let _keep = listeners;
    std::thread::sleep(std::time::Duration::from_secs(30));
}}
"#
                ),
            )
            .unwrap();
            let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
            let out = std::process::Command::new(rustc)
                .arg(&src)
                .arg("-o")
                .arg(&exe)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "rustc mock build failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        exe
    }
}

#[test]
fn grants_never_persist_plaintext_tokens_and_support_revoke_and_delete() {
    let (service, _dir) = make_service();
    let issued = service
        .create_mcp_grant("TestClient", all_scopes(), all_components())
        .unwrap();
    assert!(issued.token.starts_with("xrose_mcp_"));
    assert!(!issued.record.salt.is_empty());

    let grants_raw = std::fs::read_to_string(service.paths().mcp_grants_file()).unwrap();
    assert!(!grants_raw.contains(&issued.token));

    let rt = tokio::runtime::Runtime::new().unwrap();
    let ok = dispatch(
        &rt,
        &service,
        &issued.token,
        "resource.read",
        json!({ "uri": "xrose://local/status" }),
    );
    assert!(ok.ok, "unexpected error: {:?}", ok.error);

    assert!(service.revoke_mcp_grant(&issued.record.id).unwrap());
    let revoked = dispatch(
        &rt,
        &service,
        &issued.token,
        "resource.read",
        json!({ "uri": "xrose://local/status" }),
    );
    assert!(!revoked.ok);
    assert_eq!(revoked.error.unwrap().code, McpErrorCode::Unauthorized);

    assert!(service.delete_mcp_grant(&issued.record.id).unwrap());
    assert!(service.snapshot().mcp_grants.is_empty());
    service.shutdown();
}

#[test]
fn isolated_home_directories_never_cross_talk() {
    let (svc_a, _dir_a) = make_service();
    let (svc_b, _dir_b) = make_service();

    svc_a.rename_profile("HomeA");
    svc_b.rename_profile("HomeB");

    let grant_a = svc_a
        .create_mcp_grant("ClientA", all_scopes(), all_components())
        .unwrap();
    let grant_b = svc_b
        .create_mcp_grant("ClientB", all_scopes(), all_components())
        .unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let resp_a = dispatch(
        &rt,
        &svc_a,
        &grant_a.token,
        "resource.read",
        json!({ "uri": "xrose://local/profiles" }),
    );
    assert!(resp_a.ok);
    assert_eq!(
        resp_a.result.as_ref().unwrap()["data"]["profiles"][0]["name"],
        "HomeA"
    );

    // Token A must fail against Service B.
    let cross = dispatch(
        &rt,
        &svc_b,
        &grant_a.token,
        "resource.read",
        json!({ "uri": "xrose://local/status" }),
    );
    assert!(!cross.ok);
    assert_eq!(cross.error.unwrap().code, McpErrorCode::Unauthorized);

    let resp_b = dispatch(
        &rt,
        &svc_b,
        &grant_b.token,
        "resource.read",
        json!({ "uri": "xrose://local/profiles" }),
    );
    assert!(resp_b.ok);
    assert_eq!(
        resp_b.result.as_ref().unwrap()["data"]["profiles"][0]["name"],
        "HomeB"
    );

    svc_a.shutdown();
    svc_b.shutdown();
}

#[test]
fn readonly_preview_permission_matrix_and_group_in_use() {
    let (service, _dir) = make_service();
    let mut settings = service.settings();
    settings.privacy_mode = false;
    service.update_settings(settings);

    let active_id = service.snapshot().active_profile.unwrap();
    let rule_id = service.model().routing.rules[0].id.clone();
    let rule_enabled = service.model().routing.rules[0].enabled;
    let default_group_id = service.model().default_group_id().unwrap();

    let ro = service
        .create_mcp_grant(
            "ReadOnly",
            BTreeSet::from([McpScope::Read]),
            all_components(),
        )
        .unwrap();
    let writer_no_sys = service
        .create_mcp_grant(
            "WriteNoSys",
            BTreeSet::from([McpScope::Read, McpScope::ConfigWrite]),
            all_components(),
        )
        .unwrap();
    let full = service
        .create_mcp_grant("Full", all_scopes(), all_components())
        .unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();

    let routing_res = dispatch(
        &rt,
        &service,
        &ro.token,
        "resource.read",
        json!({ "uri": format!("xrose://local/profiles/{active_id}/routing") }),
    );
    let base_rev = routing_res.result.as_ref().unwrap()["revision"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Read-only grant CAN call xrose_plan for preview, MUST fail commit with Forbidden.
    let preview = dispatch(
        &rt,
        &service,
        &ro.token,
        "tool.plan",
        json!({
            "kind": "config",
            "target": format!("xrose://local/profiles/{active_id}"),
            "base_revision": base_rev,
            "changes": [{
                "op": "routing.set_rule_enabled",
                "params": { "rule_id": rule_id, "enabled": !rule_enabled }
            }]
        }),
    );
    assert!(preview.ok, "preview failed: {:?}", preview.error);
    let plan_id = preview.result.as_ref().unwrap()["plan_id"]
        .as_str()
        .unwrap()
        .to_string();
    let commit_denied = dispatch(
        &rt,
        &service,
        &ro.token,
        "tool.commit",
        json!({ "plan_id": plan_id }),
    );
    assert!(!commit_denied.ok);
    assert_eq!(commit_denied.error.unwrap().code, McpErrorCode::Forbidden);

    // 2. Cross-grant access to read-only's plan returns NotFound.
    let cross_commit = dispatch(
        &rt,
        &service,
        &full.token,
        "tool.commit",
        json!({ "plan_id": plan_id }),
    );
    assert!(!cross_commit.ok);
    assert_eq!(cross_commit.error.unwrap().code, McpErrorCode::NotFound);

    // 3. system.control enforced even while core is stopped (e.g. changing system_proxy).
    let settings_read = dispatch(
        &rt,
        &service,
        &writer_no_sys.token,
        "resource.read",
        json!({ "uri": "xrose://local/global/settings" }),
    );
    let settings_rev = settings_read.result.as_ref().unwrap()["revision"]
        .as_str()
        .unwrap()
        .to_string();
    let sys_plan = dispatch(
        &rt,
        &service,
        &writer_no_sys.token,
        "tool.plan",
        json!({
            "kind": "config",
            "target": "xrose://local/global/settings",
            "base_revision": settings_rev,
            "changes": [{
                "op": "settings.update",
                "params": { "system_proxy": true }
            }]
        }),
    );
    assert!(sys_plan.ok);
    let req_scopes = sys_plan.result.as_ref().unwrap()["required_scopes"]
        .as_array()
        .unwrap();
    assert!(req_scopes.iter().any(|s| s == "system.control"));
    let sys_commit = dispatch(
        &rt,
        &service,
        &writer_no_sys.token,
        "tool.commit",
        json!({ "plan_id": sys_plan.result.as_ref().unwrap()["plan_id"] }),
    );
    assert!(!sys_commit.ok);
    assert_eq!(sys_commit.error.unwrap().code, McpErrorCode::Forbidden);

    // 4. Cross-storage combination rejected with unsupported_transaction.
    let mixed = dispatch(
        &rt,
        &service,
        &full.token,
        "tool.plan",
        json!({
            "kind": "config",
            "target": format!("xrose://local/profiles/{active_id}"),
            "base_revision": base_rev,
            "changes": [{
                "op": "settings.update",
                "params": { "hot_reload": false }
            }]
        }),
    );
    assert!(!mixed.ok);
    assert_eq!(
        mixed.error.unwrap().code,
        McpErrorCode::UnsupportedTransaction
    );

    // 5. Deleting referenced default/routing group returns group_in_use + object_uri.
    let del_in_use = dispatch(
        &rt,
        &service,
        &full.token,
        "tool.plan",
        json!({
            "kind": "config",
            "target": format!("xrose://local/profiles/{active_id}"),
            "base_revision": base_rev,
            "changes": [{
                "op": "groups.delete",
                "params": { "group_id": default_group_id }
            }]
        }),
    );
    assert!(!del_in_use.ok);
    let err = del_in_use.error.unwrap();
    assert_eq!(err.code, McpErrorCode::GroupInUse);
    assert!(err.object_uri.is_some());

    service.shutdown();
}

#[test]
fn resources_privacy_mode_connections_logs_and_non_active_profile() {
    let (service, _dir) = make_service();
    let first_id = service.snapshot().active_profile.unwrap();
    service.create_profile("SecondProfile").unwrap();
    let active_id = service.snapshot().active_profile.unwrap();
    assert_ne!(first_id, active_id);

    let secret_marker = "sk-super-secret-token-999";
    add_secret_trojan_node(
        &service,
        "Node\x07\u{202E}Evil",
        "198.51.100.42",
        443,
        secret_marker,
    );

    let mut sub = Subscription::new(
        "My\x00Sub",
        "https://sub.example.com/api/v1/client?token=topsecret987",
    );
    sub.headers
        .insert("Authorization".into(), "Bearer secret-hdr-val".into());
    service.update_subscription_settings(sub).unwrap();

    let mesh = MeshProfile {
        name: "Team\u{200B}Mesh".into(),
        provider: MeshProvider::EasyTier,
        network_name: "team-net".into(),
        network_secret: MeshSecret("mesh-secret-xyz".into()),
        peers: vec!["tcp://public.easytier.example.com:11010".into()],
        ..Default::default()
    };
    service.save_mesh_profile(mesh).unwrap();

    service.logs().push(
        crate::core::LogStream::Core,
        crate::settings::LogLevel::Info,
        format!("leaked xrose_mcp_abcdef123456 {secret_marker}"),
    );

    // Ensure privacy_mode suppresses read.details.
    let mut settings = service.settings();
    settings.privacy_mode = true;
    service.update_settings(settings);

    let grant = service
        .create_mcp_grant("Inspector", all_scopes(), all_components())
        .unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();

    // Non-active profile read leaves desktop active_profile intact.
    let non_active = dispatch(
        &rt,
        &service,
        &grant.token,
        "resource.read",
        json!({ "uri": format!("xrose://local/profiles/{first_id}") }),
    );
    assert!(non_active.ok);
    assert_eq!(non_active.result.as_ref().unwrap()["data"]["active"], false);
    assert_eq!(
        service.snapshot().active_profile.as_deref(),
        Some(active_id.as_str())
    );

    for uri in [
        "xrose://local/catalog",
        "xrose://local/status",
        &format!("xrose://local/profiles/{active_id}/nodes"),
        &format!("xrose://local/profiles/{active_id}/routing"),
        &format!("xrose://local/profiles/{active_id}/rule_sets"),
        &format!("xrose://local/profiles/{active_id}/dns"),
        "xrose://local/global/subscriptions",
        "xrose://local/global/mesh",
        "xrose://local/global/settings",
        "xrose://local/runtime/health",
        "xrose://local/runtime/logs",
    ] {
        let resp = dispatch(
            &rt,
            &service,
            &grant.token,
            "resource.read",
            json!({ "uri": uri }),
        );
        assert!(resp.ok, "uri {uri} failed: {:?}", resp.error);
        let body = resp.result.as_ref().unwrap();
        assert_eq!(
            body["privacy_masked"],
            json!(true),
            "expected privacy_masked on {uri}"
        );
        let serialized = serde_json::to_string(body).unwrap();
        assert!(
            !serialized.contains(secret_marker),
            "secret leaked in {uri}"
        );
        assert!(
            !serialized.contains("topsecret987"),
            "sub token leaked in {uri}"
        );
        assert!(
            !serialized.contains("secret-hdr-val"),
            "sub header leaked in {uri}"
        );
        assert!(
            !serialized.contains("mesh-secret-xyz"),
            "mesh secret leaked in {uri}"
        );
        assert!(
            !serialized.contains("xrose_mcp_abcdef123456"),
            "mcp token leaked in {uri}"
        );
        assert!(
            !serialized.contains('\u{202E}'),
            "bidi char leaked in {uri}"
        );
        assert!(!serialized.contains('\x07'), "control char leaked in {uri}");
    }

    // Logs must be summary_only when privacy_mode is enabled.
    let logs = dispatch(
        &rt,
        &service,
        &grant.token,
        "resource.read",
        json!({ "uri": "xrose://local/runtime/logs" }),
    );
    assert_eq!(
        logs.result.as_ref().unwrap()["data"]["mode"],
        "summary_only"
    );

    // Subscriptions never expose `url` or `headers` fields.
    let subs_res = dispatch(
        &rt,
        &service,
        &grant.token,
        "resource.read",
        json!({ "uri": "xrose://local/global/subscriptions" }),
    );
    assert!(subs_res.result.as_ref().unwrap()["data"]["subscriptions"][0]["url"].is_null());
    assert_eq!(
        subs_res.result.as_ref().unwrap()["data"]["subscriptions"][0]["has_url"],
        true
    );

    // runtime/connections availability checks: not_running -> unsupported (Xray) -> not_collected -> available (empty sing-box).
    let conn_stopped = dispatch(
        &rt,
        &service,
        &grant.token,
        "resource.read",
        json!({ "uri": "xrose://local/runtime/connections" }),
    );
    assert_eq!(
        conn_stopped.result.as_ref().unwrap()["availability"],
        "not_running"
    );

    // Start mock sing-box so core is running without Clash API poll yet -> not_collected.
    let mock_bin = mock_core_executable(false);
    service.adopt_binary(CoreKind::SingBox, "1.12.0", &mock_bin);
    service
        .set_active_version(CoreKind::SingBox, "1.12.0")
        .unwrap();
    let (start_seq, mut rx) = service.trigger_start_and_subscribe();
    let _ = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async {
            while rx.borrow().seq < start_seq {
                rx.changed().await.ok();
            }
        })
        .await
    });
    assert!(service.is_running());
    let pid_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while service.process_state().pid.is_none() && std::time::Instant::now() < pid_deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(service.process_state().pid.is_some());

    let conn_not_collected = dispatch(
        &rt,
        &service,
        &grant.token,
        "resource.read",
        json!({ "uri": "xrose://local/runtime/connections" }),
    );
    assert_eq!(
        conn_not_collected.result.as_ref().unwrap()["availability"],
        "not_collected"
    );

    // Simulate a successful empty poll for the current epoch -> available with [].
    let epoch = crate::traffic_statistics::CoreEpoch::from_state(&service.process_state());
    service.update_connections(epoch, Vec::new());
    let conn_avail = dispatch(
        &rt,
        &service,
        &grant.token,
        "resource.read",
        json!({ "uri": "xrose://local/runtime/connections" }),
    );
    assert_eq!(
        conn_avail.result.as_ref().unwrap()["availability"],
        "available"
    );
    assert_eq!(
        conn_avail.result.as_ref().unwrap()["data"]["items"],
        json!([])
    );

    // Switch settings core to Xray while core is running -> unsupported for Clash connections.
    let mut xray_settings = service.settings();
    xray_settings.core = CoreKind::Xray;
    service.update_settings(xray_settings);
    let conn_xray = dispatch(
        &rt,
        &service,
        &grant.token,
        "resource.read",
        json!({ "uri": "xrose://local/runtime/connections" }),
    );
    assert_eq!(
        conn_xray.result.as_ref().unwrap()["availability"],
        "unsupported"
    );

    service.shutdown();
}

#[test]
fn subdomain_revision_isolation_and_idempotent_commit() {
    let (service, _dir) = make_service();
    let active_id = service.snapshot().active_profile.unwrap();
    let id_a = add_test_node(
        &service,
        "NodeA",
        "203.0.113.10",
        443,
        "11111111-1111-1111-1111-111111111111",
    );
    let id_b = add_test_node(
        &service,
        "NodeB",
        "203.0.113.11",
        443,
        "22222222-2222-2222-2222-222222222222",
    );
    let gid = service.model().default_group_id().unwrap();
    let orig_group = service.model().group(&gid).unwrap().clone();
    let mut group = orig_group.clone();
    group.members = vec![id_a.clone(), id_b.clone()];
    group.selected = Some(id_a);
    service
        .save_outbound_group(Some(&orig_group), group)
        .unwrap();

    let grant = service
        .create_mcp_grant("Worker", all_scopes(), all_components())
        .unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();

    let routing_read = dispatch(
        &rt,
        &service,
        &grant.token,
        "resource.read",
        json!({ "uri": format!("xrose://local/profiles/{active_id}/routing") }),
    );
    let rev_before = routing_read.result.as_ref().unwrap()["revision"]
        .as_str()
        .unwrap()
        .to_string();
    let rule_id = routing_read.result.as_ref().unwrap()["data"]["rules"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let target_enabled = !routing_read.result.as_ref().unwrap()["data"]["rules"][0]["enabled"]
        .as_bool()
        .unwrap();

    // Create routing plan.
    let plan = dispatch(
        &rt,
        &service,
        &grant.token,
        "tool.plan",
        json!({
            "kind": "config",
            "target": format!("xrose://local/profiles/{active_id}"),
            "base_revision": rev_before,
            "changes": [{
                "op": "routing.set_rule_enabled",
                "params": { "rule_id": rule_id, "enabled": target_enabled }
            }]
        }),
    );
    assert!(plan.ok);
    let plan_id = plan.result.as_ref().unwrap()["plan_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Background node_switch ONLY bumps NodeSelection, leaving Routing plan valid!
    service.bump_revisions(&[ConfigSubdomain::NodeSelection]);

    let commit1 = dispatch(
        &rt,
        &service,
        &grant.token,
        "tool.commit",
        json!({ "plan_id": plan_id }),
    );
    assert!(
        commit1.ok,
        "unrelated node_switch staled routing plan: {:?}",
        commit1.error
    );
    let op_uri = commit1.result.as_ref().unwrap()["operation_uri"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        commit1.result.as_ref().unwrap()["data"]["phase"],
        "succeeded"
    );

    // Re-committing same plan_id returns same operation idempotently.
    let commit2 = dispatch(
        &rt,
        &service,
        &grant.token,
        "tool.commit",
        json!({ "plan_id": plan_id }),
    );
    assert!(commit2.ok);
    assert_eq!(commit2.result.as_ref().unwrap()["operation_uri"], op_uri);

    // Concurrent GUI edit to routing invalidates pending routing plan!
    let routing_read2 = dispatch(
        &rt,
        &service,
        &grant.token,
        "resource.read",
        json!({ "uri": format!("xrose://local/profiles/{active_id}/routing") }),
    );
    let rev2 = routing_read2.result.as_ref().unwrap()["revision"]
        .as_str()
        .unwrap()
        .to_string();
    let conflict_plan = dispatch(
        &rt,
        &service,
        &grant.token,
        "tool.plan",
        json!({
            "kind": "config",
            "target": format!("xrose://local/profiles/{active_id}"),
            "base_revision": rev2,
            "changes": [{
                "op": "routing.set_rule_enabled",
                "params": { "rule_id": rule_id, "enabled": !target_enabled }
            }]
        }),
    );
    let conflict_plan_id = conflict_plan.result.as_ref().unwrap()["plan_id"]
        .as_str()
        .unwrap()
        .to_string();
    service.upsert_rule(RouteRule::new(
        "GuiEdit",
        Matchers {
            domains: vec!["example.org".into()],
            ..Default::default()
        },
        RouteAction::direct(),
    ));
    let stale_commit = dispatch(
        &rt,
        &service,
        &grant.token,
        "tool.commit",
        json!({ "plan_id": conflict_plan_id }),
    );
    assert!(!stale_commit.ok);
    assert_eq!(
        stale_commit.error.unwrap().code,
        McpErrorCode::StaleRevision
    );

    service.shutdown();
}

fn poll_operation_until(
    rt: &tokio::runtime::Runtime,
    service: &AppService,
    token: &str,
    op_uri: &str,
    mut pred: impl FnMut(&Value) -> bool,
) -> Value {
    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    loop {
        let resp = dispatch(
            rt,
            service,
            token,
            "resource.read",
            json!({ "uri": op_uri }),
        );
        assert!(resp.ok, "poll op {op_uri} failed: {:?}", resp.error);
        let body = resp.result.unwrap();
        if pred(&body["data"]) {
            return body;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for operation {op_uri}; last data: {}",
            body["data"]
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[test]
fn validation_failure_preserves_edits_and_rollback_lease_works() {
    let (service, _dir) = make_service();
    let free_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let mut settings = service.settings();
    settings.mixed_port = free_port;
    service.update_settings(settings);

    let mock_ok = mock_core_executable(false);
    service.adopt_binary(CoreKind::SingBox, "1.12.0", &mock_ok);
    service
        .set_active_version(CoreKind::SingBox, "1.12.0")
        .unwrap();

    // Add a local non-rule-set custom rule so core reload never downloads remote rule_sets.
    let mut custom_rule = RouteRule::new(
        "McpLeaseRule",
        Matchers {
            domains: vec!["lease.example.com".into()],
            ..Default::default()
        },
        RouteAction::direct(),
    );
    custom_rule.enabled = true;
    let orig_rule_id = custom_rule.id.clone();
    let orig_enabled = custom_rule.enabled;
    service.upsert_rule(custom_rule);

    // Start core so hot_reload applies changes cleanly.
    let (seq0, mut rx0) = service.trigger_start_and_subscribe();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async {
            while rx0.borrow().seq < seq0 {
                rx0.changed().await.ok();
            }
        })
        .await
        .unwrap();
    });
    assert!(service.is_running());

    let grant = service
        .create_mcp_grant("LeaseTest", all_scopes(), all_components())
        .unwrap();
    let active_id = service.snapshot().active_profile.unwrap();

    // 1. Test rollback lease timeout auto-rollbacks cleanly when unconfirmed.
    service
        .mcp()
        .set_rollback_timeout_override_for_test(Some(Duration::from_millis(120)));
    service
        .mcp()
        .set_rollback_probe_for_test(Some(Arc::new(|| true)));
    let rev1 = service.revisions().profile_revision_token();
    let rb_plan = dispatch(
        &rt,
        &service,
        &grant.token,
        "tool.plan",
        json!({
            "kind": "config",
            "target": format!("xrose://local/profiles/{active_id}"),
            "base_revision": rev1,
            "changes": [{
                "op": "routing.set_rule_enabled",
                "params": { "rule_id": orig_rule_id, "enabled": !orig_enabled }
            }]
        }),
    );
    assert!(rb_plan.ok);
    let rb_plan_id = rb_plan.result.as_ref().unwrap()["plan_id"]
        .as_str()
        .unwrap()
        .to_string();

    // After immediate probe passes, expiry probe returns false -> triggers auto-rollback!
    let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let checks_c = checks.clone();
    service
        .mcp()
        .set_rollback_probe_for_test(Some(Arc::new(move || {
            let prev = checks_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            prev == 0 // first immediate check ok, expiry check false -> rollback
        })));
    let rb_commit = dispatch(
        &rt,
        &service,
        &grant.token,
        "tool.commit",
        json!({ "plan_id": rb_plan_id, "wait_ms": 5000, "rollback_timeout_secs": 10 }),
    );
    assert!(rb_commit.ok, "rb_commit failed: {:?}", rb_commit.error);
    let op_uri = rb_commit.result.as_ref().unwrap()["operation_uri"]
        .as_str()
        .unwrap()
        .to_string();
    poll_operation_until(&rt, &service, &grant.token, &op_uri, |d| {
        d["application"] == "awaiting_confirmation"
    });

    poll_operation_until(&rt, &service, &grant.token, &op_uri, |d| {
        d["application"] == "rolled_back"
    });
    let rule_enabled_after_rb = service
        .model()
        .routing
        .rules
        .iter()
        .find(|r| r.id == orig_rule_id)
        .unwrap()
        .enabled;
    assert_eq!(rule_enabled_after_rb, orig_enabled);

    // 2. Test confirm: true retains edit and stops rollback timer.
    service
        .mcp()
        .set_rollback_timeout_override_for_test(Some(Duration::from_secs(5)));
    service
        .mcp()
        .set_rollback_probe_for_test(Some(Arc::new(|| true)));
    let rev2 = service.revisions().profile_revision_token();
    let keep_plan = dispatch(
        &rt,
        &service,
        &grant.token,
        "tool.plan",
        json!({
            "kind": "config",
            "target": format!("xrose://local/profiles/{active_id}"),
            "base_revision": rev2,
            "changes": [{
                "op": "routing.set_rule_enabled",
                "params": { "rule_id": orig_rule_id, "enabled": !orig_enabled }
            }]
        }),
    );
    let keep_plan_id = keep_plan.result.as_ref().unwrap()["plan_id"]
        .as_str()
        .unwrap()
        .to_string();
    let keep_commit = dispatch(
        &rt,
        &service,
        &grant.token,
        "tool.commit",
        json!({ "plan_id": keep_plan_id, "wait_ms": 5000, "rollback_timeout_secs": 10 }),
    );
    assert!(keep_commit.ok);
    let keep_op_uri = keep_commit.result.as_ref().unwrap()["operation_uri"]
        .as_str()
        .unwrap()
        .to_string();
    poll_operation_until(&rt, &service, &grant.token, &keep_op_uri, |d| {
        d["application"] == "awaiting_confirmation"
    });
    let confirmed = dispatch(
        &rt,
        &service,
        &grant.token,
        "tool.commit",
        json!({ "plan_id": keep_plan_id, "confirm": true }),
    );
    assert_eq!(
        confirmed.result.as_ref().unwrap()["data"]["application"],
        "applied"
    );
    assert_eq!(
        confirmed.result.as_ref().unwrap()["data"]["rollback_lease"]["status"],
        "confirmed"
    );

    // 3. Core validation failure on hot-reload preserves newly saved edits on disk.
    let mock_fail = mock_core_executable(true);
    service.adopt_binary(CoreKind::SingBox, "1.12.1", &mock_fail);
    service
        .set_active_version(CoreKind::SingBox, "1.12.1")
        .unwrap();
    service.mcp().set_rollback_probe_for_test(None);
    service.mcp().set_rollback_timeout_override_for_test(None);

    let rev3 = service.revisions().profile_revision_token();
    let fail_plan = dispatch(
        &rt,
        &service,
        &grant.token,
        "tool.plan",
        json!({
            "kind": "config",
            "target": format!("xrose://local/profiles/{active_id}"),
            "base_revision": rev3,
            "changes": [{
                "op": "routing.set_rule_enabled",
                "params": { "rule_id": orig_rule_id, "enabled": orig_enabled }
            }]
        }),
    );
    let fail_commit = dispatch(
        &rt,
        &service,
        &grant.token,
        "tool.commit",
        json!({ "plan_id": fail_plan.result.as_ref().unwrap()["plan_id"], "wait_ms": 5000 }),
    );
    assert!(fail_commit.ok);
    let fail_op_uri = fail_commit.result.as_ref().unwrap()["operation_uri"]
        .as_str()
        .unwrap()
        .to_string();
    let fail_op = poll_operation_until(&rt, &service, &grant.token, &fail_op_uri, |d| {
        d["phase"] == "failed" || d["phase"] == "succeeded"
    });
    assert_eq!(fail_op["data"]["phase"], "failed");
    assert_eq!(fail_op["data"]["persistence"], "saved");
    assert_eq!(fail_op["data"]["application"], "validation_failed");
    // Saved edit remained persisted in model despite core check failure.
    let rule_enabled_after_fail = service
        .model()
        .routing
        .rules
        .iter()
        .find(|r| r.id == orig_rule_id)
        .unwrap()
        .enabled;
    assert_eq!(rule_enabled_after_fail, orig_enabled);

    service.shutdown();
}

#[test]
fn ipc_end_to_end_owner_conflict_unavailable_and_stale_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(dir.path());
    let lease1 = InstanceLease::acquire(&paths).unwrap();
    let service = AppService::with_paths(paths.clone()).unwrap();

    let grant = service
        .create_mcp_grant("E2E", all_scopes(), all_components())
        .unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();

    // Unavailable when MCP disabled.
    let err = rt
        .block_on(McpIpcClient::call(
            paths.clone(),
            grant.token.clone(),
            "resource.read".into(),
            json!({ "uri": "xrose://local/catalog" }),
        ))
        .unwrap_err();
    assert_eq!(err.code, McpErrorCode::OwnerUnavailable);

    // Enable MCP -> works over real local socket/named pipe.
    service.set_mcp_enabled(true).unwrap();
    let cat = rt
        .block_on(McpIpcClient::call(
            paths.clone(),
            grant.token.clone(),
            "tool.read".into(),
            json!({ "uri": "xrose://local/catalog" }),
        ))
        .unwrap();
    assert!(cat["data"]["resources"].is_array());

    // Review compare_cores + sample works over IPC.
    let active_id = service.snapshot().active_profile.unwrap();
    let rev = rt
        .block_on(McpIpcClient::call(
            paths.clone(),
            grant.token.clone(),
            "tool.review".into(),
            json!({
                "uri": format!("xrose://local/profiles/{active_id}"),
                "cores": ["sing_box", "xray"],
                "sample": { "domain": "api.openai.com", "port": 443, "protocol": "tcp" }
            }),
        ))
        .unwrap();
    assert_eq!(rev["core"], "sing_box");
    assert!(rev["other_cores"]["xray"].is_object());
    assert!(rev["route_evaluation"].is_object());

    // Pagination + stale cursor on limit change / config edit.
    for i in 0..3 {
        add_test_node(
            &service,
            &format!("N{i}"),
            "198.51.100.1",
            443 + i,
            "33333333-3333-3333-3333-333333333333",
        );
    }
    let page1 = rt
        .block_on(McpIpcClient::call(
            paths.clone(),
            grant.token.clone(),
            "tool.read".into(),
            json!({
                "uri": format!("xrose://local/profiles/{active_id}/nodes"),
                "limit": 2
            }),
        ))
        .unwrap();
    let cursor = page1["data"]["next_cursor"].as_str().unwrap().to_string();
    let stale_limit = rt
        .block_on(McpIpcClient::call(
            paths.clone(),
            grant.token.clone(),
            "tool.read".into(),
            json!({
                "uri": format!("xrose://local/profiles/{active_id}/nodes"),
                "cursor": cursor,
                "limit": 3
            }),
        ))
        .unwrap_err();
    assert_eq!(stale_limit.code, McpErrorCode::StaleCursor);

    // Owner conflict when second instance holds a lease.
    let lease2 = InstanceLease::acquire(&paths).unwrap();
    assert!(count_live_instances(&paths) >= 2);
    let conflict = rt
        .block_on(McpIpcClient::call(
            paths.clone(),
            grant.token.clone(),
            "resource.read".into(),
            json!({ "uri": "xrose://local/status" }),
        ))
        .unwrap_err();
    assert_eq!(conflict.code, McpErrorCode::OwnerConflict);

    drop(lease2);
    drop(lease1);
    service.shutdown();
}

#[test]
fn review_uses_live_mesh_exit_runtime_context() {
    let (service, _dir) = make_service();
    let mut exit_node =
        crate::model::Node::new("Fixture mesh", Protocol::Socks, "127.0.0.1", 19081);
    exit_node.id = "mesh-exit-fixture".into();
    exit_node.credentials.username = Some("xrose".into());
    exit_node.credentials.password = Some("fixture-secret-only".into());
    service
        .commit_model_change_domains(&ConfigSubdomain::ALL, |model| {
            model.work_mode = crate::model::WorkMode::Mesh;
            model.mesh_mode.target = Some(crate::model::MeshExitTarget {
                profile_id: "fixture-network".into(),
                peer_id: "fixture-peer".into(),
                provider: MeshProvider::EasyTier,
                name: "Fixture exit".into(),
                address: "100.64.0.10".into(),
                gateway_id: exit_node.id.clone(),
            });
            Ok(true)
        })
        .unwrap();
    service
        .core_manager()
        .set_mesh_exit(Some(crate::adapters::MeshExitRuntime {
            node: exit_node,
            dns_address: Some("1.1.1.1:53".parse().unwrap()),
            ipv6: false,
            transport_process: None,
        }));

    let grant = service
        .create_mcp_grant("Review", all_scopes(), all_components())
        .unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let active_id = service.snapshot().active_profile.unwrap();
    let resp = dispatch(
        &rt,
        &service,
        &grant.token,
        "tool.review",
        json!({
            "uri": format!("xrose://local/profiles/{active_id}"),
            "cores": ["sing_box"]
        }),
    );
    assert!(resp.ok, "review should succeed: {:?}", resp.error);
    let result = resp.result.unwrap();
    let findings = result["findings"].as_array().unwrap();
    assert!(
        findings.iter().all(|f| f["code"] != "compile_error"),
        "expected no false compile_error when mesh_exit is active: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f["code"] == "adapter_degradation"
            && f["message"].as_str().is_some_and(|m| m.contains("IPv6"))),
        "expected IPv6 degradation warning for IPv4-only exit: {findings:?}"
    );
}
