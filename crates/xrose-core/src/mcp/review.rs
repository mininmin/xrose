use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::McpEngine;
use super::error::{McpError, McpResult};
use super::grants::{GrantRecord, McpComponent, McpScope};
use super::plan::apply_changes;
use super::resources::parse_resource_uri;
use super::sanitize::{DetailVisibility, build_redactor, redact_value_strings, sanitize_untrusted};
use crate::adapters;
use crate::dns;
use crate::model::{CoreKind, Network};
use crate::route::{self, ConnectionInfo};
use crate::service::AppService;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSampleInput {
    #[serde(default, alias = "host")]
    pub domain: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub process: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequest {
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub plan_id: Option<String>,
    #[serde(default)]
    pub cores: Option<Vec<CoreKind>>,
    #[serde(default)]
    pub sample: Option<RouteSampleInput>,
    #[serde(default)]
    pub core_check: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReviewFinding {
    pub code: String,
    pub severity: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
}

pub(crate) async fn run_review(
    service: &AppService,
    engine: &McpEngine,
    grant: &GrantRecord,
    req: ReviewRequest,
) -> McpResult<Value> {
    grant.require_scope(McpScope::Read)?;
    grant.require_component(McpComponent::Status)?;

    match (&req.uri, &req.plan_id) {
        (Some(_), Some(_)) | (None, None) => {
            return Err(McpError::invalid_request(
                "xrose_review 必须在 uri 和 plan_id 中严格二选一",
            ));
        }
        _ => {}
    }

    let (mut model, mut settings, revisions) = service.read_model_with_revisions();
    let subs = service.snapshot().subscriptions;
    let mesh = service.mesh_profiles();
    let active_id = revisions.profile_id.clone();
    let has_details_scope = grant.has_scope(McpScope::ReadDetails);
    let visibility =
        DetailVisibility::from_grant_and_settings(has_details_scope, settings.privacy_mode);
    let privacy_masked =
        DetailVisibility::is_privacy_suppressed(has_details_scope, settings.privacy_mode);
    let redactor = build_redactor(&model, &subs, &mesh, service.paths());

    let mut target_profile_id = active_id.clone();

    if let Some(plan_id) = &req.plan_id {
        let stored = engine.get_plan(&grant.id, plan_id)?;
        for op in &stored.ops {
            grant.require_component(op.required_component())?;
        }
        apply_changes(&stored.ops, &mut model, &mut settings, None, Some(service))?;
    } else if let Some(raw_uri) = &req.uri {
        let parsed = parse_resource_uri(raw_uri)?;
        if let Some(comp) = parsed.target.required_component() {
            grant.require_component(comp)?;
        }
        if let Some(pid) = parsed.target.profile_id() {
            if active_id.as_deref() != Some(pid) {
                let stored = service
                    .load_profile_readonly(pid)
                    .map_err(|e| McpError::internal(format!("读取配置档 {pid} 失败：{e}")))?
                    .ok_or_else(|| McpError::not_found(format!("配置档不存在：{pid}")))?;
                model = stored.model;
                target_profile_id = Some(pid.to_string());
            }
        }
    }

    let requested_cores = req
        .cores
        .as_ref()
        .filter(|c| !c.is_empty())
        .cloned()
        .unwrap_or_else(|| vec![settings.core]);
    let primary_core = requested_cores[0];

    let profile_prefix = target_profile_id
        .as_deref()
        .map(|id| format!("xrose://local/profiles/{id}"))
        .unwrap_or_else(|| "xrose://local/profiles/default".into());

    let mut findings: Vec<ReviewFinding> = Vec::new();
    let mut skipped_checks: Vec<Value> = Vec::new();

    collect_core_findings(
        &model,
        &settings,
        service,
        primary_core,
        &profile_prefix,
        &mut findings,
    );

    let core_check_status = if req.core_check == Some(true) {
        match service
            .core_manager()
            .validate_ephemeral(&model, &settings, primary_core)
            .await
        {
            Ok((_compiled, report)) => {
                if report.ok {
                    "passed"
                } else {
                    for issue in &report.issues {
                        findings.push(ReviewFinding {
                            code: "core_validation_issue".into(),
                            severity: "error",
                            object_uri: Some(profile_prefix.clone()),
                            field: None,
                            message: issue.message.clone(),
                            suggestion: Some("请根据内核校验提示调整配置后重试".into()),
                        });
                    }
                    "failed"
                }
            }
            Err(err) => {
                skipped_checks.push(json!({
                    "stage": "core_check",
                    "reason": err.to_string(),
                }));
                "not_run"
            }
        }
    } else {
        skipped_checks.push(json!({
            "stage": "core_check",
            "reason": "静态审查默认不启动外部内核；传入 core_check=true 可使用隔离临时文件校验",
        }));
        "not_run"
    };

    let route_evaluation =
        if let Some(sample) = &req.sample {
            grant.require_component(McpComponent::Routing)?;
            let destination_ip = match sample.ip.as_deref() {
                Some(raw) if !raw.trim().is_empty() => Some(
                    raw.trim()
                        .parse::<IpAddr>()
                        .map_err(|_| McpError::invalid_request(format!("无效的目标 IP：{raw}")))?,
                ),
                _ => None,
            };
            let network = sample.protocol.as_deref().and_then(|p| {
                match p.trim().to_ascii_lowercase().as_str() {
                    "tcp" => Some(Network::Tcp),
                    "udp" => Some(Network::Udp),
                    _ => None,
                }
            });
            let info = ConnectionInfo {
                domain: sample.domain.as_deref().map(|s| sanitize_untrusted(s, 253)),
                destination_ip,
                destination_port: sample.port,
                network,
                process_name: sample
                    .process
                    .as_deref()
                    .map(|s| sanitize_untrusted(s, 128)),
                ..Default::default()
            };
            let preview = route::evaluate(&model, &info);
            if preview.needs_core {
                skipped_checks.push(json!({
                    "stage": "route_sample",
                    "reason": "样本命中或依赖外部规则集内容，仅静态路由表无法完全判定",
                }));
            }
            Some(json!({
                "work_mode": model.work_mode,
                "needs_core": preview.needs_core,
                "action": {
                    "kind": preview.action.kind,
                    "group": preview.action.group,
                },
                "matched_rule": preview.rule.map(|r| json!({
                    "id": r.id,
                    "name": sanitize_untrusted(&r.name, 80),
                    "enabled": r.enabled,
                })),
                "explanation": preview.explanation,
            }))
        } else {
            None
        };

    let mut other_cores = serde_json::Map::new();
    for extra_core in requested_cores.iter().skip(1) {
        let mut extra_findings = Vec::new();
        collect_core_findings(
            &model,
            &settings,
            service,
            *extra_core,
            &profile_prefix,
            &mut extra_findings,
        );
        other_cores.insert(
            extra_core.as_str().to_string(),
            json!({
                "core": extra_core,
                "findings": extra_findings,
                "capabilities": extra_core.capabilities(),
            }),
        );
    }

    let mut stages = vec!["object_and_references", "compile"];
    if req.sample.is_some() {
        stages.push("route_sample");
    }
    if req.core_check == Some(true) {
        stages.push("core_check");
    }

    let mut result = json!({
        "core": primary_core,
        "core_check": core_check_status,
        "stages": stages,
        "revisions": revisions,
        "findings": findings,
        "skipped_checks": skipped_checks,
        "route_evaluation": route_evaluation,
        "other_cores": if other_cores.is_empty() { Value::Null } else { Value::Object(other_cores) },
        "visibility": if visibility.is_masked() { "masked" } else { "detailed" },
        "privacy_masked": privacy_masked,
    });

    redact_value_strings(redactor.as_ref(), &mut result);
    Ok(result)
}

fn collect_core_findings(
    model: &crate::model::AppModel,
    settings: &crate::settings::Settings,
    service: &AppService,
    core: CoreKind,
    profile_prefix: &str,
    findings: &mut Vec<ReviewFinding>,
) {
    for err in model.validate(core) {
        findings.push(ReviewFinding {
            code: "model_validation_error".into(),
            severity: "error",
            object_uri: Some(profile_prefix.to_string()),
            field: None,
            message: err,
            suggestion: Some("请检查节点、出站组与分流规则配置".into()),
        });
    }
    for err in dns::validate(&model.dns) {
        findings.push(ReviewFinding {
            code: "dns_validation_error".into(),
            severity: "error",
            object_uri: Some(format!("{profile_prefix}/dns")),
            field: None,
            message: err,
            suggestion: Some("请检查 DNS 服务器标签与最终服务器配置".into()),
        });
    }
    let mut ctx = adapters::CompileContext::new(
        settings,
        service.paths().data_dir.clone(),
        service.paths().runtime_dir.clone(),
    );
    ctx.mesh = service.core_manager().mesh_plan();
    ctx.mesh_exit = service.core_manager().mesh_exit_runtime();
    match adapters::adapter_for(core).compile(model, settings, &ctx) {
        Ok(compiled) => {
            for warning in compiled.warnings {
                findings.push(ReviewFinding {
                    code: "adapter_degradation".into(),
                    severity: "warning",
                    object_uri: Some(profile_prefix.to_string()),
                    field: None,
                    message: warning,
                    suggestion: Some(format!(
                        "当前目标内核为 {core}，可对照另一个内核或调整能力依赖"
                    )),
                });
            }
        }
        Err(err) => {
            findings.push(ReviewFinding {
                code: "compile_error".into(),
                severity: "error",
                object_uri: Some(profile_prefix.to_string()),
                field: None,
                message: err.to_string(),
                suggestion: Some("请先修复阻塞编译的错误后重试".into()),
            });
        }
    }
}
