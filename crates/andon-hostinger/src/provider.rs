//! Implementations of [`andon_cloud_core`] traits for [`HostingerClient`] plus native `L1`
//! planning helpers for DNS zones, VPS actions, and Docker deployments.

use crate::dns::{
    DeleteDnsFilter, DeleteDnsRecordsRequest, HostingerDnsRecordSet, HostingerDnsValue,
    UpdateDnsZoneRequest,
};
use crate::vps::{DockerProject, HostingerVm};
use crate::{HostingerClient, PROVIDER_ID};
use andon_cloud_core::{
    ApplyOutcome, BlastRadius, ChangeOp, CloudError, CloudProvider, DeployProvider, DeployStatus,
    Deployment, DeploymentTrigger, DnsProvider, DnsRecord, DnsRecordInput, DnsRecordType,
    ErrorIssue, IssueSeverity, IssueStatus, LogEntry, LogLevel, Page, PageRequest, PlanDiff,
    PlannedChange, ProviderCapabilities, ProviderHealth, QuotaUsage, Result, RollbackHandle,
    TelemetryProvider,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

fn to_dns_type(raw: &str) -> DnsRecordType {
    match raw.to_ascii_uppercase().as_str() {
        "A" => DnsRecordType::A,
        "AAAA" => DnsRecordType::Aaaa,
        "CNAME" => DnsRecordType::Cname,
        "TXT" => DnsRecordType::Txt,
        "MX" => DnsRecordType::Mx,
        "NS" => DnsRecordType::Ns,
        "SRV" => DnsRecordType::Srv,
        "CAA" => DnsRecordType::Caa,
        "PTR" => DnsRecordType::Ptr,
        other => DnsRecordType::Other(other.to_string()),
    }
}

/// Normalize a caller-provided DNS name into Hostinger's zone-relative convention (`"@"` or label).
pub(crate) fn relative_record_name(domain: &str, name: &str) -> String {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let raw = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if raw.is_empty() || raw == "@" || raw == dom {
        return "@".to_string();
    }
    let suffix = format!(".{dom}");
    if let Some(stripped) = raw.strip_suffix(&suffix) {
        if stripped.is_empty() { "@".to_string() } else { stripped.to_string() }
    } else {
        raw
    }
}

fn fqdn_record_name(domain: &str, rel: &str) -> String {
    let dom = domain.trim().trim_end_matches('.');
    if rel == "@" || rel.is_empty() {
        dom.to_string()
    } else if rel.ends_with(dom) {
        rel.to_string()
    } else {
        format!("{rel}.{dom}")
    }
}

fn format_content(input: &DnsRecordInput) -> String {
    if matches!(input.record_type, DnsRecordType::Mx)
        && let Some(prio) = input.priority
        && !input.content.trim_start().starts_with(&format!("{prio} "))
    {
        return format!("{prio} {}", input.content);
    }
    input.content.clone()
}

fn parse_project_target(client: &HostingerClient, project: &str) -> Result<(u64, Option<String>)> {
    let trimmed = project.trim();
    if trimmed.is_empty() {
        let vm = client.default_vm_id().ok_or_else(|| {
            CloudError::InvalidInput(
                "Hostinger project must be '<vm_id>' or '<vm_id>:<docker_project>'".into(),
            )
        })?;
        return Ok((vm, None));
    }
    if let Some((vm_str, stack)) = trimmed.split_once(':') {
        let vm_id = vm_str.parse::<u64>().map_err(|_| {
            CloudError::InvalidInput(format!("invalid Hostinger VM ID '{vm_str}' in '{project}'"))
        })?;
        return Ok((vm_id, (!stack.is_empty()).then(|| stack.to_string())));
    }
    let vm_id = trimmed.parse::<u64>().map_err(|_| {
        CloudError::InvalidInput(format!(
            "invalid Hostinger VM ID '{trimmed}'; expected numeric ID or '<vm_id>:<docker_project>'"
        ))
    })?;
    Ok((vm_id, None))
}

fn map_vm_state(state: &str) -> DeployStatus {
    match state.to_ascii_lowercase().as_str() {
        "running" | "active" => DeployStatus::Ready,
        "starting" | "restarting" | "initial" | "deploying" | "creating" => DeployStatus::Building,
        "stopping" | "stopped" => DeployStatus::Canceled,
        "error" | "failed" => DeployStatus::Failed,
        other => DeployStatus::Other(other.to_string()),
    }
}

fn map_vm_deployment(vm: HostingerVm) -> Deployment {
    let ip = vm.ipv4.first().map(|a| format!("https://{}", a.address));
    Deployment {
        id: vm.id.to_string(),
        project: vm.id.to_string(),
        environment: "production".into(),
        status: map_vm_state(&vm.state),
        url: ip.or_else(|| Some(format!("https://{}", vm.hostname))),
        branch: vm.plan,
        commit_sha: None,
        created_at: vm.created_at,
    }
}

fn map_docker_deployment(vm_id: u64, proj: DockerProject) -> Deployment {
    let status = proj.status.as_deref().map_or(DeployStatus::Ready, map_vm_state);
    Deployment {
        id: format!("{vm_id}:{}", proj.name),
        project: format!("{vm_id}:{}", proj.name),
        environment: "production".into(),
        status,
        url: None,
        branch: proj.path,
        commit_sha: None,
        created_at: None,
    }
}

impl HostingerClient {
    /// Compute an `L1` dry-run [`PlanDiff`] for a VPS power or recreate action (`start`, `stop`,
    /// `restart`, `recreate`) without mutating live infrastructure.
    pub async fn plan_vps_action(&self, vm_id: u64, action: &str) -> Result<PlanDiff> {
        let vm = self.vps().get_vm(vm_id).await?;
        let mut plan = PlanDiff::new(PROVIDER_ID, vm_id.to_string());
        let act = action.trim().to_ascii_lowercase();
        let risk = match act.as_str() {
            "start" => BlastRadius::Medium,
            "restart" | "stop" => BlastRadius::High,
            "recreate" => BlastRadius::Destructive,
            _ => {
                return Err(CloudError::InvalidInput(format!(
                    "unsupported VPS action '{action}' (expected start, stop, restart, or recreate)"
                )));
            }
        };
        let op = if act == "recreate" { ChangeOp::Delete } else { ChangeOp::Update };
        plan.push(PlannedChange {
            op,
            resource_kind: "vps".into(),
            resource_name: format!("{} ({vm_id})", vm.hostname),
            existing_id: Some(vm_id.to_string()),
            blast_radius: risk,
            summary: format!("execute '{act}' on Hostinger VPS {} (current state={})", vm.hostname, vm.state),
            before: Some(json!({ "id": vm.id, "hostname": vm.hostname, "state": vm.state })),
            after: Some(json!({ "action": act })),
        });
        Ok(plan)
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl CloudProvider for HostingerClient {
    fn provider_id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            dns: true,
            custom_domains: false,
            deployments: true,
            env_secrets: false,
            telemetry: true,
            databases: false,
        }
    }

    async fn health_check(&self) -> Result<ProviderHealth> {
        let vms = self.vps().list_vms().await?;
        Ok(ProviderHealth {
            provider: PROVIDER_ID.into(),
            healthy: true,
            summary: format!("Hostinger API reachable ({} VPS instance(s))", vms.len()),
            account_id: self.default_vm_id.map(|id| id.to_string()),
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl DnsProvider for HostingerClient {
    async fn list_dns_records(&self, zone_id: &str, _page: PageRequest) -> Result<Page<DnsRecord>> {
        let rrsets = self.dns().get_zone(zone_id).await?;
        let mut items = Vec::new();
        for set in rrsets {
            let fqdn = fqdn_record_name(zone_id, &set.name);
            let rtype = to_dns_type(&set.record_type);
            for (idx, val) in set.records.into_iter().enumerate() {
                if val.is_disabled {
                    continue;
                }
                items.push(DnsRecord {
                    id: format!("{}:{}:{idx}", set.record_type.to_ascii_uppercase(), set.name),
                    zone_id: zone_id.to_string(),
                    name: fqdn.clone(),
                    record_type: rtype.clone(),
                    content: val.content,
                    ttl: set.ttl,
                    proxied: false,
                    priority: None,
                    comment: None,
                });
            }
        }
        let total = items.len() as u64;
        Ok(Page { items, next: None, total_count: Some(total) })
    }

    async fn plan_dns_sync(&self, zone_id: &str, desired: &[DnsRecordInput]) -> Result<PlanDiff> {
        let existing = self.dns().get_zone(zone_id).await?;
        let mut by_key: HashMap<(String, String), &HostingerDnsRecordSet> = HashMap::new();
        for rrset in &existing {
            by_key.insert(
                (rrset.record_type.to_ascii_uppercase(), relative_record_name(zone_id, &rrset.name)),
                rrset,
            );
        }

        let mut plan = PlanDiff::new(PROVIDER_ID, zone_id);
        let mut to_validate_map: BTreeMap<(String, String), HostingerDnsRecordSet> = BTreeMap::new();

        for want in desired {
            let rel = relative_record_name(zone_id, &want.name);
            let rtype = want.record_type.as_str().to_ascii_uppercase();
            let desired_ttl = want.ttl.unwrap_or(14400);
            let content = format_content(want);
            let addr = format!("{rtype} {}", fqdn_record_name(zone_id, &rel));
            let after_val = serde_json::to_value(want)?;

            if let Some(cur) = by_key.get(&(rtype.clone(), rel.clone())) {
                let exact = cur.ttl == desired_ttl
                    && cur.records.iter().any(|r| !r.is_disabled && r.content == content);
                if exact {
                    plan.push(PlannedChange {
                        op: ChangeOp::NoOp,
                        resource_kind: "dns_record".into(),
                        resource_name: addr,
                        existing_id: Some(format!("{rtype}:{rel}")),
                        blast_radius: BlastRadius::ReadOnly,
                        summary: "already matches desired state".into(),
                        before: None,
                        after: None,
                    });
                } else {
                    let risk = if rel == "@" || matches!(want.record_type, DnsRecordType::Ns | DnsRecordType::Mx) {
                        BlastRadius::High
                    } else {
                        BlastRadius::Medium
                    };
                    plan.push(PlannedChange {
                        op: ChangeOp::Update,
                        resource_kind: "dns_record".into(),
                        resource_name: addr,
                        existing_id: Some(format!("{rtype}:{rel}")),
                        blast_radius: risk,
                        summary: format!("replace {rtype} {rel} -> '{content}' (ttl={desired_ttl})"),
                        before: Some(serde_json::to_value(cur)?),
                        after: Some(after_val),
                    });
                    to_validate_map
                        .entry((rtype.clone(), rel.clone()))
                        .or_insert_with(|| HostingerDnsRecordSet {
                            name: rel,
                            record_type: rtype,
                            ttl: desired_ttl,
                            records: Vec::new(),
                        })
                        .records
                        .push(HostingerDnsValue { content, is_disabled: false });
                }
            } else {
                plan.push(PlannedChange {
                    op: ChangeOp::Create,
                    resource_kind: "dns_record".into(),
                    resource_name: addr,
                    existing_id: None,
                    blast_radius: BlastRadius::Low,
                    summary: format!("create {rtype} {rel} -> '{content}' (ttl={desired_ttl})"),
                    before: None,
                    after: Some(after_val),
                });
                to_validate_map
                    .entry((rtype.clone(), rel.clone()))
                    .or_insert_with(|| HostingerDnsRecordSet {
                        name: rel,
                        record_type: rtype,
                        ttl: desired_ttl,
                        records: Vec::new(),
                    })
                    .records
                    .push(HostingerDnsValue { content, is_disabled: false });
            }
        }

        let to_validate: Vec<HostingerDnsRecordSet> = to_validate_map.into_values().collect();
        if !to_validate.is_empty()
            && let Err(err) = self
                .dns()
                .validate_zone(zone_id, &UpdateDnsZoneRequest { overwrite: true, zone: to_validate })
                .await
        {
            plan.warn(format!("Hostinger pre-apply DNS validation warning: {err}"));
        }

        Ok(plan)
    }

    async fn apply_dns_plan(&self, zone_id: &str, plan: &PlanDiff) -> Result<ApplyOutcome> {
        if plan.provider != PROVIDER_ID {
            return Err(CloudError::InvalidInput(format!(
                "refusing to apply '{}' plan with '{PROVIDER_ID}' client",
                plan.provider
            )));
        }

        // Group multiple records sharing the same (type, name) into a single Hostinger RRset
        // so `overwrite: true` does not clobber multi-value TXT/MX/A records.
        let mut upserts_map: BTreeMap<(String, String), HostingerDnsRecordSet> = BTreeMap::new();
        let mut deletes: Vec<DeleteDnsFilter> = Vec::new();
        let mut resource_ids = Vec::new();
        let mut rollbacks = Vec::new();
        let mut skipped = 0usize;

        for change in &plan.changes {
            match change.op {
                ChangeOp::NoOp => skipped += 1,
                ChangeOp::Create | ChangeOp::Update => {
                    let after = change.after.as_ref().ok_or_else(|| {
                        CloudError::InvalidInput("planned Hostinger DNS change missing `after`".into())
                    })?;
                    let input: DnsRecordInput = serde_json::from_value(after.clone())?;
                    let rel = relative_record_name(zone_id, &input.name);
                    let rtype = input.record_type.as_str().to_ascii_uppercase();
                    let content = format_content(&input);
                    let id = format!("{rtype}:{rel}");
                    if change.op == ChangeOp::Update {
                        rollbacks.push(RollbackHandle {
                            provider: PROVIDER_ID.into(),
                            target: zone_id.into(),
                            previous_id: id.clone(),
                            description: format!("Restore prior Hostinger DNS RRset {id}"),
                        });
                    }
                    resource_ids.push(id);
                    let entry = upserts_map
                        .entry((rtype.clone(), rel.clone()))
                        .or_insert_with(|| HostingerDnsRecordSet {
                            name: rel,
                            record_type: rtype,
                            ttl: input.ttl.unwrap_or(14400),
                            records: Vec::new(),
                        });
                    entry.records.push(HostingerDnsValue { content, is_disabled: false });
                }
                ChangeOp::Delete => {
                    let id = change.existing_id.as_deref().ok_or_else(|| {
                        CloudError::InvalidInput("planned Hostinger DNS delete missing `existing_id`".into())
                    })?;
                    let (rtype, rel) = id.split_once(':').ok_or_else(|| {
                        CloudError::InvalidInput(format!(
                            "Hostinger DNS delete existing_id '{id}' must have '<TYPE>:<name>' format"
                        ))
                    })?;
                    deletes.push(DeleteDnsFilter {
                        name: rel.to_string(),
                        record_type: rtype.to_string(),
                    });
                    resource_ids.push(id.to_string());
                }
            }
        }

        let upserts: Vec<HostingerDnsRecordSet> = upserts_map.into_values().collect();
        if !upserts.is_empty() {
            self.dns()
                .update_zone(zone_id, &UpdateDnsZoneRequest { overwrite: true, zone: upserts })
                .await?;
        }
        if !deletes.is_empty() {
            self.dns()
                .delete_records(zone_id, &DeleteDnsRecordsRequest { filters: deletes })
                .await?;
        }

        Ok(ApplyOutcome {
            provider: PROVIDER_ID.into(),
            target: zone_id.into(),
            applied: resource_ids.len(),
            skipped,
            resource_ids,
            rollbacks,
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl DeployProvider for HostingerClient {
    async fn list_deployments(&self, project: &str, _page: PageRequest) -> Result<Page<Deployment>> {
        if project.trim().is_empty() || project.trim() == "*" {
            let vms = self.vps().list_vms().await?;
            let total = vms.len() as u64;
            let items = vms.into_iter().map(map_vm_deployment).collect();
            return Ok(Page { items, next: None, total_count: Some(total) });
        }
        let (vm_id, stack_filter) = parse_project_target(self, project)?;
        let stacks = self.vps().list_docker_projects(vm_id).await?;
        let items: Vec<Deployment> = stacks
            .into_iter()
            .filter(|s| stack_filter.as_deref().is_none_or(|f| s.name == f))
            .map(|s| map_docker_deployment(vm_id, s))
            .collect();
        let total = items.len() as u64;
        Ok(Page { items, next: None, total_count: Some(total) })
    }

    async fn trigger_deployment(
        &self,
        project: &str,
        trigger: &DeploymentTrigger,
    ) -> Result<Deployment> {
        let (vm_id, stack) = parse_project_target(self, project)?;
        let env = if trigger.environment.is_empty() {
            "production".to_string()
        } else {
            trigger.environment.clone()
        };
        if let Some(stack_name) = stack {
            let action = self.vps().update_docker_project(vm_id, &stack_name).await?;
            return Ok(Deployment {
                id: action.id.to_string(),
                project: format!("{vm_id}:{stack_name}"),
                environment: env,
                status: map_vm_state(&action.state),
                url: None,
                branch: trigger.git_ref.clone(),
                commit_sha: None,
                created_at: action.created_at,
            });
        }
        let action = self.vps().restart_vm(vm_id).await?;
        Ok(Deployment {
            id: action.id.to_string(),
            project: vm_id.to_string(),
            environment: env,
            status: map_vm_state(&action.state),
            url: None,
            branch: trigger.git_ref.clone(),
            commit_sha: None,
            created_at: action.created_at,
        })
    }

    async fn rollback_deployment(
        &self,
        project: &str,
        deployment_id: &str,
    ) -> Result<RollbackHandle> {
        let (vm_id, _) = parse_project_target(self, project)?;
        if let Ok(backup_id) = deployment_id.parse::<u64>() {
            let action = self.vps().restore_backup(vm_id, backup_id).await?;
            return Ok(RollbackHandle {
                provider: PROVIDER_ID.into(),
                target: project.into(),
                previous_id: action.id.to_string(),
                description: format!("Restored Hostinger VPS {vm_id} from backup {backup_id}"),
            });
        }
        let action = self.vps().restore_snapshot(vm_id).await?;
        Ok(RollbackHandle {
            provider: PROVIDER_ID.into(),
            target: project.into(),
            previous_id: action.id.to_string(),
            description: format!("Restored Hostinger VPS {vm_id} from snapshot"),
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl TelemetryProvider for HostingerClient {
    async fn list_error_issues(&self, project: &str, limit: u32) -> Result<Vec<ErrorIssue>> {
        let (vm_id, _) = parse_project_target(self, project)?;
        let actions = self.vps().list_actions(vm_id).await?;
        let issues = actions
            .into_iter()
            .filter(|a| {
                let s = a.state.to_ascii_lowercase();
                s == "error" || s == "failed"
            })
            .take(limit as usize)
            .map(|a| ErrorIssue {
                id: format!("hostinger-action-{}", a.id),
                provider: PROVIDER_ID.into(),
                title: format!("VPS {vm_id} action '{}' failed ({})", a.name, a.state),
                status: IssueStatus::Open,
                severity: IssueSeverity::High,
                occurrences: 1,
                affected_users: None,
                culprit: Some(format!("vps/{vm_id}")),
                url: None,
                first_seen: a.created_at,
                last_seen: a.updated_at.or(a.created_at),
            })
            .collect();
        Ok(issues)
    }

    async fn fetch_logs(&self, service: &str, limit: u32) -> Result<Vec<LogEntry>> {
        let (vm_id, stack) = parse_project_target(self, service)?;
        if let Some(stack_name) = stack {
            let raw = self.vps().docker_project_logs(vm_id, &stack_name).await?;
            let text = raw
                .as_str()
                .or_else(|| raw.get("logs").and_then(Value::as_str))
                .unwrap_or("");
            let entries = text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .take(limit as usize)
                .map(|line| LogEntry {
                    timestamp: Utc::now(),
                    level: if line.to_ascii_lowercase().contains("error") {
                        LogLevel::Error
                    } else {
                        LogLevel::Info
                    },
                    service: service.to_string(),
                    message: line.trim().to_string(),
                    metadata: None,
                })
                .collect();
            return Ok(entries);
        }
        let actions = self.vps().list_actions(vm_id).await?;
        Ok(actions
            .into_iter()
            .take(limit as usize)
            .map(|a| LogEntry {
                timestamp: a.updated_at.or(a.created_at).unwrap_or_else(Utc::now),
                level: if a.state.eq_ignore_ascii_case("error") {
                    LogLevel::Error
                } else {
                    LogLevel::Info
                },
                service: format!("vps/{vm_id}"),
                message: format!("action #{} '{}' -> {}", a.id, a.name, a.state),
                metadata: None,
            })
            .collect())
    }

    async fn list_quotas(&self, scope: &str) -> Result<Vec<QuotaUsage>> {
        let vms = self.vps().list_vms().await?;
        let subs = self.billing().list_subscriptions().await.unwrap_or_default();
        let label = if scope.is_empty() { "account" } else { scope };
        Ok(vec![
            QuotaUsage {
                provider: PROVIDER_ID.into(),
                resource: "vps_instances".into(),
                scope: label.into(),
                used: vms.len() as u64,
                limit: None,
                unit: "vms".into(),
            },
            QuotaUsage {
                provider: PROVIDER_ID.into(),
                resource: "subscriptions".into(),
                scope: label.into(),
                used: subs.len() as u64,
                limit: None,
                unit: "subscriptions".into(),
            },
        ])
    }
}
