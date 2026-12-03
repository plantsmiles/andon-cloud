//! Implementations of all [`andon_cloud_core`] provider-agnostic traits for [`CloudflareClient`].
//!
//! Includes native `L1` Plan-and-Approve diffs for DNS syncing, Custom Hostnames (with automatic
//! SSL-for-SaaS quota headroom warnings), Workers/Pages environment secrets, Pages rollbacks,
//! Workers Observability logs/errors, and D1 databases.

use crate::custom_hostnames::{
    CfCustomHostname, CreateCustomHostnameRequest, CustomHostnameSsl, ListCustomHostnamesParams,
};
use crate::dns::{CfDnsRecord, CreateDnsRecordRequest, ListDnsParams};
use crate::pages::PagesDeployment;
use crate::{CloudflareClient, PROVIDER_ID};
use andon_cloud_core::{
    ApplyOutcome, BlastRadius, ChangeOp, CloudError, CloudProvider, CustomDomainProvider,
    CustomHostname, CustomHostnameInput, CustomHostnameStatus, DatabaseBranch, DatabaseInstance,
    DatabaseProvider, DeployProvider, DeployStatus, Deployment, DeploymentTrigger, DnsProvider,
    DnsRecord, DnsRecordInput, DnsRecordType, EnvScope, EnvSecretProvider, EnvVar, EnvVarInput,
    ErrorIssue, IssueSeverity, IssueStatus, LogEntry, LogLevel, Page, PageRequest, PageToken,
    PlanDiff, PlannedChange, ProviderCapabilities, ProviderHealth, QuotaUsage, Result,
    RollbackHandle, TelemetryProvider,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};
use std::collections::HashMap;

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

fn map_dns_record(zone_id: &str, r: CfDnsRecord) -> DnsRecord {
    DnsRecord {
        id: r.id,
        zone_id: r.zone_id.unwrap_or_else(|| zone_id.to_string()),
        name: r.name,
        record_type: to_dns_type(&r.record_type),
        content: r.content,
        ttl: r.ttl,
        proxied: r.proxied,
        priority: r.priority,
        comment: r.comment,
    }
}

fn map_hostname_status(raw: Option<&str>) -> CustomHostnameStatus {
    match raw.unwrap_or("pending").to_ascii_lowercase().as_str() {
        "active" => CustomHostnameStatus::Active,
        "pending" | "pending_validation" | "initializing" | "pending_issuance"
        | "pending_deployment" => CustomHostnameStatus::Pending,
        "deleted" | "deleting" => CustomHostnameStatus::Deleting,
        "failed" | "blocked" => CustomHostnameStatus::Failed,
        other => CustomHostnameStatus::Other(other.to_string()),
    }
}

fn map_custom_hostname(h: CfCustomHostname) -> CustomHostname {
    let ssl_status = map_hostname_status(h.ssl.as_ref().and_then(|s| s.status.as_deref()));
    CustomHostname {
        id: h.id,
        hostname: h.hostname,
        status: map_hostname_status(h.status.as_deref()),
        ssl_status,
        verification_errors: h.verification_errors,
        created_at: h.created_at,
    }
}

fn map_pages_deployment(project: &str, d: PagesDeployment) -> Deployment {
    let status = match d.latest_stage.as_ref().map(|s| s.status.as_str()) {
        Some("success") => DeployStatus::Ready,
        Some("failure") => DeployStatus::Failed,
        Some("active") => DeployStatus::Building,
        Some("canceled") => DeployStatus::Canceled,
        Some("idle") | None => DeployStatus::Queued,
        Some(other) => DeployStatus::Other(other.to_string()),
    };
    let branch = d
        .deployment_trigger
        .as_ref()
        .and_then(|t| t.pointer("/metadata/branch"))
        .and_then(Value::as_str)
        .map(String::from);
    let commit_sha = d
        .deployment_trigger
        .as_ref()
        .and_then(|t| t.pointer("/metadata/commit_hash"))
        .and_then(Value::as_str)
        .map(String::from);
    Deployment {
        id: d.id,
        project: d.project_name.unwrap_or_else(|| project.to_string()),
        environment: d.environment.unwrap_or_else(|| "production".to_string()),
        status,
        url: d.url,
        branch,
        commit_sha,
        created_at: d.created_on,
    }
}

fn page_number(req: &PageRequest) -> u32 {
    match req.token {
        Some(PageToken::PageNumber(p)) => p,
        _ => 1,
    }
}

fn next_page_token(info: Option<&crate::ResultInfo>) -> Option<PageToken> {
    let info = info?;
    let page = info.page?;
    let total_pages = info.total_pages?;
    if page < total_pages {
        Some(PageToken::PageNumber(page + 1))
    } else {
        None
    }
}

#[async_trait]
impl CloudProvider for CloudflareClient {
    fn provider_id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            dns: true,
            custom_domains: true,
            deployments: true,
            env_secrets: true,
            telemetry: true,
            databases: true,
        }
    }

    async fn health_check(&self) -> Result<ProviderHealth> {
        let verified = self.accounts().verify_token().await?;
        let active = verified.result.status.eq_ignore_ascii_case("active");
        Ok(ProviderHealth {
            provider: PROVIDER_ID.to_string(),
            healthy: active,
            summary: format!("API token {} is {}", verified.result.id, verified.result.status),
            account_id: self.account_id().map(String::from),
        })
    }
}

#[async_trait]
impl DnsProvider for CloudflareClient {
    async fn list_dns_records(&self, zone_id: &str, page: PageRequest) -> Result<Page<DnsRecord>> {
        let env = self
            .dns()
            .list(
                zone_id,
                ListDnsParams {
                    page: Some(page_number(&page)),
                    per_page: page.per_page,
                    ..Default::default()
                },
            )
            .await?;
        let next = next_page_token(env.result_info.as_ref());
        let total_count = env.result_info.as_ref().and_then(|i| i.total_count);
        let items = env.result.into_iter().map(|r| map_dns_record(zone_id, r)).collect();
        Ok(Page { items, next, total_count })
    }

    async fn plan_dns_sync(&self, zone_id: &str, desired: &[DnsRecordInput]) -> Result<PlanDiff> {
        let existing = self
            .dns()
            .list(zone_id, ListDnsParams { per_page: Some(500), ..Default::default() })
            .await?
            .result;

        let mut by_key: HashMap<(String, String), &CfDnsRecord> = HashMap::new();
        for rec in &existing {
            by_key.insert(
                (rec.record_type.to_ascii_uppercase(), rec.name.to_ascii_lowercase()),
                rec,
            );
        }

        let mut plan = PlanDiff::new(PROVIDER_ID, zone_id);
        for want in desired {
            let key = (
                want.record_type.as_str().to_ascii_uppercase(),
                want.name.to_ascii_lowercase(),
            );
            let desired_ttl = want.ttl.unwrap_or(1);
            let desired_proxied = want.proxied.unwrap_or(false);
            let addr = format!("{} {}", want.record_type.as_str(), want.name);
            let after_val = serde_json::to_value(want)?;

            if let Some(cur) = by_key.get(&key) {
                let same = cur.content == want.content
                    && cur.ttl == desired_ttl
                    && cur.proxied == desired_proxied
                    && cur.priority == want.priority;
                if same {
                    plan.push(PlannedChange {
                        op: ChangeOp::NoOp,
                        resource_kind: "dns_record".into(),
                        resource_name: addr,
                        existing_id: Some(cur.id.clone()),
                        blast_radius: BlastRadius::ReadOnly,
                        summary: "already matches desired state".into(),
                        before: None,
                        after: None,
                    });
                } else {
                    let risk = if matches!(want.record_type, DnsRecordType::Ns | DnsRecordType::Mx)
                    {
                        BlastRadius::High
                    } else {
                        BlastRadius::Medium
                    };
                    plan.push(PlannedChange {
                        op: ChangeOp::Update,
                        resource_kind: "dns_record".into(),
                        resource_name: addr,
                        existing_id: Some(cur.id.clone()),
                        blast_radius: risk,
                        summary: format!(
                            "content '{}' -> '{}', proxied {} -> {}",
                            cur.content, want.content, cur.proxied, desired_proxied
                        ),
                        before: Some(serde_json::to_value(cur)?),
                        after: Some(after_val),
                    });
                }
            } else {
                plan.push(PlannedChange {
                    op: ChangeOp::Create,
                    resource_kind: "dns_record".into(),
                    resource_name: addr,
                    existing_id: None,
                    blast_radius: BlastRadius::Low,
                    summary: format!(
                        "create {} -> '{}' (proxied={})",
                        want.record_type.as_str(),
                        want.content,
                        desired_proxied
                    ),
                    before: None,
                    after: Some(after_val),
                });
            }
        }
        Ok(plan)
    }

    async fn apply_dns_plan(&self, zone_id: &str, plan: &PlanDiff) -> Result<ApplyOutcome> {
        let mut applied = 0usize;
        let mut skipped = 0usize;
        let mut resource_ids = Vec::new();
        let mut rollbacks = Vec::new();

        for change in &plan.changes {
            match change.op {
                ChangeOp::NoOp => skipped += 1,
                ChangeOp::Create => {
                    let after = change.after.as_ref().ok_or_else(|| {
                        CloudError::InvalidInput("planned DNS create missing `after` payload".into())
                    })?;
                    let input: DnsRecordInput = serde_json::from_value(after.clone())?;
                    let req = CreateDnsRecordRequest {
                        record_type: input.record_type.as_str().to_string(),
                        name: input.name,
                        content: input.content,
                        ttl: input.ttl,
                        proxied: input.proxied,
                        priority: input.priority,
                        comment: input.comment,
                        tags: Vec::new(),
                    };
                    let created = self.dns().create(zone_id, &req).await?.result;
                    resource_ids.push(created.id);
                    applied += 1;
                }
                ChangeOp::Update => {
                    let id = change.existing_id.as_deref().ok_or_else(|| {
                        CloudError::InvalidInput("planned DNS update missing `existing_id`".into())
                    })?;
                    let after = change.after.as_ref().ok_or_else(|| {
                        CloudError::InvalidInput("planned DNS update missing `after` payload".into())
                    })?;
                    let input: DnsRecordInput = serde_json::from_value(after.clone())?;
                    let req = CreateDnsRecordRequest {
                        record_type: input.record_type.as_str().to_string(),
                        name: input.name,
                        content: input.content,
                        ttl: input.ttl,
                        proxied: input.proxied,
                        priority: input.priority,
                        comment: input.comment,
                        tags: Vec::new(),
                    };
                    let updated = self.dns().update(zone_id, id, &req).await?.result;
                    resource_ids.push(updated.id.clone());
                    rollbacks.push(RollbackHandle {
                        provider: PROVIDER_ID.into(),
                        target: zone_id.into(),
                        previous_id: id.into(),
                        description: format!("Restore prior DNS record {}", change.resource_name),
                    });
                    applied += 1;
                }
                ChangeOp::Delete => {
                    let id = change.existing_id.as_deref().ok_or_else(|| {
                        CloudError::InvalidInput("planned DNS delete missing `existing_id`".into())
                    })?;
                    self.dns().delete(zone_id, id).await?;
                    applied += 1;
                }
            }
        }

        Ok(ApplyOutcome {
            provider: PROVIDER_ID.into(),
            target: zone_id.into(),
            applied,
            skipped,
            resource_ids,
            rollbacks,
        })
    }
}

#[async_trait]
impl CustomDomainProvider for CloudflareClient {
    async fn list_custom_hostnames(
        &self,
        scope: &str,
        page: PageRequest,
    ) -> Result<Page<CustomHostname>> {
        let env = self
            .custom_hostnames()
            .list(
                scope,
                ListCustomHostnamesParams {
                    page: Some(page_number(&page)),
                    per_page: page.per_page,
                    ..Default::default()
                },
            )
            .await?;
        let next = next_page_token(env.result_info.as_ref());
        let total_count = env.result_info.as_ref().and_then(|i| i.total_count);
        let items = env.result.into_iter().map(map_custom_hostname).collect();
        Ok(Page { items, next, total_count })
    }

    async fn plan_add_custom_hostname(
        &self,
        scope: &str,
        input: &CustomHostnameInput,
    ) -> Result<PlanDiff> {
        let env = self
            .custom_hostnames()
            .list(
                scope,
                ListCustomHostnamesParams {
                    hostname: Some(input.hostname.clone()),
                    per_page: Some(50),
                    ..Default::default()
                },
            )
            .await?;
        let all_count = self
            .custom_hostnames()
            .list(scope, ListCustomHostnamesParams { per_page: Some(1), ..Default::default() })
            .await?
            .result_info
            .and_then(|i| i.total_count)
            .unwrap_or(0);

        let mut plan = PlanDiff::new(PROVIDER_ID, scope);
        if all_count >= 90 {
            plan.warn(format!(
                "Zone {scope} already has {all_count} custom hostnames (Free SSL for SaaS quota is 100)."
            ));
        }

        if let Some(existing) = env
            .result
            .iter()
            .find(|h| h.hostname.eq_ignore_ascii_case(&input.hostname))
        {
            plan.push(PlannedChange {
                op: ChangeOp::NoOp,
                resource_kind: "custom_hostname".into(),
                resource_name: input.hostname.clone(),
                existing_id: Some(existing.id.clone()),
                blast_radius: BlastRadius::ReadOnly,
                summary: "custom hostname already exists".into(),
                before: None,
                after: None,
            });
        } else {
            plan.push(PlannedChange {
                op: ChangeOp::Create,
                resource_kind: "custom_hostname".into(),
                resource_name: input.hostname.clone(),
                existing_id: None,
                blast_radius: BlastRadius::Medium,
                summary: format!("provision SSL-for-SaaS custom hostname {}", input.hostname),
                before: None,
                after: Some(serde_json::to_value(input)?),
            });
        }
        Ok(plan)
    }

    async fn add_custom_hostname(
        &self,
        scope: &str,
        input: &CustomHostnameInput,
    ) -> Result<CustomHostname> {
        let created = self
            .custom_hostnames()
            .create(
                scope,
                &CreateCustomHostnameRequest {
                    hostname: input.hostname.clone(),
                    ssl: CustomHostnameSsl::default(),
                    custom_origin_server: input.custom_origin_server.clone(),
                },
            )
            .await?
            .result;
        Ok(map_custom_hostname(created))
    }

    async fn delete_custom_hostname(&self, scope: &str, hostname_id: &str) -> Result<()> {
        self.custom_hostnames().delete(scope, hostname_id).await?;
        Ok(())
    }
}

#[async_trait]
impl DeployProvider for CloudflareClient {
    async fn list_deployments(&self, project: &str, page: PageRequest) -> Result<Page<Deployment>> {
        let env = self
            .pages()
            .list_deployments(project, Some(page_number(&page)), page.per_page)
            .await?;
        let next = next_page_token(env.result_info.as_ref());
        let total_count = env.result_info.as_ref().and_then(|i| i.total_count);
        let items = env
            .result
            .into_iter()
            .map(|d| map_pages_deployment(project, d))
            .collect();
        Ok(Page { items, next, total_count })
    }

    async fn trigger_deployment(
        &self,
        project: &str,
        trigger: &DeploymentTrigger,
    ) -> Result<Deployment> {
        let created = self
            .pages()
            .create_deployment(project, trigger.git_ref.as_deref())
            .await?
            .result;
        Ok(map_pages_deployment(project, created))
    }

    async fn rollback_deployment(
        &self,
        project: &str,
        deployment_id: &str,
    ) -> Result<RollbackHandle> {
        let rolled = self.pages().rollback_deployment(project, deployment_id).await?.result;
        Ok(RollbackHandle {
            provider: PROVIDER_ID.into(),
            target: project.into(),
            previous_id: rolled.id,
            description: format!("Rolled Pages project {project} back to deployment {deployment_id}"),
        })
    }
}

#[async_trait]
impl EnvSecretProvider for CloudflareClient {
    async fn list_env_vars(&self, project: &str, scope: &EnvScope) -> Result<Vec<EnvVar>> {
        let secrets = self.workers().list_secrets(project).await?.result;
        Ok(secrets
            .into_iter()
            .map(|s| EnvVar {
                key: s.name,
                scope: scope.clone(),
                is_secret: true,
                plain_value: None,
            })
            .collect())
    }

    async fn plan_env_sync(&self, project: &str, desired: &[EnvVarInput]) -> Result<PlanDiff> {
        let existing: HashMap<String, ()> = self
            .workers()
            .list_secrets(project)
            .await?
            .result
            .into_iter()
            .map(|s| (s.name, ()))
            .collect();

        let mut plan = PlanDiff::new(PROVIDER_ID, project);
        for want in desired {
            let is_update = existing.contains_key(&want.key);
            let risk = match want.scope {
                EnvScope::Production => BlastRadius::High,
                _ => BlastRadius::Low,
            };
            // Secret values are NEVER placed into PlanDiff `before`/`after` JSON.
            plan.push(PlannedChange {
                op: if is_update { ChangeOp::Update } else { ChangeOp::Create },
                resource_kind: "worker_secret".into(),
                resource_name: format!("{} ({})", want.key, want.scope.as_str()),
                existing_id: if is_update { Some(want.key.clone()) } else { None },
                blast_radius: risk,
                summary: if is_update {
                    format!("rotate write-only secret '{}' [REDACTED]", want.key)
                } else {
                    format!("add write-only secret '{}' [REDACTED]", want.key)
                },
                before: None,
                after: Some(json!({
                    "key": want.key,
                    "scope": want.scope.as_str(),
                    "is_secret": want.is_secret,
                    "value": "[REDACTED]"
                })),
            });
        }
        Ok(plan)
    }

    async fn apply_env_sync(&self, project: &str, desired: &[EnvVarInput]) -> Result<ApplyOutcome> {
        let mut applied = 0usize;
        let mut resource_ids = Vec::new();
        for want in desired {
            let saved = self.workers().put_secret(project, &want.key, &want.value).await?.result;
            resource_ids.push(saved.name);
            applied += 1;
        }
        Ok(ApplyOutcome {
            provider: PROVIDER_ID.into(),
            target: project.into(),
            applied,
            skipped: 0,
            resource_ids,
            rollbacks: Vec::new(),
        })
    }
}

#[async_trait]
impl TelemetryProvider for CloudflareClient {
    async fn list_error_issues(&self, project: &str, limit: u32) -> Result<Vec<ErrorIssue>> {
        let now_ms = Utc::now().timestamp_millis();
        let from_ms = now_ms - (24 * 60 * 60 * 1000);
        let req = crate::workers::TelemetryQueryRequest {
            query_id: format!("andon-errors-{project}"),
            timeframe: json!({ "from": from_ms, "to": now_ms }),
            view: Some("events".into()),
            parameters: json!({
                "limit": limit,
                "filters": [
                    { "key": "$metadata.service", "operation": "eq", "type": "string", "value": project },
                    { "key": "$workers.outcome", "operation": "neq", "type": "string", "value": "ok" }
                ]
            }),
        };
        let resp = self.workers().query_telemetry(&req).await?.result;
        let events = resp
            .pointer("/events/events")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut issues = Vec::new();
        for (idx, ev) in events.into_iter().take(limit as usize).enumerate() {
            let id = ev
                .pointer("/$metadata/id")
                .and_then(Value::as_str)
                .map_or_else(|| format!("cf-ev-{idx}"), String::from);
            let title = ev
                .pointer("/$metadata/message")
                .and_then(Value::as_str)
                .or_else(|| ev.pointer("/$workers/outcome").and_then(Value::as_str))
                .unwrap_or("Cloudflare Worker invocation error")
                .to_string();
            issues.push(ErrorIssue {
                id,
                provider: PROVIDER_ID.into(),
                title,
                status: IssueStatus::Open,
                severity: IssueSeverity::High,
                occurrences: 1,
                affected_users: None,
                culprit: Some(project.to_string()),
                url: None,
                first_seen: None,
                last_seen: Some(Utc::now()),
            });
        }
        Ok(issues)
    }

    async fn fetch_logs(&self, service: &str, limit: u32) -> Result<Vec<LogEntry>> {
        let now_ms = Utc::now().timestamp_millis();
        let from_ms = now_ms - (60 * 60 * 1000);
        let req = crate::workers::TelemetryQueryRequest {
            query_id: format!("andon-logs-{service}"),
            timeframe: json!({ "from": from_ms, "to": now_ms }),
            view: Some("events".into()),
            parameters: json!({
                "limit": limit,
                "filters": [
                    { "key": "$metadata.service", "operation": "eq", "type": "string", "value": service }
                ]
            }),
        };
        let resp = self.workers().query_telemetry(&req).await?.result;
        let events = resp
            .pointer("/events/events")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        Ok(events
            .into_iter()
            .take(limit as usize)
            .map(|ev| {
                let level = match ev.pointer("/$metadata/level").and_then(Value::as_str) {
                    Some("error") => LogLevel::Error,
                    Some("warn") => LogLevel::Warn,
                    Some("debug") => LogLevel::Debug,
                    _ => LogLevel::Info,
                };
                let message = ev
                    .pointer("/$metadata/message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                LogEntry {
                    timestamp: Utc::now(),
                    level,
                    service: service.to_string(),
                    message,
                    metadata: Some(ev),
                }
            })
            .collect())
    }

    async fn list_quotas(&self, scope: &str) -> Result<Vec<QuotaUsage>> {
        let ch = self
            .custom_hostnames()
            .list(scope, ListCustomHostnamesParams { per_page: Some(1), ..Default::default() })
            .await?;
        let used = ch.result_info.and_then(|i| i.total_count).unwrap_or(0);
        Ok(vec![QuotaUsage {
            provider: PROVIDER_ID.into(),
            resource: "custom_hostnames".into(),
            scope: scope.into(),
            used,
            limit: Some(100),
            unit: "hostnames".into(),
        }])
    }
}

#[async_trait]
impl DatabaseProvider for CloudflareClient {
    async fn list_databases(&self, _scope: &str) -> Result<Vec<DatabaseInstance>> {
        let dbs = self.storage().list_d1_databases().await?.result;
        Ok(dbs
            .into_iter()
            .map(|d| DatabaseInstance {
                id: d.uuid,
                name: d.name,
                engine: "d1-sqlite".into(),
                region: Some("global".into()),
                status: "active".into(),
                created_at: d.created_at,
            })
            .collect())
    }

    async fn list_branches(&self, _database_id: &str) -> Result<Vec<DatabaseBranch>> {
        // Cloudflare D1 does not expose database branches.
        Ok(Vec::new())
    }
}
