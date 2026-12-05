//! Idiomatic Rust SDK for the Vercel REST API (`https://api.vercel.com`).
//!
//! Supports projects, deployments, instant rollbacks, domains, DNS records, and encrypted
//! environment variables via [`DnsProvider`], [`CustomDomainProvider`], [`DeployProvider`],
//! and [`EnvSecretProvider`].

#![forbid(unsafe_code)]

use andon_cloud_core::http::{map_http_status_error, parse_retry_after};
use andon_cloud_core::{
    ApplyOutcome, BlastRadius, ChangeOp, CloudError, CloudProvider, CustomDomainProvider,
    CustomHostname, CustomHostnameInput, CustomHostnameStatus, DeployProvider, DeployStatus,
    Deployment, DeploymentTrigger, DnsProvider, DnsRecord, DnsRecordInput, DnsRecordType, EnvScope,
    EnvSecretProvider, EnvVar, EnvVarInput, HttpTransport, Page, PageRequest, PlanDiff,
    PlannedChange, ProviderCapabilities, ProviderHealth, Result, RollbackHandle, SecretString,
    TransportConfig,
};
use async_trait::async_trait;
use chrono::Utc;
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use url::Url;

/// Provider slug for Vercel.
pub const PROVIDER_ID: &str = "vercel";
/// Default Vercel API base URL.
pub const DEFAULT_BASE_URL: &str = "https://api.vercel.com";

/// Vercel REST API client.
#[derive(Debug, Clone)]
pub struct VercelClient {
    base_url: String,
    token: SecretString,
    team_id: Option<String>,
    transport: HttpTransport,
}

impl VercelClient {
    /// Create a new Vercel client using a personal or team API token.
    pub fn new(token: impl Into<SecretString>) -> Result<Self> {
        Self::with_transport(token, TransportConfig::default())
    }

    /// Create a client with custom [`TransportConfig`].
    pub fn with_transport(
        token: impl Into<SecretString>,
        config: TransportConfig,
    ) -> Result<Self> {
        Ok(Self {
            base_url: DEFAULT_BASE_URL.into(),
            token: token.into(),
            team_id: None,
            transport: HttpTransport::new(config)?,
        })
    }

    /// Override API base URL (for `wiremock` testing).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Scope API requests to a specific Vercel Team ID.
    #[must_use]
    pub fn with_team_id(mut self, team_id: impl Into<String>) -> Self {
        self.team_id = Some(team_id.into());
        self
    }

    fn build_url(&self, path: &str, extra_query: &[(&str, String)]) -> Result<Url> {
        let mut url = Url::parse(&format!("{}/{}", self.base_url, path.trim_start_matches('/')))?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(team) = &self.team_id {
                pairs.append_pair("teamId", team);
            }
            for (k, v) in extra_query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    /// Execute any Vercel REST request and decode JSON.
    pub async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<T> {
        let url = self.build_url(path, query)?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, method.clone(), false, |c| {
                let mut req = c
                    .request(method.clone(), url.clone())
                    .bearer_auth(self.token.expose_secret());
                if let Some(b) = body {
                    req = req.json(b);
                }
                req
            })
            .await?;
        let status = resp.status();
        let retry_after = parse_retry_after(resp.headers());
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(map_http_status_error(PROVIDER_ID, status, retry_after, path, &text));
        }
        if text.trim().is_empty() {
            return Ok(serde_json::from_str("null")?);
        }
        Ok(serde_json::from_str(&text)?)
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl CloudProvider for VercelClient {
    fn provider_id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            dns: true,
            custom_domains: true,
            deployments: true,
            env_secrets: true,
            ..Default::default()
        }
    }

    async fn health_check(&self) -> Result<ProviderHealth> {
        let val: Value = self.request(Method::GET, "v2/user", &[], None).await?;
        let id = val.pointer("/user/id").and_then(Value::as_str).map(String::from);
        Ok(ProviderHealth {
            provider: PROVIDER_ID.into(),
            healthy: id.is_some(),
            summary: format!("Vercel user verified ({})", id.as_deref().unwrap_or("unknown")),
            account_id: self.team_id.clone().or(id),
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl DnsProvider for VercelClient {
    async fn list_dns_records(&self, zone_id: &str, page: PageRequest) -> Result<Page<DnsRecord>> {
        let limit = page.per_page.unwrap_or(100).to_string();
        let val: Value = self
            .request(Method::GET, &format!("v4/domains/{zone_id}/records"), &[("limit", limit)], None)
            .await?;
        let records = val.get("records").and_then(Value::as_array).cloned().unwrap_or_default();
        let items = records
            .into_iter()
            .filter_map(|r| {
                let rtype = r.get("type")?.as_str()?;
                Some(DnsRecord {
                    id: r.get("id")?.as_str()?.to_string(),
                    zone_id: zone_id.into(),
                    name: r.get("name")?.as_str()?.to_string(),
                    record_type: serde_json::from_value(Value::String(rtype.into()))
                        .unwrap_or(DnsRecordType::Other(rtype.into())),
                    content: r.get("value")?.as_str()?.to_string(),
                    ttl: r.get("ttl").and_then(Value::as_u64).and_then(|v| u32::try_from(v).ok()).unwrap_or(60),
                    proxied: false,
                    priority: r.get("mxPriority").and_then(Value::as_u64).and_then(|v| u16::try_from(v).ok()),
                    comment: r.get("comment").and_then(Value::as_str).map(String::from),
                })
            })
            .collect();
        Ok(Page::single(items))
    }

    async fn plan_dns_sync(&self, zone_id: &str, desired: &[DnsRecordInput]) -> Result<PlanDiff> {
        let cur = self.list_dns_records(zone_id, PageRequest::default()).await?.items;
        let by_key: HashMap<(String, String), &DnsRecord> = cur
            .iter()
            .map(|r| ((r.record_type.as_str().to_ascii_uppercase(), r.name.to_ascii_lowercase()), r))
            .collect();
        let mut plan = PlanDiff::new(PROVIDER_ID, zone_id);
        for want in desired {
            let key = (want.record_type.as_str().to_ascii_uppercase(), want.name.to_ascii_lowercase());
            let addr = format!("{} {}", want.record_type.as_str(), want.name);
            if let Some(existing) = by_key.get(&key) {
                if existing.content == want.content {
                    plan.push(PlannedChange {
                        op: ChangeOp::NoOp,
                        resource_kind: "dns_record".into(),
                        resource_name: addr,
                        existing_id: Some(existing.id.clone()),
                        blast_radius: BlastRadius::ReadOnly,
                        summary: "unchanged".into(),
                        before: None,
                        after: None,
                    });
                } else {
                    plan.push(PlannedChange {
                        op: ChangeOp::Update,
                        resource_kind: "dns_record".into(),
                        resource_name: addr,
                        existing_id: Some(existing.id.clone()),
                        blast_radius: BlastRadius::Medium,
                        summary: format!("'{}' -> '{}'", existing.content, want.content),
                        before: Some(serde_json::to_value(existing)?),
                        after: Some(serde_json::to_value(want)?),
                    });
                }
            } else {
                plan.push(PlannedChange {
                    op: ChangeOp::Create,
                    resource_kind: "dns_record".into(),
                    resource_name: addr,
                    existing_id: None,
                    blast_radius: BlastRadius::Low,
                    summary: format!("create {} -> '{}'", want.record_type.as_str(), want.content),
                    before: None,
                    after: Some(serde_json::to_value(want)?),
                });
            }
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
        let mut applied = 0usize;
        let mut skipped = 0usize;
        let mut ids = Vec::new();
        let mut rollbacks = Vec::new();
        for c in &plan.changes {
            match c.op {
                ChangeOp::NoOp => skipped += 1,
                ChangeOp::Create => {
                    let after = c.after.as_ref().ok_or_else(|| {
                        CloudError::InvalidInput("planned Vercel DNS create missing payload".into())
                    })?;
                    let input: DnsRecordInput = serde_json::from_value(after.clone())?;
                    let body = json!({
                        "name": input.name,
                        "type": input.record_type.as_str(),
                        "value": input.content,
                        "ttl": input.ttl.unwrap_or(60),
                    });
                    let res: Value = self
                        .request(Method::POST, &format!("v2/domains/{zone_id}/records"), &[], Some(&body))
                        .await?;
                    if let Some(uid) = res.get("uid").and_then(Value::as_str) {
                        ids.push(uid.to_string());
                    }
                    applied += 1;
                }
                ChangeOp::Update => {
                    let id = c.existing_id.as_deref().ok_or_else(|| {
                        CloudError::InvalidInput("planned Vercel DNS update missing `existing_id`".into())
                    })?;
                    let after = c.after.as_ref().ok_or_else(|| {
                        CloudError::InvalidInput("planned Vercel DNS update missing payload".into())
                    })?;
                    let input: DnsRecordInput = serde_json::from_value(after.clone())?;
                    let body = json!({
                        "name": input.name,
                        "type": input.record_type.as_str(),
                        "value": input.content,
                        "ttl": input.ttl.unwrap_or(60),
                    });
                    let _: Value = self
                        .request(Method::PATCH, &format!("v1/domains/records/{id}"), &[], Some(&body))
                        .await?;
                    ids.push(id.to_string());
                    rollbacks.push(RollbackHandle {
                        provider: PROVIDER_ID.into(),
                        target: zone_id.into(),
                        previous_id: id.to_string(),
                        description: format!("Restore prior Vercel DNS record {}", c.resource_name),
                    });
                    applied += 1;
                }
                ChangeOp::Delete => {
                    if let Some(id) = &c.existing_id {
                        let _: Value = self
                            .request(Method::DELETE, &format!("v2/domains/{zone_id}/records/{id}"), &[], None)
                            .await?;
                        applied += 1;
                    }
                }
            }
        }
        Ok(ApplyOutcome {
            provider: PROVIDER_ID.into(),
            target: zone_id.into(),
            applied,
            skipped,
            resource_ids: ids,
            rollbacks,
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl CustomDomainProvider for VercelClient {
    async fn list_custom_hostnames(
        &self,
        scope: &str,
        _page: PageRequest,
    ) -> Result<Page<CustomHostname>> {
        let val: Value = self
            .request(Method::GET, &format!("v9/projects/{scope}/domains"), &[], None)
            .await?;
        let arr = val.get("domains").and_then(Value::as_array).cloned().unwrap_or_default();
        let items = arr
            .into_iter()
            .filter_map(|d| {
                let name = d.get("name")?.as_str()?.to_string();
                let verified = d.get("verified").and_then(Value::as_bool).unwrap_or(false);
                let st = if verified { CustomHostnameStatus::Active } else { CustomHostnameStatus::Pending };
                Some(CustomHostname {
                    id: name.clone(),
                    hostname: name,
                    status: st.clone(),
                    ssl_status: st,
                    verification_errors: Vec::new(),
                    created_at: None,
                })
            })
            .collect();
        Ok(Page::single(items))
    }

    async fn plan_add_custom_hostname(
        &self,
        scope: &str,
        input: &CustomHostnameInput,
    ) -> Result<PlanDiff> {
        let existing = self.list_custom_hostnames(scope, PageRequest::default()).await?.items;
        let mut plan = PlanDiff::new(PROVIDER_ID, scope);
        if let Some(cur) = existing
            .iter()
            .find(|d| d.hostname.eq_ignore_ascii_case(&input.hostname))
        {
            plan.push(PlannedChange {
                op: ChangeOp::NoOp,
                resource_kind: "vercel_domain".into(),
                resource_name: input.hostname.clone(),
                existing_id: Some(cur.id.clone()),
                blast_radius: BlastRadius::ReadOnly,
                summary: "custom domain already attached".into(),
                before: None,
                after: None,
            });
        } else {
            plan.push(PlannedChange {
                op: ChangeOp::Create,
                resource_kind: "vercel_domain".into(),
                resource_name: input.hostname.clone(),
                existing_id: None,
                blast_radius: BlastRadius::Medium,
                summary: format!("attach domain {} to Vercel project {scope}", input.hostname),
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
        let res: Value = self
            .request(
                Method::POST,
                &format!("v10/projects/{scope}/domains"),
                &[],
                Some(&json!({ "name": input.hostname })),
            )
            .await?;
        let verified = res.get("verified").and_then(Value::as_bool).unwrap_or(false);
        let st = if verified { CustomHostnameStatus::Active } else { CustomHostnameStatus::Pending };
        Ok(CustomHostname {
            id: input.hostname.clone(),
            hostname: input.hostname.clone(),
            status: st.clone(),
            ssl_status: st,
            verification_errors: Vec::new(),
            created_at: Some(Utc::now()),
        })
    }

    async fn delete_custom_hostname(&self, scope: &str, hostname_id: &str) -> Result<()> {
        let _: Value = self
            .request(Method::DELETE, &format!("v9/projects/{scope}/domains/{hostname_id}"), &[], None)
            .await?;
        Ok(())
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl DeployProvider for VercelClient {
    async fn list_deployments(&self, project: &str, page: PageRequest) -> Result<Page<Deployment>> {
        let limit = page.per_page.unwrap_or(20).to_string();
        let val: Value = self
            .request(
                Method::GET,
                "v6/deployments",
                &[("projectId", project.into()), ("limit", limit)],
                None,
            )
            .await?;
        let arr = val.get("deployments").and_then(Value::as_array).cloned().unwrap_or_default();
        let items = arr
            .into_iter()
            .filter_map(|d| {
                let state = d.get("state").and_then(Value::as_str).unwrap_or("QUEUED");
                let status = match state {
                    "READY" => DeployStatus::Ready,
                    "BUILDING" | "INITIALIZING" => DeployStatus::Building,
                    "ERROR" => DeployStatus::Failed,
                    "CANCELED" => DeployStatus::Canceled,
                    _ => DeployStatus::Queued,
                };
                Some(Deployment {
                    id: d.get("uid")?.as_str()?.to_string(),
                    project: project.into(),
                    environment: d.get("target").and_then(Value::as_str).unwrap_or("preview").into(),
                    status,
                    url: d.get("url").and_then(Value::as_str).map(|u| format!("https://{u}")),
                    branch: d.pointer("/meta/githubCommitRef").and_then(Value::as_str).map(String::from),
                    commit_sha: d.pointer("/meta/githubCommitSha").and_then(Value::as_str).map(String::from),
                    created_at: None,
                })
            })
            .collect();
        Ok(Page::single(items))
    }

    async fn trigger_deployment(
        &self,
        project: &str,
        trigger: &DeploymentTrigger,
    ) -> Result<Deployment> {
        let body = json!({
            "name": project,
            "target": trigger.environment,
        });
        let res: Value = self.request(Method::POST, "v13/deployments", &[], Some(&body)).await?;
        Ok(Deployment {
            id: res.get("id").and_then(Value::as_str).unwrap_or("dep-new").into(),
            project: project.into(),
            environment: trigger.environment.clone(),
            status: DeployStatus::Queued,
            url: res.get("url").and_then(Value::as_str).map(|u| format!("https://{u}")),
            branch: trigger.git_ref.clone(),
            commit_sha: None,
            created_at: Some(Utc::now()),
        })
    }

    async fn rollback_deployment(
        &self,
        project: &str,
        deployment_id: &str,
    ) -> Result<RollbackHandle> {
        let _: Value = self
            .request(
                Method::POST,
                &format!("v9/projects/{project}/rollback/{deployment_id}"),
                &[],
                Some(&json!({})),
            )
            .await?;
        Ok(RollbackHandle {
            provider: PROVIDER_ID.into(),
            target: project.into(),
            previous_id: deployment_id.into(),
            description: format!("Rolled Vercel project {project} back to {deployment_id}"),
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl EnvSecretProvider for VercelClient {
    async fn list_env_vars(&self, project: &str, scope: &EnvScope) -> Result<Vec<EnvVar>> {
        let val: Value = self
            .request(Method::GET, &format!("v9/projects/{project}/env"), &[], None)
            .await?;
        let arr = val.get("envs").and_then(Value::as_array).cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|e| {
                let is_secret = e.get("type").and_then(Value::as_str) != Some("plain");
                Some(EnvVar {
                    key: e.get("key")?.as_str()?.to_string(),
                    scope: scope.clone(),
                    is_secret,
                    plain_value: if is_secret {
                        None
                    } else {
                        e.get("value").and_then(Value::as_str).map(String::from)
                    },
                })
            })
            .collect())
    }

    async fn plan_env_sync(&self, project: &str, desired: &[EnvVarInput]) -> Result<PlanDiff> {
        let mut by_scope: HashMap<String, HashSet<String>> = HashMap::new();
        let mut plan = PlanDiff::new(PROVIDER_ID, project);
        for want in desired {
            let scope_key = want.scope.as_str().to_string();
            if !by_scope.contains_key(&scope_key) {
                let keys = self
                    .list_env_vars(project, &want.scope)
                    .await?
                    .into_iter()
                    .map(|e| e.key)
                    .collect();
                by_scope.insert(scope_key.clone(), keys);
            }
            let is_update = by_scope.get(&scope_key).is_some_and(|s| s.contains(&want.key));
            let risk = match want.scope {
                EnvScope::Production => BlastRadius::High,
                _ => BlastRadius::Low,
            };
            plan.push(PlannedChange {
                op: if is_update { ChangeOp::Update } else { ChangeOp::Create },
                resource_kind: "vercel_env".into(),
                resource_name: format!("{} ({})", want.key, want.scope.as_str()),
                existing_id: if is_update { Some(want.key.clone()) } else { None },
                blast_radius: risk,
                summary: format!("sync Vercel env '{}' [REDACTED]", want.key),
                before: None,
                after: Some(json!({ "key": want.key, "value": "[REDACTED]" })),
            });
        }
        Ok(plan)
    }

    async fn apply_env_sync(&self, project: &str, desired: &[EnvVarInput]) -> Result<ApplyOutcome> {
        let mut ids = Vec::new();
        for want in desired {
            let body = json!({
                "key": want.key,
                "value": want.value.expose_secret(),
                "type": if want.is_secret { "encrypted" } else { "plain" },
                "target": [want.scope.as_str()],
            });
            let res: Value = self
                .request(
                    Method::POST,
                    &format!("v10/projects/{project}/env"),
                    &[("upsert", "true".into())],
                    Some(&body),
                )
                .await?;
            ids.push(res.get("id").and_then(Value::as_str).unwrap_or(&want.key).to_string());
        }
        Ok(ApplyOutcome {
            provider: PROVIDER_ID.into(),
            target: project.into(),
            applied: ids.len(),
            skipped: 0,
            resource_ids: ids,
            rollbacks: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use andon_cloud_core::RetryPolicy;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn vercel_health_and_deployments_work() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "user": { "id": "u-1" } })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v6/deployments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "deployments": [{ "uid": "dpl-1", "state": "READY", "target": "production", "url": "app.vercel.app" }]
            })))
            .mount(&server)
            .await;

        let client = VercelClient::with_transport(
            SecretString::new("v-tok"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_base_url(server.uri());

        assert!(client.health_check().await.unwrap().healthy);
        let deps = client.list_deployments("prj-1", PageRequest::default()).await.unwrap();
        assert_eq!(deps.items[0].status, DeployStatus::Ready);
    }

    #[tokio::test]
    async fn vercel_dns_update_uses_patch_and_custom_domain_plan_dedupes() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v4/domains/example.test/records"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "records": [{ "id": "rec-1", "name": "app", "type": "CNAME", "value": "old.vercel-dns.com", "ttl": 60 }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/v1/domains/records/rec-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "rec-1" })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v9/projects/prj-1/domains"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "domains": [{ "name": "app.example.test", "verified": true }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v9/projects/prj-1/env"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "envs": [{ "key": "API_KEY", "type": "encrypted" }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v9/projects/prj-1/rollback/dpl-0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let client = VercelClient::with_transport(
            SecretString::new("v-tok"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_base_url(server.uri());

        let plan = client
            .plan_dns_sync(
                "example.test",
                &[DnsRecordInput {
                    name: "app".into(),
                    record_type: DnsRecordType::Cname,
                    content: "cname.vercel-dns.com".into(),
                    ttl: Some(60),
                    proxied: None,
                    priority: None,
                    comment: None,
                }],
            )
            .await
            .unwrap();
        assert_eq!(plan.changes[0].op, ChangeOp::Update);
        let outcome = client.apply_dns_plan("example.test", &plan).await.unwrap();
        assert_eq!(outcome.applied, 1);
        assert_eq!(outcome.rollbacks.len(), 1);

        let dom_plan = client
            .plan_add_custom_hostname(
                "prj-1",
                &CustomHostnameInput { hostname: "app.example.test".into(), custom_origin_server: None },
            )
            .await
            .unwrap();
        assert!(dom_plan.is_empty());

        let env_plan = client
            .plan_env_sync(
                "prj-1",
                &[EnvVarInput {
                    key: "API_KEY".into(),
                    scope: EnvScope::Production,
                    is_secret: true,
                    value: SecretString::new("secret-vercel-val"),
                }],
            )
            .await
            .unwrap();
        assert!(!serde_json::to_string(&env_plan).unwrap().contains("secret-vercel-val"));
        assert_eq!(client.rollback_deployment("prj-1", "dpl-0").await.unwrap().previous_id, "dpl-0");
    }
}
