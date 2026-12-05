//! Idiomatic Rust SDK for the Render REST API v1 (`https://api.render.com/v1`).
//!
//! Supports services, deploys, custom domains, env vars, and managed Postgres via
//! [`CloudProvider`], [`CustomDomainProvider`], [`DeployProvider`], [`EnvSecretProvider`],
//! and [`DatabaseProvider`].

#![forbid(unsafe_code)]

use andon_cloud_core::http::{map_http_status_error, parse_retry_after};
use andon_cloud_core::{
    ApplyOutcome, BlastRadius, ChangeOp, CloudProvider, CustomDomainProvider,
    CustomHostname, CustomHostnameInput, CustomHostnameStatus, DatabaseBranch, DatabaseInstance,
    DatabaseProvider, DeployProvider, DeployStatus, Deployment, DeploymentTrigger, EnvScope,
    EnvSecretProvider, EnvVar, EnvVarInput, HttpTransport, Page, PageRequest, PlanDiff,
    PlannedChange, ProviderCapabilities, ProviderHealth, Result, RollbackHandle, SecretString,
    TransportConfig,
};
use async_trait::async_trait;
use chrono::Utc;
use reqwest::Method;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

/// Provider slug for Render.
pub const PROVIDER_ID: &str = "render";
/// Default Render API v1 base URL.
pub const DEFAULT_BASE_URL: &str = "https://api.render.com/v1";

/// Render REST API v1 client.
#[derive(Debug, Clone)]
pub struct RenderClient {
    base_url: String,
    api_key: SecretString,
    transport: HttpTransport,
}

impl RenderClient {
    /// Create a new Render client with an API key.
    pub fn new(api_key: impl Into<SecretString>) -> Result<Self> {
        Self::with_transport(api_key, TransportConfig::default())
    }

    /// Create a client with custom [`TransportConfig`].
    pub fn with_transport(
        api_key: impl Into<SecretString>,
        config: TransportConfig,
    ) -> Result<Self> {
        Ok(Self {
            base_url: DEFAULT_BASE_URL.into(),
            api_key: api_key.into(),
            transport: HttpTransport::new(config)?,
        })
    }

    /// Override base URL (for `wiremock` testing).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Execute any Render REST API v1 request.
    pub async fn request(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let url = format!("{}/{}", self.base_url, path.trim_start_matches('/'));
        let resp = self
            .transport
            .execute(PROVIDER_ID, method.clone(), false, |c| {
                let mut req = c
                    .request(method.clone(), &url)
                    .bearer_auth(self.api_key.expose_secret());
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
            return Ok(Value::Null);
        }
        Ok(serde_json::from_str(&text)?)
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl CloudProvider for RenderClient {
    fn provider_id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            custom_domains: true,
            deployments: true,
            env_secrets: true,
            databases: true,
            ..Default::default()
        }
    }

    async fn health_check(&self) -> Result<ProviderHealth> {
        let val = self.request(Method::GET, "owners?limit=1", None).await?;
        let id = val
            .as_array()
            .and_then(|a| a.first())
            .and_then(|o| o.pointer("/owner/id"))
            .and_then(Value::as_str)
            .map(String::from);
        Ok(ProviderHealth {
            provider: PROVIDER_ID.into(),
            healthy: true,
            summary: format!("Render API v1 healthy ({})", id.as_deref().unwrap_or("ok")),
            account_id: id,
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl CustomDomainProvider for RenderClient {
    async fn list_custom_hostnames(
        &self,
        scope: &str,
        _page: PageRequest,
    ) -> Result<Page<CustomHostname>> {
        let val = self
            .request(Method::GET, &format!("services/{scope}/custom-domains"), None)
            .await?;
        let arr = val.as_array().cloned().unwrap_or_default();
        let items = arr
            .into_iter()
            .filter_map(|row| {
                let d = row.get("customDomain").unwrap_or(&row);
                let st = if d.get("verificationStatus").and_then(Value::as_str) == Some("verified")
                {
                    CustomHostnameStatus::Active
                } else {
                    CustomHostnameStatus::Pending
                };
                Some(CustomHostname {
                    id: d.get("id")?.as_str()?.to_string(),
                    hostname: d.get("name")?.as_str()?.to_string(),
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
                resource_kind: "render_custom_domain".into(),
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
                resource_kind: "render_custom_domain".into(),
                resource_name: input.hostname.clone(),
                existing_id: None,
                blast_radius: BlastRadius::Medium,
                summary: format!("attach custom domain {} to Render service {scope}", input.hostname),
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
        let res = self
            .request(
                Method::POST,
                &format!("services/{scope}/custom-domains"),
                Some(&json!({ "name": input.hostname })),
            )
            .await?;
        let d = res.as_array().and_then(|a| a.first()).unwrap_or(&res);
        Ok(CustomHostname {
            id: d.get("id").and_then(Value::as_str).unwrap_or(&input.hostname).to_string(),
            hostname: input.hostname.clone(),
            status: CustomHostnameStatus::Pending,
            ssl_status: CustomHostnameStatus::Pending,
            verification_errors: Vec::new(),
            created_at: Some(Utc::now()),
        })
    }

    async fn delete_custom_hostname(&self, scope: &str, hostname_id: &str) -> Result<()> {
        self.request(
            Method::DELETE,
            &format!("services/{scope}/custom-domains/{hostname_id}"),
            None,
        )
        .await?;
        Ok(())
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl DeployProvider for RenderClient {
    async fn list_deployments(&self, project: &str, page: PageRequest) -> Result<Page<Deployment>> {
        let limit = page.per_page.unwrap_or(20);
        let val = self
            .request(Method::GET, &format!("services/{project}/deploys?limit={limit}"), None)
            .await?;
        let arr = val.as_array().cloned().unwrap_or_default();
        let items = arr
            .into_iter()
            .filter_map(|row| {
                let d = row.get("deploy").unwrap_or(&row);
                let status = match d.get("status").and_then(Value::as_str).unwrap_or("created") {
                    "live" => DeployStatus::Ready,
                    "build_in_progress" | "update_in_progress" => DeployStatus::Building,
                    "build_failed" | "update_failed" => DeployStatus::Failed,
                    "canceled" | "deactivated" => DeployStatus::Canceled,
                    _ => DeployStatus::Queued,
                };
                Some(Deployment {
                    id: d.get("id")?.as_str()?.to_string(),
                    project: project.into(),
                    environment: "production".into(),
                    status,
                    url: None,
                    branch: None,
                    commit_sha: d.pointer("/commit/id").and_then(Value::as_str).map(String::from),
                    created_at: d.get("createdAt").and_then(Value::as_str).and_then(|s| s.parse().ok()),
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
        let res = self
            .request(Method::POST, &format!("services/{project}/deploys"), Some(&json!({})))
            .await?;
        Ok(Deployment {
            id: res.get("id").and_then(Value::as_str).unwrap_or("dep-new").into(),
            project: project.into(),
            environment: trigger.environment.clone(),
            status: DeployStatus::Queued,
            url: None,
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
        self.request(
            Method::POST,
            &format!("services/{project}/rollback"),
            Some(&json!({ "deployId": deployment_id })),
        )
        .await?;
        Ok(RollbackHandle {
            provider: PROVIDER_ID.into(),
            target: project.into(),
            previous_id: deployment_id.into(),
            description: format!("Rolled Render service {project} back to {deployment_id}"),
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl EnvSecretProvider for RenderClient {
    async fn list_env_vars(&self, project: &str, scope: &EnvScope) -> Result<Vec<EnvVar>> {
        let val = self
            .request(Method::GET, &format!("services/{project}/env-vars"), None)
            .await?;
        let arr = val.as_array().cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|row| {
                let ev = row.get("envVar").unwrap_or(&row);
                Some(EnvVar {
                    key: ev.get("key")?.as_str()?.to_string(),
                    scope: scope.clone(),
                    is_secret: true,
                    plain_value: None,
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
                resource_kind: "render_env_var".into(),
                resource_name: want.key.clone(),
                existing_id: if is_update { Some(want.key.clone()) } else { None },
                blast_radius: risk,
                summary: format!("sync Render env '{}' [REDACTED]", want.key),
                before: None,
                after: Some(json!({ "key": want.key, "value": "[REDACTED]" })),
            });
        }
        Ok(plan)
    }

    async fn apply_env_sync(&self, project: &str, desired: &[EnvVarInput]) -> Result<ApplyOutcome> {
        let mut ids = Vec::new();
        for want in desired {
            self.request(
                Method::PUT,
                &format!("services/{project}/env-vars/{}", want.key),
                Some(&json!({ "value": want.value.expose_secret() })),
            )
            .await?;
            ids.push(want.key.clone());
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

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl DatabaseProvider for RenderClient {
    async fn list_databases(&self, _scope: &str) -> Result<Vec<DatabaseInstance>> {
        let val = self.request(Method::GET, "postgres", None).await?;
        let arr = val.as_array().cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|row| {
                let db = row.get("postgres").unwrap_or(&row);
                Some(DatabaseInstance {
                    id: db.get("id")?.as_str()?.to_string(),
                    name: db.get("name")?.as_str()?.to_string(),
                    engine: "postgres".into(),
                    region: db.get("region").and_then(Value::as_str).map(String::from),
                    status: db.get("status").and_then(Value::as_str).unwrap_or("available").into(),
                    created_at: None,
                })
            })
            .collect())
    }

    async fn list_branches(&self, _database_id: &str) -> Result<Vec<DatabaseBranch>> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use andon_cloud_core::RetryPolicy;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn render_lists_deploys_and_postgres() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/services/srv-1/deploys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                { "deploy": { "id": "dep-1", "status": "live" } }
            ])))
            .mount(&server)
            .await;

        let client = RenderClient::with_transport(
            SecretString::new("rnd-key"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_base_url(server.uri());

        let deps = client.list_deployments("srv-1", PageRequest::default()).await.unwrap();
        assert_eq!(deps.items[0].status, DeployStatus::Ready);
    }

    #[tokio::test]
    async fn render_custom_domains_env_secrets_postgres_and_errors_work() {
        use andon_cloud_core::CloudError;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/services/srv-1/custom-domains"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                { "customDomain": { "id": "cd-1", "name": "app.example.test", "verificationStatus": "verified" } }
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/services/srv-1/env-vars"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                { "envVar": { "key": "DB_URL" } }
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/postgres"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                { "postgres": { "id": "pg-1", "name": "prod-pg", "region": "oregon", "status": "available" } }
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/owners"))
            .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
            .mount(&server)
            .await;

        let client = RenderClient::with_transport(
            SecretString::new("rnd-key"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_base_url(server.uri());

        let dom_plan = client
            .plan_add_custom_hostname(
                "srv-1",
                &CustomHostnameInput { hostname: "app.example.test".into(), custom_origin_server: None },
            )
            .await
            .unwrap();
        assert!(dom_plan.is_empty());

        let env_plan = client
            .plan_env_sync(
                "srv-1",
                &[EnvVarInput {
                    key: "DB_URL".into(),
                    scope: EnvScope::Production,
                    is_secret: true,
                    value: SecretString::new("secret-render-db"),
                }],
            )
            .await
            .unwrap();
        assert!(!serde_json::to_string(&env_plan).unwrap().contains("secret-render-db"));
        assert_eq!(client.list_databases("").await.unwrap()[0].name, "prod-pg");
        assert!(matches!(client.health_check().await.unwrap_err(), CloudError::NotFound { .. }));
    }
}
