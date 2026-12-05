//! Idiomatic Rust SDK for the Fly.io Machines API v1 (`https://api.machines.dev/v1`).
//!
//! Covers apps, machines, restarts/deploys, and write-only app secrets, implementing
//! [`CloudProvider`], [`DeployProvider`], and [`EnvSecretProvider`].

#![forbid(unsafe_code)]

use andon_cloud_core::http::{map_http_status_error, parse_retry_after};
use andon_cloud_core::{
    ApplyOutcome, BlastRadius, ChangeOp, CloudError, CloudProvider, DeployProvider, DeployStatus,
    Deployment, DeploymentTrigger, EnvScope, EnvSecretProvider, EnvVar, EnvVarInput, HttpTransport,
    Page, PageRequest, PlanDiff, PlannedChange, ProviderCapabilities, ProviderHealth, Result,
    RollbackHandle, SecretString, TransportConfig,
};
use async_trait::async_trait;
use chrono::Utc;
use reqwest::Method;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

/// Provider slug for Fly.io.
pub const PROVIDER_ID: &str = "fly";
/// Default Fly Machines API base URL.
pub const DEFAULT_BASE_URL: &str = "https://api.machines.dev/v1";

/// Fly.io Machines API v1 client.
#[derive(Debug, Clone)]
pub struct FlyClient {
    base_url: String,
    token: SecretString,
    org_slug: Option<String>,
    transport: HttpTransport,
}

impl FlyClient {
    /// Create a new Fly Machines client with an API token.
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
            org_slug: None,
            transport: HttpTransport::new(config)?,
        })
    }

    /// Override base URL (for `wiremock` testing).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Set the default Fly organization slug.
    #[must_use]
    pub fn with_org_slug(mut self, org_slug: impl Into<String>) -> Self {
        self.org_slug = Some(org_slug.into());
        self
    }

    /// Execute any Fly Machines API request.
    pub async fn request(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let url = format!("{}/{}", self.base_url, path.trim_start_matches('/'));
        let resp = self
            .transport
            .execute(PROVIDER_ID, method.clone(), false, |c| {
                let mut req = c
                    .request(method.clone(), &url)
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
            return Ok(Value::Null);
        }
        Ok(serde_json::from_str(&text)?)
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl CloudProvider for FlyClient {
    fn provider_id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            deployments: true,
            env_secrets: true,
            ..Default::default()
        }
    }

    async fn health_check(&self) -> Result<ProviderHealth> {
        let org = self.org_slug.as_deref().unwrap_or("personal");
        let val = self.request(Method::GET, &format!("apps?org_slug={org}"), None).await?;
        let total = val.get("total_apps").and_then(Value::as_u64).unwrap_or(0);
        Ok(ProviderHealth {
            provider: PROVIDER_ID.into(),
            healthy: true,
            summary: format!("Fly Machines API healthy ({total} app(s) in {org})"),
            account_id: Some(org.into()),
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl DeployProvider for FlyClient {
    async fn list_deployments(&self, project: &str, _page: PageRequest) -> Result<Page<Deployment>> {
        let val = self
            .request(Method::GET, &format!("apps/{project}/machines"), None)
            .await?;
        let arr = val.as_array().cloned().unwrap_or_default();
        let items = arr
            .into_iter()
            .filter_map(|m| {
                let state = m.get("state").and_then(Value::as_str).unwrap_or("starting");
                let status = match state {
                    "started" => DeployStatus::Ready,
                    "starting" | "creating" | "replacing" => DeployStatus::Building,
                    "stopped" | "destroyed" => DeployStatus::Canceled,
                    other => DeployStatus::Other(other.into()),
                };
                Some(Deployment {
                    id: m.get("id")?.as_str()?.to_string(),
                    project: project.into(),
                    environment: m.get("region").and_then(Value::as_str).unwrap_or("global").into(),
                    status,
                    url: Some(format!("https://{project}.fly.dev")),
                    branch: None,
                    commit_sha: m.pointer("/config/image").and_then(Value::as_str).map(String::from),
                    created_at: m.get("created_at").and_then(Value::as_str).and_then(|s| s.parse().ok()),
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
        let machines = self.list_deployments(project, PageRequest::default()).await?.items;
        let first = machines.first().ok_or_else(|| CloudError::NotFound {
            provider: PROVIDER_ID,
            resource: format!("no machines found for Fly app {project}"),
        })?;
        self.request(
            Method::POST,
            &format!("apps/{project}/machines/{}/restart", first.id),
            None,
        )
        .await?;
        Ok(Deployment {
            id: first.id.clone(),
            project: project.into(),
            environment: trigger.environment.clone(),
            status: DeployStatus::Queued,
            url: first.url.clone(),
            branch: trigger.git_ref.clone(),
            commit_sha: first.commit_sha.clone(),
            created_at: Some(Utc::now()),
        })
    }

    async fn rollback_deployment(
        &self,
        _project: &str,
        _deployment_id: &str,
    ) -> Result<RollbackHandle> {
        Err(CloudError::Unsupported {
            provider: PROVIDER_ID,
            capability: "rollback_deployment (update machine image to prior release)",
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl EnvSecretProvider for FlyClient {
    async fn list_env_vars(&self, project: &str, scope: &EnvScope) -> Result<Vec<EnvVar>> {
        let val = self
            .request(Method::GET, &format!("apps/{project}/secrets"), None)
            .await?;
        let arr = val.as_array().cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|s| {
                Some(EnvVar {
                    key: s.get("name")?.as_str()?.to_string(),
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
                resource_kind: "fly_secret".into(),
                resource_name: want.key.clone(),
                existing_id: if is_update { Some(want.key.clone()) } else { None },
                blast_radius: risk,
                summary: format!("sync Fly secret '{}' [REDACTED]", want.key),
                before: None,
                after: Some(json!({ "name": want.key, "value": "[REDACTED]" })),
            });
        }
        Ok(plan)
    }

    async fn apply_env_sync(&self, project: &str, desired: &[EnvVarInput]) -> Result<ApplyOutcome> {
        let mut ids = Vec::new();
        for want in desired {
            self.request(
                Method::POST,
                &format!("apps/{project}/secrets/{}/type/raw", want.key),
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

#[cfg(test)]
mod tests {
    use super::*;
    use andon_cloud_core::RetryPolicy;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn fly_lists_machines_and_secrets() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/apps/api/machines"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                { "id": "m-1", "state": "started", "region": "den", "config": { "image": "app:v1" } }
            ])))
            .mount(&server)
            .await;

        let client = FlyClient::with_transport(
            SecretString::new("fly-tok"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_base_url(server.uri());

        let deps = client.list_deployments("api", PageRequest::default()).await.unwrap();
        assert_eq!(deps.items[0].status, DeployStatus::Ready);
    }

    #[tokio::test]
    async fn fly_secrets_redaction_restart_and_errors_work() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/apps/api/secrets"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([{ "name": "TOKEN" }])))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/apps/api/secrets/TOKEN/type/raw"))
            .respond_with(ResponseTemplate::new(200).set_body_string(""))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/apps"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "total_apps": 2 })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/apps/missing/machines"))
            .respond_with(ResponseTemplate::new(404).set_body_string("app not found"))
            .mount(&server)
            .await;

        let client = FlyClient::with_transport(
            SecretString::new("fly-tok"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_base_url(server.uri());

        assert!(client.health_check().await.unwrap().healthy);
        let desired = vec![EnvVarInput {
            key: "TOKEN".into(),
            scope: EnvScope::Production,
            is_secret: true,
            value: SecretString::new("fly-secret-value"),
        }];
        let plan = client.plan_env_sync("api", &desired).await.unwrap();
        assert_eq!(plan.changes[0].op, ChangeOp::Update);
        assert!(!serde_json::to_string(&plan).unwrap().contains("fly-secret-value"));
        assert_eq!(client.apply_env_sync("api", &desired).await.unwrap().applied, 1);
        assert!(matches!(
            client.rollback_deployment("api", "m-1").await.unwrap_err(),
            CloudError::Unsupported { .. }
        ));
        assert!(matches!(
            client.list_deployments("missing", PageRequest::default()).await.unwrap_err(),
            CloudError::NotFound { .. }
        ));
    }
}
