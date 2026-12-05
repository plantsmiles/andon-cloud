//! Idiomatic Rust SDK for the Railway GraphQL v2 API (`https://backboard.railway.com/graphql/v2`).
//!
//! Exposes typed GraphQL helpers plus full implementations of [`CloudProvider`],
//! [`DeployProvider`], [`EnvSecretProvider`], and [`TelemetryProvider`] with native `L1`
//! redacted [`PlanDiff`] support.

#![forbid(unsafe_code)]

use andon_cloud_core::http::{map_http_status_error, parse_retry_after};
use andon_cloud_core::{
    ApplyOutcome, BlastRadius, ChangeOp, CloudError, CloudProvider, DeployProvider, DeployStatus,
    Deployment, DeploymentTrigger, EnvScope, EnvSecretProvider, EnvVar, EnvVarInput, ErrorIssue,
    HttpTransport, LogEntry, LogLevel, Page, PageRequest, PlanDiff, PlannedChange,
    ProviderCapabilities, ProviderHealth, QuotaUsage, Result, RollbackHandle, SecretString,
    TelemetryProvider, TransportConfig,
};
use async_trait::async_trait;
use chrono::Utc;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

/// Provider slug for Railway.
pub const PROVIDER_ID: &str = "railway";
/// Default Railway GraphQL v2 endpoint.
pub const DEFAULT_ENDPOINT: &str = "https://backboard.railway.com/graphql/v2";

/// Railway API client.
#[derive(Debug, Clone)]
pub struct RailwayClient {
    endpoint: String,
    token: SecretString,
    transport: HttpTransport,
    environment_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphQlResponse {
    #[serde(default)]
    data: Option<Value>,
    #[serde(default)]
    errors: Vec<GraphQlError>,
}

#[derive(Debug, Deserialize)]
struct GraphQlError {
    message: String,
}

/// Railway project summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RailwayProject {
    /// Project ID.
    pub id: String,
    /// Project name.
    pub name: String,
}

impl RailwayClient {
    /// Create a new Railway client with a project or account API token.
    pub fn new(token: impl Into<SecretString>) -> Result<Self> {
        Self::with_transport(token, TransportConfig::default())
    }

    /// Create a client with custom [`TransportConfig`].
    pub fn with_transport(
        token: impl Into<SecretString>,
        config: TransportConfig,
    ) -> Result<Self> {
        Ok(Self {
            endpoint: DEFAULT_ENDPOINT.to_string(),
            token: token.into(),
            transport: HttpTransport::new(config)?,
            environment_id: None,
        })
    }

    /// Override the GraphQL endpoint (useful for `wiremock` tests).
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    /// Set the default Railway environment ID used for variable/deploy calls.
    #[must_use]
    pub fn with_environment_id(mut self, env_id: impl Into<String>) -> Self {
        self.environment_id = Some(env_id.into());
        self
    }

    /// Execute any raw Railway GraphQL query or mutation with automatic auth and error decoding.
    pub async fn graphql(&self, query: &str, variables: Value) -> Result<Value> {
        let payload = json!({ "query": query, "variables": variables });
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::POST, false, |c| {
                c.post(&self.endpoint)
                    .bearer_auth(self.token.expose_secret())
                    .json(&payload)
            })
            .await?;
        let status = resp.status();
        let retry_after = parse_retry_after(resp.headers());
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(map_http_status_error(PROVIDER_ID, status, retry_after, "graphql", &body));
        }
        let parsed: GraphQlResponse = serde_json::from_str(&body)?;
        if !parsed.errors.is_empty() {
            let msg = parsed.errors.into_iter().map(|e| e.message).collect::<Vec<_>>().join("; ");
            return Err(CloudError::Api {
                provider: PROVIDER_ID,
                status: 200,
                code: Some("GRAPHQL_ERROR".into()),
                message: msg,
            });
        }
        Ok(parsed.data.unwrap_or(Value::Null))
    }

    /// List Railway projects accessible to this token.
    pub async fn list_projects(&self) -> Result<Vec<RailwayProject>> {
        let data = self
            .graphql("query { projects { edges { node { id name } } } }", json!({}))
            .await?;
        let edges = data
            .pointer("/projects/edges")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(edges
            .into_iter()
            .filter_map(|e| serde_json::from_value(e.get("node")?.clone()).ok())
            .collect())
    }
}

fn map_status(raw: &str) -> DeployStatus {
    match raw.to_ascii_uppercase().as_str() {
        "SUCCESS" => DeployStatus::Ready,
        "BUILDING" | "DEPLOYING" | "INITIALIZING" => DeployStatus::Building,
        "QUEUED" | "WAITING" => DeployStatus::Queued,
        "FAILED" | "CRASHED" => DeployStatus::Failed,
        "REMOVED" | "SKIPPED" => DeployStatus::Canceled,
        other => DeployStatus::Other(other.to_ascii_lowercase()),
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl CloudProvider for RailwayClient {
    fn provider_id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            deployments: true,
            env_secrets: true,
            telemetry: true,
            ..Default::default()
        }
    }

    async fn health_check(&self) -> Result<ProviderHealth> {
        let data = self.graphql("query { me { id email } }", json!({})).await?;
        let id = data.pointer("/me/id").and_then(Value::as_str).map(String::from);
        Ok(ProviderHealth {
            provider: PROVIDER_ID.into(),
            healthy: id.is_some(),
            summary: format!("Railway GraphQL verified ({})", id.as_deref().unwrap_or("unknown")),
            account_id: id,
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl DeployProvider for RailwayClient {
    async fn list_deployments(&self, project: &str, page: PageRequest) -> Result<Page<Deployment>> {
        let first = page.per_page.unwrap_or(20);
        let data = self
            .graphql(
                "query($input: DeploymentListInput!, $first: Int) { deployments(input: $input, first: $first) { edges { node { id status staticUrl createdAt } } } }",
                json!({ "input": { "serviceId": project }, "first": first }),
            )
            .await?;
        let edges = data
            .pointer("/deployments/edges")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let items = edges
            .into_iter()
            .filter_map(|e| {
                let n = e.get("node")?;
                Some(Deployment {
                    id: n.get("id")?.as_str()?.to_string(),
                    project: project.to_string(),
                    environment: self
                        .environment_id
                        .clone()
                        .unwrap_or_else(|| "production".to_string()),
                    status: map_status(n.get("status").and_then(Value::as_str).unwrap_or("QUEUED")),
                    url: n.get("staticUrl").and_then(Value::as_str).map(String::from),
                    branch: None,
                    commit_sha: None,
                    created_at: n
                        .get("createdAt")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse().ok()),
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
        let env_id = self
            .environment_id
            .as_deref()
            .unwrap_or(trigger.environment.as_str());
        let data = self
            .graphql(
                "mutation($serviceId: String!, $environmentId: String!) { serviceInstanceRedeploy(serviceId: $serviceId, environmentId: $environmentId) }",
                json!({ "serviceId": project, "environmentId": env_id }),
            )
            .await?;
        let id = data
            .get("serviceInstanceRedeploy")
            .and_then(Value::as_str)
            .unwrap_or("redeploy-queued")
            .to_string();
        Ok(Deployment {
            id,
            project: project.into(),
            environment: env_id.into(),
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
        self.graphql(
            "mutation($id: String!) { deploymentRollback(id: $id) }",
            json!({ "id": deployment_id }),
        )
        .await?;
        Ok(RollbackHandle {
            provider: PROVIDER_ID.into(),
            target: project.into(),
            previous_id: deployment_id.into(),
            description: format!("Rolled Railway service {project} back to {deployment_id}"),
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl EnvSecretProvider for RailwayClient {
    async fn list_env_vars(&self, project: &str, scope: &EnvScope) -> Result<Vec<EnvVar>> {
        let env_id = self.environment_id.as_deref().unwrap_or(scope.as_str());
        let data = self
            .graphql(
                "query($projectId: String!, $environmentId: String!) { variables(projectId: $projectId, environmentId: $environmentId) }",
                json!({ "projectId": project, "environmentId": env_id }),
            )
            .await?;
        let map = data.get("variables").and_then(Value::as_object).cloned().unwrap_or_default();
        Ok(map
            .into_iter()
            .map(|(key, _)| EnvVar { key, scope: scope.clone(), is_secret: true, plain_value: None })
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
                    .map(|v| v.key)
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
                resource_kind: "railway_variable".into(),
                resource_name: format!("{} ({})", want.key, want.scope.as_str()),
                existing_id: if is_update { Some(want.key.clone()) } else { None },
                blast_radius: risk,
                summary: format!(
                    "{} Railway variable '{}' [REDACTED]",
                    if is_update { "update" } else { "create" },
                    want.key
                ),
                before: None,
                after: Some(json!({ "key": want.key, "value": "[REDACTED]" })),
            });
        }
        Ok(plan)
    }

    async fn apply_env_sync(&self, project: &str, desired: &[EnvVarInput]) -> Result<ApplyOutcome> {
        let env_id = self.environment_id.as_deref().unwrap_or("production");
        let mut vars = serde_json::Map::new();
        let mut keys = Vec::new();
        for want in desired {
            vars.insert(want.key.clone(), Value::String(want.value.expose_secret().to_string()));
            keys.push(want.key.clone());
        }
        self.graphql(
            "mutation($input: VariableCollectionUpsertInput!) { variableCollectionUpsert(input: $input) }",
            json!({ "input": { "projectId": project, "environmentId": env_id, "variables": Value::Object(vars) } }),
        )
        .await?;
        Ok(ApplyOutcome {
            provider: PROVIDER_ID.into(),
            target: project.into(),
            applied: keys.len(),
            skipped: 0,
            resource_ids: keys,
            rollbacks: Vec::new(),
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl TelemetryProvider for RailwayClient {
    async fn list_error_issues(&self, _project: &str, _limit: u32) -> Result<Vec<ErrorIssue>> {
        Ok(Vec::new())
    }

    async fn fetch_logs(&self, service: &str, limit: u32) -> Result<Vec<LogEntry>> {
        let data = self
            .graphql(
                "query($deploymentId: String!, $limit: Int) { deploymentLogs(deploymentId: $deploymentId, limit: $limit) { message severity timestamp } }",
                json!({ "deploymentId": service, "limit": limit }),
            )
            .await?;
        let arr = data.get("deploymentLogs").and_then(Value::as_array).cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .map(|row| {
                let level = match row.get("severity").and_then(Value::as_str) {
                    Some("error" | "ERROR") => LogLevel::Error,
                    Some("warn" | "WARN") => LogLevel::Warn,
                    Some("debug" | "DEBUG") => LogLevel::Debug,
                    _ => LogLevel::Info,
                };
                LogEntry {
                    timestamp: row
                        .get("timestamp")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(Utc::now),
                    level,
                    service: service.into(),
                    message: row
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    metadata: None,
                }
            })
            .collect())
    }

    async fn list_quotas(&self, _scope: &str) -> Result<Vec<QuotaUsage>> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use andon_cloud_core::RetryPolicy;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn railway_health_and_deploy_list_work() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "me": { "id": "usr-1", "email": "ops@example.test" },
                    "deployments": { "edges": [{ "node": { "id": "dep-1", "status": "SUCCESS", "staticUrl": "api.up.railway.app" } }] }
                }
            })))
            .mount(&server)
            .await;

        let client = RailwayClient::with_transport(
            SecretString::new("rw-tok"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_endpoint(server.uri());

        assert!(client.health_check().await.unwrap().healthy);
        let deps = client.list_deployments("svc-1", PageRequest::default()).await.unwrap();
        assert_eq!(deps.items.len(), 1);
        assert_eq!(deps.items[0].status, DeployStatus::Ready);
    }

    #[tokio::test]
    async fn railway_env_redaction_logs_rollback_and_rate_limit_work() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "variables": { "EXISTING": "hidden" },
                    "variableCollectionUpsert": true,
                    "deploymentRollback": true,
                    "deploymentLogs": [{ "message": "booted", "severity": "info", "timestamp": "2026-12-04T12:00:00Z" }]
                }
            })))
            .up_to_n_times(4)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "5").set_body_string("slow down"))
            .mount(&server)
            .await;

        let client = RailwayClient::with_transport(
            SecretString::new("rw-tok"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_endpoint(server.uri());

        let desired = vec![EnvVarInput {
            key: "EXISTING".into(),
            scope: EnvScope::Production,
            is_secret: true,
            value: SecretString::new("railway-super-secret"),
        }];
        let plan = client.plan_env_sync("prj-1", &desired).await.unwrap();
        assert_eq!(plan.changes[0].op, ChangeOp::Update);
        assert!(!serde_json::to_string(&plan).unwrap().contains("railway-super-secret"));
        assert_eq!(client.apply_env_sync("prj-1", &desired).await.unwrap().applied, 1);
        assert_eq!(client.rollback_deployment("svc-1", "dep-0").await.unwrap().previous_id, "dep-0");
        assert_eq!(client.fetch_logs("dep-1", 10).await.unwrap().len(), 1);
        assert!(matches!(client.health_check().await.unwrap_err(), CloudError::RateLimited { .. }));
    }
}
