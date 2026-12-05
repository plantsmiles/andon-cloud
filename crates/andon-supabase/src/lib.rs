//! Idiomatic Rust SDK for the Supabase Management API v1 (`https://api.supabase.com/v1`).
//!
//! Covers projects, preview branches, Edge Function secrets, and SQL health queries, implementing
//! [`CloudProvider`], [`DatabaseProvider`], and [`EnvSecretProvider`].

#![forbid(unsafe_code)]

use andon_cloud_core::http::{map_http_status_error, parse_retry_after};
use andon_cloud_core::{
    ApplyOutcome, BlastRadius, ChangeOp, CloudProvider, DatabaseBranch, DatabaseInstance,
    DatabaseProvider, EnvScope, EnvSecretProvider, EnvVar, EnvVarInput, HttpTransport, PlanDiff,
    PlannedChange, ProviderCapabilities, ProviderHealth, Result, SecretString, TransportConfig,
};
use async_trait::async_trait;
use reqwest::Method;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

/// Provider slug for Supabase.
pub const PROVIDER_ID: &str = "supabase";
/// Default Supabase Management API v1 base URL.
pub const DEFAULT_BASE_URL: &str = "https://api.supabase.com/v1";

/// Supabase Management API v1 client.
#[derive(Debug, Clone)]
pub struct SupabaseClient {
    base_url: String,
    access_token: SecretString,
    transport: HttpTransport,
}

impl SupabaseClient {
    /// Create a new Supabase Management API client with a personal access token.
    pub fn new(access_token: impl Into<SecretString>) -> Result<Self> {
        Self::with_transport(access_token, TransportConfig::default())
    }

    /// Create a client with custom [`TransportConfig`].
    pub fn with_transport(
        access_token: impl Into<SecretString>,
        config: TransportConfig,
    ) -> Result<Self> {
        Ok(Self {
            base_url: DEFAULT_BASE_URL.into(),
            access_token: access_token.into(),
            transport: HttpTransport::new(config)?,
        })
    }

    /// Override base URL (for `wiremock` testing).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Execute any Supabase Management API v1 request.
    pub async fn request(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let url = format!("{}/{}", self.base_url, path.trim_start_matches('/'));
        let resp = self
            .transport
            .execute(PROVIDER_ID, method.clone(), false, |c| {
                let mut req = c
                    .request(method.clone(), &url)
                    .bearer_auth(self.access_token.expose_secret());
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
impl CloudProvider for SupabaseClient {
    fn provider_id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            databases: true,
            env_secrets: true,
            ..Default::default()
        }
    }

    async fn health_check(&self) -> Result<ProviderHealth> {
        let val = self.request(Method::GET, "projects", None).await?;
        let count = val.as_array().map_or(0, Vec::len);
        Ok(ProviderHealth {
            provider: PROVIDER_ID.into(),
            healthy: true,
            summary: format!("Supabase Management API healthy ({count} project(s))"),
            account_id: None,
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl DatabaseProvider for SupabaseClient {
    async fn list_databases(&self, _scope: &str) -> Result<Vec<DatabaseInstance>> {
        let val = self.request(Method::GET, "projects", None).await?;
        let arr = val.as_array().cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|p| {
                Some(DatabaseInstance {
                    id: p.get("id")?.as_str()?.to_string(),
                    name: p.get("name")?.as_str()?.to_string(),
                    engine: "postgres".into(),
                    region: p.get("region").and_then(Value::as_str).map(String::from),
                    status: p.get("status").and_then(Value::as_str).unwrap_or("ACTIVE").into(),
                    created_at: p
                        .get("created_at")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse().ok()),
                })
            })
            .collect())
    }

    async fn list_branches(&self, database_id: &str) -> Result<Vec<DatabaseBranch>> {
        let val = self
            .request(Method::GET, &format!("projects/{database_id}/branches"), None)
            .await?;
        let arr = val.as_array().cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|b| {
                Some(DatabaseBranch {
                    id: b.get("id")?.as_str()?.to_string(),
                    name: b.get("name")?.as_str()?.to_string(),
                    database_id: database_id.into(),
                    is_primary: b.get("is_default").and_then(Value::as_bool).unwrap_or(false),
                    created_at: b
                        .get("created_at")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse().ok()),
                })
            })
            .collect())
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl EnvSecretProvider for SupabaseClient {
    async fn list_env_vars(&self, project: &str, scope: &EnvScope) -> Result<Vec<EnvVar>> {
        let val = self
            .request(Method::GET, &format!("projects/{project}/secrets"), None)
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
                resource_kind: "supabase_secret".into(),
                resource_name: want.key.clone(),
                existing_id: if is_update { Some(want.key.clone()) } else { None },
                blast_radius: risk,
                summary: format!("sync Supabase secret '{}' [REDACTED]", want.key),
                before: None,
                after: Some(json!({ "name": want.key, "value": "[REDACTED]" })),
            });
        }
        Ok(plan)
    }

    async fn apply_env_sync(&self, project: &str, desired: &[EnvVarInput]) -> Result<ApplyOutcome> {
        let payload: Vec<Value> = desired
            .iter()
            .map(|w| json!({ "name": w.key, "value": w.value.expose_secret() }))
            .collect();
        self.request(
            Method::POST,
            &format!("projects/{project}/secrets"),
            Some(&Value::Array(payload)),
        )
        .await?;
        let ids: Vec<String> = desired.iter().map(|w| w.key.clone()).collect();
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
    async fn supabase_lists_projects_and_secrets() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/projects"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                { "id": "sb-1", "name": "main-app", "region": "us-east-1", "status": "ACTIVE_HEALTHY" }
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/projects/sb-1/secrets"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([{ "name": "OPENAI_API_KEY" }])))
            .mount(&server)
            .await;

        let client = SupabaseClient::with_transport(
            SecretString::new("sbp-tok"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_base_url(server.uri());

        assert_eq!(client.list_databases("").await.unwrap()[0].name, "main-app");
        let vars = client.list_env_vars("sb-1", &EnvScope::Production).await.unwrap();
        assert_eq!(vars[0].key, "OPENAI_API_KEY");
        assert!(vars[0].plain_value.is_none());
    }

    #[tokio::test]
    async fn supabase_branches_secret_sync_and_auth_error() {
        use andon_cloud_core::CloudError;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/projects/sb-1/branches"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                { "id": "b-1", "name": "main", "is_default": true }
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/projects/sb-1/secrets"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([{ "name": "OPENAI_API_KEY" }])))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/projects/sb-1/secrets"))
            .respond_with(ResponseTemplate::new(200).set_body_string(""))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/projects"))
            .respond_with(ResponseTemplate::new(401).set_body_string("unauthorized"))
            .mount(&server)
            .await;

        let client = SupabaseClient::with_transport(
            SecretString::new("sbp-tok"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_base_url(server.uri());

        assert!(client.list_branches("sb-1").await.unwrap()[0].is_primary);
        let desired = vec![EnvVarInput {
            key: "OPENAI_API_KEY".into(),
            scope: EnvScope::Production,
            is_secret: true,
            value: SecretString::new("sk-supabase-secret"),
        }];
        let plan = client.plan_env_sync("sb-1", &desired).await.unwrap();
        assert!(!serde_json::to_string(&plan).unwrap().contains("sk-supabase-secret"));
        assert_eq!(client.apply_env_sync("sb-1", &desired).await.unwrap().applied, 1);
        assert!(matches!(client.health_check().await.unwrap_err(), CloudError::Auth { .. }));
    }
}
