//! Idiomatic Rust SDK for the Neon Serverless Postgres API v2 (`https://console.neon.tech/api/v2`).
//!
//! Supports projects, branches, databases, endpoints, and implements [`CloudProvider`] +
//! [`DatabaseProvider`].

#![forbid(unsafe_code)]

use andon_cloud_core::{
    CloudError, CloudProvider, DatabaseBranch, DatabaseInstance, DatabaseProvider, HttpTransport,
    ProviderCapabilities, ProviderHealth, Result, SecretString, TransportConfig,
};
use async_trait::async_trait;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Provider slug for Neon.
pub const PROVIDER_ID: &str = "neon";
/// Default Neon API v2 base URL.
pub const DEFAULT_BASE_URL: &str = "https://console.neon.tech/api/v2";

/// Neon Serverless Postgres API v2 client.
#[derive(Debug, Clone)]
pub struct NeonClient {
    base_url: String,
    api_key: SecretString,
    transport: HttpTransport,
}

/// Neon project summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NeonProject {
    /// Project ID.
    pub id: String,
    /// Project name.
    pub name: String,
    /// Cloud region (for example `"aws-us-east-2"`).
    #[serde(default)]
    pub region_id: Option<String>,
}

impl NeonClient {
    /// Create a new Neon API v2 client.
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

    /// Override base URL (useful for `wiremock` tests).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Execute any Neon API v2 request.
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
        let text = resp.text().await?;
        if status.as_u16() == 401 || status.as_u16() == 403 {
            return Err(CloudError::Auth { provider: PROVIDER_ID, message: text });
        }
        if !status.is_success() {
            return Err(CloudError::Api {
                provider: PROVIDER_ID,
                status: status.as_u16(),
                code: None,
                message: text,
            });
        }
        Ok(serde_json::from_str(&text)?)
    }

    /// Create a preview/staging branch on a Neon project.
    pub async fn create_branch(&self, project_id: &str, branch_name: &str) -> Result<Value> {
        self.request(
            Method::POST,
            &format!("projects/{project_id}/branches"),
            Some(&json!({ "branch": { "name": branch_name } })),
        )
        .await
    }
}

#[async_trait]
impl CloudProvider for NeonClient {
    fn provider_id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities { databases: true, ..Default::default() }
    }

    async fn health_check(&self) -> Result<ProviderHealth> {
        let val = self.request(Method::GET, "projects", None).await?;
        let count = val.get("projects").and_then(Value::as_array).map_or(0, Vec::len);
        Ok(ProviderHealth {
            provider: PROVIDER_ID.into(),
            healthy: true,
            summary: format!("Neon API v2 healthy ({count} project(s) visible)"),
            account_id: None,
        })
    }
}

#[async_trait]
impl DatabaseProvider for NeonClient {
    async fn list_databases(&self, _scope: &str) -> Result<Vec<DatabaseInstance>> {
        let val = self.request(Method::GET, "projects", None).await?;
        let arr = val.get("projects").and_then(Value::as_array).cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|p| {
                Some(DatabaseInstance {
                    id: p.get("id")?.as_str()?.to_string(),
                    name: p.get("name")?.as_str()?.to_string(),
                    engine: "postgres".into(),
                    region: p.get("region_id").and_then(Value::as_str).map(String::from),
                    status: "active".into(),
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
        let arr = val.get("branches").and_then(Value::as_array).cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|b| {
                Some(DatabaseBranch {
                    id: b.get("id")?.as_str()?.to_string(),
                    name: b.get("name")?.as_str()?.to_string(),
                    database_id: database_id.into(),
                    is_primary: b.get("primary").and_then(Value::as_bool).unwrap_or(false),
                    created_at: b
                        .get("created_at")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse().ok()),
                })
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use andon_cloud_core::RetryPolicy;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn neon_lists_projects_and_branches() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/projects"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "projects": [{ "id": "neon-1", "name": "prod-db", "region_id": "aws-us-east-2" }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/projects/neon-1/branches"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "branches": [{ "id": "br-main", "name": "main", "primary": true }]
            })))
            .mount(&server)
            .await;

        let client = NeonClient::with_transport(
            SecretString::new("neon-key"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_base_url(server.uri());

        let dbs = client.list_databases("").await.unwrap();
        assert_eq!(dbs[0].name, "prod-db");
        let branches = client.list_branches("neon-1").await.unwrap();
        assert!(branches[0].is_primary);
    }
}
