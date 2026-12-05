//! Idiomatic Rust SDK for PostHog Error Tracking, HogQL queries, and Analytics APIs.
//!
//! Implements [`CloudProvider`] and [`TelemetryProvider`] so Andon OS `prod-triage` and
//! `numbers-daily` loops can query `$exception` issues and HogQL metrics directly without shell
//! glue or leaked tokens.

#![forbid(unsafe_code)]

use andon_cloud_core::http::{map_http_status_error, parse_retry_after};
use andon_cloud_core::{
    CloudProvider, ErrorIssue, HttpTransport, IssueSeverity, IssueStatus, LogEntry,
    ProviderCapabilities, ProviderHealth, QuotaUsage, Result, SecretString, TelemetryProvider,
    TransportConfig,
};
use async_trait::async_trait;
use reqwest::Method;
use serde_json::{Value, json};

/// Provider slug for PostHog.
pub const PROVIDER_ID: &str = "posthog";
/// Default PostHog US Cloud base URL.
pub const DEFAULT_BASE_URL: &str = "https://us.posthog.com";

/// PostHog Personal API Key client.
#[derive(Debug, Clone)]
pub struct PostHogClient {
    base_url: String,
    api_key: SecretString,
    transport: HttpTransport,
}

impl PostHogClient {
    /// Create a new PostHog client targeting `https://us.posthog.com`.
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

    /// Override base URL (for EU cloud `https://eu.posthog.com`, self-hosted, or `wiremock`).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Execute any PostHog REST request.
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
        Ok(serde_json::from_str(&text)?)
    }

    /// Execute a HogQL query against PostHog project `project_id`.
    pub async fn hogql(&self, project_id: &str, sql: &str) -> Result<Value> {
        self.request(
            Method::POST,
            &format!("api/projects/{project_id}/query/"),
            Some(&json!({ "query": { "kind": "HogQLQuery", "query": sql } })),
        )
        .await
    }

    /// Fetch one PostHog Error Tracking issue by ID (avoids heavy full-list queries).
    pub async fn get_error_issue(&self, project_id: &str, issue_id: &str) -> Result<Value> {
        self.request(
            Method::GET,
            &format!("api/environments/{project_id}/error_tracking/issues/{issue_id}/"),
            None,
        )
        .await
    }

    /// Resolve or suppress an Error Tracking issue after a fix ships or noise is confirmed.
    pub async fn set_issue_status(
        &self,
        project_id: &str,
        issue_id: &str,
        status: &str,
    ) -> Result<Value> {
        self.request(
            Method::PATCH,
            &format!("api/environments/{project_id}/error_tracking/issues/{issue_id}/"),
            Some(&json!({ "status": status })),
        )
        .await
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl CloudProvider for PostHogClient {
    fn provider_id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities { telemetry: true, ..Default::default() }
    }

    async fn health_check(&self) -> Result<ProviderHealth> {
        let val = self.request(Method::GET, "api/users/@me/", None).await?;
        let uuid = val.get("uuid").and_then(Value::as_str).map(String::from);
        Ok(ProviderHealth {
            provider: PROVIDER_ID.into(),
            healthy: uuid.is_some(),
            summary: format!("PostHog personal API key verified ({})", uuid.as_deref().unwrap_or("ok")),
            account_id: uuid,
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl TelemetryProvider for PostHogClient {
    async fn list_error_issues(&self, project: &str, limit: u32) -> Result<Vec<ErrorIssue>> {
        let sql = format!(
            "SELECT properties.$exception_issue_id AS issue_id, any(properties.$exception_type) AS exc_type, any(properties.$exception_message) AS msg, count() AS cnt, count(DISTINCT distinct_id) AS users, min(timestamp) AS first_ts, max(timestamp) AS last_ts FROM events WHERE event = '$exception' AND timestamp >= now() - INTERVAL 7 DAY GROUP BY issue_id ORDER BY cnt DESC LIMIT {limit}"
        );
        let val = self.hogql(project, &sql).await?;
        let rows = val.get("results").and_then(Value::as_array).cloned().unwrap_or_default();
        Ok(rows
            .into_iter()
            .enumerate()
            .filter_map(|(idx, row)| {
                let cols = row.as_array()?;
                let id = cols
                    .first()
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map_or_else(|| format!("ph-exc-{idx}"), String::from);
                let exc_type = cols.get(1).and_then(Value::as_str).unwrap_or("Exception");
                let msg = cols.get(2).and_then(Value::as_str).unwrap_or("");
                let title = if msg.is_empty() {
                    exc_type.to_string()
                } else {
                    format!("{exc_type}: {msg}")
                };
                let occurrences = cols.get(3).and_then(Value::as_u64).unwrap_or(1);
                let users = cols.get(4).and_then(Value::as_u64);
                Some(ErrorIssue {
                    id: id.clone(),
                    provider: PROVIDER_ID.into(),
                    title,
                    status: IssueStatus::Open,
                    severity: if occurrences >= 10 { IssueSeverity::High } else { IssueSeverity::Medium },
                    occurrences,
                    affected_users: users,
                    culprit: None,
                    url: Some(format!("{}/project/{project}/error_tracking/{id}", self.base_url)),
                    first_seen: cols.get(5).and_then(Value::as_str).and_then(|s| s.parse().ok()),
                    last_seen: cols.get(6).and_then(Value::as_str).and_then(|s| s.parse().ok()),
                })
            })
            .collect())
    }

    async fn fetch_logs(&self, _service: &str, _limit: u32) -> Result<Vec<LogEntry>> {
        Ok(Vec::new())
    }

    async fn list_quotas(&self, _scope: &str) -> Result<Vec<QuotaUsage>> {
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
    async fn posthog_queries_exception_issues_via_hogql() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/projects/42/query/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    ["iss-99", "TypeError", "Cannot read properties of undefined", 14, 5, null, null]
                ]
            })))
            .mount(&server)
            .await;

        let client = PostHogClient::with_transport(
            SecretString::new("phx-key"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_base_url(server.uri());

        let issues = client.list_error_issues("42", 10).await.unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].id, "iss-99");
        assert_eq!(issues[0].occurrences, 14);
        assert_eq!(issues[0].severity, IssueSeverity::High);
    }

    #[tokio::test]
    async fn posthog_health_issue_resolution_and_errors() {
        use andon_cloud_core::CloudError;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/users/@me/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "uuid": "u-42" })))
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/api/environments/42/error_tracking/issues/iss-99/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "status": "resolved" })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/environments/42/error_tracking/issues/missing/"))
            .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
            .mount(&server)
            .await;

        let client = PostHogClient::with_transport(
            SecretString::new("phx-key"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_base_url(server.uri());

        assert!(client.health_check().await.unwrap().healthy);
        assert_eq!(client.set_issue_status("42", "iss-99", "resolved").await.unwrap()["status"], "resolved");
        assert!(matches!(client.get_error_issue("42", "missing").await.unwrap_err(), CloudError::NotFound { .. }));
    }
}
