//! Idiomatic Rust SDK for the Sentry REST API v0 (`https://sentry.io/api/0`).
//!
//! Implements [`CloudProvider`] and [`TelemetryProvider`] for issue listing, triage, and
//! resolution directly inside `prod-triage` loops.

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

/// Provider slug for Sentry.
pub const PROVIDER_ID: &str = "sentry";
/// Default Sentry API v0 base URL.
pub const DEFAULT_BASE_URL: &str = "https://sentry.io/api/0";

/// Sentry REST API v0 client.
#[derive(Debug, Clone)]
pub struct SentryClient {
    base_url: String,
    auth_token: SecretString,
    organization: String,
    transport: HttpTransport,
}

impl SentryClient {
    /// Create a new Sentry client scoped to `organization` slug.
    pub fn new(
        organization: impl Into<String>,
        auth_token: impl Into<SecretString>,
    ) -> Result<Self> {
        Self::with_transport(organization, auth_token, TransportConfig::default())
    }

    /// Create a client with custom [`TransportConfig`].
    pub fn with_transport(
        organization: impl Into<String>,
        auth_token: impl Into<SecretString>,
        config: TransportConfig,
    ) -> Result<Self> {
        Ok(Self {
            base_url: DEFAULT_BASE_URL.into(),
            auth_token: auth_token.into(),
            organization: organization.into(),
            transport: HttpTransport::new(config)?,
        })
    }

    /// Override base URL (for self-hosted Sentry or `wiremock`).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Execute any Sentry API v0 request.
    pub async fn request(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let url = format!("{}/{}", self.base_url, path.trim_start_matches('/'));
        let resp = self
            .transport
            .execute(PROVIDER_ID, method.clone(), false, |c| {
                let mut req = c
                    .request(method.clone(), &url)
                    .bearer_auth(self.auth_token.expose_secret());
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

    /// Update a Sentry issue's status (`"resolved"`, `"ignored"`, `"unresolved"`).
    pub async fn set_issue_status(&self, issue_id: &str, status: &str) -> Result<Value> {
        self.request(
            Method::PUT,
            &format!("organizations/{}/issues/{issue_id}/", self.organization),
            Some(&json!({ "status": status })),
        )
        .await
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl CloudProvider for SentryClient {
    fn provider_id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities { telemetry: true, ..Default::default() }
    }

    async fn health_check(&self) -> Result<ProviderHealth> {
        let val = self
            .request(Method::GET, &format!("organizations/{}/", self.organization), None)
            .await?;
        let slug = val.get("slug").and_then(Value::as_str).map(String::from);
        Ok(ProviderHealth {
            provider: PROVIDER_ID.into(),
            healthy: slug.is_some(),
            summary: format!("Sentry org '{}' verified", self.organization),
            account_id: slug,
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl TelemetryProvider for SentryClient {
    async fn list_error_issues(&self, project: &str, limit: u32) -> Result<Vec<ErrorIssue>> {
        let val = self
            .request(
                Method::GET,
                &format!(
                    "projects/{}/{project}/issues/?query=is:unresolved&limit={limit}",
                    self.organization
                ),
                None,
            )
            .await?;
        let arr = val.as_array().cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|i| {
                let level = i.get("level").and_then(Value::as_str).unwrap_or("error");
                let severity = match level {
                    "fatal" => IssueSeverity::Critical,
                    "error" => IssueSeverity::High,
                    "warning" => IssueSeverity::Medium,
                    _ => IssueSeverity::Low,
                };
                let status = match i.get("status").and_then(Value::as_str).unwrap_or("unresolved") {
                    "resolved" => IssueStatus::Resolved,
                    "ignored" => IssueStatus::Ignored,
                    _ => IssueStatus::Open,
                };
                let count = i
                    .get("count")
                    .and_then(|v| v.as_str().and_then(|s| s.parse().ok()).or_else(|| v.as_u64()))
                    .unwrap_or(1);
                Some(ErrorIssue {
                    id: i.get("id")?.as_str()?.to_string(),
                    provider: PROVIDER_ID.into(),
                    title: i.get("title")?.as_str()?.to_string(),
                    status,
                    severity,
                    occurrences: count,
                    affected_users: i.get("userCount").and_then(Value::as_u64),
                    culprit: i.get("culprit").and_then(Value::as_str).map(String::from),
                    url: i.get("permalink").and_then(Value::as_str).map(String::from),
                    first_seen: i.get("firstSeen").and_then(Value::as_str).and_then(|s| s.parse().ok()),
                    last_seen: i.get("lastSeen").and_then(Value::as_str).and_then(|s| s.parse().ok()),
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
    async fn sentry_lists_unresolved_issues() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/projects/acme/api/issues/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
                "id": "1001",
                "title": "ZeroDivisionError: division by zero",
                "status": "unresolved",
                "level": "fatal",
                "count": "23",
                "userCount": 7,
                "culprit": "api/billing.py"
            }])))
            .mount(&server)
            .await;

        let client = SentryClient::with_transport(
            "acme",
            SecretString::new("sntryu-tok"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_base_url(server.uri());

        let issues = client.list_error_issues("api", 10).await.unwrap();
        assert_eq!(issues[0].severity, IssueSeverity::Critical);
        assert_eq!(issues[0].occurrences, 23);
    }

    #[tokio::test]
    async fn sentry_health_resolution_and_rate_limit_work() {
        use andon_cloud_core::CloudError;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/organizations/acme/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "slug": "acme" })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/organizations/acme/issues/1001/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "status": "resolved" })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/organizations/acme/issues/9999/"))
            .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "2").set_body_string("rate limited"))
            .mount(&server)
            .await;

        let client = SentryClient::with_transport(
            "acme",
            SecretString::new("sntryu-tok"),
            TransportConfig { retry: RetryPolicy::none(), ..Default::default() },
        )
        .unwrap()
        .with_base_url(server.uri());

        assert!(client.health_check().await.unwrap().healthy);
        assert_eq!(client.set_issue_status("1001", "resolved").await.unwrap()["status"], "resolved");
        assert!(matches!(client.set_issue_status("9999", "resolved").await.unwrap_err(), CloudError::RateLimited { .. }));
    }
}
