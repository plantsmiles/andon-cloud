//! Idiomatic Rust SDK for the official **Hostinger Public API** (`https://developers.hostinger.com`).
//!
//! `andon-hostinger` provides:
//! - Fluent, strongly typed service clients covering:
//!   - [`HostingerClient::domains`] — Domain portfolio, availability checks, and nameservers (`/api/domains/v1/...`).
//!   - [`HostingerClient::dns`] — DNS zone records, pre-apply validation, deletion, reset, and zone snapshots (`/api/dns/v1/...`).
//!   - [`HostingerClient::vps`] — Virtual machines (list, inspect, create/recreate, start/stop/restart),
//!     metrics, actions, backups, snapshots, SSH public keys, firewalls, and Docker Compose Manager (`/api/vps/v1/...`).
//!   - [`HostingerClient::billing`] — Account subscriptions and product catalog (`/api/billing/v1/...`).
//! - Typed raw REST helpers (`get_json`, `post_json`, `put_json`, `patch_json`, `delete_json`, `delete_with_json`).
//! - Native `L1` dry-run [`andon_cloud_core::PlanDiff`] planning and implementations of
//!   [`andon_cloud_core::CloudProvider`], [`andon_cloud_core::DnsProvider`],
//!   [`andon_cloud_core::DeployProvider`], and [`andon_cloud_core::TelemetryProvider`].

#![forbid(unsafe_code)]

pub mod billing;
pub mod dns;
pub mod domains;
pub mod provider;
pub mod vps;

use andon_cloud_core::http::parse_retry_after;
use andon_cloud_core::{CloudError, HttpTransport, Result, SecretString, TransportConfig};
use reqwest::{Method, Response, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use url::Url;

/// Provider slug used across errors, health checks, and `PlanDiff` outputs.
pub const PROVIDER_ID: &str = "hostinger";

/// Official Hostinger Public API base URL.
pub const DEFAULT_BASE_URL: &str = "https://developers.hostinger.com";

/// Top-level Hostinger Public API client (`Authorization: Bearer <token>`).
#[derive(Debug, Clone)]
pub struct HostingerClient {
    base_url: String,
    token: SecretString,
    transport: HttpTransport,
    default_vm_id: Option<u64>,
}

impl HostingerClient {
    /// Create a new client targeting `https://developers.hostinger.com`.
    pub fn new(token: impl Into<SecretString>) -> Result<Self> {
        Self::with_transport(token, TransportConfig::default())
    }

    /// Create a new client with custom [`TransportConfig`] (timeouts, retry policy, user-agent).
    pub fn with_transport(
        token: impl Into<SecretString>,
        config: TransportConfig,
    ) -> Result<Self> {
        Ok(Self {
            base_url: DEFAULT_BASE_URL.to_string(),
            token: token.into(),
            transport: HttpTransport::new(config)?,
            default_vm_id: None,
        })
    }

    /// Override the API base URL (for example pointing at a `wiremock` test server).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Set an optional default VPS virtual machine ID.
    #[must_use]
    pub const fn with_default_vm_id(mut self, vm_id: u64) -> Self {
        self.default_vm_id = Some(vm_id);
        self
    }

    /// Return the configured default VPS virtual machine ID, if any.
    pub const fn default_vm_id(&self) -> Option<u64> {
        self.default_vm_id
    }

    // ---- Fluent service accessors ----

    /// Domains portfolio, availability checks, and nameserver configuration.
    pub const fn domains(&self) -> domains::DomainsClient<'_> {
        domains::DomainsClient::new(self)
    }

    /// DNS zone records, pre-apply validation, deletion, resets, and snapshots.
    pub const fn dns(&self) -> dns::DnsClient<'_> {
        dns::DnsClient::new(self)
    }

    /// VPS lifecycle, metrics, backups, snapshots, SSH keys, firewalls, and Docker Manager.
    pub const fn vps(&self) -> vps::VpsClient<'_> {
        vps::VpsClient::new(self)
    }

    /// Billing subscriptions and product catalog.
    pub const fn billing(&self) -> billing::BillingClient<'_> {
        billing::BillingClient::new(self)
    }

    // ---- Generic REST helpers (full escape hatch) ----

    pub(crate) fn build_url(&self, path: &str, query: &[(&str, String)]) -> Result<Url> {
        let trimmed = path.trim_start_matches('/');
        let mut url = Url::parse(&format!("{}/{trimmed}", self.base_url))?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    /// Execute a `GET` against any Hostinger API path and decode JSON into `T`.
    pub async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T> {
        let url = self.build_url(path, query)?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::GET, false, |c| {
                c.get(url.clone()).bearer_auth(self.token.expose_secret())
            })
            .await?;
        decode_json(resp, path).await
    }

    /// Execute a `POST` with a JSON body against any Hostinger API path.
    pub async fn post_json<B: Serialize + Sync, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let url = self.build_url(path, &[])?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::POST, false, |c| {
                c.post(url.clone()).bearer_auth(self.token.expose_secret()).json(body)
            })
            .await?;
        decode_json(resp, path).await
    }

    /// Execute a `POST` with an empty body against any Hostinger API path.
    pub async fn post_empty<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let url = self.build_url(path, &[])?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::POST, false, |c| {
                c.post(url.clone()).bearer_auth(self.token.expose_secret())
            })
            .await?;
        decode_json(resp, path).await
    }

    /// Execute a `PUT` with a JSON body against any Hostinger API path.
    pub async fn put_json<B: Serialize + Sync, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let url = self.build_url(path, &[])?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::PUT, false, |c| {
                c.put(url.clone()).bearer_auth(self.token.expose_secret()).json(body)
            })
            .await?;
        decode_json(resp, path).await
    }

    /// Execute a `PATCH` with a JSON body against any Hostinger API path.
    pub async fn patch_json<B: Serialize + Sync, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let url = self.build_url(path, &[])?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::PATCH, false, |c| {
                c.patch(url.clone()).bearer_auth(self.token.expose_secret()).json(body)
            })
            .await?;
        decode_json(resp, path).await
    }

    /// Execute a `DELETE` against any Hostinger API path.
    pub async fn delete_json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let url = self.build_url(path, &[])?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::DELETE, false, |c| {
                c.delete(url.clone()).bearer_auth(self.token.expose_secret())
            })
            .await?;
        decode_json(resp, path).await
    }

    /// Execute a `DELETE` with a JSON body (used by `DELETE /api/dns/v1/zones/{domain}`).
    pub async fn delete_with_json<B: Serialize + Sync, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let url = self.build_url(path, &[])?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::DELETE, false, |c| {
                c.delete(url.clone()).bearer_auth(self.token.expose_secret()).json(body)
            })
            .await?;
        decode_json(resp, path).await
    }
}

pub(crate) async fn decode_json<T: DeserializeOwned>(resp: Response, resource: &str) -> Result<T> {
    let status = resp.status();
    let retry_after = parse_retry_after(resp.headers());
    let body = resp.text().await?;

    if !status.is_success() {
        return Err(map_error(status, retry_after, &body, resource));
    }
    if body.trim().is_empty() {
        return Ok(serde_json::from_str("null")?);
    }
    Ok(serde_json::from_str(&body)?)
}

fn map_error(
    status: StatusCode,
    retry_after: Option<std::time::Duration>,
    body: &str,
    resource: &str,
) -> CloudError {
    let parsed_msg = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.get("message").and_then(Value::as_str).map(String::from));
    let message = parsed_msg.unwrap_or_else(|| {
        let snippet: String = body.chars().take(240).collect();
        if snippet.is_empty() { status.to_string() } else { snippet }
    });

    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            CloudError::Auth { provider: PROVIDER_ID, message }
        }
        StatusCode::NOT_FOUND => {
            CloudError::NotFound { provider: PROVIDER_ID, resource: format!("{resource}: {message}") }
        }
        StatusCode::CONFLICT => CloudError::Conflict { provider: PROVIDER_ID, message },
        StatusCode::TOO_MANY_REQUESTS => {
            CloudError::RateLimited { provider: PROVIDER_ID, retry_after, message }
        }
        StatusCode::UNPROCESSABLE_ENTITY => CloudError::InvalidInput(format!(
            "hostinger validation error on {resource}: {message}"
        )),
        _ => CloudError::Api {
            provider: PROVIDER_ID,
            status: status.as_u16(),
            code: None,
            message,
        },
    }
}
