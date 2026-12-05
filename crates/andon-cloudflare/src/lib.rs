//! Comprehensive Rust SDK for the Cloudflare v4 API.
//!
//! `andon-cloudflare` provides:
//! - Fluent, strongly typed service clients covering **Zones, Cache, SSL/TLS, DNS, DNSSEC,
//!   Custom Hostnames (SSL for SaaS), Workers (scripts, routes, crons, secrets, tail,
//!   observability telemetry, builds), Storage (KV, R2, D1, Queues, Hyperdrive, Durable Objects),
//!   Pages (projects, deployments, rollbacks, logs, domains), Security (WAF/Rulesets, IP Access,
//!   Turnstile, Zero Trust Tunnels & Access), Accounts, Tokens, Email Routing, Vectorize,
//!   AI Gateway, Images, and Stream**.
//! - A typed raw escape hatch ([`CloudflareClient::get_json`], [`CloudflareClient::post_json`],
//!   [`CloudflareClient::put_json`], [`CloudflareClient::patch_json`], [`CloudflareClient::delete_json`])
//!   so **100% of Cloudflare v4 endpoints** (including newly released beta APIs) work immediately
//!   with automatic auth, retry/rate-limit resilience, and `ResponseEnvelope<T>` decoding.
//! - Full implementations of [`andon_cloud_core`] abstract traits (`DnsProvider`,
//!   `CustomDomainProvider`, `DeployProvider`, `EnvSecretProvider`, `TelemetryProvider`,
//!   `DatabaseProvider`) with native `L1` dry-run [`andon_cloud_core::PlanDiff`] support.

#![forbid(unsafe_code)]

pub mod accounts;
pub mod custom_hostnames;
pub mod dns;
pub mod envelope;
pub mod pages;
pub mod provider;
pub mod security;
pub mod storage;
pub mod workers;
pub mod zones;

pub use envelope::{CfApiError, CfMessage, PROVIDER_ID, ResponseEnvelope, ResultInfo};

use andon_cloud_core::{CloudError, HttpTransport, Result, SecretString, TransportConfig};
use reqwest::{Method, RequestBuilder};
use serde::Serialize;
use serde::de::DeserializeOwned;
use url::Url;

/// Default Cloudflare v4 API base URL.
pub const DEFAULT_BASE_URL: &str = "https://api.cloudflare.com/client/v4";

/// Cloudflare API authentication credentials.
#[derive(Debug, Clone)]
pub enum CloudflareAuth {
    /// Scoped API Token (`Authorization: Bearer <token>`). Recommended by Cloudflare.
    ApiToken(SecretString),
    /// Legacy Global API Key (`X-Auth-Email` + `X-Auth-Key`).
    GlobalApiKey {
        /// Cloudflare account email address.
        email: String,
        /// Global API key (redacted in Debug/Display).
        key: SecretString,
    },
}

impl CloudflareAuth {
    /// Construct scoped API Token credentials.
    pub fn api_token(token: impl Into<SecretString>) -> Self {
        Self::ApiToken(token.into())
    }

    /// Construct legacy Global API Key credentials.
    pub fn global_api_key(email: impl Into<String>, key: impl Into<SecretString>) -> Self {
        Self::GlobalApiKey { email: email.into(), key: key.into() }
    }

    fn apply(&self, req: RequestBuilder) -> RequestBuilder {
        match self {
            Self::ApiToken(token) => req.bearer_auth(token.expose_secret()),
            Self::GlobalApiKey { email, key } => {
                req.header("X-Auth-Email", email).header("X-Auth-Key", key.expose_secret())
            }
        }
    }
}

/// Top-level Cloudflare v4 API client.
///
/// Cheap to clone (`Arc`-backed `reqwest::Client` inside [`HttpTransport`]).
#[derive(Debug, Clone)]
pub struct CloudflareClient {
    base_url: String,
    auth: CloudflareAuth,
    transport: HttpTransport,
    account_id: Option<String>,
    default_zone_id: Option<String>,
}

impl CloudflareClient {
    /// Create a new client targeting `https://api.cloudflare.com/client/v4`.
    pub fn new(auth: CloudflareAuth) -> Result<Self> {
        Self::with_transport(auth, TransportConfig::default())
    }

    /// Create a new client with custom [`TransportConfig`] (timeouts, retry policy, user-agent).
    pub fn with_transport(auth: CloudflareAuth, config: TransportConfig) -> Result<Self> {
        Ok(Self {
            base_url: DEFAULT_BASE_URL.to_string(),
            auth,
            transport: HttpTransport::new(config)?,
            account_id: None,
            default_zone_id: None,
        })
    }

    /// Override the API base URL (for example pointing at a `wiremock` test server or proxy).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Set the default Cloudflare Account ID used by account-scoped operations (Workers, Pages,
    /// R2, D1, KV, Queues, Turnstile, Zero Trust).
    #[must_use]
    pub fn with_account_id(mut self, account_id: impl Into<String>) -> Self {
        self.account_id = Some(account_id.into());
        self
    }

    /// Set an optional default Zone ID.
    #[must_use]
    pub fn with_default_zone_id(mut self, zone_id: impl Into<String>) -> Self {
        self.default_zone_id = Some(zone_id.into());
        self
    }

    /// Return the configured default account ID, if set.
    pub fn account_id(&self) -> Option<&str> {
        self.account_id.as_deref()
    }

    /// Return the configured default zone ID, if set.
    pub fn default_zone_id(&self) -> Option<&str> {
        self.default_zone_id.as_deref()
    }

    /// Resolve `account_id` or return [`CloudError::InvalidInput`] if unset.
    pub fn require_account_id(&self) -> Result<&str> {
        self.account_id.as_deref().ok_or_else(|| {
            CloudError::InvalidInput(
                "Cloudflare account_id is required for this operation; call .with_account_id(...)"
                    .into(),
            )
        })
    }

    // ---- Fluent service accessors ----

    /// Zones, zone settings, universal SSL, cache purge, and zone analytics.
    pub fn zones(&self) -> zones::ZonesClient<'_> {
        zones::ZonesClient::new(self)
    }

    /// DNS records (CRUD, batch, scan, BIND import/export) and DNSSEC.
    pub fn dns(&self) -> dns::DnsClient<'_> {
        dns::DnsClient::new(self)
    }

    /// Custom Hostnames (SSL for SaaS), fallback origin, and certificate packs.
    pub fn custom_hostnames(&self) -> custom_hostnames::CustomHostnamesClient<'_> {
        custom_hostnames::CustomHostnamesClient::new(self)
    }

    /// Workers scripts, versions, deployments, routes, crons, secrets, tail logs, observability, builds.
    pub fn workers(&self) -> workers::WorkersClient<'_> {
        workers::WorkersClient::new(self)
    }

    /// Cloudflare Pages projects, deployments, rollbacks, logs, and custom domains.
    pub fn pages(&self) -> pages::PagesClient<'_> {
        pages::PagesClient::new(self)
    }

    /// KV, R2, D1, Queues, Hyperdrive, and Durable Objects.
    pub fn storage(&self) -> storage::StorageClient<'_> {
        storage::StorageClient::new(self)
    }

    /// WAF/Rulesets, IP Access Rules, Turnstile, and Zero Trust Tunnels & Access.
    pub fn security(&self) -> security::SecurityClient<'_> {
        security::SecurityClient::new(self)
    }

    /// Accounts, Members, API Tokens, Subscriptions, Email Routing, Vectorize, AI Gateway, Images, Stream.
    pub fn accounts(&self) -> accounts::AccountsClient<'_> {
        accounts::AccountsClient::new(self)
    }

    // ---- Generic v4 REST helpers (full escape hatch for any endpoint) ----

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

    /// Execute a `GET` against any Cloudflare v4 path and unwrap the response envelope.
    pub async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<ResponseEnvelope<T>> {
        let url = self.build_url(path, query)?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::GET, false, |c| self.auth.apply(c.get(url.clone())))
            .await?;
        envelope::decode_envelope(resp, path).await
    }

    /// Execute a `GET` returning raw text (used for BIND export, KV reads, etc.).
    pub async fn get_text(&self, path: &str, query: &[(&str, String)]) -> Result<String> {
        let url = self.build_url(path, query)?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::GET, false, |c| self.auth.apply(c.get(url.clone())))
            .await?;
        envelope::decode_text(resp, path).await
    }

    /// Execute a `POST` with a JSON body against any Cloudflare v4 path.
    pub async fn post_json<B: Serialize + Sync, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<ResponseEnvelope<T>> {
        let url = self.build_url(path, &[])?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::POST, false, |c| {
                self.auth.apply(c.post(url.clone()).json(body))
            })
            .await?;
        envelope::decode_envelope(resp, path).await
    }

    /// Execute a `POST` with an empty body (used by rollback, retry, activation check, etc.).
    pub async fn post_empty<T: DeserializeOwned>(&self, path: &str) -> Result<ResponseEnvelope<T>> {
        let url = self.build_url(path, &[])?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::POST, false, |c| self.auth.apply(c.post(url.clone())))
            .await?;
        envelope::decode_envelope(resp, path).await
    }

    /// Execute a `PUT` with a JSON body against any Cloudflare v4 path.
    pub async fn put_json<B: Serialize + Sync, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<ResponseEnvelope<T>> {
        let url = self.build_url(path, &[])?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::PUT, false, |c| {
                self.auth.apply(c.put(url.clone()).json(body))
            })
            .await?;
        envelope::decode_envelope(resp, path).await
    }

    /// Execute a `PUT` with a raw text/bytes body and explicit `Content-Type`.
    pub async fn put_raw<T: DeserializeOwned>(
        &self,
        path: &str,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<ResponseEnvelope<T>> {
        let url = self.build_url(path, &[])?;
        let ct = content_type.to_string();
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::PUT, false, |c| {
                self.auth.apply(
                    c.put(url.clone())
                        .header(http::header::CONTENT_TYPE, ct.clone())
                        .body(bytes.clone()),
                )
            })
            .await?;
        envelope::decode_envelope(resp, path).await
    }

    /// Execute a `PUT` with a `multipart/form-data` payload built via `make_form`.
    ///
    /// Taking a closure lets [`HttpTransport`] rebuild the multipart stream cleanly if a
    /// transient `429` or `5xx` triggers a retry.
    pub async fn put_multipart<T, F>(&self, path: &str, make_form: F) -> Result<ResponseEnvelope<T>>
    where
        T: DeserializeOwned,
        F: FnMut() -> Result<reqwest::multipart::Form>,
    {
        self.send_multipart(Method::PUT, path, make_form).await
    }

    /// Execute a `PATCH` with a `multipart/form-data` payload built via `make_form`.
    pub async fn patch_multipart<T, F>(&self, path: &str, make_form: F) -> Result<ResponseEnvelope<T>>
    where
        T: DeserializeOwned,
        F: FnMut() -> Result<reqwest::multipart::Form>,
    {
        self.send_multipart(Method::PATCH, path, make_form).await
    }

    async fn send_multipart<T, F>(
        &self,
        method: Method,
        path: &str,
        mut make_form: F,
    ) -> Result<ResponseEnvelope<T>>
    where
        T: DeserializeOwned,
        F: FnMut() -> Result<reqwest::multipart::Form>,
    {
        let url = self.build_url(path, &[])?;
        let mut first = Some(make_form()?);
        let mut build_err: Option<CloudError> = None;
        let resp = self
            .transport
            .execute(PROVIDER_ID, method.clone(), false, |c| {
                let form = if let Some(f) = first.take() {
                    Some(f)
                } else {
                    match make_form() {
                        Ok(f) => Some(f),
                        Err(e) => {
                            build_err = Some(e);
                            None
                        }
                    }
                };
                let req = self.auth.apply(c.request(method.clone(), url.clone()));
                if let Some(f) = form { req.multipart(f) } else { req }
            })
            .await?;
        if let Some(err) = build_err {
            return Err(err);
        }
        envelope::decode_envelope(resp, path).await
    }

    /// Execute a `PATCH` with a JSON body against any Cloudflare v4 path.
    pub async fn patch_json<B: Serialize + Sync, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<ResponseEnvelope<T>> {
        let url = self.build_url(path, &[])?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::PATCH, false, |c| {
                self.auth.apply(c.patch(url.clone()).json(body))
            })
            .await?;
        envelope::decode_envelope(resp, path).await
    }

    /// Execute a `DELETE` against any Cloudflare v4 path.
    pub async fn delete_json<T: DeserializeOwned>(&self, path: &str) -> Result<ResponseEnvelope<T>> {
        let url = self.build_url(path, &[])?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::DELETE, false, |c| {
                self.auth.apply(c.delete(url.clone()))
            })
            .await?;
        envelope::decode_envelope(resp, path).await
    }

    /// Execute a `DELETE` with a JSON body (used by some bulk delete endpoints such as KV).
    pub async fn delete_with_json<B: Serialize + Sync, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<ResponseEnvelope<T>> {
        let url = self.build_url(path, &[])?;
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::DELETE, false, |c| {
                self.auth.apply(c.delete(url.clone()).json(body))
            })
            .await?;
        envelope::decode_envelope(resp, path).await
    }
}
