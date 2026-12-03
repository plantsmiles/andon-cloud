//! Cloudflare Accounts, API Tokens, Subscriptions, Email Routing, Vectorize, AI Gateway,
//! Images, and Stream APIs.

use crate::{CloudflareClient, ResponseEnvelope};
use andon_cloud_core::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Cloudflare Account summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    /// Account ID.
    pub id: String,
    /// Account name.
    pub name: String,
    /// Account type (`"standard"`, `"enterprise"`).
    #[serde(rename = "type", default)]
    pub account_type: Option<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_on: Option<DateTime<Utc>>,
}

/// Token verification result from `GET /user/tokens/verify`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenVerifyResult {
    /// Token ID.
    pub id: String,
    /// Token status (`"active"`, `"disabled"`, `"expired"`).
    pub status: String,
    /// Optional expiration timestamp.
    #[serde(default)]
    pub expires_on: Option<DateTime<Utc>>,
}

/// Email Routing rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailRoutingRule {
    /// Rule ID.
    pub id: String,
    /// Rule name.
    #[serde(default)]
    pub name: Option<String>,
    /// Whether the rule is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Matchers array.
    #[serde(default)]
    pub matchers: Vec<Value>,
    /// Actions array.
    #[serde(default)]
    pub actions: Vec<Value>,
}

/// Vectorize index summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VectorizeIndex {
    /// Index name.
    pub name: String,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
    /// Index vector config (`dimensions`, `metric`).
    #[serde(default)]
    pub config: Option<Value>,
}

/// AI Gateway summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiGateway {
    /// Gateway ID / slug.
    pub id: String,
    /// Whether request caching is enabled.
    #[serde(default)]
    pub cache_invalidate_on_update: bool,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
}

/// Client scoped to Cloudflare Accounts, Tokens, Email Routing, AI, and Media APIs.
#[derive(Debug, Clone, Copy)]
pub struct AccountsClient<'a> {
    client: &'a CloudflareClient,
}

impl<'a> AccountsClient<'a> {
    pub(crate) const fn new(client: &'a CloudflareClient) -> Self {
        Self { client }
    }

    // ---- Accounts & Tokens ----

    /// `GET /accounts`
    pub async fn list(&self) -> Result<ResponseEnvelope<Vec<Account>>> {
        self.client.get_json("accounts", &[]).await
    }

    /// `GET /accounts/{account_id}`
    pub async fn get(&self, account_id: &str) -> Result<ResponseEnvelope<Account>> {
        self.client.get_json(&format!("accounts/{account_id}"), &[]).await
    }

    /// `GET /accounts/{account_id}/members`
    pub async fn list_members(&self) -> Result<ResponseEnvelope<Vec<Value>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/members"), &[]).await
    }

    /// `GET /accounts/{account_id}/subscriptions`
    pub async fn list_subscriptions(&self) -> Result<ResponseEnvelope<Vec<Value>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/subscriptions"), &[]).await
    }

    /// `GET /user/tokens/verify`
    pub async fn verify_token(&self) -> Result<ResponseEnvelope<TokenVerifyResult>> {
        self.client.get_json("user/tokens/verify", &[]).await
    }

    /// `GET /user/tokens`
    pub async fn list_tokens(&self) -> Result<ResponseEnvelope<Vec<Value>>> {
        self.client.get_json("user/tokens", &[]).await
    }

    // ---- Email Routing ----

    /// `GET /zones/{zone_id}/email/routing`
    pub async fn get_email_routing(&self, zone_id: &str) -> Result<ResponseEnvelope<Value>> {
        self.client.get_json(&format!("zones/{zone_id}/email/routing"), &[]).await
    }

    /// `GET /zones/{zone_id}/email/routing/rules`
    pub async fn list_email_rules(
        &self,
        zone_id: &str,
    ) -> Result<ResponseEnvelope<Vec<EmailRoutingRule>>> {
        self.client.get_json(&format!("zones/{zone_id}/email/routing/rules"), &[]).await
    }

    /// `POST /zones/{zone_id}/email/routing/rules`
    pub async fn create_email_rule(
        &self,
        zone_id: &str,
        payload: &Value,
    ) -> Result<ResponseEnvelope<EmailRoutingRule>> {
        self.client.post_json(&format!("zones/{zone_id}/email/routing/rules"), payload).await
    }

    /// `DELETE /zones/{zone_id}/email/routing/rules/{rule_id}`
    pub async fn delete_email_rule(
        &self,
        zone_id: &str,
        rule_id: &str,
    ) -> Result<ResponseEnvelope<Value>> {
        self.client.delete_json(&format!("zones/{zone_id}/email/routing/rules/{rule_id}")).await
    }

    // ---- Vectorize & AI Gateway ----

    /// `GET /accounts/{account_id}/vectorize/v2/indexes`
    pub async fn list_vectorize_indexes(&self) -> Result<ResponseEnvelope<Vec<VectorizeIndex>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/vectorize/v2/indexes"), &[]).await
    }

    /// `GET /accounts/{account_id}/ai-gateway/gateways`
    pub async fn list_ai_gateways(&self) -> Result<ResponseEnvelope<Vec<AiGateway>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/ai-gateway/gateways"), &[]).await
    }

    // ---- Images & Stream ----

    /// `GET /accounts/{account_id}/images/v2`
    pub async fn list_images(&self) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/images/v2"), &[]).await
    }

    /// `GET /accounts/{account_id}/stream`
    pub async fn list_stream_videos(&self) -> Result<ResponseEnvelope<Vec<Value>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/stream"), &[]).await
    }
}
