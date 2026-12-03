//! Cloudflare Security APIs: WAF/Rulesets, IP Access Rules, Turnstile, and Zero Trust Tunnels & Access.

use crate::{CloudflareClient, ResponseEnvelope};
use andon_cloud_core::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Cloudflare Ruleset (WAF, Redirects, Cache Rules, Rate Limiting).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ruleset {
    /// Ruleset ID.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Kind (`"zone"`, `"root"`, `"managed"`, `"custom"`).
    pub kind: String,
    /// Execution phase (for example `"http_request_firewall_custom"`).
    pub phase: String,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
    /// Rules in this ruleset (present on `get` responses).
    #[serde(default)]
    pub rules: Vec<Value>,
}

/// Cloudflare Turnstile widget metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnstileWidget {
    /// Public sitekey.
    pub sitekey: String,
    /// Widget display name.
    pub name: String,
    /// Allowed hostnames.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Widget mode (`"managed"`, `"non-interactive"`, `"invisible"`).
    #[serde(default)]
    pub mode: Option<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_on: Option<DateTime<Utc>>,
}

/// Request to create a Turnstile widget.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTurnstileWidgetRequest {
    /// Widget name.
    pub name: String,
    /// Allowed hostnames.
    pub domains: Vec<String>,
    /// Widget mode (`"managed"`, `"non-interactive"`, `"invisible"`).
    pub mode: String,
}

/// Zero Trust Cloudflare Tunnel metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareTunnel {
    /// Tunnel UUID.
    pub id: String,
    /// Tunnel display name.
    pub name: String,
    /// Tunnel status (`"healthy"`, `"degraded"`, `"inactive"`, `"down"`).
    #[serde(default)]
    pub status: Option<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
}

/// Client scoped to Cloudflare Security, WAF, Turnstile, and Zero Trust APIs.
#[derive(Debug, Clone, Copy)]
pub struct SecurityClient<'a> {
    client: &'a CloudflareClient,
}

impl<'a> SecurityClient<'a> {
    pub(crate) const fn new(client: &'a CloudflareClient) -> Self {
        Self { client }
    }

    // ---- WAF & Rulesets ----

    /// `GET /zones/{zone_id}/rulesets`
    pub async fn list_zone_rulesets(&self, zone_id: &str) -> Result<ResponseEnvelope<Vec<Ruleset>>> {
        self.client.get_json(&format!("zones/{zone_id}/rulesets"), &[]).await
    }

    /// `GET /zones/{zone_id}/rulesets/{ruleset_id}`
    pub async fn get_zone_ruleset(
        &self,
        zone_id: &str,
        ruleset_id: &str,
    ) -> Result<ResponseEnvelope<Ruleset>> {
        self.client.get_json(&format!("zones/{zone_id}/rulesets/{ruleset_id}"), &[]).await
    }

    /// `GET /zones/{zone_id}/rulesets/phases/{phase}/entrypoint`
    pub async fn get_phase_entrypoint(
        &self,
        zone_id: &str,
        phase: &str,
    ) -> Result<ResponseEnvelope<Ruleset>> {
        self.client
            .get_json(&format!("zones/{zone_id}/rulesets/phases/{phase}/entrypoint"), &[])
            .await
    }

    /// `POST /zones/{zone_id}/rulesets`
    pub async fn create_zone_ruleset(
        &self,
        zone_id: &str,
        payload: &Value,
    ) -> Result<ResponseEnvelope<Ruleset>> {
        self.client.post_json(&format!("zones/{zone_id}/rulesets"), payload).await
    }

    /// `PUT /zones/{zone_id}/rulesets/{ruleset_id}`
    pub async fn update_zone_ruleset(
        &self,
        zone_id: &str,
        ruleset_id: &str,
        payload: &Value,
    ) -> Result<ResponseEnvelope<Ruleset>> {
        self.client.put_json(&format!("zones/{zone_id}/rulesets/{ruleset_id}"), payload).await
    }

    /// `DELETE /zones/{zone_id}/rulesets/{ruleset_id}`
    pub async fn delete_zone_ruleset(
        &self,
        zone_id: &str,
        ruleset_id: &str,
    ) -> Result<ResponseEnvelope<Value>> {
        self.client.delete_json(&format!("zones/{zone_id}/rulesets/{ruleset_id}")).await
    }

    // ---- IP Access Rules ----

    /// `GET /zones/{zone_id}/firewall/access_rules/rules`
    pub async fn list_ip_rules(&self, zone_id: &str) -> Result<ResponseEnvelope<Vec<Value>>> {
        self.client.get_json(&format!("zones/{zone_id}/firewall/access_rules/rules"), &[]).await
    }

    /// `POST /zones/{zone_id}/firewall/access_rules/rules`
    pub async fn create_ip_rule(
        &self,
        zone_id: &str,
        mode: &str,
        target: &str,
        value: &str,
        notes: Option<&str>,
    ) -> Result<ResponseEnvelope<Value>> {
        let mut body = serde_json::json!({
            "mode": mode,
            "configuration": { "target": target, "value": value },
        });
        if let Some(n) = notes {
            body["notes"] = Value::String(n.to_string());
        }
        self.client.post_json(&format!("zones/{zone_id}/firewall/access_rules/rules"), &body).await
    }

    // ---- Turnstile ----

    /// `GET /accounts/{account_id}/challenges/widgets`
    pub async fn list_turnstile_widgets(&self) -> Result<ResponseEnvelope<Vec<TurnstileWidget>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/challenges/widgets"), &[]).await
    }

    /// `POST /accounts/{account_id}/challenges/widgets`
    pub async fn create_turnstile_widget(
        &self,
        req: &CreateTurnstileWidgetRequest,
    ) -> Result<ResponseEnvelope<TurnstileWidget>> {
        let acct = self.client.require_account_id()?;
        self.client.post_json(&format!("accounts/{acct}/challenges/widgets"), req).await
    }

    /// `DELETE /accounts/{account_id}/challenges/widgets/{sitekey}`
    pub async fn delete_turnstile_widget(&self, sitekey: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client.delete_json(&format!("accounts/{acct}/challenges/widgets/{sitekey}")).await
    }

    // ---- Zero Trust Tunnels & Access ----

    /// `GET /accounts/{account_id}/cfd_tunnel`
    pub async fn list_tunnels(&self) -> Result<ResponseEnvelope<Vec<CloudflareTunnel>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/cfd_tunnel"), &[]).await
    }

    /// `POST /accounts/{account_id}/cfd_tunnel`
    pub async fn create_tunnel(&self, name: &str) -> Result<ResponseEnvelope<CloudflareTunnel>> {
        let acct = self.client.require_account_id()?;
        self.client
            .post_json(
                &format!("accounts/{acct}/cfd_tunnel"),
                &serde_json::json!({ "name": name, "config_src": "cloudflare" }),
            )
            .await
    }

    /// `DELETE /accounts/{account_id}/cfd_tunnel/{tunnel_id}`
    pub async fn delete_tunnel(&self, tunnel_id: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client.delete_json(&format!("accounts/{acct}/cfd_tunnel/{tunnel_id}")).await
    }

    /// `GET /accounts/{account_id}/access/apps`
    pub async fn list_access_apps(&self) -> Result<ResponseEnvelope<Vec<Value>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/access/apps"), &[]).await
    }
}
