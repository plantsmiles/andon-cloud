//! Cloudflare Zones, Zone Settings, Universal SSL, Cache Purge, and Zone Analytics APIs.

use crate::{CloudflareClient, ResponseEnvelope};
use andon_cloud_core::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Query parameters for listing Cloudflare zones.
#[derive(Debug, Clone, Default)]
pub struct ListZonesParams {
    /// Filter by exact domain name.
    pub name: Option<String>,
    /// Filter by status (`"active"`, `"pending"`, etc.).
    pub status: Option<String>,
    /// Filter by account ID.
    pub account_id: Option<String>,
    /// 1-based page number.
    pub page: Option<u32>,
    /// Items per page (max 50).
    pub per_page: Option<u32>,
}

/// Cloudflare Zone summary/detail object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Zone {
    /// Zone identifier.
    pub id: String,
    /// Domain name (for example `"example.test"`).
    pub name: String,
    /// Lifecycle status (`"active"`, `"pending"`, `"paused"`).
    pub status: String,
    /// Whether the zone is paused.
    #[serde(default)]
    pub paused: bool,
    /// Zone type (`"full"`, `"partial"`, `"secondary"`).
    #[serde(rename = "type", default)]
    pub zone_type: Option<String>,
    /// Assigned Cloudflare nameservers.
    #[serde(default)]
    pub name_servers: Vec<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_on: Option<DateTime<Utc>>,
    /// Plan metadata.
    #[serde(default)]
    pub plan: Option<Value>,
}

/// Request payload to create a new zone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateZoneRequest {
    /// Domain name.
    pub name: String,
    /// Account reference (`{ "id": "<account_id>" }`).
    pub account: ZoneAccountRef,
    /// Optional zone type (`"full"` or `"partial"`).
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub zone_type: Option<String>,
}

/// Account reference for zone creation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZoneAccountRef {
    /// Cloudflare account ID.
    pub id: String,
}

/// Request payload to edit zone properties.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EditZoneRequest {
    /// Pause or unpause the zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused: Option<bool>,
    /// Vanity nameservers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vanity_name_servers: Option<Vec<String>>,
}

/// Generic `{ "id": "..." }` deletion/action result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdResult {
    /// Affected resource ID.
    pub id: String,
}

/// Zone setting object (`GET /zones/{zone_id}/settings/{setting_id}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZoneSetting {
    /// Setting identifier (for example `"ssl"`, `"always_use_https"`, `"min_tls_version"`).
    pub id: String,
    /// Current setting value.
    pub value: Value,
    /// Whether the current plan allows editing this setting.
    #[serde(default)]
    pub editable: bool,
    /// Last modification timestamp.
    #[serde(default)]
    pub modified_on: Option<DateTime<Utc>>,
}

/// Universal SSL settings for a zone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UniversalSslSettings {
    /// Whether Universal SSL is enabled.
    pub enabled: bool,
}

/// Cache purge request body.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PurgeCacheRequest {
    /// Purge every cached asset in the zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purge_everything: Option<bool>,
    /// Purge specific URLs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<String>>,
    /// Purge by Cache-Tag (Enterprise).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// Purge by hostnames (Enterprise).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<String>>,
    /// Purge by URL prefixes (Enterprise).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefixes: Option<Vec<String>>,
}

/// Client scoped to Cloudflare Zones, Cache, SSL, and Settings APIs.
#[derive(Debug, Clone, Copy)]
pub struct ZonesClient<'a> {
    client: &'a CloudflareClient,
}

impl<'a> ZonesClient<'a> {
    pub(crate) const fn new(client: &'a CloudflareClient) -> Self {
        Self { client }
    }

    /// `GET /zones`
    pub async fn list(&self, params: ListZonesParams) -> Result<ResponseEnvelope<Vec<Zone>>> {
        let mut q = Vec::new();
        if let Some(name) = params.name {
            q.push(("name", name));
        }
        if let Some(status) = params.status {
            q.push(("status", status));
        }
        if let Some(account_id) = params.account_id {
            q.push(("account.id", account_id));
        }
        if let Some(page) = params.page {
            q.push(("page", page.to_string()));
        }
        if let Some(per_page) = params.per_page {
            q.push(("per_page", per_page.to_string()));
        }
        self.client.get_json("zones", &q).await
    }

    /// `GET /zones/{zone_id}`
    pub async fn get(&self, zone_id: &str) -> Result<ResponseEnvelope<Zone>> {
        self.client.get_json(&format!("zones/{zone_id}"), &[]).await
    }

    /// `POST /zones`
    pub async fn create(&self, req: &CreateZoneRequest) -> Result<ResponseEnvelope<Zone>> {
        self.client.post_json("zones", req).await
    }

    /// `PATCH /zones/{zone_id}`
    pub async fn edit(
        &self,
        zone_id: &str,
        req: &EditZoneRequest,
    ) -> Result<ResponseEnvelope<Zone>> {
        self.client.patch_json(&format!("zones/{zone_id}"), req).await
    }

    /// `DELETE /zones/{zone_id}`
    pub async fn delete(&self, zone_id: &str) -> Result<ResponseEnvelope<IdResult>> {
        self.client.delete_json(&format!("zones/{zone_id}")).await
    }

    /// `PUT /zones/{zone_id}/activation_check`
    pub async fn activation_check(&self, zone_id: &str) -> Result<ResponseEnvelope<IdResult>> {
        self.client
            .put_json(&format!("zones/{zone_id}/activation_check"), &serde_json::json!({}))
            .await
    }

    /// `POST /zones/{zone_id}/purge_cache`
    pub async fn purge_cache(
        &self,
        zone_id: &str,
        req: &PurgeCacheRequest,
    ) -> Result<ResponseEnvelope<IdResult>> {
        self.client.post_json(&format!("zones/{zone_id}/purge_cache"), req).await
    }

    /// Convenience helper to purge everything in `zone_id`.
    pub async fn purge_everything(&self, zone_id: &str) -> Result<ResponseEnvelope<IdResult>> {
        self.purge_cache(zone_id, &PurgeCacheRequest { purge_everything: Some(true), ..Default::default() })
            .await
    }

    /// `GET /zones/{zone_id}/settings`
    pub async fn list_settings(&self, zone_id: &str) -> Result<ResponseEnvelope<Vec<ZoneSetting>>> {
        self.client.get_json(&format!("zones/{zone_id}/settings"), &[]).await
    }

    /// `GET /zones/{zone_id}/settings/{setting_id}`
    pub async fn get_setting(
        &self,
        zone_id: &str,
        setting_id: &str,
    ) -> Result<ResponseEnvelope<ZoneSetting>> {
        self.client.get_json(&format!("zones/{zone_id}/settings/{setting_id}"), &[]).await
    }

    /// `PATCH /zones/{zone_id}/settings/{setting_id}`
    pub async fn update_setting(
        &self,
        zone_id: &str,
        setting_id: &str,
        value: Value,
    ) -> Result<ResponseEnvelope<ZoneSetting>> {
        self.client
            .patch_json(&format!("zones/{zone_id}/settings/{setting_id}"), &serde_json::json!({ "value": value }))
            .await
    }

    /// `GET /zones/{zone_id}/ssl/universal/settings`
    pub async fn get_universal_ssl(
        &self,
        zone_id: &str,
    ) -> Result<ResponseEnvelope<UniversalSslSettings>> {
        self.client.get_json(&format!("zones/{zone_id}/ssl/universal/settings"), &[]).await
    }

    /// `PATCH /zones/{zone_id}/ssl/universal/settings`
    pub async fn set_universal_ssl(
        &self,
        zone_id: &str,
        enabled: bool,
    ) -> Result<ResponseEnvelope<UniversalSslSettings>> {
        self.client
            .patch_json(
                &format!("zones/{zone_id}/ssl/universal/settings"),
                &UniversalSslSettings { enabled },
            )
            .await
    }
}
