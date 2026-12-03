//! Cloudflare Custom Hostnames (SSL for SaaS), Fallback Origin, and Certificate Packs APIs.

use crate::zones::IdResult;
use crate::{CloudflareClient, ResponseEnvelope};
use andon_cloud_core::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Query parameters for listing custom hostnames in a zone.
#[derive(Debug, Clone, Default)]
pub struct ListCustomHostnamesParams {
    /// Filter by hostname substring/exact match.
    pub hostname: Option<String>,
    /// 1-based page number.
    pub page: Option<u32>,
    /// Items per page (max 50).
    pub per_page: Option<u32>,
}

/// TLS certificate configuration for a custom hostname.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomHostnameSsl {
    /// Validation method (`"http"`, `"txt"`, `"email"`).
    #[serde(default)]
    pub method: Option<String>,
    /// Certificate type (`"dv"`).
    #[serde(rename = "type", default)]
    pub cert_type: Option<String>,
    /// Issuance status (`"active"`, `"pending_validation"`, `"initializing"`, etc.).
    #[serde(default)]
    pub status: Option<String>,
    /// Optional TLS settings (`min_tls_version`, `http2`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Value>,
    /// Validation errors reported by Cloudflare.
    #[serde(default)]
    pub validation_errors: Vec<Value>,
}

impl Default for CustomHostnameSsl {
    fn default() -> Self {
        Self {
            method: Some("txt".into()),
            cert_type: Some("dv".into()),
            status: None,
            settings: None,
            validation_errors: Vec::new(),
        }
    }
}

/// Cloudflare Custom Hostname record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfCustomHostname {
    /// Custom hostname ID.
    pub id: String,
    /// Fully qualified custom domain.
    pub hostname: String,
    /// Hostname status (`"active"`, `"pending"`, `"deleted"`, etc.).
    #[serde(default)]
    pub status: Option<String>,
    /// SSL certificate block.
    #[serde(default)]
    pub ssl: Option<CustomHostnameSsl>,
    /// Optional custom origin override.
    #[serde(default)]
    pub custom_origin_server: Option<String>,
    /// Ownership verification errors.
    #[serde(default)]
    pub verification_errors: Vec<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
}

/// Request payload to create a custom hostname.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCustomHostnameRequest {
    /// Fully qualified custom hostname.
    pub hostname: String,
    /// TLS certificate settings (defaults to DV + TXT validation).
    pub ssl: CustomHostnameSsl,
    /// Optional custom origin server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_origin_server: Option<String>,
}

/// Fallback origin configuration for SSL for SaaS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FallbackOrigin {
    /// Origin hostname (for example `"fallback.example.test"`).
    pub origin: String,
    /// Status (`"active"`, `"pending_deployment"`, etc.).
    #[serde(default)]
    pub status: Option<String>,
}

/// Client scoped to Cloudflare Custom Hostnames (SSL for SaaS) endpoints.
#[derive(Debug, Clone, Copy)]
pub struct CustomHostnamesClient<'a> {
    client: &'a CloudflareClient,
}

impl<'a> CustomHostnamesClient<'a> {
    pub(crate) const fn new(client: &'a CloudflareClient) -> Self {
        Self { client }
    }

    /// `GET /zones/{zone_id}/custom_hostnames`
    pub async fn list(
        &self,
        zone_id: &str,
        params: ListCustomHostnamesParams,
    ) -> Result<ResponseEnvelope<Vec<CfCustomHostname>>> {
        let mut q = Vec::new();
        if let Some(h) = params.hostname {
            q.push(("hostname", h));
        }
        if let Some(page) = params.page {
            q.push(("page", page.to_string()));
        }
        if let Some(per_page) = params.per_page {
            q.push(("per_page", per_page.to_string()));
        }
        self.client.get_json(&format!("zones/{zone_id}/custom_hostnames"), &q).await
    }

    /// `GET /zones/{zone_id}/custom_hostnames/{hostname_id}`
    pub async fn get(
        &self,
        zone_id: &str,
        hostname_id: &str,
    ) -> Result<ResponseEnvelope<CfCustomHostname>> {
        self.client
            .get_json(&format!("zones/{zone_id}/custom_hostnames/{hostname_id}"), &[])
            .await
    }

    /// `POST /zones/{zone_id}/custom_hostnames`
    pub async fn create(
        &self,
        zone_id: &str,
        req: &CreateCustomHostnameRequest,
    ) -> Result<ResponseEnvelope<CfCustomHostname>> {
        self.client.post_json(&format!("zones/{zone_id}/custom_hostnames"), req).await
    }

    /// `PATCH /zones/{zone_id}/custom_hostnames/{hostname_id}`
    pub async fn edit(
        &self,
        zone_id: &str,
        hostname_id: &str,
        patch: &Value,
    ) -> Result<ResponseEnvelope<CfCustomHostname>> {
        self.client
            .patch_json(&format!("zones/{zone_id}/custom_hostnames/{hostname_id}"), patch)
            .await
    }

    /// `DELETE /zones/{zone_id}/custom_hostnames/{hostname_id}`
    pub async fn delete(
        &self,
        zone_id: &str,
        hostname_id: &str,
    ) -> Result<ResponseEnvelope<IdResult>> {
        self.client
            .delete_json(&format!("zones/{zone_id}/custom_hostnames/{hostname_id}"))
            .await
    }

    /// `GET /zones/{zone_id}/custom_hostnames/fallback_origin`
    pub async fn get_fallback_origin(
        &self,
        zone_id: &str,
    ) -> Result<ResponseEnvelope<FallbackOrigin>> {
        self.client
            .get_json(&format!("zones/{zone_id}/custom_hostnames/fallback_origin"), &[])
            .await
    }

    /// `PUT /zones/{zone_id}/custom_hostnames/fallback_origin`
    pub async fn set_fallback_origin(
        &self,
        zone_id: &str,
        origin: &str,
    ) -> Result<ResponseEnvelope<FallbackOrigin>> {
        self.client
            .put_json(
                &format!("zones/{zone_id}/custom_hostnames/fallback_origin"),
                &serde_json::json!({ "origin": origin }),
            )
            .await
    }

    /// `GET /zones/{zone_id}/ssl/certificate_packs`
    pub async fn list_certificate_packs(&self, zone_id: &str) -> Result<ResponseEnvelope<Vec<Value>>> {
        self.client.get_json(&format!("zones/{zone_id}/ssl/certificate_packs"), &[]).await
    }
}
