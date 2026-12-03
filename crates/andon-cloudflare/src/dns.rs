//! Cloudflare DNS Records (CRUD, Batch, Scan, BIND Export) and DNSSEC APIs.

use crate::zones::IdResult;
use crate::{CloudflareClient, ResponseEnvelope};
use andon_cloud_core::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Query parameters for listing DNS records in a zone.
#[derive(Debug, Clone, Default)]
pub struct ListDnsParams {
    /// Filter by record type (`"A"`, `"CNAME"`, `"TXT"`, etc.).
    pub record_type: Option<String>,
    /// Filter by exact record name.
    pub name: Option<String>,
    /// Filter by content substring/value.
    pub content: Option<String>,
    /// Filter by proxied flag.
    pub proxied: Option<bool>,
    /// 1-based page number.
    pub page: Option<u32>,
    /// Items per page (up to 5000).
    pub per_page: Option<u32>,
}

/// Cloudflare DNS record object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfDnsRecord {
    /// Record ID.
    pub id: String,
    /// Parent zone ID (optional on some responses).
    #[serde(default)]
    pub zone_id: Option<String>,
    /// Record type (`"A"`, `"AAAA"`, `"CNAME"`, `"TXT"`, `"MX"`, etc.).
    #[serde(rename = "type")]
    pub record_type: String,
    /// Fully qualified DNS record name.
    pub name: String,
    /// Record content.
    pub content: String,
    /// TTL in seconds (`1` = automatic).
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    /// Whether traffic is proxied through Cloudflare.
    #[serde(default)]
    pub proxied: bool,
    /// Whether the record can be proxied.
    #[serde(default)]
    pub proxiable: bool,
    /// Optional priority (MX / SRV).
    #[serde(default)]
    pub priority: Option<u16>,
    /// Optional operator comment.
    #[serde(default)]
    pub comment: Option<String>,
    /// Optional record tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_on: Option<DateTime<Utc>>,
    /// Modification timestamp.
    #[serde(default)]
    pub modified_on: Option<DateTime<Utc>>,
}

const fn default_ttl() -> u32 {
    1
}

/// Request payload to create or replace a DNS record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateDnsRecordRequest {
    /// Record type (`"A"`, `"AAAA"`, `"CNAME"`, `"TXT"`, `"MX"`, etc.).
    #[serde(rename = "type")]
    pub record_type: String,
    /// Record name.
    pub name: String,
    /// Record content.
    pub content: String,
    /// TTL in seconds (`1` = automatic).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// Proxy through Cloudflare edge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxied: Option<bool>,
    /// MX / SRV priority.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// Optional operator comment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Optional tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Batch DNS mutation request (`POST /zones/{zone_id}/dns_records/batch`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatchDnsRequest {
    /// Records to delete (`{ "id": "..." }`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deletes: Vec<IdResult>,
    /// Records to patch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patches: Vec<Value>,
    /// New records to create.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub posts: Vec<CreateDnsRecordRequest>,
    /// Records to replace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub puts: Vec<Value>,
}

/// Batch DNS response payload.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatchDnsResponse {
    /// Deleted records.
    #[serde(default)]
    pub deletes: Vec<CfDnsRecord>,
    /// Patched records.
    #[serde(default)]
    pub patches: Vec<CfDnsRecord>,
    /// Created records.
    #[serde(default)]
    pub posts: Vec<CfDnsRecord>,
    /// Replaced records.
    #[serde(default)]
    pub puts: Vec<CfDnsRecord>,
}

/// DNSSEC state for a zone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnssecStatus {
    /// Status (`"active"`, `"pending"`, `"disabled"`).
    pub status: String,
    /// DS record text to place at the registrar, when active/pending.
    #[serde(default)]
    pub ds: Option<String>,
    /// DNSSEC algorithm.
    #[serde(default)]
    pub algorithm: Option<String>,
    /// Digest string.
    #[serde(default)]
    pub digest: Option<String>,
}

/// Client scoped to Cloudflare DNS & DNSSEC endpoints.
#[derive(Debug, Clone, Copy)]
pub struct DnsClient<'a> {
    client: &'a CloudflareClient,
}

impl<'a> DnsClient<'a> {
    pub(crate) const fn new(client: &'a CloudflareClient) -> Self {
        Self { client }
    }

    /// `GET /zones/{zone_id}/dns_records`
    pub async fn list(
        &self,
        zone_id: &str,
        params: ListDnsParams,
    ) -> Result<ResponseEnvelope<Vec<CfDnsRecord>>> {
        let mut q = Vec::new();
        if let Some(t) = params.record_type {
            q.push(("type", t));
        }
        if let Some(n) = params.name {
            q.push(("name", n));
        }
        if let Some(c) = params.content {
            q.push(("content", c));
        }
        if let Some(p) = params.proxied {
            q.push(("proxied", p.to_string()));
        }
        if let Some(page) = params.page {
            q.push(("page", page.to_string()));
        }
        if let Some(per_page) = params.per_page {
            q.push(("per_page", per_page.to_string()));
        }
        self.client.get_json(&format!("zones/{zone_id}/dns_records"), &q).await
    }

    /// `GET /zones/{zone_id}/dns_records/{record_id}`
    pub async fn get(
        &self,
        zone_id: &str,
        record_id: &str,
    ) -> Result<ResponseEnvelope<CfDnsRecord>> {
        self.client.get_json(&format!("zones/{zone_id}/dns_records/{record_id}"), &[]).await
    }

    /// `POST /zones/{zone_id}/dns_records`
    pub async fn create(
        &self,
        zone_id: &str,
        req: &CreateDnsRecordRequest,
    ) -> Result<ResponseEnvelope<CfDnsRecord>> {
        self.client.post_json(&format!("zones/{zone_id}/dns_records"), req).await
    }

    /// `PUT /zones/{zone_id}/dns_records/{record_id}`
    pub async fn update(
        &self,
        zone_id: &str,
        record_id: &str,
        req: &CreateDnsRecordRequest,
    ) -> Result<ResponseEnvelope<CfDnsRecord>> {
        self.client.put_json(&format!("zones/{zone_id}/dns_records/{record_id}"), req).await
    }

    /// `PATCH /zones/{zone_id}/dns_records/{record_id}`
    pub async fn patch(
        &self,
        zone_id: &str,
        record_id: &str,
        patch: &Value,
    ) -> Result<ResponseEnvelope<CfDnsRecord>> {
        self.client.patch_json(&format!("zones/{zone_id}/dns_records/{record_id}"), patch).await
    }

    /// `DELETE /zones/{zone_id}/dns_records/{record_id}`
    pub async fn delete(
        &self,
        zone_id: &str,
        record_id: &str,
    ) -> Result<ResponseEnvelope<IdResult>> {
        self.client.delete_json(&format!("zones/{zone_id}/dns_records/{record_id}")).await
    }

    /// `POST /zones/{zone_id}/dns_records/batch`
    pub async fn batch(
        &self,
        zone_id: &str,
        req: &BatchDnsRequest,
    ) -> Result<ResponseEnvelope<BatchDnsResponse>> {
        self.client.post_json(&format!("zones/{zone_id}/dns_records/batch"), req).await
    }

    /// `POST /zones/{zone_id}/dns_records/scan`
    pub async fn scan(&self, zone_id: &str) -> Result<ResponseEnvelope<Value>> {
        self.client.post_empty(&format!("zones/{zone_id}/dns_records/scan")).await
    }

    /// `GET /zones/{zone_id}/dns_records/export` (BIND zone file text).
    pub async fn export_bind(&self, zone_id: &str) -> Result<String> {
        self.client.get_text(&format!("zones/{zone_id}/dns_records/export"), &[]).await
    }

    /// `GET /zones/{zone_id}/dnssec`
    pub async fn get_dnssec(&self, zone_id: &str) -> Result<ResponseEnvelope<DnssecStatus>> {
        self.client.get_json(&format!("zones/{zone_id}/dnssec"), &[]).await
    }

    /// `PATCH /zones/{zone_id}/dnssec` (`status = "active"` or `"disabled"`).
    pub async fn set_dnssec(
        &self,
        zone_id: &str,
        status: &str,
    ) -> Result<ResponseEnvelope<DnssecStatus>> {
        self.client
            .patch_json(&format!("zones/{zone_id}/dnssec"), &serde_json::json!({ "status": status }))
            .await
    }
}
