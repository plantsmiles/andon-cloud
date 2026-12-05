//! Hostinger DNS Zone Records, Validation, Deletion, Reset, and Snapshot APIs (`/api/dns/v1/...`).

use crate::HostingerClient;
use andon_cloud_core::{Result, encode_path_segment};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Single record value inside a [`HostingerDnsRecordSet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostingerDnsValue {
    /// Target content (IP address, hostname, TXT payload, or `"<priority> <target>"` for MX).
    pub content: String,
    /// Whether this record entry is disabled.
    #[serde(default)]
    pub is_disabled: bool,
}

/// Hostinger DNS zone record set grouped by `(name, type, ttl)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostingerDnsRecordSet {
    /// Zone-relative record name (`"@"` for apex, `"www"`, `"api"`, etc.).
    pub name: String,
    /// Uppercase record type (`"A"`, `"AAAA"`, `"CNAME"`, `"TXT"`, `"MX"`, `"NS"`, `"SRV"`, `"CAA"`).
    #[serde(rename = "type")]
    pub record_type: String,
    /// TTL in seconds (typically `60..=86400`, default `14400`).
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    /// One or more record values for this `(name, type)` RRset.
    #[serde(default)]
    pub records: Vec<HostingerDnsValue>,
}

const fn default_ttl() -> u32 {
    14400
}

/// Request body for `PUT /api/dns/v1/zones/{domain}` and `POST /api/dns/v1/zones/{domain}/validate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateDnsZoneRequest {
    /// When `true`, replaces existing records matching each `(name, type)`; when `false`, appends.
    pub overwrite: bool,
    /// Record sets to upsert or validate.
    pub zone: Vec<HostingerDnsRecordSet>,
}

/// Filter selecting DNS records to delete via `DELETE /api/dns/v1/zones/{domain}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteDnsFilter {
    /// Zone-relative record name (`"@"` or subdomain).
    pub name: String,
    /// Uppercase record type (`"A"`, `"CNAME"`, `"TXT"`, etc.).
    #[serde(rename = "type")]
    pub record_type: String,
}

/// Request body for `DELETE /api/dns/v1/zones/{domain}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteDnsRecordsRequest {
    /// Record `(name, type)` filters to remove.
    pub filters: Vec<DeleteDnsFilter>,
}

/// DNS zone snapshot metadata (`/api/dns/v1/snapshots/{domain}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsSnapshot {
    /// Snapshot ID.
    pub id: u64,
    /// Snapshot reason or description.
    #[serde(default)]
    pub reason: Option<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
}

/// Client scoped to Hostinger DNS zone endpoints.
#[derive(Debug, Clone, Copy)]
pub struct DnsClient<'a> {
    client: &'a HostingerClient,
}

impl<'a> DnsClient<'a> {
    pub(crate) const fn new(client: &'a HostingerClient) -> Self {
        Self { client }
    }

    /// `GET /api/dns/v1/zones/{domain}`
    pub async fn get_zone(&self, domain: &str) -> Result<Vec<HostingerDnsRecordSet>> {
        let dom = encode_path_segment(domain);
        self.client.get_json(&format!("api/dns/v1/zones/{dom}"), &[]).await
    }

    /// `PUT /api/dns/v1/zones/{domain}`
    pub async fn update_zone(
        &self,
        domain: &str,
        req: &UpdateDnsZoneRequest,
    ) -> Result<Value> {
        let dom = encode_path_segment(domain);
        self.client.put_json(&format!("api/dns/v1/zones/{dom}"), req).await
    }

    /// `DELETE /api/dns/v1/zones/{domain}`
    pub async fn delete_records(
        &self,
        domain: &str,
        req: &DeleteDnsRecordsRequest,
    ) -> Result<Value> {
        let dom = encode_path_segment(domain);
        self.client.delete_with_json(&format!("api/dns/v1/zones/{dom}"), req).await
    }

    /// `POST /api/dns/v1/zones/{domain}/validate`
    pub async fn validate_zone(
        &self,
        domain: &str,
        req: &UpdateDnsZoneRequest,
    ) -> Result<Value> {
        let dom = encode_path_segment(domain);
        self.client.post_json(&format!("api/dns/v1/zones/{dom}/validate"), req).await
    }

    /// `POST /api/dns/v1/zones/{domain}/reset`
    pub async fn reset_zone(&self, domain: &str) -> Result<Value> {
        let dom = encode_path_segment(domain);
        self.client.post_empty(&format!("api/dns/v1/zones/{dom}/reset")).await
    }

    /// `GET /api/dns/v1/snapshots/{domain}`
    pub async fn list_snapshots(&self, domain: &str) -> Result<Vec<DnsSnapshot>> {
        let dom = encode_path_segment(domain);
        self.client.get_json(&format!("api/dns/v1/snapshots/{dom}"), &[]).await
    }

    /// `POST /api/dns/v1/snapshots/{domain}/{snapshot_id}/restore`
    pub async fn restore_snapshot(&self, domain: &str, snapshot_id: u64) -> Result<Value> {
        let dom = encode_path_segment(domain);
        self.client
            .post_empty(&format!("api/dns/v1/snapshots/{dom}/{snapshot_id}/restore"))
            .await
    }
}
