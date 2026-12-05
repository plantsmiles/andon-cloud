//! Hostinger Domains Portfolio API (`/api/domains/v1/...`).

use crate::HostingerClient;
use andon_cloud_core::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Domain registered or managed in a Hostinger portfolio.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortfolioDomain {
    /// Numeric domain ID, when returned.
    #[serde(default)]
    pub id: Option<u64>,
    /// Fully qualified domain name (for example `"example.test"`).
    pub domain: String,
    /// Domain type (`"domain"`, `"free_domain"`, etc.).
    #[serde(rename = "type", default)]
    pub domain_type: Option<String>,
    /// Current status (`"active"`, `"expired"`, `"pending_setup"`, etc.).
    #[serde(default)]
    pub status: Option<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    /// Expiration timestamp.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Domain availability lookup entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainAvailability {
    /// Checked domain name.
    pub domain: String,
    /// Whether the domain is available for registration.
    pub is_available: bool,
    /// Optional alternative flag.
    #[serde(default)]
    pub is_alternative: Option<bool>,
    /// Restriction notes, if any.
    #[serde(default)]
    pub restriction: Option<String>,
}

/// Client scoped to Hostinger Domains APIs.
#[derive(Debug, Clone, Copy)]
pub struct DomainsClient<'a> {
    client: &'a HostingerClient,
}

impl<'a> DomainsClient<'a> {
    pub(crate) const fn new(client: &'a HostingerClient) -> Self {
        Self { client }
    }

    /// `GET /api/domains/v1/portfolio`
    pub async fn list_portfolio(&self) -> Result<Vec<PortfolioDomain>> {
        self.client.get_json("api/domains/v1/portfolio", &[]).await
    }

    /// `GET /api/domains/v1/portfolio/{domain}`
    pub async fn get_domain(&self, domain: &str) -> Result<PortfolioDomain> {
        self.client.get_json(&format!("api/domains/v1/portfolio/{domain}"), &[]).await
    }

    /// `POST /api/domains/v1/availability`
    pub async fn check_availability(
        &self,
        domain: &str,
        tlds: &[&str],
    ) -> Result<Vec<DomainAvailability>> {
        self.client
            .post_json(
                "api/domains/v1/availability",
                &json!({ "domain": domain, "tlds": tlds }),
            )
            .await
    }

    /// `PUT /api/domains/v1/portfolio/{domain}/nameservers`
    pub async fn update_nameservers(
        &self,
        domain: &str,
        ns1: &str,
        ns2: &str,
        ns3: Option<&str>,
        ns4: Option<&str>,
    ) -> Result<Value> {
        let mut body = json!({ "ns1": ns1, "ns2": ns2 });
        if let Some(n) = ns3 {
            body["ns3"] = Value::String(n.to_string());
        }
        if let Some(n) = ns4 {
            body["ns4"] = Value::String(n.to_string());
        }
        self.client
            .put_json(&format!("api/domains/v1/portfolio/{domain}/nameservers"), &body)
            .await
    }
}
