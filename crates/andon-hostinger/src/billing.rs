//! Hostinger Billing Subscriptions and Catalog APIs (`/api/billing/v1/...`).

use crate::HostingerClient;
use andon_cloud_core::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Active or historical Hostinger billing subscription.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    /// Subscription identifier (for example `"sub_123"`).
    pub id: String,
    /// Product name (for example `"KVM 2"` or `"Domain"`).
    pub name: String,
    /// Status (`"active"`, `"cancelled"`, `"expired"`, etc.).
    pub status: String,
    /// Billing period unit (`"month"`, `"year"`).
    #[serde(default)]
    pub billing_period_unit: Option<String>,
    /// Whether auto-renewal is enabled.
    #[serde(default)]
    pub is_auto_renewed: bool,
    /// Next renewal / expiration timestamp.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Client scoped to Hostinger Billing APIs.
#[derive(Debug, Clone, Copy)]
pub struct BillingClient<'a> {
    client: &'a HostingerClient,
}

impl<'a> BillingClient<'a> {
    pub(crate) const fn new(client: &'a HostingerClient) -> Self {
        Self { client }
    }

    /// `GET /api/billing/v1/subscriptions`
    pub async fn list_subscriptions(&self) -> Result<Vec<Subscription>> {
        self.client.get_json("api/billing/v1/subscriptions", &[]).await
    }

    /// `GET /api/billing/v1/catalog`
    pub async fn list_catalog(&self, category: Option<&str>) -> Result<Vec<Value>> {
        let mut q = Vec::new();
        if let Some(cat) = category {
            q.push(("category", cat.to_string()));
        }
        self.client.get_json("api/billing/v1/catalog", &q).await
    }
}
