//! Cloudflare Storage & Data APIs: KV, R2, D1, Queues, Hyperdrive, and Durable Objects.

use crate::{CloudflareClient, ResponseEnvelope};
use andon_cloud_core::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Workers KV namespace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvNamespace {
    /// Namespace ID.
    pub id: String,
    /// Human-readable title.
    pub title: String,
}

/// Workers KV key summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvKey {
    /// Key name.
    pub name: String,
    /// Optional Unix expiration timestamp.
    #[serde(default)]
    pub expiration: Option<i64>,
    /// Optional key metadata.
    #[serde(default)]
    pub metadata: Option<Value>,
}

/// R2 bucket metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R2Bucket {
    /// Bucket name.
    pub name: String,
    /// Creation date string.
    #[serde(default)]
    pub creation_date: Option<DateTime<Utc>>,
    /// Location hint (`"wnam"`, `"enam"`, `"weur"`, etc.).
    #[serde(default)]
    pub location: Option<String>,
}

/// R2 list wrapper (`{ "buckets": [...] }`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct R2BucketList {
    /// List of buckets in the account.
    #[serde(default)]
    pub buckets: Vec<R2Bucket>,
}

/// D1 SQLite database metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct D1Database {
    /// Database UUID.
    pub uuid: String,
    /// Database name.
    pub name: String,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    /// Number of tables, when reported.
    #[serde(default)]
    pub num_tables: Option<u64>,
    /// File size in bytes, when reported.
    #[serde(default)]
    pub file_size: Option<u64>,
}

/// Cloudflare Queue metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfQueue {
    /// Queue ID.
    pub queue_id: String,
    /// Queue name.
    pub queue_name: String,
    /// Creation timestamp.
    #[serde(default)]
    pub created_on: Option<DateTime<Utc>>,
}

/// Hyperdrive configuration metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HyperdriveConfig {
    /// Hyperdrive config ID.
    pub id: String,
    /// Config name.
    pub name: String,
    /// Origin database settings (password is never returned).
    #[serde(default)]
    pub origin: Option<Value>,
    /// Caching settings.
    #[serde(default)]
    pub caching: Option<Value>,
}

/// Durable Objects namespace summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DurableObjectNamespace {
    /// Namespace ID.
    pub id: String,
    /// Namespace name.
    pub name: String,
    /// Bound Worker script name.
    #[serde(default)]
    pub script: Option<String>,
    /// Exported class name.
    #[serde(default)]
    pub class: Option<String>,
}

/// Client scoped to Cloudflare KV, R2, D1, Queues, Hyperdrive, and Durable Objects.
#[derive(Debug, Clone, Copy)]
pub struct StorageClient<'a> {
    client: &'a CloudflareClient,
}

impl<'a> StorageClient<'a> {
    pub(crate) const fn new(client: &'a CloudflareClient) -> Self {
        Self { client }
    }

    // ---- Workers KV ----

    /// `GET /accounts/{account_id}/storage/kv/namespaces`
    pub async fn list_kv_namespaces(&self) -> Result<ResponseEnvelope<Vec<KvNamespace>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/storage/kv/namespaces"), &[]).await
    }

    /// `POST /accounts/{account_id}/storage/kv/namespaces`
    pub async fn create_kv_namespace(&self, title: &str) -> Result<ResponseEnvelope<KvNamespace>> {
        let acct = self.client.require_account_id()?;
        self.client
            .post_json(
                &format!("accounts/{acct}/storage/kv/namespaces"),
                &serde_json::json!({ "title": title }),
            )
            .await
    }

    /// `DELETE /accounts/{account_id}/storage/kv/namespaces/{namespace_id}`
    pub async fn delete_kv_namespace(&self, namespace_id: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .delete_json(&format!("accounts/{acct}/storage/kv/namespaces/{namespace_id}"))
            .await
    }

    /// `GET /accounts/{account_id}/storage/kv/namespaces/{namespace_id}/keys`
    pub async fn list_kv_keys(
        &self,
        namespace_id: &str,
        prefix: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<ResponseEnvelope<Vec<KvKey>>> {
        let acct = self.client.require_account_id()?;
        let mut q = Vec::new();
        if let Some(p) = prefix {
            q.push(("prefix", p.to_string()));
        }
        if let Some(c) = cursor {
            q.push(("cursor", c.to_string()));
        }
        self.client
            .get_json(&format!("accounts/{acct}/storage/kv/namespaces/{namespace_id}/keys"), &q)
            .await
    }

    /// `GET /accounts/{account_id}/storage/kv/namespaces/{namespace_id}/values/{key}`
    pub async fn read_kv_value(&self, namespace_id: &str, key: &str) -> Result<String> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_text(
                &format!("accounts/{acct}/storage/kv/namespaces/{namespace_id}/values/{key}"),
                &[],
            )
            .await
    }

    /// `PUT /accounts/{account_id}/storage/kv/namespaces/{namespace_id}/values/{key}`
    pub async fn write_kv_value(
        &self,
        namespace_id: &str,
        key: &str,
        value: Vec<u8>,
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .put_raw(
                &format!("accounts/{acct}/storage/kv/namespaces/{namespace_id}/values/{key}"),
                "text/plain",
                value,
            )
            .await
    }

    /// `DELETE /accounts/{account_id}/storage/kv/namespaces/{namespace_id}/values/{key}`
    pub async fn delete_kv_value(
        &self,
        namespace_id: &str,
        key: &str,
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .delete_json(&format!(
                "accounts/{acct}/storage/kv/namespaces/{namespace_id}/values/{key}"
            ))
            .await
    }

    // ---- R2 ----

    /// `GET /accounts/{account_id}/r2/buckets`
    pub async fn list_r2_buckets(&self) -> Result<ResponseEnvelope<R2BucketList>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/r2/buckets"), &[]).await
    }

    /// `POST /accounts/{account_id}/r2/buckets`
    pub async fn create_r2_bucket(
        &self,
        name: &str,
        location_hint: Option<&str>,
    ) -> Result<ResponseEnvelope<R2Bucket>> {
        let acct = self.client.require_account_id()?;
        let mut body = serde_json::json!({ "name": name });
        if let Some(loc) = location_hint {
            body["locationHint"] = Value::String(loc.to_string());
        }
        self.client.post_json(&format!("accounts/{acct}/r2/buckets"), &body).await
    }

    /// `DELETE /accounts/{account_id}/r2/buckets/{bucket_name}`
    pub async fn delete_r2_bucket(&self, bucket_name: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client.delete_json(&format!("accounts/{acct}/r2/buckets/{bucket_name}")).await
    }

    /// `GET /accounts/{account_id}/r2/buckets/{bucket_name}/domains/custom`
    pub async fn list_r2_custom_domains(&self, bucket_name: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_json(&format!("accounts/{acct}/r2/buckets/{bucket_name}/domains/custom"), &[])
            .await
    }

    // ---- D1 ----

    /// `GET /accounts/{account_id}/d1/database`
    pub async fn list_d1_databases(&self) -> Result<ResponseEnvelope<Vec<D1Database>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/d1/database"), &[]).await
    }

    /// `POST /accounts/{account_id}/d1/database`
    pub async fn create_d1_database(&self, name: &str) -> Result<ResponseEnvelope<D1Database>> {
        let acct = self.client.require_account_id()?;
        self.client
            .post_json(&format!("accounts/{acct}/d1/database"), &serde_json::json!({ "name": name }))
            .await
    }

    /// `DELETE /accounts/{account_id}/d1/database/{database_id}`
    pub async fn delete_d1_database(&self, database_id: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client.delete_json(&format!("accounts/{acct}/d1/database/{database_id}")).await
    }

    /// `POST /accounts/{account_id}/d1/database/{database_id}/query`
    pub async fn query_d1(
        &self,
        database_id: &str,
        sql: &str,
        params: &[Value],
    ) -> Result<ResponseEnvelope<Vec<Value>>> {
        let acct = self.client.require_account_id()?;
        let body = serde_json::json!({ "sql": sql, "params": params });
        self.client.post_json(&format!("accounts/{acct}/d1/database/{database_id}/query"), &body).await
    }

    // ---- Queues ----

    /// `GET /accounts/{account_id}/queues`
    pub async fn list_queues(&self) -> Result<ResponseEnvelope<Vec<CfQueue>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/queues"), &[]).await
    }

    /// `POST /accounts/{account_id}/queues`
    pub async fn create_queue(&self, queue_name: &str) -> Result<ResponseEnvelope<CfQueue>> {
        let acct = self.client.require_account_id()?;
        self.client
            .post_json(
                &format!("accounts/{acct}/queues"),
                &serde_json::json!({ "queue_name": queue_name }),
            )
            .await
    }

    /// `DELETE /accounts/{account_id}/queues/{queue_id}`
    pub async fn delete_queue(&self, queue_id: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client.delete_json(&format!("accounts/{acct}/queues/{queue_id}")).await
    }

    // ---- Hyperdrive ----

    /// `GET /accounts/{account_id}/hyperdrive/configs`
    pub async fn list_hyperdrive_configs(&self) -> Result<ResponseEnvelope<Vec<HyperdriveConfig>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/hyperdrive/configs"), &[]).await
    }

    /// `POST /accounts/{account_id}/hyperdrive/configs`
    pub async fn create_hyperdrive_config(
        &self,
        payload: &Value,
    ) -> Result<ResponseEnvelope<HyperdriveConfig>> {
        let acct = self.client.require_account_id()?;
        self.client.post_json(&format!("accounts/{acct}/hyperdrive/configs"), payload).await
    }

    /// `DELETE /accounts/{account_id}/hyperdrive/configs/{config_id}`
    pub async fn delete_hyperdrive_config(&self, config_id: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client.delete_json(&format!("accounts/{acct}/hyperdrive/configs/{config_id}")).await
    }

    // ---- Durable Objects ----

    /// `GET /accounts/{account_id}/workers/durable_objects/namespaces`
    pub async fn list_durable_object_namespaces(
        &self,
    ) -> Result<ResponseEnvelope<Vec<DurableObjectNamespace>>> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_json(&format!("accounts/{acct}/workers/durable_objects/namespaces"), &[])
            .await
    }
}
