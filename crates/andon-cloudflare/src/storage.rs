//! Cloudflare Storage & Data APIs: KV, R2, D1, Queues, Hyperdrive, and Durable Objects.

use crate::{CloudflareClient, ResponseEnvelope};
use andon_cloud_core::{Result, encode_path_segment};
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

/// Typed result for one SQL statement returned by Cloudflare D1 `POST .../query`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct D1QueryResult {
    /// Returned rows as JSON objects.
    #[serde(default)]
    pub results: Vec<Value>,
    /// Whether this statement succeeded.
    #[serde(default)]
    pub success: bool,
    /// Execution metadata (`duration`, `changes`, `last_row_id`, `rows_read`, `rows_written`).
    #[serde(default)]
    pub meta: Option<Value>,
}

/// One key-value entry for KV bulk writes (`PUT .../bulk`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvBulkItem {
    /// Key name.
    pub key: String,
    /// Value payload.
    pub value: String,
    /// Optional expiration TTL in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiration_ttl: Option<u64>,
    /// Optional JSON metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// Cloudflare Queue consumer attachment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueConsumer {
    /// Consumer ID.
    #[serde(default)]
    pub consumer_id: Option<String>,
    /// Target Worker script name.
    #[serde(default)]
    pub script: Option<String>,
    /// Consumer type (`"worker"` or `"http_pull"`).
    #[serde(rename = "type", default)]
    pub consumer_type: Option<String>,
    /// Optional dead-letter queue name.
    #[serde(default)]
    pub dead_letter_queue: Option<String>,
    /// Optional batch/retry settings.
    #[serde(default)]
    pub settings: Option<Value>,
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
        let enc_key = encode_path_segment(key);
        self.client
            .get_text(
                &format!("accounts/{acct}/storage/kv/namespaces/{namespace_id}/values/{enc_key}"),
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
        let enc_key = encode_path_segment(key);
        self.client
            .put_raw(
                &format!("accounts/{acct}/storage/kv/namespaces/{namespace_id}/values/{enc_key}"),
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
        let enc_key = encode_path_segment(key);
        self.client
            .delete_json(&format!(
                "accounts/{acct}/storage/kv/namespaces/{namespace_id}/values/{enc_key}"
            ))
            .await
    }

    /// `PUT /accounts/{account_id}/storage/kv/namespaces/{namespace_id}/bulk`
    pub async fn write_kv_bulk(
        &self,
        namespace_id: &str,
        items: &[KvBulkItem],
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .put_json(&format!("accounts/{acct}/storage/kv/namespaces/{namespace_id}/bulk"), &items)
            .await
    }

    /// `DELETE /accounts/{account_id}/storage/kv/namespaces/{namespace_id}/bulk`
    pub async fn delete_kv_bulk(
        &self,
        namespace_id: &str,
        keys: &[&str],
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .delete_with_json(
                &format!("accounts/{acct}/storage/kv/namespaces/{namespace_id}/bulk"),
                &keys,
            )
            .await
    }

    // ---- R2 ----

    /// `GET /accounts/{account_id}/r2/buckets`
    pub async fn list_r2_buckets(&self) -> Result<ResponseEnvelope<R2BucketList>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/r2/buckets"), &[]).await
    }

    /// `GET /accounts/{account_id}/r2/buckets/{bucket_name}`
    pub async fn get_r2_bucket(&self, bucket_name: &str) -> Result<ResponseEnvelope<R2Bucket>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/r2/buckets/{bucket_name}"), &[]).await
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

    /// `POST /accounts/{account_id}/r2/buckets/{bucket_name}/domains/custom`
    pub async fn add_r2_custom_domain(
        &self,
        bucket_name: &str,
        domain: &str,
        zone_id: &str,
        enabled: bool,
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .post_json(
                &format!("accounts/{acct}/r2/buckets/{bucket_name}/domains/custom"),
                &serde_json::json!({
                    "domain": domain,
                    "zoneId": zone_id,
                    "enabled": enabled,
                }),
            )
            .await
    }

    // ---- D1 ----

    /// `GET /accounts/{account_id}/d1/database`
    pub async fn list_d1_databases(&self) -> Result<ResponseEnvelope<Vec<D1Database>>> {
        let acct = self.client.require_account_id()?;
        self.list_d1_databases_for_account(acct).await
    }

    /// `GET /accounts/{account_id}/d1/database` with an explicit account ID.
    pub async fn list_d1_databases_for_account(
        &self,
        account_id: &str,
    ) -> Result<ResponseEnvelope<Vec<D1Database>>> {
        self.client.get_json(&format!("accounts/{account_id}/d1/database"), &[]).await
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

    /// `POST /accounts/{account_id}/d1/database/{database_id}/query` (typed [`D1QueryResult`]).
    pub async fn query_d1_typed(
        &self,
        database_id: &str,
        sql: &str,
        params: &[Value],
    ) -> Result<ResponseEnvelope<Vec<D1QueryResult>>> {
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

    /// `GET /accounts/{account_id}/queues/{queue_id}`
    pub async fn get_queue(&self, queue_id: &str) -> Result<ResponseEnvelope<CfQueue>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/queues/{queue_id}"), &[]).await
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

    /// `GET /accounts/{account_id}/queues/{queue_id}/consumers`
    pub async fn list_queue_consumers(
        &self,
        queue_id: &str,
    ) -> Result<ResponseEnvelope<Vec<QueueConsumer>>> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_json(&format!("accounts/{acct}/queues/{queue_id}/consumers"), &[])
            .await
    }

    /// `POST /accounts/{account_id}/queues/{queue_id}/consumers`
    pub async fn create_queue_consumer(
        &self,
        queue_id: &str,
        script_name: &str,
        settings: Option<Value>,
    ) -> Result<ResponseEnvelope<QueueConsumer>> {
        let acct = self.client.require_account_id()?;
        let mut body = serde_json::json!({
            "type": "worker",
            "script": script_name,
        });
        if let Some(s) = settings {
            body["settings"] = s;
        }
        self.client
            .post_json(&format!("accounts/{acct}/queues/{queue_id}/consumers"), &body)
            .await
    }

    /// `DELETE /accounts/{account_id}/queues/{queue_id}/consumers/{consumer_id}`
    pub async fn delete_queue_consumer(
        &self,
        queue_id: &str,
        consumer_id: &str,
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .delete_json(&format!("accounts/{acct}/queues/{queue_id}/consumers/{consumer_id}"))
            .await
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
