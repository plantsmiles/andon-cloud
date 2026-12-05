//! Cloudflare Workers Scripts, Multipart Uploads with Bindings, Deployments, Versions,
//! Custom Domains, Routes, Cron Triggers, Secrets, Subdomains, Tail Sessions, and
//! Observability Telemetry APIs.

use crate::zones::IdResult;
use crate::{CloudflareClient, ResponseEnvelope};
use andon_cloud_core::{CloudError, Result, SecretString};
use chrono::{DateTime, Utc};
use reqwest::multipart::{Form, Part};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Binding attached to a Cloudflare Worker during multipart script deployment.
#[derive(Debug, Clone)]
pub enum WorkerBinding {
    /// Workers KV namespace binding (`type = "kv_namespace"`).
    KvNamespace {
        /// Binding name exposed on `env.<name>`.
        name: String,
        /// Target KV namespace ID.
        namespace_id: String,
    },
    /// Cloudflare D1 SQLite database binding (`type = "d1"`).
    D1Database {
        /// Binding name exposed on `env.<name>`.
        name: String,
        /// Target D1 database UUID.
        id: String,
    },
    /// Cloudflare R2 bucket binding (`type = "r2_bucket"`).
    R2Bucket {
        /// Binding name exposed on `env.<name>`.
        name: String,
        /// Target R2 bucket name.
        bucket_name: String,
    },
    /// Cloudflare Queues producer binding (`type = "queue"`).
    QueueProducer {
        /// Binding name exposed on `env.<name>`.
        name: String,
        /// Target queue name.
        queue_name: String,
    },
    /// Plaintext environment variable (`type = "plain_text"`).
    PlainText {
        /// Variable name.
        name: String,
        /// Plaintext value.
        text: String,
    },
    /// Encrypted write-only secret variable (`type = "secret_text"`).
    SecretText {
        /// Secret binding name.
        name: String,
        /// Secret value (zeroized on drop, redacted in Debug/Display).
        text: SecretString,
    },
    /// Durable Object namespace binding (`type = "durable_object_namespace"`).
    DurableObjectNamespace {
        /// Binding name.
        name: String,
        /// Exported Durable Object class name.
        class_name: String,
        /// Optional script name hosting the Durable Object.
        script_name: Option<String>,
    },
    /// Hyperdrive connection-pool binding (`type = "hyperdrive"`).
    Hyperdrive {
        /// Binding name.
        name: String,
        /// Hyperdrive config ID.
        id: String,
    },
    /// Service binding to another Worker (`type = "service"`).
    Service {
        /// Binding name.
        name: String,
        /// Target Worker script name.
        service: String,
        /// Optional target environment.
        environment: Option<String>,
    },
}

impl WorkerBinding {
    /// Convert this binding into Cloudflare's multipart metadata JSON wire representation.
    pub(crate) fn to_wire_json(&self) -> Value {
        match self {
            Self::KvNamespace { name, namespace_id } => json!({
                "type": "kv_namespace",
                "name": name,
                "namespace_id": namespace_id,
            }),
            Self::D1Database { name, id } => json!({
                "type": "d1",
                "name": name,
                "id": id,
            }),
            Self::R2Bucket { name, bucket_name } => json!({
                "type": "r2_bucket",
                "name": name,
                "bucket_name": bucket_name,
            }),
            Self::QueueProducer { name, queue_name } => json!({
                "type": "queue",
                "name": name,
                "queue_name": queue_name,
            }),
            Self::PlainText { name, text } => json!({
                "type": "plain_text",
                "name": name,
                "text": text,
            }),
            Self::SecretText { name, text } => json!({
                "type": "secret_text",
                "name": name,
                "text": text.expose_secret(),
            }),
            Self::DurableObjectNamespace { name, class_name, script_name } => {
                let mut obj = json!({
                    "type": "durable_object_namespace",
                    "name": name,
                    "class_name": class_name,
                });
                if let Some(script) = script_name {
                    obj["script_name"] = Value::String(script.clone());
                }
                obj
            }
            Self::Hyperdrive { name, id } => json!({
                "type": "hyperdrive",
                "name": name,
                "id": id,
            }),
            Self::Service { name, service, environment } => {
                let mut obj = json!({
                    "type": "service",
                    "name": name,
                    "service": service,
                });
                if let Some(env) = environment {
                    obj["environment"] = Value::String(env.clone());
                }
                obj
            }
        }
    }
}

/// One module file included in a multipart Worker upload (JS/ESM, WASM, text, or binary data).
#[derive(Debug, Clone)]
pub struct WorkerModule {
    /// Module filename (for example `"index.js"` or `"helper.js"`).
    pub name: String,
    /// MIME content type (for example `"application/javascript+module"` or `"application/wasm"`).
    pub content_type: String,
    /// Raw module bytes.
    pub bytes: Vec<u8>,
}

impl WorkerModule {
    /// Convenience constructor for an ES module (`application/javascript+module`).
    pub fn es_module(name: impl Into<String>, source: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            content_type: "application/javascript+module".into(),
            bytes: source.into(),
        }
    }

    /// Convenience constructor for a WebAssembly module (`application/wasm`).
    pub fn wasm(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self { name: name.into(), content_type: "application/wasm".into(), bytes: bytes.into() }
    }
}

/// Full multipart Worker deployment request with ES modules, compatibility settings, and bindings.
#[derive(Debug, Clone)]
pub struct WorkerDeployRequest {
    /// Entrypoint module filename (must match one of `modules`, for example `"index.js"`).
    pub main_module: String,
    /// Module files to upload.
    pub modules: Vec<WorkerModule>,
    /// Optional Cloudflare Workers compatibility date (for example `"2025-05-01"`).
    pub compatibility_date: Option<String>,
    /// Optional compatibility flags (for example `["nodejs_compat"]`).
    pub compatibility_flags: Vec<String>,
    /// Bindings (KV, D1, R2, Queues, PlainText, SecretText, Durable Objects, Hyperdrive, Service).
    pub bindings: Vec<WorkerBinding>,
    /// Binding types to preserve from the previous deployment (for example `["secret_text"]`).
    pub keep_bindings: Vec<String>,
    /// Optional Workers Observability config (`{ "enabled": true, "head_sampling_rate": 1 }`).
    pub observability: Option<Value>,
}

impl WorkerDeployRequest {
    /// Construct a minimal single-module ES Worker deployment request.
    pub fn single_es_module(main_module: impl Into<String>, source: impl Into<Vec<u8>>) -> Self {
        let name = main_module.into();
        Self {
            main_module: name.clone(),
            modules: vec![WorkerModule::es_module(name, source)],
            compatibility_date: None,
            compatibility_flags: Vec::new(),
            bindings: Vec::new(),
            keep_bindings: Vec::new(),
            observability: None,
        }
    }

    fn build_metadata_json(&self) -> Value {
        let mut meta = json!({
            "main_module": self.main_module,
        });
        if let Some(date) = &self.compatibility_date {
            meta["compatibility_date"] = Value::String(date.clone());
        }
        if !self.compatibility_flags.is_empty() {
            meta["compatibility_flags"] = json!(self.compatibility_flags);
        }
        if !self.bindings.is_empty() {
            let bindings: Vec<Value> = self.bindings.iter().map(WorkerBinding::to_wire_json).collect();
            meta["bindings"] = Value::Array(bindings);
        }
        if !self.keep_bindings.is_empty() {
            meta["keep_bindings"] = json!(self.keep_bindings);
        }
        if let Some(obs) = &self.observability {
            meta["observability"] = obs.clone();
        }
        meta
    }
}

/// Custom domain attached directly to a Cloudflare Worker (`workers/domains`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerDomain {
    /// Domain attachment ID.
    pub id: String,
    /// Cloudflare Zone ID containing the hostname.
    pub zone_id: String,
    /// Zone apex domain name.
    #[serde(default)]
    pub zone_name: Option<String>,
    /// Bound hostname (for example `"api.example.test"`).
    pub hostname: String,
    /// Target Worker script name (`service`).
    pub service: String,
    /// Optional Worker environment (default `"production"`).
    #[serde(default)]
    pub environment: Option<String>,
}

/// Request to attach a Custom Domain directly to a Cloudflare Worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutWorkerDomainRequest {
    /// Zone ID owning `hostname`.
    pub zone_id: String,
    /// Hostname to bind (for example `"api.example.test"`).
    pub hostname: String,
    /// Worker script name (`service`).
    pub service: String,
    /// Environment name (`"production"`).
    pub environment: String,
}

/// One version allocation inside a Cloudflare Workers Deployment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerDeploymentVersion {
    /// Worker version UUID.
    pub version_id: String,
    /// Traffic split percentage (`0.0..=100.0`).
    pub percentage: f64,
}

/// Typed Cloudflare Workers gradual/atomic deployment record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerDeployment {
    /// Deployment ID.
    pub id: String,
    /// Source (`"api"`, `"wrangler"`, `"dash"`, etc.).
    #[serde(default)]
    pub source: Option<String>,
    /// Strategy (`"percentage"`).
    #[serde(default)]
    pub strategy: Option<String>,
    /// Allocated versions.
    #[serde(default)]
    pub versions: Vec<WorkerDeploymentVersion>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_on: Option<DateTime<Utc>>,
    /// Author email, if reported.
    #[serde(default)]
    pub author_email: Option<String>,
}

/// Wrapper returned by `GET /accounts/{acct}/workers/scripts/{script}/deployments`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerDeploymentsList {
    /// Ordered list of Worker deployments.
    #[serde(default)]
    pub deployments: Vec<WorkerDeployment>,
}

/// Request to create a Workers deployment (including rollbacks by pointing 100% traffic at an earlier version).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateWorkerDeploymentRequest {
    /// Deployment strategy (`"percentage"`).
    pub strategy: String,
    /// Version traffic allocations (must sum to 100.0).
    pub versions: Vec<WorkerDeploymentVersion>,
    /// Optional annotations (for example `{ "workers/message": "rollback" }`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
}

/// Status of a Worker's `*.workers.dev` subdomain toggle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerSubdomainStatus {
    /// Whether `<script>.<subdomain>.workers.dev` is enabled.
    pub enabled: bool,
    /// Whether preview URLs are enabled.
    #[serde(default)]
    pub previews_enabled: Option<bool>,
}

/// Summary of a Cloudflare Worker script.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerScript {
    /// Script name/ID.
    pub id: String,
    /// ETag of deployed script.
    #[serde(default)]
    pub etag: Option<String>,
    /// Handler names.
    #[serde(default)]
    pub handlers: Vec<String>,
    /// Compatibility date.
    #[serde(default)]
    pub compatibility_date: Option<String>,
    /// Usage model (`"standard"`, `"bundled"`, `"unbound"`).
    #[serde(default)]
    pub usage_model: Option<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_on: Option<DateTime<Utc>>,
    /// Modification timestamp.
    #[serde(default)]
    pub modified_on: Option<DateTime<Utc>>,
}

/// Worker route mapping a URL pattern in a zone to a script.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRoute {
    /// Route ID.
    pub id: String,
    /// Pattern (for example `"api.example.test/*"`).
    pub pattern: String,
    /// Target Worker script name (empty/None disables Workers on this pattern).
    #[serde(default)]
    pub script: Option<String>,
}

/// Request to create or update a Worker route.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRouteRequest {
    /// URL pattern.
    pub pattern: String,
    /// Target script name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
}

/// Cron trigger entry on a Worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerCronSchedule {
    /// Standard 5-field cron expression.
    pub cron: String,
    /// Creation timestamp.
    #[serde(default)]
    pub created_on: Option<DateTime<Utc>>,
    /// Modification timestamp.
    #[serde(default)]
    pub modified_on: Option<DateTime<Utc>>,
}

/// Response wrapper for Worker cron triggers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerSchedulesResponse {
    /// Configured cron schedules.
    #[serde(default)]
    pub schedules: Vec<WorkerCronSchedule>,
}

/// Metadata for a Worker secret (write-only; Cloudflare never returns secret values).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerSecret {
    /// Secret binding name.
    pub name: String,
    /// Secret type (`"secret_text"`).
    #[serde(rename = "type", default)]
    pub secret_type: Option<String>,
}

/// Worker Tail session returned by `POST /accounts/{id}/workers/scripts/{script}/tails`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerTailSession {
    /// Tail session ID.
    pub id: String,
    /// WebSocket URL streaming live tail events.
    pub url: String,
    /// Expiration timestamp.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Workers Observability Telemetry query body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryQueryRequest {
    /// Query identifier.
    pub query_id: String,
    /// Timeframe (`{ "from": <ms>, "to": <ms> }`).
    pub timeframe: Value,
    /// Query parameters (filters, calculations, limit).
    pub parameters: Value,
    /// Optional view (`"events"`, `"calculations"`, `"invocations"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
}

/// Client scoped to Cloudflare Workers APIs.
#[derive(Debug, Clone, Copy)]
pub struct WorkersClient<'a> {
    client: &'a CloudflareClient,
}

impl<'a> WorkersClient<'a> {
    pub(crate) const fn new(client: &'a CloudflareClient) -> Self {
        Self { client }
    }

    /// `GET /accounts/{account_id}/workers/scripts`
    pub async fn list_scripts(&self) -> Result<ResponseEnvelope<Vec<WorkerScript>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/workers/scripts"), &[]).await
    }

    /// `GET /accounts/{account_id}/workers/scripts/{script_name}/settings`
    pub async fn get_script_settings(&self, script_name: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_json(&format!("accounts/{acct}/workers/scripts/{script_name}/settings"), &[])
            .await
    }

    /// `PATCH /accounts/{account_id}/workers/scripts/{script_name}/settings`
    pub async fn patch_script_settings(
        &self,
        script_name: &str,
        settings: &Value,
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        let payload = serde_json::to_string(settings)?;
        self.client
            .patch_multipart(&format!("accounts/{acct}/workers/scripts/{script_name}/settings"), move || {
                let part = Part::text(payload.clone())
                    .mime_str("application/json")
                    .map_err(|e| CloudError::InvalidInput(format!("invalid MIME type: {e}")))?;
                Ok(Form::new().part("settings", part))
            })
            .await
    }

    /// `PUT /accounts/{account_id}/workers/scripts/{script_name}` (single ES module upload).
    pub async fn upload_es_module(
        &self,
        script_name: &str,
        js_module_source: Vec<u8>,
    ) -> Result<ResponseEnvelope<WorkerScript>> {
        let acct = self.client.require_account_id()?;
        self.client
            .put_raw(
                &format!("accounts/{acct}/workers/scripts/{script_name}"),
                "application/javascript+module",
                js_module_source,
            )
            .await
    }

    /// `PUT /accounts/{account_id}/workers/scripts/{script_name}` (multipart ES modules + bindings).
    ///
    /// Uploads `metadata` (`application/json`) alongside every module part in `req.modules`.
    pub async fn deploy_script(
        &self,
        script_name: &str,
        req: &WorkerDeployRequest,
    ) -> Result<ResponseEnvelope<WorkerScript>> {
        let acct = self.client.require_account_id()?;
        if req.modules.is_empty() {
            return Err(CloudError::InvalidInput(
                "WorkerDeployRequest requires at least one module".into(),
            ));
        }
        if !req.modules.iter().any(|m| m.name == req.main_module) {
            return Err(CloudError::InvalidInput(format!(
                "WorkerDeployRequest main_module '{}' is not present in modules",
                req.main_module
            )));
        }
        let metadata_json = serde_json::to_string(&req.build_metadata_json())?;
        let modules = req.modules.clone();
        self.client
            .put_multipart(&format!("accounts/{acct}/workers/scripts/{script_name}"), move || {
                let meta_part = Part::text(metadata_json.clone())
                    .mime_str("application/json")
                    .map_err(|e| CloudError::InvalidInput(format!("invalid metadata MIME: {e}")))?;
                let mut form = Form::new().part("metadata", meta_part);
                for m in &modules {
                    let part = Part::bytes(m.bytes.clone())
                        .file_name(m.name.clone())
                        .mime_str(&m.content_type)
                        .map_err(|e| {
                            CloudError::InvalidInput(format!(
                                "invalid MIME '{}' for module '{}': {e}",
                                m.content_type, m.name
                            ))
                        })?;
                    form = form.part(m.name.clone(), part);
                }
                Ok(form)
            })
            .await
    }

    /// `DELETE /accounts/{account_id}/workers/scripts/{script_name}`
    pub async fn delete_script(&self, script_name: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client.delete_json(&format!("accounts/{acct}/workers/scripts/{script_name}")).await
    }

    /// `GET /accounts/{account_id}/workers/scripts/{script_name}/versions`
    pub async fn list_versions(&self, script_name: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_json(&format!("accounts/{acct}/workers/scripts/{script_name}/versions"), &[])
            .await
    }

    /// `GET /accounts/{account_id}/workers/scripts/{script_name}/deployments`
    pub async fn list_deployments(&self, script_name: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_json(&format!("accounts/{acct}/workers/scripts/{script_name}/deployments"), &[])
            .await
    }

    /// `GET /accounts/{account_id}/workers/scripts/{script_name}/deployments` (typed).
    pub async fn list_deployments_typed(
        &self,
        script_name: &str,
    ) -> Result<ResponseEnvelope<WorkerDeploymentsList>> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_json(&format!("accounts/{acct}/workers/scripts/{script_name}/deployments"), &[])
            .await
    }

    /// `POST /accounts/{account_id}/workers/scripts/{script_name}/deployments`
    pub async fn create_deployment(
        &self,
        script_name: &str,
        payload: &Value,
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .post_json(&format!("accounts/{acct}/workers/scripts/{script_name}/deployments"), payload)
            .await
    }

    /// `POST /accounts/{account_id}/workers/scripts/{script_name}/deployments` (typed).
    pub async fn create_deployment_typed(
        &self,
        script_name: &str,
        req: &CreateWorkerDeploymentRequest,
    ) -> Result<ResponseEnvelope<WorkerDeployment>> {
        let acct = self.client.require_account_id()?;
        self.client
            .post_json(&format!("accounts/{acct}/workers/scripts/{script_name}/deployments"), req)
            .await
    }

    /// `GET /accounts/{account_id}/workers/scripts/{script_name}/schedules`
    pub async fn get_schedules(
        &self,
        script_name: &str,
    ) -> Result<ResponseEnvelope<WorkerSchedulesResponse>> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_json(&format!("accounts/{acct}/workers/scripts/{script_name}/schedules"), &[])
            .await
    }

    /// `PUT /accounts/{account_id}/workers/scripts/{script_name}/schedules`
    pub async fn put_schedules(
        &self,
        script_name: &str,
        crons: &[&str],
    ) -> Result<ResponseEnvelope<WorkerSchedulesResponse>> {
        let acct = self.client.require_account_id()?;
        let body: Vec<Value> = crons.iter().map(|c| serde_json::json!({ "cron": c })).collect();
        self.client
            .put_json(&format!("accounts/{acct}/workers/scripts/{script_name}/schedules"), &body)
            .await
    }

    /// `GET /accounts/{account_id}/workers/scripts/{script_name}/secrets`
    pub async fn list_secrets(
        &self,
        script_name: &str,
    ) -> Result<ResponseEnvelope<Vec<WorkerSecret>>> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_json(&format!("accounts/{acct}/workers/scripts/{script_name}/secrets"), &[])
            .await
    }

    /// `PUT /accounts/{account_id}/workers/scripts/{script_name}/secrets`
    pub async fn put_secret(
        &self,
        script_name: &str,
        name: &str,
        value: &SecretString,
    ) -> Result<ResponseEnvelope<WorkerSecret>> {
        let acct = self.client.require_account_id()?;
        let body = serde_json::json!({
            "name": name,
            "text": value.expose_secret(),
            "type": "secret_text",
        });
        self.client
            .put_json(&format!("accounts/{acct}/workers/scripts/{script_name}/secrets"), &body)
            .await
    }

    /// `DELETE /accounts/{account_id}/workers/scripts/{script_name}/secrets/{secret_name}`
    pub async fn delete_secret(
        &self,
        script_name: &str,
        secret_name: &str,
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .delete_json(&format!(
                "accounts/{acct}/workers/scripts/{script_name}/secrets/{secret_name}"
            ))
            .await
    }

    /// `GET /zones/{zone_id}/workers/routes`
    pub async fn list_routes(&self, zone_id: &str) -> Result<ResponseEnvelope<Vec<WorkerRoute>>> {
        self.client.get_json(&format!("zones/{zone_id}/workers/routes"), &[]).await
    }

    /// `POST /zones/{zone_id}/workers/routes`
    pub async fn create_route(
        &self,
        zone_id: &str,
        req: &WorkerRouteRequest,
    ) -> Result<ResponseEnvelope<WorkerRoute>> {
        self.client.post_json(&format!("zones/{zone_id}/workers/routes"), req).await
    }

    /// `PUT /zones/{zone_id}/workers/routes/{route_id}`
    pub async fn update_route(
        &self,
        zone_id: &str,
        route_id: &str,
        req: &WorkerRouteRequest,
    ) -> Result<ResponseEnvelope<WorkerRoute>> {
        self.client.put_json(&format!("zones/{zone_id}/workers/routes/{route_id}"), req).await
    }

    /// `DELETE /zones/{zone_id}/workers/routes/{route_id}`
    pub async fn delete_route(
        &self,
        zone_id: &str,
        route_id: &str,
    ) -> Result<ResponseEnvelope<IdResult>> {
        self.client.delete_json(&format!("zones/{zone_id}/workers/routes/{route_id}")).await
    }

    /// `GET /accounts/{account_id}/workers/domains` (Workers Custom Domains).
    pub async fn list_domains(
        &self,
        service: Option<&str>,
        hostname: Option<&str>,
    ) -> Result<ResponseEnvelope<Vec<WorkerDomain>>> {
        let acct = self.client.require_account_id()?;
        let mut q = Vec::new();
        if let Some(s) = service {
            q.push(("service", s.to_string()));
        }
        if let Some(h) = hostname {
            q.push(("hostname", h.to_string()));
        }
        self.client.get_json(&format!("accounts/{acct}/workers/domains"), &q).await
    }

    /// `GET /accounts/{account_id}/workers/domains/{domain_id}`
    pub async fn get_domain(&self, domain_id: &str) -> Result<ResponseEnvelope<WorkerDomain>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/workers/domains/{domain_id}"), &[]).await
    }

    /// `PUT /accounts/{account_id}/workers/domains` (attach a Custom Domain to a Worker).
    pub async fn put_domain(
        &self,
        req: &PutWorkerDomainRequest,
    ) -> Result<ResponseEnvelope<WorkerDomain>> {
        let acct = self.client.require_account_id()?;
        self.client.put_json(&format!("accounts/{acct}/workers/domains"), req).await
    }

    /// `DELETE /accounts/{account_id}/workers/domains/{domain_id}`
    pub async fn delete_domain(&self, domain_id: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client.delete_json(&format!("accounts/{acct}/workers/domains/{domain_id}")).await
    }

    /// `GET /accounts/{account_id}/workers/subdomain`
    pub async fn get_subdomain(&self) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/workers/subdomain"), &[]).await
    }

    /// `POST /accounts/{account_id}/workers/scripts/{script_name}/subdomain`
    pub async fn set_script_subdomain(
        &self,
        script_name: &str,
        enabled: bool,
        previews_enabled: Option<bool>,
    ) -> Result<ResponseEnvelope<WorkerSubdomainStatus>> {
        let acct = self.client.require_account_id()?;
        let mut body = json!({ "enabled": enabled });
        if let Some(p) = previews_enabled {
            body["previews_enabled"] = Value::Bool(p);
        }
        self.client
            .post_json(&format!("accounts/{acct}/workers/scripts/{script_name}/subdomain"), &body)
            .await
    }

    /// `GET /accounts/{account_id}/workers/scripts/{script_name}/tails`
    pub async fn list_tails(
        &self,
        script_name: &str,
    ) -> Result<ResponseEnvelope<Vec<WorkerTailSession>>> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_json(&format!("accounts/{acct}/workers/scripts/{script_name}/tails"), &[])
            .await
    }

    /// `POST /accounts/{account_id}/workers/scripts/{script_name}/tails`
    pub async fn create_tail(
        &self,
        script_name: &str,
    ) -> Result<ResponseEnvelope<WorkerTailSession>> {
        let acct = self.client.require_account_id()?;
        self.client
            .post_json(
                &format!("accounts/{acct}/workers/scripts/{script_name}/tails"),
                &serde_json::json!({}),
            )
            .await
    }

    /// `DELETE /accounts/{account_id}/workers/scripts/{script_name}/tails/{tail_id}`
    pub async fn delete_tail(
        &self,
        script_name: &str,
        tail_id: &str,
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .delete_json(&format!("accounts/{acct}/workers/scripts/{script_name}/tails/{tail_id}"))
            .await
    }

    /// `POST /accounts/{account_id}/workers/observability/telemetry/query`
    pub async fn query_telemetry(
        &self,
        req: &TelemetryQueryRequest,
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .post_json(&format!("accounts/{acct}/workers/observability/telemetry/query"), req)
            .await
    }
}
