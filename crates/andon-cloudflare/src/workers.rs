//! Cloudflare Workers Scripts, Deployments, Versions, Routes, Cron Triggers, Secrets,
//! Subdomains, Tail Sessions, and Observability Telemetry APIs.

use crate::zones::IdResult;
use crate::{CloudflareClient, ResponseEnvelope};
use andon_cloud_core::{Result, SecretString};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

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

    /// `PUT /accounts/{account_id}/workers/scripts/{script_name}` (ES module upload).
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

    /// `GET /accounts/{account_id}/workers/subdomain`
    pub async fn get_subdomain(&self) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/workers/subdomain"), &[]).await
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
