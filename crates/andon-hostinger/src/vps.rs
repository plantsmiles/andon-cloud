//! Hostinger VPS APIs (`/api/vps/v1/...`): Virtual Machines, Lifecycle, Metrics, Actions,
//! Backups, Snapshots, SSH Public Keys, Network Firewalls, and Docker Compose Manager.

use crate::HostingerClient;
use andon_cloud_core::{Result, SecretString};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// IPv4/IPv6 network address attached to a Hostinger VPS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpsAddress {
    /// Address ID.
    #[serde(default)]
    pub id: Option<u64>,
    /// IP address string.
    pub address: String,
    /// Optional reverse DNS PTR record.
    #[serde(default)]
    pub ptr: Option<String>,
}

/// Hostinger VPS virtual machine details.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostingerVm {
    /// Virtual machine numeric ID.
    pub id: u64,
    /// Firewall ID currently attached, if any.
    #[serde(default)]
    pub firewall_group_id: Option<u64>,
    /// Subscription ID linked to this VPS.
    #[serde(default)]
    pub subscription_id: Option<String>,
    /// Plan name (for example `"KVM 2"`).
    #[serde(default)]
    pub plan: Option<String>,
    /// Hostname (for example `"srv1.example.test"`).
    pub hostname: String,
    /// Power/lifecycle state (`"running"`, `"stopped"`, `"starting"`, `"stopping"`, `"initial"`, etc.).
    pub state: String,
    /// vCPU count.
    #[serde(default)]
    pub cpus: Option<u32>,
    /// RAM size in MB.
    #[serde(default)]
    pub memory: Option<u64>,
    /// Disk size in MB.
    #[serde(default)]
    pub disk: Option<u64>,
    /// Monthly bandwidth allowance in MB.
    #[serde(default)]
    pub bandwidth: Option<u64>,
    /// Assigned IPv4 addresses.
    #[serde(default)]
    pub ipv4: Vec<VpsAddress>,
    /// Assigned IPv6 addresses.
    #[serde(default)]
    pub ipv6: Vec<VpsAddress>,
    /// OS template info.
    #[serde(default)]
    pub template: Option<Value>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
}

/// Request to recreate (re-image) an existing VPS instance (`POST .../recreate`).
#[derive(Debug, Clone)]
pub struct RecreateVmRequest {
    /// OS template ID to install.
    pub template_id: u64,
    /// Optional root password (wrapped in [`SecretString`] so it never leaks in Debug/Display).
    pub password: Option<SecretString>,
    /// Optional post-install script ID.
    pub post_install_script_id: Option<u64>,
}

/// Request to provision a new VPS instance (`POST /api/vps/v1/virtual-machines`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateVmRequest {
    /// Catalog item ID / plan identifier.
    pub item_id: String,
    /// Data center ID.
    pub data_center_id: u64,
    /// OS template ID.
    pub template_id: u64,
    /// Optional hostname.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Optional SSH public key IDs to attach on creation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_key_ids: Vec<u64>,
}

/// Asynchronous VPS action record returned by power/backup/snapshot operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpsAction {
    /// Action numeric ID.
    pub id: u64,
    /// Action name (for example `"start"`, `"restart"`, `"create_snapshot"`).
    pub name: String,
    /// Execution state (`"success"`, `"started"`, `"sent"`, `"error"`).
    pub state: String,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    /// Update timestamp.
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Automated backup entry on a VPS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpsBackup {
    /// Backup ID.
    pub id: u64,
    /// Location / datacenter slug.
    #[serde(default)]
    pub location: Option<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
}

/// Point-in-time snapshot of a VPS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpsSnapshot {
    /// Snapshot ID.
    pub id: u64,
    /// Current status (`"ready"`, `"creating"`, etc.).
    #[serde(default)]
    pub status: Option<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    /// Expiration timestamp.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Account-level SSH public key (`/api/vps/v1/public-keys`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshPublicKey {
    /// Key ID.
    pub id: u64,
    /// Human-readable label.
    pub name: String,
    /// Public key content (`ssh-ed25519 ...`).
    pub key: String,
}

/// Network firewall group (`/api/vps/v1/firewall`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Firewall {
    /// Firewall ID.
    pub id: u64,
    /// Human-readable name.
    pub name: String,
    /// Whether the firewall is currently synced.
    #[serde(default)]
    pub is_synced: bool,
    /// Configured rules.
    #[serde(default)]
    pub rules: Vec<FirewallRule>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
}

/// Inbound firewall rule inside a [`Firewall`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    /// Rule ID (present on responses).
    #[serde(default)]
    pub id: Option<u64>,
    /// Action (`"accept"` or `"drop"`).
    pub action: String,
    /// Protocol (`"TCP"`, `"UDP"`, `"ICMP"`, `"any"`, etc.).
    pub protocol: String,
    /// Port or port range (for example `"443"` or `"8000:8080"`).
    pub port: String,
    /// Source specifier (`"any"` or `"custom"`).
    pub source: String,
    /// CIDR detail when `source == "custom"` (for example `"192.0.2.0/24"`).
    #[serde(default)]
    pub source_detail: Option<String>,
}

/// Docker Compose project managed by Hostinger Docker Manager on a VPS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerProject {
    /// Project name / slug.
    pub name: String,
    /// Deployment status (`"running"`, `"stopped"`, `"deploying"`, `"error"`, etc.).
    #[serde(default)]
    pub status: Option<String>,
    /// Compose file path on the VPS, when returned.
    #[serde(default)]
    pub path: Option<String>,
    /// Running containers summary, if returned.
    #[serde(default)]
    pub containers: Vec<Value>,
}

/// Request to create or update a Docker Compose project on a Hostinger VPS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployDockerProjectRequest {
    /// Project name / slug.
    pub project_name: String,
    /// Docker Compose YAML content (or repository URL, depending on Hostinger endpoint mode).
    pub content: String,
    /// Optional `.env` contents (serialized only at the HTTP boundary).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
}

/// Client scoped to Hostinger VPS endpoints (`/api/vps/v1/...`).
#[derive(Debug, Clone, Copy)]
pub struct VpsClient<'a> {
    client: &'a HostingerClient,
}

impl<'a> VpsClient<'a> {
    pub(crate) const fn new(client: &'a HostingerClient) -> Self {
        Self { client }
    }

    // ---- Virtual Machines ----

    /// `GET /api/vps/v1/virtual-machines`
    pub async fn list_vms(&self) -> Result<Vec<HostingerVm>> {
        self.client.get_json("api/vps/v1/virtual-machines", &[]).await
    }

    /// `GET /api/vps/v1/virtual-machines/{vm_id}`
    pub async fn get_vm(&self, vm_id: u64) -> Result<HostingerVm> {
        self.client.get_json(&format!("api/vps/v1/virtual-machines/{vm_id}"), &[]).await
    }

    /// `POST /api/vps/v1/virtual-machines`
    pub async fn create_vm(&self, req: &CreateVmRequest) -> Result<HostingerVm> {
        self.client.post_json("api/vps/v1/virtual-machines", req).await
    }

    /// `POST /api/vps/v1/virtual-machines/{vm_id}/recreate`
    pub async fn recreate_vm(&self, vm_id: u64, req: &RecreateVmRequest) -> Result<VpsAction> {
        let mut body = json!({ "template_id": req.template_id });
        if let Some(pw) = &req.password {
            body["password"] = Value::String(pw.expose_secret().to_string());
        }
        if let Some(script_id) = req.post_install_script_id {
            body["post_install_script_id"] = json!(script_id);
        }
        self.client
            .post_json(&format!("api/vps/v1/virtual-machines/{vm_id}/recreate"), &body)
            .await
    }

    /// `POST /api/vps/v1/virtual-machines/{vm_id}/start`
    pub async fn start_vm(&self, vm_id: u64) -> Result<VpsAction> {
        self.client.post_empty(&format!("api/vps/v1/virtual-machines/{vm_id}/start")).await
    }

    /// `POST /api/vps/v1/virtual-machines/{vm_id}/stop`
    pub async fn stop_vm(&self, vm_id: u64) -> Result<VpsAction> {
        self.client.post_empty(&format!("api/vps/v1/virtual-machines/{vm_id}/stop")).await
    }

    /// `POST /api/vps/v1/virtual-machines/{vm_id}/restart`
    pub async fn restart_vm(&self, vm_id: u64) -> Result<VpsAction> {
        self.client.post_empty(&format!("api/vps/v1/virtual-machines/{vm_id}/restart")).await
    }

    /// `GET /api/vps/v1/virtual-machines/{vm_id}/metrics`
    pub async fn get_metrics(
        &self,
        vm_id: u64,
        date_from: &str,
        date_to: &str,
    ) -> Result<Value> {
        self.client
            .get_json(
                &format!("api/vps/v1/virtual-machines/{vm_id}/metrics"),
                &[("date_from", date_from.to_string()), ("date_to", date_to.to_string())],
            )
            .await
    }

    /// `GET /api/vps/v1/virtual-machines/{vm_id}/actions`
    pub async fn list_actions(&self, vm_id: u64) -> Result<Vec<VpsAction>> {
        let raw: Value = self
            .client
            .get_json(&format!("api/vps/v1/virtual-machines/{vm_id}/actions"), &[])
            .await?;
        let slice = raw.get("data").unwrap_or(&raw);
        Ok(serde_json::from_value(slice.clone())?)
    }

    // ---- Backups & Snapshots ----

    /// `GET /api/vps/v1/virtual-machines/{vm_id}/backups`
    pub async fn list_backups(&self, vm_id: u64) -> Result<Vec<VpsBackup>> {
        let raw: Value = self
            .client
            .get_json(&format!("api/vps/v1/virtual-machines/{vm_id}/backups"), &[])
            .await?;
        let slice = raw.get("data").unwrap_or(&raw);
        Ok(serde_json::from_value(slice.clone())?)
    }

    /// `POST /api/vps/v1/virtual-machines/{vm_id}/backups/{backup_id}/restore`
    pub async fn restore_backup(&self, vm_id: u64, backup_id: u64) -> Result<VpsAction> {
        self.client
            .post_empty(&format!(
                "api/vps/v1/virtual-machines/{vm_id}/backups/{backup_id}/restore"
            ))
            .await
    }

    /// `GET /api/vps/v1/virtual-machines/{vm_id}/snapshot`
    pub async fn get_snapshot(&self, vm_id: u64) -> Result<VpsSnapshot> {
        self.client.get_json(&format!("api/vps/v1/virtual-machines/{vm_id}/snapshot"), &[]).await
    }

    /// `POST /api/vps/v1/virtual-machines/{vm_id}/snapshot`
    pub async fn create_snapshot(&self, vm_id: u64) -> Result<VpsAction> {
        self.client.post_empty(&format!("api/vps/v1/virtual-machines/{vm_id}/snapshot")).await
    }

    /// `POST /api/vps/v1/virtual-machines/{vm_id}/snapshot/restore`
    pub async fn restore_snapshot(&self, vm_id: u64) -> Result<VpsAction> {
        self.client
            .post_empty(&format!("api/vps/v1/virtual-machines/{vm_id}/snapshot/restore"))
            .await
    }

    /// `DELETE /api/vps/v1/virtual-machines/{vm_id}/snapshot`
    pub async fn delete_snapshot(&self, vm_id: u64) -> Result<VpsAction> {
        self.client.delete_json(&format!("api/vps/v1/virtual-machines/{vm_id}/snapshot")).await
    }

    // ---- SSH Public Keys ----

    /// `GET /api/vps/v1/public-keys`
    pub async fn list_public_keys(&self) -> Result<Vec<SshPublicKey>> {
        let raw: Value = self.client.get_json("api/vps/v1/public-keys", &[]).await?;
        let slice = raw.get("data").unwrap_or(&raw);
        Ok(serde_json::from_value(slice.clone())?)
    }

    /// `POST /api/vps/v1/public-keys`
    pub async fn create_public_key(&self, name: &str, key: &str) -> Result<SshPublicKey> {
        self.client
            .post_json("api/vps/v1/public-keys", &json!({ "name": name, "key": key }))
            .await
    }

    /// `DELETE /api/vps/v1/public-keys/{public_key_id}`
    pub async fn delete_public_key(&self, public_key_id: u64) -> Result<Value> {
        self.client.delete_json(&format!("api/vps/v1/public-keys/{public_key_id}")).await
    }

    /// `POST /api/vps/v1/public-keys/attach/{vm_id}`
    pub async fn attach_public_keys(&self, vm_id: u64, ids: &[u64]) -> Result<VpsAction> {
        self.client
            .post_json(&format!("api/vps/v1/public-keys/attach/{vm_id}"), &json!({ "ids": ids }))
            .await
    }

    // ---- Network Firewalls ----

    /// `GET /api/vps/v1/firewall`
    pub async fn list_firewalls(&self) -> Result<Vec<Firewall>> {
        let raw: Value = self.client.get_json("api/vps/v1/firewall", &[]).await?;
        let slice = raw.get("data").unwrap_or(&raw);
        Ok(serde_json::from_value(slice.clone())?)
    }

    /// `POST /api/vps/v1/firewall`
    pub async fn create_firewall(&self, name: &str) -> Result<Firewall> {
        self.client.post_json("api/vps/v1/firewall", &json!({ "name": name })).await
    }

    /// `POST /api/vps/v1/firewall/{firewall_id}/rules`
    pub async fn create_firewall_rule(
        &self,
        firewall_id: u64,
        rule: &FirewallRule,
    ) -> Result<FirewallRule> {
        self.client.post_json(&format!("api/vps/v1/firewall/{firewall_id}/rules"), rule).await
    }

    /// `POST /api/vps/v1/firewall/{firewall_id}/activate/{vm_id}`
    pub async fn activate_firewall(&self, firewall_id: u64, vm_id: u64) -> Result<VpsAction> {
        self.client
            .post_empty(&format!("api/vps/v1/firewall/{firewall_id}/activate/{vm_id}"))
            .await
    }

    /// `POST /api/vps/v1/firewall/{firewall_id}/deactivate/{vm_id}`
    pub async fn deactivate_firewall(&self, firewall_id: u64, vm_id: u64) -> Result<VpsAction> {
        self.client
            .post_empty(&format!("api/vps/v1/firewall/{firewall_id}/deactivate/{vm_id}"))
            .await
    }

    /// `DELETE /api/vps/v1/firewall/{firewall_id}`
    pub async fn delete_firewall(&self, firewall_id: u64) -> Result<Value> {
        self.client.delete_json(&format!("api/vps/v1/firewall/{firewall_id}")).await
    }

    // ---- Docker Manager ----

    /// `GET /api/vps/v1/virtual-machines/{vm_id}/docker`
    pub async fn list_docker_projects(&self, vm_id: u64) -> Result<Vec<DockerProject>> {
        let raw: Value = self
            .client
            .get_json(&format!("api/vps/v1/virtual-machines/{vm_id}/docker"), &[])
            .await?;
        let slice = raw.get("data").unwrap_or(&raw);
        Ok(serde_json::from_value(slice.clone())?)
    }

    /// `POST /api/vps/v1/virtual-machines/{vm_id}/docker`
    pub async fn deploy_docker_project(
        &self,
        vm_id: u64,
        req: &DeployDockerProjectRequest,
    ) -> Result<VpsAction> {
        self.client
            .post_json(&format!("api/vps/v1/virtual-machines/{vm_id}/docker"), req)
            .await
    }

    /// `POST /api/vps/v1/virtual-machines/{vm_id}/docker/{project_name}/start`
    pub async fn start_docker_project(&self, vm_id: u64, project_name: &str) -> Result<VpsAction> {
        self.client
            .post_empty(&format!(
                "api/vps/v1/virtual-machines/{vm_id}/docker/{project_name}/start"
            ))
            .await
    }

    /// `POST /api/vps/v1/virtual-machines/{vm_id}/docker/{project_name}/stop`
    pub async fn stop_docker_project(&self, vm_id: u64, project_name: &str) -> Result<VpsAction> {
        self.client
            .post_empty(&format!("api/vps/v1/virtual-machines/{vm_id}/docker/{project_name}/stop"))
            .await
    }

    /// `POST /api/vps/v1/virtual-machines/{vm_id}/docker/{project_name}/restart`
    pub async fn restart_docker_project(
        &self,
        vm_id: u64,
        project_name: &str,
    ) -> Result<VpsAction> {
        self.client
            .post_empty(&format!(
                "api/vps/v1/virtual-machines/{vm_id}/docker/{project_name}/restart"
            ))
            .await
    }

    /// `POST /api/vps/v1/virtual-machines/{vm_id}/docker/{project_name}/update`
    pub async fn update_docker_project(&self, vm_id: u64, project_name: &str) -> Result<VpsAction> {
        self.client
            .post_empty(&format!(
                "api/vps/v1/virtual-machines/{vm_id}/docker/{project_name}/update"
            ))
            .await
    }

    /// `GET /api/vps/v1/virtual-machines/{vm_id}/docker/{project_name}/logs`
    pub async fn docker_project_logs(&self, vm_id: u64, project_name: &str) -> Result<Value> {
        self.client
            .get_json(&format!("api/vps/v1/virtual-machines/{vm_id}/docker/{project_name}/logs"), &[])
            .await
    }

    /// `DELETE /api/vps/v1/virtual-machines/{vm_id}/docker/{project_name}/down`
    pub async fn delete_docker_project(&self, vm_id: u64, project_name: &str) -> Result<VpsAction> {
        self.client
            .delete_json(&format!(
                "api/vps/v1/virtual-machines/{vm_id}/docker/{project_name}/down"
            ))
            .await
    }
}
