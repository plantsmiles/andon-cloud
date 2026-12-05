//! Idiomatic Rust SDK for **exe.dev** persistent virtual machines (`https://exe.dev`).
//!
//! `exe.dev` unifies its CLI and API behind a single control plane (`POST https://exe.dev/exec`
//! with `Authorization: Bearer exe1...` tokens, accepting the same commands as `ssh exe.dev`).
//!
//! `andon-exedev` provides:
//! - Full native typed VM lifecycle operations: list, inspect, create (`new`), delete (`rm`),
//!   restart (`restart`), copy-on-write snapshot/clone (`cp`), and rename (`rename`).
//! - HTTPS routing, custom domains (`domain ls/add/rm`), sharing (`share set-public`, `share add`,
//!   `share ls`, `share port`), remote command execution (`ssh <vm> <cmd>`), logs, and env syncing.
//! - Native `L1` dry-run planning helpers (`plan_vm_create`, `plan_vm_delete`) plus full
//!   implementations of [`CloudProvider`], [`DeployProvider`], [`CustomDomainProvider`],
//!   [`EnvSecretProvider`], and [`TelemetryProvider`].

#![forbid(unsafe_code)]

use andon_cloud_core::http::parse_retry_after;
use andon_cloud_core::{
    ApplyOutcome, BlastRadius, ChangeOp, CloudError, CloudProvider, CustomDomainProvider,
    CustomHostname, CustomHostnameInput, CustomHostnameStatus, DeployProvider, DeployStatus,
    Deployment, DeploymentTrigger, EnvScope, EnvSecretProvider, EnvVar, EnvVarInput, ErrorIssue,
    HttpTransport, IssueSeverity, IssueStatus, LogEntry, LogLevel, Page, PageRequest, PlanDiff,
    PlannedChange, ProviderCapabilities, ProviderHealth, QuotaUsage, Result, RollbackHandle,
    SecretString, TelemetryProvider, TransportConfig,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::{Method, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::fmt::Write as _;
use url::Url;

/// Provider slug used across errors, health checks, and `PlanDiff` outputs.
pub const PROVIDER_ID: &str = "exedev";

/// Default exe.dev HTTPS API base URL (`POST /exec`).
pub const DEFAULT_BASE_URL: &str = "https://exe.dev";

/// Default path on an exe.dev VM used by [`EnvSecretProvider`] when syncing `.env` files.
pub const DEFAULT_ENV_FILE: &str = ".env";

/// Raw result returned by `POST /exec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecOutput {
    /// Raw stdout / response body returned by exe.dev.
    pub stdout: String,
    /// Exit code reported via the `X-Exe-Exit` header (`0` when absent on HTTP 2xx).
    pub exit_code: i32,
    /// HTTP status code returned by the endpoint.
    pub http_status: u16,
}

/// Persistent VM record returned by `ls --json`, `new --json`, or `cp --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExeVm {
    /// VM name (unique within the account; maps to `<name>.exe.xyz`).
    #[serde(alias = "vm_name", alias = "id")]
    pub name: String,
    /// Lifecycle status (`"running"`, `"stopped"`, `"creating"`, `"error"`, etc.).
    #[serde(default = "default_status")]
    pub status: String,
    /// Public HTTPS URL (for example `"https://app-prod.exe.xyz"`).
    #[serde(default)]
    pub url: Option<String>,
    /// Base image / template name.
    #[serde(default)]
    pub image: Option<String>,
    /// SSH host / destination string (for example `"app-prod.exe.xyz"`).
    #[serde(default)]
    pub ssh_dest: Option<String>,
    /// Assigned HTTP proxy port on the VM, when reported.
    #[serde(default)]
    pub port: Option<u16>,
    /// Whether the HTTPS proxy is publicly accessible without exe.dev login.
    #[serde(default)]
    pub public: Option<bool>,
    /// Disk size in GB, when reported.
    #[serde(default)]
    pub disk_gb: Option<u64>,
    /// Memory size in MB, when reported.
    #[serde(default)]
    pub memory_mb: Option<u64>,
    /// vCPU count, when reported.
    #[serde(default)]
    pub cpus: Option<u32>,
    /// Creation timestamp, when reported.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
}

fn default_status() -> String {
    "running".to_string()
}

impl ExeVm {
    /// Effective HTTPS URL (`url` field if present, otherwise `https://<name>.exe.xyz`).
    pub fn effective_url(&self) -> String {
        self.url.clone().unwrap_or_else(|| format!("https://{}.exe.xyz", self.name))
    }
}

/// Request parameters to provision a new exe.dev persistent VM (`new ... --json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateVmRequest {
    /// Optional explicit VM name (exe.dev auto-generates one when `None`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional base OS / container image (for example `"ubuntu"`, `"debian"`, or OCI ref).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Optional persistent disk size specification (for example `"20G"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<String>,
    /// Optional memory specification (for example `"4G"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    /// Optional vCPU count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    /// Optional cloud-init / startup command or script argument.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// Custom domain attached to an exe.dev VM (`domain ls <vm> --json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExeDomain {
    /// Domain identifier (falls back to `hostname` when omitted by the API).
    #[serde(default)]
    pub id: Option<String>,
    /// Fully qualified custom domain (for example `"app.example.test"`).
    #[serde(alias = "domain", alias = "name")]
    pub hostname: String,
    /// Target VM name.
    #[serde(default)]
    pub vm: Option<String>,
    /// Domain verification status (`"active"`, `"pending"`, `"failed"`).
    #[serde(default)]
    pub status: Option<String>,
    /// TLS certificate issuance status (`"active"`, `"pending"`, etc.).
    #[serde(default)]
    pub ssl_status: Option<String>,
    /// Verification or certificate error details.
    #[serde(default)]
    pub errors: Vec<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
}

/// Share / access-control entry on an exe.dev VM (`share ls <vm> --json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExeShare {
    /// Principal email, `"team"`, `"public"`, or link token.
    #[serde(alias = "email", alias = "target")]
    pub principal: String,
    /// Access level (`"web"`, `"root"`, `"public"`).
    #[serde(default)]
    pub role: Option<String>,
    /// Whether root/SSH access is granted.
    #[serde(default)]
    pub root: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum VmListPayload {
    Wrapped { vms: Vec<ExeVm> },
    Bare(Vec<ExeVm>),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum DomainListPayload {
    Wrapped { domains: Vec<ExeDomain> },
    Bare(Vec<ExeDomain>),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ShareListPayload {
    Wrapped { shares: Vec<ExeShare> },
    Bare(Vec<ExeShare>),
}

/// Validate a safe control-plane token (VM name, hostname, image, or flag value).
fn validate_identifier(value: &str, label: &str) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(CloudError::InvalidInput(format!("exe.dev {label} cannot be empty")));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | '&' | '|' | '$' | '`' | '\'' | '"')) {
        return Err(CloudError::InvalidInput(format!(
            "exe.dev {label} '{trimmed}' contains invalid characters"
        )));
    }
    Ok(())
}

/// Validate a POSIX environment variable key (`[A-Za-z_][A-Za-z0-9_]*`).
fn validate_env_key(key: &str) -> Result<()> {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return Err(CloudError::InvalidInput("environment variable key cannot be empty".into()));
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(CloudError::InvalidInput(format!(
            "invalid environment variable key '{key}'"
        )));
    }
    Ok(())
}

/// POSIX single-quote escaping for remote shell arguments.
fn shell_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Top-level client for the **exe.dev** platform (`POST https://exe.dev/exec`).
#[derive(Debug, Clone)]
pub struct ExeDevClient {
    base_url: String,
    token: SecretString,
    transport: HttpTransport,
    env_file: String,
    deploy_command: Option<String>,
}

impl ExeDevClient {
    /// Create a new client targeting `https://exe.dev` authenticated with an API Bearer token
    /// (`exe1...`, generated via `ssh exe.dev ssh-key generate-api-key`).
    pub fn new(token: impl Into<SecretString>) -> Result<Self> {
        Self::with_transport(token, TransportConfig::default())
    }

    /// Create a new client with custom [`TransportConfig`] (timeouts, retry policy, user-agent).
    pub fn with_transport(
        token: impl Into<SecretString>,
        config: TransportConfig,
    ) -> Result<Self> {
        Ok(Self {
            base_url: DEFAULT_BASE_URL.to_string(),
            token: token.into(),
            transport: HttpTransport::new(config)?,
            env_file: DEFAULT_ENV_FILE.to_string(),
            deploy_command: None,
        })
    }

    /// Override the exe.dev API base URL (for example pointing at a `wiremock` test server).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Override the remote `.env` file path used by [`EnvSecretProvider`] (default `".env"`).
    #[must_use]
    pub fn with_env_file(mut self, path: impl Into<String>) -> Self {
        self.env_file = path.into();
        self
    }

    /// Configure an optional remote shell deploy hook executed by
    /// [`DeployProvider::trigger_deployment`] on an existing VM before/instead of `restart`.
    #[must_use]
    pub fn with_deploy_command(mut self, command: impl Into<String>) -> Self {
        self.deploy_command = Some(command.into());
        self
    }

    fn exec_url(&self) -> Result<Url> {
        Ok(Url::parse(&format!("{}/exec", self.base_url))?)
    }

    /// Execute any raw exe.dev control-plane command via `POST /exec`.
    ///
    /// Fails with a structured [`CloudError`] when HTTP status is non-2xx or when the
    /// `X-Exe-Exit` header reports a non-zero exit code.
    pub async fn exec_raw(&self, command: &str) -> Result<ExecOutput> {
        self.exec_raw_with_hint(command, command.trim()).await
    }

    async fn exec_raw_with_hint(&self, command: &str, redacted_hint: &str) -> Result<ExecOutput> {
        let cmd = command.trim();
        if cmd.is_empty() {
            return Err(CloudError::InvalidInput("exe.dev command cannot be empty".into()));
        }
        if cmd.contains('\n') || cmd.contains('\r') {
            return Err(CloudError::InvalidInput(
                "exe.dev control-plane command must be a single line".into(),
            ));
        }
        let url = self.exec_url()?;
        let payload = cmd.to_string();
        let resp = self
            .transport
            .execute(PROVIDER_ID, Method::POST, false, |c| {
                c.post(url.clone())
                    .bearer_auth(self.token.expose_secret())
                    .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(payload.clone())
            })
            .await?;
        decode_exec_response(resp, redacted_hint).await
    }

    /// Execute a command via `POST /exec` and deserialize its JSON stdout into `T`.
    pub async fn exec_json<T: DeserializeOwned>(&self, command: &str) -> Result<T> {
        let out = self.exec_raw(command).await?;
        Ok(serde_json::from_str(&out.stdout)?)
    }

    // ---- VM Lifecycle ----

    /// List all persistent VMs (`ls --json`).
    pub async fn list_vms(&self) -> Result<Vec<ExeVm>> {
        let payload: VmListPayload = self.exec_json("ls --json").await?;
        Ok(match payload {
            VmListPayload::Wrapped { vms } | VmListPayload::Bare(vms) => vms,
        })
    }

    /// Inspect a single VM by name (returns [`CloudError::NotFound`] if absent).
    pub async fn get_vm(&self, vm_name: &str) -> Result<ExeVm> {
        validate_identifier(vm_name, "vm_name")?;
        let vms = self.list_vms().await?;
        vms.into_iter().find(|vm| vm.name == vm_name).ok_or_else(|| CloudError::NotFound {
            provider: PROVIDER_ID,
            resource: format!("vm/{vm_name}"),
        })
    }

    /// Create a new persistent VM (`new ... --json`).
    pub async fn create_vm(&self, req: &CreateVmRequest) -> Result<ExeVm> {
        let mut cmd = String::from("new");
        if let Some(name) = &req.name {
            validate_identifier(name, "name")?;
            let _ = write!(cmd, " --name={name}");
        }
        if let Some(image) = &req.image {
            validate_identifier(image, "image")?;
            let _ = write!(cmd, " --image={image}");
        }
        if let Some(disk) = &req.disk {
            validate_identifier(disk, "disk")?;
            let _ = write!(cmd, " --disk={disk}");
        }
        if let Some(memory) = &req.memory {
            validate_identifier(memory, "memory")?;
            let _ = write!(cmd, " --memory={memory}");
        }
        if let Some(cpus) = req.cpus {
            let _ = write!(cmd, " --cpus={cpus}");
        }
        cmd.push_str(" --json");
        if let Some(startup) = &req.command {
            let _ = write!(cmd, " --command={}", shell_quote(startup));
        }
        self.exec_json(&cmd).await
    }

    /// Delete a VM permanently (`rm <vm_name>`).
    pub async fn delete_vm(&self, vm_name: &str) -> Result<ExecOutput> {
        validate_identifier(vm_name, "vm_name")?;
        self.exec_raw(&format!("rm {vm_name}")).await
    }

    /// Restart a VM (`restart <vm_name>`).
    pub async fn restart_vm(&self, vm_name: &str) -> Result<ExecOutput> {
        validate_identifier(vm_name, "vm_name")?;
        self.exec_raw(&format!("restart {vm_name}")).await
    }

    /// Create a fast copy-on-write clone / snapshot of `source_vm` as `target_vm` (`cp <src> <dst> --json`).
    pub async fn clone_vm(&self, source_vm: &str, target_vm: &str) -> Result<ExeVm> {
        validate_identifier(source_vm, "source_vm")?;
        validate_identifier(target_vm, "target_vm")?;
        self.exec_json(&format!("cp {source_vm} {target_vm} --json")).await
    }

    /// Rename an existing VM (`rename <old_name> <new_name>`).
    pub async fn rename_vm(&self, old_name: &str, new_name: &str) -> Result<ExecOutput> {
        validate_identifier(old_name, "old_name")?;
        validate_identifier(new_name, "new_name")?;
        self.exec_raw(&format!("rename {old_name} {new_name}")).await
    }

    // ---- Custom Domains & HTTPS Sharing ----

    /// List custom domains bound to `vm_name` (`domain ls <vm_name> --json`).
    pub async fn list_domains(&self, vm_name: &str) -> Result<Vec<ExeDomain>> {
        validate_identifier(vm_name, "vm_name")?;
        let payload: DomainListPayload =
            self.exec_json(&format!("domain ls {vm_name} --json")).await?;
        Ok(match payload {
            DomainListPayload::Wrapped { domains } | DomainListPayload::Bare(domains) => domains,
        })
    }

    /// Attach a custom domain to `vm_name` (`domain add <vm_name> <hostname> --json`).
    pub async fn add_domain(&self, vm_name: &str, hostname: &str) -> Result<ExeDomain> {
        validate_identifier(vm_name, "vm_name")?;
        validate_identifier(hostname, "hostname")?;
        let out = self.exec_raw(&format!("domain add {vm_name} {hostname} --json")).await?;
        if let Ok(dom) = serde_json::from_str::<ExeDomain>(&out.stdout) {
            return Ok(dom);
        }
        Ok(ExeDomain {
            id: Some(hostname.to_string()),
            hostname: hostname.to_string(),
            vm: Some(vm_name.to_string()),
            status: Some("pending".into()),
            ssl_status: Some("pending".into()),
            errors: Vec::new(),
            created_at: Some(Utc::now()),
        })
    }

    /// Detach a custom domain from `vm_name` (`domain rm <vm_name> <hostname>`).
    pub async fn remove_domain(&self, vm_name: &str, hostname: &str) -> Result<ExecOutput> {
        validate_identifier(vm_name, "vm_name")?;
        validate_identifier(hostname, "hostname")?;
        self.exec_raw(&format!("domain rm {vm_name} {hostname}")).await
    }

    /// Toggle whether `vm_name`'s HTTPS proxy (`https://<vm>.exe.xyz`) is public or private.
    pub async fn set_public(&self, vm_name: &str, public: bool) -> Result<ExecOutput> {
        validate_identifier(vm_name, "vm_name")?;
        let sub = if public { "set-public" } else { "set-private" };
        self.exec_raw(&format!("share {sub} {vm_name}")).await
    }

    /// Share `vm_name` with an email address or `"team"` (optionally with `--root` SSH access).
    pub async fn share_add(
        &self,
        vm_name: &str,
        principal: &str,
        root: bool,
    ) -> Result<ExecOutput> {
        validate_identifier(vm_name, "vm_name")?;
        validate_identifier(principal, "principal")?;
        let suffix = if root { " --root" } else { "" };
        self.exec_raw(&format!("share add {vm_name} {principal}{suffix}")).await
    }

    /// List share entries on `vm_name` (`share ls <vm_name> --json`).
    pub async fn share_list(&self, vm_name: &str) -> Result<Vec<ExeShare>> {
        validate_identifier(vm_name, "vm_name")?;
        let payload: ShareListPayload =
            self.exec_json(&format!("share ls {vm_name} --json")).await?;
        Ok(match payload {
            ShareListPayload::Wrapped { shares } | ShareListPayload::Bare(shares) => shares,
        })
    }

    /// Set the HTTP proxy target port on `vm_name` (`share port <vm_name> <port>`).
    pub async fn set_port(&self, vm_name: &str, port: u16) -> Result<ExecOutput> {
        validate_identifier(vm_name, "vm_name")?;
        self.exec_raw(&format!("share port {vm_name} {port}")).await
    }

    // ---- Remote Exec, Logs & Env Helpers ----

    /// Run a non-interactive shell command inside `vm_name` via `ssh <vm_name> <remote_cmd>`.
    pub async fn ssh_exec(&self, vm_name: &str, remote_cmd: &str) -> Result<ExecOutput> {
        validate_identifier(vm_name, "vm_name")?;
        if remote_cmd.trim().is_empty() {
            return Err(CloudError::InvalidInput("remote command cannot be empty".into()));
        }
        self.exec_raw(&format!("ssh {vm_name} {remote_cmd}")).await
    }

    /// Compute an `L1` dry-run [`PlanDiff`] for provisioning a VM without mutating exe.dev.
    pub async fn plan_vm_create(&self, req: &CreateVmRequest) -> Result<PlanDiff> {
        let existing = self.list_vms().await?;
        let target = req.name.clone().unwrap_or_else(|| "<auto>".into());
        let mut plan = PlanDiff::new(PROVIDER_ID, &target);
        if let Some(name) = &req.name
            && let Some(vm) = existing.iter().find(|v| v.name == *name)
        {
            plan.push(PlannedChange {
                op: ChangeOp::NoOp,
                resource_kind: "vm".into(),
                resource_name: name.clone(),
                existing_id: Some(vm.name.clone()),
                blast_radius: BlastRadius::ReadOnly,
                summary: format!("VM '{name}' already exists (status={})", vm.status),
                before: Some(serde_json::to_value(vm)?),
                after: None,
            });
            return Ok(plan);
        }
        plan.push(PlannedChange {
            op: ChangeOp::Create,
            resource_kind: "vm".into(),
            resource_name: target.clone(),
            existing_id: None,
            blast_radius: BlastRadius::Medium,
            summary: format!(
                "provision exe.dev persistent VM '{target}' (image={})",
                req.image.as_deref().unwrap_or("default")
            ),
            before: None,
            after: Some(serde_json::to_value(req)?),
        });
        Ok(plan)
    }

    /// Compute an `L1` dry-run [`PlanDiff`] for deleting an exe.dev VM (`BlastRadius::Destructive`).
    pub async fn plan_vm_delete(&self, vm_name: &str) -> Result<PlanDiff> {
        validate_identifier(vm_name, "vm_name")?;
        let existing = self.list_vms().await?;
        let mut plan = PlanDiff::new(PROVIDER_ID, vm_name);
        if let Some(vm) = existing.into_iter().find(|v| v.name == vm_name) {
            plan.push(PlannedChange {
                op: ChangeOp::Delete,
                resource_kind: "vm".into(),
                resource_name: vm_name.to_string(),
                existing_id: Some(vm.name.clone()),
                blast_radius: BlastRadius::Destructive,
                summary: format!("permanently delete exe.dev VM '{vm_name}' and its disk"),
                before: Some(serde_json::to_value(vm)?),
                after: None,
            });
        } else {
            plan.push(PlannedChange {
                op: ChangeOp::NoOp,
                resource_kind: "vm".into(),
                resource_name: vm_name.to_string(),
                existing_id: None,
                blast_radius: BlastRadius::ReadOnly,
                summary: format!("VM '{vm_name}' does not exist"),
                before: None,
                after: None,
            });
        }
        Ok(plan)
    }

    async fn list_env_keys_on_vm(&self, vm_name: &str) -> Result<Vec<String>> {
        validate_identifier(vm_name, "vm_name")?;
        let quoted_path = shell_quote(&self.env_file);
        let cmd = format!(
            "ssh {vm_name} sh -c 'if [ -f \"$1\" ]; then sed -n \"s/^\\([A-Za-z_][A-Za-z0-9_]*\\)=.*/\\1/p\" \"$1\"; fi' _ {quoted_path}"
        );
        let out = self
            .exec_raw_with_hint(&cmd, &format!("ssh {vm_name} list_env_keys"))
            .await?;
        let mut keys: Vec<String> = out
            .stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(String::from)
            .collect();
        keys.sort();
        keys.dedup();
        Ok(keys)
    }
}

async fn decode_exec_response(resp: Response, command_hint: &str) -> Result<ExecOutput> {
    let status = resp.status();
    let retry_after = parse_retry_after(resp.headers());
    let exit_code = resp
        .headers()
        .get("x-exe-exit")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(0);
    let body = resp.text().await?;

    if !status.is_success() {
        let snippet: String = body.chars().take(240).collect();
        return Err(match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => CloudError::Auth {
                provider: PROVIDER_ID,
                message: if snippet.is_empty() { status.to_string() } else { snippet },
            },
            StatusCode::NOT_FOUND => CloudError::NotFound {
                provider: PROVIDER_ID,
                resource: format!("{command_hint}: {snippet}"),
            },
            StatusCode::CONFLICT => CloudError::Conflict { provider: PROVIDER_ID, message: snippet },
            StatusCode::TOO_MANY_REQUESTS => {
                CloudError::RateLimited { provider: PROVIDER_ID, retry_after, message: snippet }
            }
            _ => CloudError::Api {
                provider: PROVIDER_ID,
                status: status.as_u16(),
                code: Some(exit_code.to_string()),
                message: if snippet.is_empty() { status.to_string() } else { snippet },
            },
        });
    }

    if exit_code != 0 {
        let low = body.to_ascii_lowercase();
        let snippet: String = body.trim().chars().take(240).collect();
        if low.contains("not found") || low.contains("no such vm") || low.contains("does not exist") {
            return Err(CloudError::NotFound {
                provider: PROVIDER_ID,
                resource: format!("{command_hint}: {snippet}"),
            });
        }
        if low.contains("already exists") || low.contains("conflict") {
            return Err(CloudError::Conflict { provider: PROVIDER_ID, message: snippet });
        }
        if low.contains("permission denied") || low.contains("unauthorized") || low.contains("forbidden") {
            return Err(CloudError::Auth { provider: PROVIDER_ID, message: snippet });
        }
        return Err(CloudError::Api {
            provider: PROVIDER_ID,
            status: status.as_u16(),
            code: Some(exit_code.to_string()),
            message: if snippet.is_empty() {
                format!("command exited with code {exit_code}")
            } else {
                snippet
            },
        });
    }

    Ok(ExecOutput { stdout: body, exit_code, http_status: status.as_u16() })
}

fn map_vm_status(raw: &str) -> DeployStatus {
    match raw.to_ascii_lowercase().as_str() {
        "running" | "ready" | "active" => DeployStatus::Ready,
        "creating" | "starting" | "restarting" | "provisioning" => DeployStatus::Building,
        "queued" | "pending" => DeployStatus::Queued,
        "stopped" | "canceled" => DeployStatus::Canceled,
        "failed" | "error" => DeployStatus::Failed,
        other => DeployStatus::Other(other.to_string()),
    }
}

fn map_vm_to_deployment(vm: ExeVm) -> Deployment {
    let url = Some(vm.effective_url());
    Deployment {
        id: vm.name.clone(),
        project: vm.name,
        environment: "production".into(),
        status: map_vm_status(&vm.status),
        url,
        branch: vm.image,
        commit_sha: None,
        created_at: vm.created_at,
    }
}

fn map_domain_status(raw: Option<&str>) -> CustomHostnameStatus {
    match raw.unwrap_or("pending").to_ascii_lowercase().as_str() {
        "active" | "ready" | "verified" => CustomHostnameStatus::Active,
        "pending" | "pending_validation" | "provisioning" => CustomHostnameStatus::Pending,
        "deleting" | "deleted" => CustomHostnameStatus::Deleting,
        "failed" | "error" => CustomHostnameStatus::Failed,
        other => CustomHostnameStatus::Other(other.to_string()),
    }
}

fn map_domain(d: ExeDomain) -> CustomHostname {
    let status = map_domain_status(d.status.as_deref());
    let ssl_status = d.ssl_status.as_deref().map_or_else(|| status.clone(), |s| map_domain_status(Some(s)));
    CustomHostname {
        id: d.id.unwrap_or_else(|| d.hostname.clone()),
        hostname: d.hostname,
        status,
        ssl_status,
        verification_errors: d.errors,
        created_at: d.created_at,
    }
}

fn parse_journalctl_timestamp(line: &str) -> DateTime<Utc> {
    let first_tok = line.split_whitespace().next().unwrap_or("");
    DateTime::parse_from_rfc3339(first_tok)
        .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc))
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl CloudProvider for ExeDevClient {
    fn provider_id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            dns: false,
            custom_domains: true,
            deployments: true,
            env_secrets: true,
            telemetry: true,
            databases: false,
        }
    }

    async fn health_check(&self) -> Result<ProviderHealth> {
        let vms = self.list_vms().await?;
        Ok(ProviderHealth {
            provider: PROVIDER_ID.into(),
            healthy: true,
            summary: format!("exe.dev control plane reachable ({} VM(s))", vms.len()),
            account_id: None,
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl DeployProvider for ExeDevClient {
    async fn list_deployments(&self, project: &str, _page: PageRequest) -> Result<Page<Deployment>> {
        let vms = self.list_vms().await?;
        let filtered: Vec<Deployment> = vms
            .into_iter()
            .filter(|vm| project.is_empty() || project == "*" || vm.name == project || vm.name.starts_with(project))
            .map(map_vm_to_deployment)
            .collect();
        let total = filtered.len() as u64;
        Ok(Page { items: filtered, next: None, total_count: Some(total) })
    }

    async fn trigger_deployment(
        &self,
        project: &str,
        trigger: &DeploymentTrigger,
    ) -> Result<Deployment> {
        validate_identifier(project, "project")?;
        let vms = self.list_vms().await?;
        if let Some(existing) = vms.into_iter().find(|v| v.name == project) {
            if let Some(hook) = &self.deploy_command {
                self.ssh_exec(project, hook).await?;
            } else {
                self.restart_vm(project).await?;
            }
            let mut dep = map_vm_to_deployment(existing);
            if !trigger.environment.is_empty() {
                dep.environment.clone_from(&trigger.environment);
            }
            if trigger.git_ref.is_some() {
                dep.branch.clone_from(&trigger.git_ref);
            }
            return Ok(dep);
        }

        let created = self
            .create_vm(&CreateVmRequest {
                name: Some(project.to_string()),
                image: trigger.git_ref.clone(),
                ..Default::default()
            })
            .await?;
        let mut dep = map_vm_to_deployment(created);
        if !trigger.environment.is_empty() {
            dep.environment.clone_from(&trigger.environment);
        }
        Ok(dep)
    }

    async fn rollback_deployment(
        &self,
        project: &str,
        deployment_id: &str,
    ) -> Result<RollbackHandle> {
        validate_identifier(project, "project")?;
        validate_identifier(deployment_id, "deployment_id")?;
        // Clone the target snapshot VM into a rollback restoration target (or restart if identical).
        if project == deployment_id {
            self.restart_vm(project).await?;
            return Ok(RollbackHandle {
                provider: PROVIDER_ID.into(),
                target: project.into(),
                previous_id: deployment_id.into(),
                description: format!("Restarted exe.dev VM '{project}'"),
            });
        }
        let restored_name = format!("{project}-rollback");
        let cloned = self.clone_vm(deployment_id, &restored_name).await?;
        Ok(RollbackHandle {
            provider: PROVIDER_ID.into(),
            target: project.into(),
            previous_id: cloned.name,
            description: format!(
                "Cloned exe.dev snapshot VM '{deployment_id}' to '{restored_name}' for '{project}'"
            ),
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl CustomDomainProvider for ExeDevClient {
    async fn list_custom_hostnames(
        &self,
        scope: &str,
        _page: PageRequest,
    ) -> Result<Page<CustomHostname>> {
        let domains = self.list_domains(scope).await?;
        let total = domains.len() as u64;
        let items = domains.into_iter().map(map_domain).collect();
        Ok(Page { items, next: None, total_count: Some(total) })
    }

    async fn plan_add_custom_hostname(
        &self,
        scope: &str,
        input: &CustomHostnameInput,
    ) -> Result<PlanDiff> {
        validate_identifier(scope, "vm_name")?;
        validate_identifier(&input.hostname, "hostname")?;
        let existing = self.list_domains(scope).await?;
        let mut plan = PlanDiff::new(PROVIDER_ID, scope);
        if let Some(cur) =
            existing.iter().find(|d| d.hostname.eq_ignore_ascii_case(&input.hostname))
        {
            plan.push(PlannedChange {
                op: ChangeOp::NoOp,
                resource_kind: "custom_hostname".into(),
                resource_name: input.hostname.clone(),
                existing_id: Some(cur.id.clone().unwrap_or_else(|| cur.hostname.clone())),
                blast_radius: BlastRadius::ReadOnly,
                summary: format!("custom domain '{}' already bound to VM '{scope}'", input.hostname),
                before: None,
                after: None,
            });
        } else {
            plan.warn(format!(
                "Ensure DNS CNAME for '{}' points to '{scope}.exe.xyz' (DNS-only if using Cloudflare).",
                input.hostname
            ));
            plan.push(PlannedChange {
                op: ChangeOp::Create,
                resource_kind: "custom_hostname".into(),
                resource_name: input.hostname.clone(),
                existing_id: None,
                blast_radius: BlastRadius::Medium,
                summary: format!("attach custom domain '{}' to exe.dev VM '{scope}'", input.hostname),
                before: None,
                after: Some(serde_json::to_value(input)?),
            });
        }
        Ok(plan)
    }

    async fn add_custom_hostname(
        &self,
        scope: &str,
        input: &CustomHostnameInput,
    ) -> Result<CustomHostname> {
        let created = self.add_domain(scope, &input.hostname).await?;
        Ok(map_domain(created))
    }

    async fn delete_custom_hostname(&self, scope: &str, hostname_id: &str) -> Result<()> {
        self.remove_domain(scope, hostname_id).await?;
        Ok(())
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl EnvSecretProvider for ExeDevClient {
    async fn list_env_vars(&self, project: &str, scope: &EnvScope) -> Result<Vec<EnvVar>> {
        let keys = self.list_env_keys_on_vm(project).await?;
        Ok(keys
            .into_iter()
            .map(|key| EnvVar { key, scope: scope.clone(), is_secret: true, plain_value: None })
            .collect())
    }

    async fn plan_env_sync(&self, project: &str, desired: &[EnvVarInput]) -> Result<PlanDiff> {
        for item in desired {
            validate_env_key(&item.key)?;
        }
        let existing: HashSet<String> = self.list_env_keys_on_vm(project).await?.into_iter().collect();
        let mut plan = PlanDiff::new(PROVIDER_ID, project);
        for want in desired {
            let is_update = existing.contains(&want.key);
            let risk = match want.scope {
                EnvScope::Production => BlastRadius::High,
                _ => BlastRadius::Low,
            };
            plan.push(PlannedChange {
                op: if is_update { ChangeOp::Update } else { ChangeOp::Create },
                resource_kind: "vm_env_var".into(),
                resource_name: format!("{} ({})", want.key, want.scope.as_str()),
                existing_id: if is_update { Some(want.key.clone()) } else { None },
                blast_radius: risk,
                summary: if is_update {
                    format!("update env key '{}' in '{}' [REDACTED]", want.key, self.env_file)
                } else {
                    format!("add env key '{}' to '{}' [REDACTED]", want.key, self.env_file)
                },
                before: None,
                after: Some(json!({
                    "key": want.key,
                    "scope": want.scope.as_str(),
                    "is_secret": want.is_secret,
                    "value": "[REDACTED]"
                })),
            });
        }
        Ok(plan)
    }

    async fn apply_env_sync(&self, project: &str, desired: &[EnvVarInput]) -> Result<ApplyOutcome> {
        validate_identifier(project, "project")?;
        for item in desired {
            validate_env_key(&item.key)?;
            if item.value.expose_secret().contains('\n') || item.value.expose_secret().contains('\r')
            {
                return Err(CloudError::InvalidInput(format!(
                    "env var '{}' value must be single-line for .env sync",
                    item.key
                )));
            }
        }
        let mut resource_ids = Vec::with_capacity(desired.len());
        let env_path = shell_quote(&self.env_file);
        for want in desired {
            let quoted_key = shell_quote(&want.key);
            let quoted_val = shell_quote(want.value.expose_secret());
            // Pass path, key, and value as positional args to `sh -c` so there is zero nested
            // quoting, and pass a redacted command hint so secrets can never leak in errors.
            let full_cmd = format!(
                "ssh {project} sh -c 'umask 077; f=\"$1\"; k=\"$2\"; v=\"$3\"; touch \"$f\"; grep -v \"^${{k}}=\" \"$f\" > \"$f.tmp\" || true; printf \"%s=%s\\n\" \"$k\" \"$v\" >> \"$f.tmp\"; mv \"$f.tmp\" \"$f\"; chmod 600 \"$f\"' _ {env_path} {quoted_key} {quoted_val}"
            );
            let hint = format!("ssh {project} sync_env({}) [REDACTED]", want.key);
            self.exec_raw_with_hint(&full_cmd, &hint).await?;
            resource_ids.push(want.key.clone());
        }
        Ok(ApplyOutcome {
            provider: PROVIDER_ID.into(),
            target: project.into(),
            applied: resource_ids.len(),
            skipped: 0,
            resource_ids,
            rollbacks: Vec::new(),
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl TelemetryProvider for ExeDevClient {
    async fn list_error_issues(&self, project: &str, limit: u32) -> Result<Vec<ErrorIssue>> {
        let cap = limit.clamp(1, 500);
        let cmd = format!("journalctl -p err -n {cap} --no-pager --output=short-iso");
        let out = self.ssh_exec(project, &cmd).await?;
        let mut issues = Vec::new();
        for (idx, line) in out.stdout.lines().filter(|l| !l.trim().is_empty()).take(cap as usize).enumerate() {
            let trimmed = line.trim();
            issues.push(ErrorIssue {
                id: format!("exedev-{project}-err-{idx}"),
                provider: PROVIDER_ID.into(),
                title: trimmed.chars().take(200).collect(),
                status: IssueStatus::Open,
                severity: IssueSeverity::High,
                occurrences: 1,
                affected_users: None,
                culprit: Some(project.to_string()),
                url: Some(format!("https://{project}.exe.xyz")),
                first_seen: None,
                last_seen: Some(parse_journalctl_timestamp(trimmed)),
            });
        }
        Ok(issues)
    }

    async fn fetch_logs(&self, service: &str, limit: u32) -> Result<Vec<LogEntry>> {
        let cap = limit.clamp(1, 500);
        let cmd = format!("journalctl -n {cap} --no-pager --output=short-iso");
        let out = self.ssh_exec(service, &cmd).await?;
        let entries = out
            .stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .take(cap as usize)
            .map(|line| {
                let trimmed = line.trim();
                let low = trimmed.to_ascii_lowercase();
                let level = if low.contains("error") || low.contains("panic") || low.contains("fatal") {
                    LogLevel::Error
                } else if low.contains("warn") {
                    LogLevel::Warn
                } else if low.contains("debug") {
                    LogLevel::Debug
                } else {
                    LogLevel::Info
                };
                LogEntry {
                    timestamp: parse_journalctl_timestamp(trimmed),
                    level,
                    service: service.to_string(),
                    message: trimmed.to_string(),
                    metadata: None,
                }
            })
            .collect();
        Ok(entries)
    }

    async fn list_quotas(&self, scope: &str) -> Result<Vec<QuotaUsage>> {
        let vms = self.list_vms().await?;
        Ok(vec![QuotaUsage {
            provider: PROVIDER_ID.into(),
            resource: "vms".into(),
            scope: if scope.is_empty() { "account".into() } else { scope.into() },
            used: vms.len() as u64,
            limit: None,
            unit: "vms".into(),
        }])
    }
}
