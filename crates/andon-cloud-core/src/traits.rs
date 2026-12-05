//! Object-safe async capability traits implemented by every provider crate.

use crate::error::Result;
use crate::pagination::{Page, PageRequest};
use crate::plan::{ApplyOutcome, PlanDiff, RollbackHandle};
use crate::types::{
    CustomHostname, CustomHostnameInput, DatabaseBranch, DatabaseInstance, Deployment,
    DeploymentTrigger, DnsRecord, DnsRecordInput, EnvScope, EnvVar, EnvVarInput, ErrorIssue,
    LogEntry, ProviderCapabilities, ProviderHealth, QuotaUsage,
};
use async_trait::async_trait;

/// `Send + Sync` on native targets, unconstrained on single-threaded `wasm32` (Cloudflare Workers).
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSendSync: Send + Sync {}

#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync + ?Sized> MaybeSendSync for T {}

/// `Send + Sync` on native targets, unconstrained on single-threaded `wasm32` (Cloudflare Workers).
#[cfg(target_arch = "wasm32")]
pub trait MaybeSendSync {}

#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSendSync for T {}

/// Base metadata and health probe implemented by every cloud provider.
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait CloudProvider: MaybeSendSync {
    /// Stable provider slug (for example `"cloudflare"`, `"railway"`, `"vercel"`).
    fn provider_id(&self) -> &'static str;

    /// Capability flags advertised by this provider.
    fn capabilities(&self) -> ProviderCapabilities;

    /// Verify credentials and upstream connectivity (read-only).
    async fn health_check(&self) -> Result<ProviderHealth>;
}

/// Provider-agnostic DNS record management with native `L1` plan-and-approve support.
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait DnsProvider: CloudProvider {
    /// List DNS records in `zone_id`.
    async fn list_dns_records(&self, zone_id: &str, page: PageRequest) -> Result<Page<DnsRecord>>;

    /// Compute a dry-run [`PlanDiff`] synchronizing `desired` records against live DNS state.
    async fn plan_dns_sync(&self, zone_id: &str, desired: &[DnsRecordInput]) -> Result<PlanDiff>;

    /// Apply a previously approved [`PlanDiff`] to `zone_id`.
    async fn apply_dns_plan(&self, zone_id: &str, plan: &PlanDiff) -> Result<ApplyOutcome>;
}

/// Custom domain / SSL-for-SaaS provisioning and quota inspection.
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait CustomDomainProvider: CloudProvider {
    /// List configured custom hostnames for `scope` (zone ID or project ID).
    async fn list_custom_hostnames(
        &self,
        scope: &str,
        page: PageRequest,
    ) -> Result<Page<CustomHostname>>;

    /// Plan adding a custom hostname (`L1` dry-run, including quota headroom check).
    async fn plan_add_custom_hostname(
        &self,
        scope: &str,
        input: &CustomHostnameInput,
    ) -> Result<PlanDiff>;

    /// Provision a custom hostname after approval.
    async fn add_custom_hostname(
        &self,
        scope: &str,
        input: &CustomHostnameInput,
    ) -> Result<CustomHostname>;

    /// Remove a custom hostname by provider ID.
    async fn delete_custom_hostname(&self, scope: &str, hostname_id: &str) -> Result<()>;
}

/// Application, Worker, Pages, or service deployment lifecycle.
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait DeployProvider: CloudProvider {
    /// List recent deployments for `project`.
    async fn list_deployments(&self, project: &str, page: PageRequest) -> Result<Page<Deployment>>;

    /// Trigger a deployment (or redeploy) for `project`.
    async fn trigger_deployment(
        &self,
        project: &str,
        trigger: &DeploymentTrigger,
    ) -> Result<Deployment>;

    /// Roll back `project` to an earlier deployment ID.
    async fn rollback_deployment(
        &self,
        project: &str,
        deployment_id: &str,
    ) -> Result<RollbackHandle>;
}

/// Runtime environment variable and secret syncing with `L1` redacted diffs.
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait EnvSecretProvider: CloudProvider {
    /// List existing variable/secret keys (secret values are NEVER returned).
    async fn list_env_vars(&self, project: &str, scope: &EnvScope) -> Result<Vec<EnvVar>>;

    /// Compute a redacted `L1` [`PlanDiff`] showing which keys would be added or updated.
    async fn plan_env_sync(&self, project: &str, desired: &[EnvVarInput]) -> Result<PlanDiff>;

    /// Sync approved variables/secrets into `project`.
    async fn apply_env_sync(&self, project: &str, desired: &[EnvVarInput]) -> Result<ApplyOutcome>;
}

/// Production logs, error issue tracking, and account/zone quota telemetry.
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait TelemetryProvider: CloudProvider {
    /// Fetch recent production error issues (feeds `prod-triage`).
    async fn list_error_issues(
        &self,
        project: &str,
        limit: u32,
    ) -> Result<Vec<ErrorIssue>>;

    /// Fetch recent structured logs for `service`.
    async fn fetch_logs(&self, service: &str, limit: u32) -> Result<Vec<LogEntry>>;

    /// Inspect quota utilization for `scope` (for example custom hostnames or monthly limits).
    async fn list_quotas(&self, scope: &str) -> Result<Vec<QuotaUsage>>;
}

/// Managed database and branch inspection/provisioning (D1, Neon, Supabase, RDS).
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait DatabaseProvider: CloudProvider {
    /// List managed databases in `scope` (account/project).
    async fn list_databases(&self, scope: &str) -> Result<Vec<DatabaseInstance>>;

    /// List branches for a branching database (empty if the engine does not branch).
    async fn list_branches(&self, database_id: &str) -> Result<Vec<DatabaseBranch>>;
}
