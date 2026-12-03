//! Provider-agnostic domain models for DNS, custom hostnames, deployments, env secrets,
//! production telemetry, quotas, and managed databases.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Capability flags advertised by a [`crate::CloudProvider`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ProviderCapabilities {
    /// Supports DNS record management.
    pub dns: bool,
    /// Supports Custom Hostnames / SSL-for-SaaS / custom domain provisioning.
    pub custom_domains: bool,
    /// Supports listing, triggering, or rolling back deployments.
    pub deployments: bool,
    /// Supports runtime environment variable / secret syncing.
    pub env_secrets: bool,
    /// Supports production logs, error issues, or quota telemetry.
    pub telemetry: bool,
    /// Supports managed database / branch operations.
    pub databases: bool,
}

/// Result of a lightweight provider health / credential verification probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderHealth {
    /// Provider name.
    pub provider: String,
    /// Whether credentials and connectivity succeeded.
    pub healthy: bool,
    /// Human-readable status summary.
    pub summary: String,
    /// Optional account or workspace identifier verified by the probe.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
}

/// Standard DNS record types.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DnsRecordType {
    /// IPv4 address record.
    A,
    /// IPv6 address record.
    Aaaa,
    /// Canonical name alias.
    Cname,
    /// Text record (SPF, DKIM, verification).
    Txt,
    /// Mail exchange record.
    Mx,
    /// Name server record.
    Ns,
    /// Service locator record.
    Srv,
    /// Certificate Authority Authorization record.
    Caa,
    /// Pointer record.
    Ptr,
    /// Any provider-specific record type not covered above.
    #[serde(untagged)]
    Other(String),
}

impl DnsRecordType {
    /// Uppercase wire representation (for example `"CNAME"`).
    pub fn as_str(&self) -> &str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Txt => "TXT",
            Self::Mx => "MX",
            Self::Ns => "NS",
            Self::Srv => "SRV",
            Self::Caa => "CAA",
            Self::Ptr => "PTR",
            Self::Other(s) => s.as_str(),
        }
    }
}

/// Desired DNS record input for planning or creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecordInput {
    /// Fully qualified or zone-relative DNS record name.
    pub name: String,
    /// DNS record type.
    pub record_type: DnsRecordType,
    /// Record value / target.
    pub content: String,
    /// TTL in seconds (`Some(1)` means automatic on providers such as Cloudflare).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// Whether traffic is proxied through the provider's edge CDN/WAF.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxied: Option<bool>,
    /// Priority for `MX` / `SRV` records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// Optional operator comment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Existing DNS record returned by a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    /// Provider-assigned record identifier.
    pub id: String,
    /// Parent zone or domain identifier.
    pub zone_id: String,
    /// Fully qualified record name.
    pub name: String,
    /// Record type.
    pub record_type: DnsRecordType,
    /// Record content.
    pub content: String,
    /// TTL in seconds.
    pub ttl: u32,
    /// Whether traffic is proxied through the edge network.
    pub proxied: bool,
    /// Optional MX/SRV priority.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// Optional comment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Provisioning status of a custom hostname / TLS certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomHostnameStatus {
    /// Hostname and TLS certificate are live.
    Active,
    /// Awaiting DNS validation or TLS issuance.
    Pending,
    /// Validation or issuance failed.
    Failed,
    /// Being removed.
    Deleting,
    /// Provider-specific state.
    Other(String),
}

/// Input to create or update a custom hostname.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomHostnameInput {
    /// Fully qualified custom domain (for example `"stay.example.test"`).
    pub hostname: String,
    /// Optional custom origin server overriding the default fallback origin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_origin_server: Option<String>,
}

/// Custom hostname / SSL-for-SaaS record returned by a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomHostname {
    /// Provider identifier.
    pub id: String,
    /// Hostname string.
    pub hostname: String,
    /// Hostname ownership status.
    pub status: CustomHostnameStatus,
    /// TLS certificate status.
    pub ssl_status: CustomHostnameStatus,
    /// Optional verification errors surfaced by the provider.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verification_errors: Vec<String>,
    /// Creation timestamp, when supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
}

/// Lifecycle state of a deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployStatus {
    /// Queued for build/deploy.
    Queued,
    /// Currently building or uploading.
    Building,
    /// Live and serving traffic.
    Ready,
    /// Failed during build or activation.
    Failed,
    /// Canceled before completion.
    Canceled,
    /// Rolled back in favor of an earlier release.
    RolledBack,
    /// Provider-specific status.
    Other(String),
}

/// Provider-agnostic representation of a deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deployment {
    /// Provider deployment identifier.
    pub id: String,
    /// Project or service identifier.
    pub project: String,
    /// Environment name (`"production"`, `"preview"`, etc.).
    pub environment: String,
    /// Current deployment status.
    pub status: DeployStatus,
    /// Live or preview URL, if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Git branch, if linked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Git commit SHA, if linked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Creation timestamp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
}

/// Parameters to trigger a deployment or redeploy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentTrigger {
    /// Target environment (`"production"` or `"preview"`).
    pub environment: String,
    /// Optional git branch or commit ref.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
}

/// Target environment scope for runtime variables and secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvScope {
    /// Production environment.
    Production,
    /// Preview / staging environment.
    Preview,
    /// Local or development environment.
    Development,
    /// Custom named environment.
    Custom(String),
}

impl EnvScope {
    /// String name of this scope.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Production => "production",
            Self::Preview => "preview",
            Self::Development => "development",
            Self::Custom(s) => s.as_str(),
        }
    }
}

/// Metadata for an existing environment variable or secret.
///
/// Note: secret values are NEVER populated in [`EnvVar`] — only non-secret plaintext
/// values may appear in `plain_value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVar {
    /// Variable key (for example `"PUBLIC_SITE_URL"`).
    pub key: String,
    /// Target environment scope.
    pub scope: EnvScope,
    /// Whether the provider stores this entry encrypted/write-only.
    pub is_secret: bool,
    /// Plaintext value ONLY when `is_secret == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plain_value: Option<String>,
}

/// Desired environment variable or secret to sync.
#[derive(Debug, Clone)]
pub struct EnvVarInput {
    /// Variable name.
    pub key: String,
    /// Target scope.
    pub scope: EnvScope,
    /// Whether to store as a write-only secret.
    pub is_secret: bool,
    /// Secret-wrapped value (always redacted in Debug/Display).
    pub value: crate::SecretString,
}

/// Log severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    /// Debug / trace event.
    Debug,
    /// Informational event.
    Info,
    /// Warning event.
    Warn,
    /// Error / exception event.
    Error,
}

/// A single structured production log line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Event timestamp.
    pub timestamp: DateTime<Utc>,
    /// Severity level.
    pub level: LogLevel,
    /// Service, worker, or project name.
    pub service: String,
    /// Log message.
    pub message: String,
    /// Optional structured attributes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// Severity of a production error issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity {
    /// Low-impact warning or minor error.
    Low,
    /// Moderate user-impacting error.
    Medium,
    /// High-impact production failure.
    High,
    /// Critical outage or data-integrity issue.
    Critical,
}

/// Resolution state of a production error issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueStatus {
    /// Unresolved active issue.
    Open,
    /// Resolved after a fix landed.
    Resolved,
    /// Muted or known tester/bot noise.
    Ignored,
}

/// Provider-agnostic production error issue (feeds Andon OS `prod-triage` directly).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorIssue {
    /// Provider issue identifier.
    pub id: String,
    /// Provider name (`"cloudflare"`, `"posthog"`, `"sentry"`, etc.).
    pub provider: String,
    /// Short issue title or exception summary.
    pub title: String,
    /// Resolution status.
    pub status: IssueStatus,
    /// Estimated severity.
    pub severity: IssueSeverity,
    /// Number of observed occurrences in the queried window.
    pub occurrences: u64,
    /// Optional affected users count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affected_users: Option<u64>,
    /// Optional culprit file/function/route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub culprit: Option<String>,
    /// Optional link to view the issue in the provider dashboard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// First seen timestamp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<DateTime<Utc>>,
    /// Most recent occurrence timestamp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
}

/// Quota utilization snapshot (for example Cloudflare Custom Hostnames `87 / 100`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaUsage {
    /// Provider name.
    pub provider: String,
    /// Resource name (for example `"custom_hostnames"`, `"workers_scripts"`).
    pub resource: String,
    /// Scope (zone ID, account ID, project ID).
    pub scope: String,
    /// Current usage count.
    pub used: u64,
    /// Hard quota limit, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// Human-readable unit (for example `"hostnames"`, `"GB"`).
    pub unit: String,
}

impl QuotaUsage {
    /// Utilization percentage (`0.0..=100.0+`), if a limit is known and non-zero.
    #[allow(clippy::cast_precision_loss)]
    pub fn percent_used(&self) -> Option<f64> {
        let limit = self.limit?;
        if limit == 0 {
            return None;
        }
        Some((self.used as f64 / limit as f64) * 100.0)
    }
}

/// Provider-agnostic managed database instance (D1, Neon, Supabase, RDS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseInstance {
    /// Provider database ID.
    pub id: String,
    /// Database display name.
    pub name: String,
    /// Engine (`"sqlite"`, `"postgres"`, etc.).
    pub engine: String,
    /// Region or location hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Current status string.
    pub status: String,
    /// Creation timestamp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
}

/// Branch of a branching database (Neon, Supabase preview branches).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseBranch {
    /// Branch ID.
    pub id: String,
    /// Branch name (`"main"`, `"preview-pr-42"`).
    pub name: String,
    /// Parent database/project ID.
    pub database_id: String,
    /// Whether this is the primary production branch.
    pub is_primary: bool,
    /// Creation timestamp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
}
