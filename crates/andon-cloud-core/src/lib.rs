//! Provider-agnostic cloud & infrastructure primitives for the `andon-cloud` ecosystem.
//!
//! `andon-cloud-core` defines:
//! - **Zero-leak secrets** ([`SecretString`]) that zeroize memory on drop and redact all display/debug output.
//! - **L1 Plan-and-Approve diffs** ([`PlanDiff`], [`PlannedChange`], [`BlastRadius`], [`ApplyOutcome`])
//!   so autonomous agents can inspect and diff freely while mutations wait for human approval.
//! - **Resilient HTTP transport** ([`HttpTransport`], [`RetryPolicy`]) with automatic `429 Retry-After`
//!   handling, exponential backoff with jitter, idempotency headers, and `tracing` spans.
//! - **Object-safe async capability traits**: [`CloudProvider`], [`DnsProvider`], [`CustomDomainProvider`],
//!   [`DeployProvider`], [`EnvSecretProvider`], [`TelemetryProvider`], and [`DatabaseProvider`].

#![forbid(unsafe_code)]

pub mod error;
pub mod http;
pub mod pagination;
pub mod plan;
pub mod secret;
pub mod traits;
pub mod types;

pub use error::{CloudError, Result};
pub use http::{HttpTransport, RetryPolicy, TransportConfig, encode_path_segment};
pub use pagination::{Page, PageRequest, PageToken};
pub use plan::{ApplyOutcome, BlastRadius, ChangeOp, PlanDiff, PlannedChange, RollbackHandle};
pub use secret::SecretString;
pub use traits::{
    CloudProvider, CustomDomainProvider, DatabaseProvider, DeployProvider, DnsProvider,
    EnvSecretProvider, MaybeSendSync, TelemetryProvider,
};
pub use types::{
    CustomHostname, CustomHostnameInput, CustomHostnameStatus, DatabaseBranch, DatabaseInstance,
    DeployStatus, Deployment, DeploymentTrigger, DnsRecord, DnsRecordInput, DnsRecordType,
    EnvScope, EnvVar, EnvVarInput, ErrorIssue, IssueSeverity, IssueStatus, LogEntry, LogLevel,
    ProviderCapabilities, ProviderHealth, QuotaUsage,
};
