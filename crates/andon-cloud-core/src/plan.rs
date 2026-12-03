//! Native `L1` Plan-and-Approve diff engine for safe infrastructure mutations.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Write as _;

/// Operation kind for one planned resource change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeOp {
    /// Create a brand-new resource.
    Create,
    /// Modify an existing resource in place.
    Update,
    /// Remove an existing resource.
    Delete,
    /// Resource already matches desired state.
    NoOp,
}

impl ChangeOp {
    /// Compact diff symbol (`+`, `~`, `-`, `=`).
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Create => "+",
            Self::Update => "~",
            Self::Delete => "-",
            Self::NoOp => "=",
        }
    }
}

/// Risk / blast-radius classification for an infrastructure change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlastRadius {
    /// No mutation (inspection / diff only).
    ReadOnly,
    /// Additive or non-production change (preview deploy, new non-root CNAME).
    Low,
    /// Modifies live non-destructive config (env var update, non-root DNS edit).
    Medium,
    /// Modifies critical production routing, SSL, or live production deployment.
    High,
    /// Deletes resources or mutates root/apex records or production databases.
    Destructive,
}

/// A single resource-level diff item inside a [`PlanDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedChange {
    /// Operation to perform.
    pub op: ChangeOp,
    /// Resource kind (for example `"dns_record"`, `"env_var"`, `"custom_hostname"`).
    pub resource_kind: String,
    /// Stable human-readable resource address (for example `"CNAME app.example.test"`).
    pub resource_name: String,
    /// Existing provider ID when updating or deleting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_id: Option<String>,
    /// Risk tier of this single change.
    pub blast_radius: BlastRadius,
    /// Human-readable summary of what changes.
    pub summary: String,
    /// Sanitized before-state snapshot (secrets MUST already be redacted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Value>,
    /// Sanitized after-state / desired payload (secrets MUST already be redacted in logs).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<Value>,
}

/// An `L1` dry-run plan describing every change required to reach a desired state.
///
/// Plans can be serialized into an approval inbox item, reviewed by a human, and then
/// passed directly to an `apply_*` method once approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanDiff {
    /// Provider name (for example `"cloudflare"`).
    pub provider: String,
    /// Target scope (zone ID, project ID, service ID, etc.).
    pub target: String,
    /// UTC timestamp when the plan was computed.
    pub created_at: DateTime<Utc>,
    /// Highest blast radius among all non-no-op changes in this plan.
    pub max_blast_radius: BlastRadius,
    /// Ordered list of resource changes.
    pub changes: Vec<PlannedChange>,
    /// Optional advisory warnings (for example approaching a provider quota).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl PlanDiff {
    /// Construct a new plan for `provider` and `target`.
    pub fn new(provider: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            target: target.into(),
            created_at: Utc::now(),
            max_blast_radius: BlastRadius::ReadOnly,
            changes: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// Append a planned change and update [`Self::max_blast_radius`].
    pub fn push(&mut self, change: PlannedChange) {
        if change.op != ChangeOp::NoOp && change.blast_radius > self.max_blast_radius {
            self.max_blast_radius = change.blast_radius;
        }
        self.changes.push(change);
    }

    /// Add an advisory warning to the plan.
    pub fn warn(&mut self, warning: impl Into<String>) {
        self.warnings.push(warning.into());
    }

    /// Returns `true` when there are no mutating changes (`Create`, `Update`, `Delete`).
    pub fn is_empty(&self) -> bool {
        self.mutating_count() == 0
    }

    /// Number of non-no-op changes in this plan.
    pub fn mutating_count(&self) -> usize {
        self.changes.iter().filter(|c| c.op != ChangeOp::NoOp).count()
    }

    /// Render a crisp, terminal- and Markdown-friendly summary suitable for L1 approval cards.
    pub fn render_summary(&self) -> String {
        let creates = self.changes.iter().filter(|c| c.op == ChangeOp::Create).count();
        let updates = self.changes.iter().filter(|c| c.op == ChangeOp::Update).count();
        let deletes = self.changes.iter().filter(|c| c.op == ChangeOp::Delete).count();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Plan [{}:{}] (+{} ~{} -{}, max risk: {:?})",
            self.provider, self.target, creates, updates, deletes, self.max_blast_radius
        );
        for c in &self.changes {
            if c.op == ChangeOp::NoOp {
                continue;
            }
            let _ = writeln!(
                out,
                "  {} [{}] {}: {} ({:?})",
                c.op.symbol(),
                c.resource_kind,
                c.resource_name,
                c.summary,
                c.blast_radius
            );
        }
        for w in &self.warnings {
            let _ = writeln!(out, "  ! warning: {w}");
        }
        out
    }
}

/// Handle capturing enough state to revert a previously applied change or deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackHandle {
    /// Provider name.
    pub provider: String,
    /// Target scope (zone/project/service).
    pub target: String,
    /// Previous resource or deployment identifier to restore.
    pub previous_id: String,
    /// Human-readable explanation of what rollback restores.
    pub description: String,
}

/// Summary returned after applying an approved [`PlanDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyOutcome {
    /// Provider name.
    pub provider: String,
    /// Target scope.
    pub target: String,
    /// Number of changes applied successfully.
    pub applied: usize,
    /// Number of changes skipped (already up to date).
    pub skipped: usize,
    /// IDs of created or updated resources.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_ids: Vec<String>,
    /// Optional rollback handles captured during apply.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rollbacks: Vec<RollbackHandle>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_tracks_max_blast_radius_and_renders_summary() {
        let mut plan = PlanDiff::new("cloudflare", "zone-1");
        assert!(plan.is_empty());
        assert_eq!(plan.max_blast_radius, BlastRadius::ReadOnly);

        plan.push(PlannedChange {
            op: ChangeOp::NoOp,
            resource_kind: "dns_record".into(),
            resource_name: "A root".into(),
            existing_id: Some("rec-0".into()),
            blast_radius: BlastRadius::Destructive,
            summary: "unchanged".into(),
            before: None,
            after: None,
        });
        assert!(plan.is_empty());
        assert_eq!(plan.max_blast_radius, BlastRadius::ReadOnly);

        plan.push(PlannedChange {
            op: ChangeOp::Create,
            resource_kind: "dns_record".into(),
            resource_name: "CNAME app.example.test".into(),
            existing_id: None,
            blast_radius: BlastRadius::Low,
            summary: "point to example.pages.dev".into(),
            before: None,
            after: None,
        });
        assert_eq!(plan.mutating_count(), 1);
        assert_eq!(plan.max_blast_radius, BlastRadius::Low);
        let rendered = plan.render_summary();
        assert!(rendered.contains("+1 ~0 -0"));
        assert!(rendered.contains("CNAME app.example.test"));
    }
}
