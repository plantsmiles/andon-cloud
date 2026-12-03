//! Cloudflare Pages Projects, Deployments, Rollbacks, Logs, and Custom Domains APIs.

use crate::{CloudflareClient, ResponseEnvelope};
use andon_cloud_core::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Cloudflare Pages project metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PagesProject {
    /// Project ID.
    #[serde(default)]
    pub id: Option<String>,
    /// Project name (URL slug).
    pub name: String,
    /// `*.pages.dev` subdomain.
    #[serde(default)]
    pub subdomain: Option<String>,
    /// Attached custom domains.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Production branch name (for example `"main"`).
    #[serde(default)]
    pub production_branch: Option<String>,
    /// Deployment configs (`production` / `preview` env vars, bindings, compatibility flags).
    #[serde(default)]
    pub deployment_configs: Option<Value>,
    /// Latest deployment snapshot.
    #[serde(default)]
    pub latest_deployment: Option<PagesDeployment>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_on: Option<DateTime<Utc>>,
}

/// Request payload to create a Cloudflare Pages project.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePagesProjectRequest {
    /// Project name.
    pub name: String,
    /// Production branch name.
    pub production_branch: String,
    /// Optional build config.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_config: Option<Value>,
    /// Optional deployment configs (env vars & bindings).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_configs: Option<Value>,
}

/// Stage summary inside a Pages deployment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PagesDeploymentStage {
    /// Stage name (`"queued"`, `"build"`, `"deploy"`).
    pub name: String,
    /// Stage status (`"success"`, `"failure"`, `"active"`, `"idle"`, `"canceled"`).
    pub status: String,
}

/// Cloudflare Pages deployment record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PagesDeployment {
    /// Deployment ID.
    pub id: String,
    /// Short ID.
    #[serde(default)]
    pub short_id: Option<String>,
    /// Project name.
    #[serde(default)]
    pub project_name: Option<String>,
    /// `"production"` or `"preview"`.
    #[serde(default)]
    pub environment: Option<String>,
    /// Live preview/production URL.
    #[serde(default)]
    pub url: Option<String>,
    /// Latest stage details.
    #[serde(default)]
    pub latest_stage: Option<PagesDeploymentStage>,
    /// Deployment trigger metadata (branch, commit hash, commit message).
    #[serde(default)]
    pub deployment_trigger: Option<Value>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_on: Option<DateTime<Utc>>,
}

/// Custom domain attached to a Cloudflare Pages project.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PagesDomain {
    /// Domain ID.
    pub id: String,
    /// Hostname (for example `"www.example.test"`).
    pub name: String,
    /// Provisioning status (`"active"`, `"pending"`, etc.).
    #[serde(default)]
    pub status: Option<String>,
    /// Validation metadata.
    #[serde(default)]
    pub validation_data: Option<Value>,
}

/// Client scoped to Cloudflare Pages APIs.
#[derive(Debug, Clone, Copy)]
pub struct PagesClient<'a> {
    client: &'a CloudflareClient,
}

impl<'a> PagesClient<'a> {
    pub(crate) const fn new(client: &'a CloudflareClient) -> Self {
        Self { client }
    }

    /// `GET /accounts/{account_id}/pages/projects`
    pub async fn list_projects(&self) -> Result<ResponseEnvelope<Vec<PagesProject>>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/pages/projects"), &[]).await
    }

    /// `GET /accounts/{account_id}/pages/projects/{project_name}`
    pub async fn get_project(&self, project_name: &str) -> Result<ResponseEnvelope<PagesProject>> {
        let acct = self.client.require_account_id()?;
        self.client.get_json(&format!("accounts/{acct}/pages/projects/{project_name}"), &[]).await
    }

    /// `POST /accounts/{account_id}/pages/projects`
    pub async fn create_project(
        &self,
        req: &CreatePagesProjectRequest,
    ) -> Result<ResponseEnvelope<PagesProject>> {
        let acct = self.client.require_account_id()?;
        self.client.post_json(&format!("accounts/{acct}/pages/projects"), req).await
    }

    /// `PATCH /accounts/{account_id}/pages/projects/{project_name}` (updates env vars, build config, branch).
    pub async fn update_project(
        &self,
        project_name: &str,
        patch: &Value,
    ) -> Result<ResponseEnvelope<PagesProject>> {
        let acct = self.client.require_account_id()?;
        self.client
            .patch_json(&format!("accounts/{acct}/pages/projects/{project_name}"), patch)
            .await
    }

    /// `DELETE /accounts/{account_id}/pages/projects/{project_name}`
    pub async fn delete_project(&self, project_name: &str) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client.delete_json(&format!("accounts/{acct}/pages/projects/{project_name}")).await
    }

    /// `GET /accounts/{account_id}/pages/projects/{project_name}/deployments`
    pub async fn list_deployments(
        &self,
        project_name: &str,
        page: Option<u32>,
        per_page: Option<u32>,
    ) -> Result<ResponseEnvelope<Vec<PagesDeployment>>> {
        let acct = self.client.require_account_id()?;
        let mut q = Vec::new();
        if let Some(p) = page {
            q.push(("page", p.to_string()));
        }
        if let Some(pp) = per_page {
            q.push(("per_page", pp.to_string()));
        }
        self.client
            .get_json(&format!("accounts/{acct}/pages/projects/{project_name}/deployments"), &q)
            .await
    }

    /// `GET /accounts/{account_id}/pages/projects/{project_name}/deployments/{deployment_id}`
    pub async fn get_deployment(
        &self,
        project_name: &str,
        deployment_id: &str,
    ) -> Result<ResponseEnvelope<PagesDeployment>> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_json(
                &format!("accounts/{acct}/pages/projects/{project_name}/deployments/{deployment_id}"),
                &[],
            )
            .await
    }

    /// `POST /accounts/{account_id}/pages/projects/{project_name}/deployments` (triggers new deployment).
    pub async fn create_deployment(
        &self,
        project_name: &str,
        branch: Option<&str>,
    ) -> Result<ResponseEnvelope<PagesDeployment>> {
        let acct = self.client.require_account_id()?;
        let body = branch.map_or_else(
            || serde_json::json!({}),
            |b| serde_json::json!({ "branch": b }),
        );
        self.client
            .post_json(&format!("accounts/{acct}/pages/projects/{project_name}/deployments"), &body)
            .await
    }

    /// `POST /accounts/{account_id}/pages/projects/{project_name}/deployments/{deployment_id}/retry`
    pub async fn retry_deployment(
        &self,
        project_name: &str,
        deployment_id: &str,
    ) -> Result<ResponseEnvelope<PagesDeployment>> {
        let acct = self.client.require_account_id()?;
        self.client
            .post_empty(&format!(
                "accounts/{acct}/pages/projects/{project_name}/deployments/{deployment_id}/retry"
            ))
            .await
    }

    /// `POST /accounts/{account_id}/pages/projects/{project_name}/deployments/{deployment_id}/rollback`
    pub async fn rollback_deployment(
        &self,
        project_name: &str,
        deployment_id: &str,
    ) -> Result<ResponseEnvelope<PagesDeployment>> {
        let acct = self.client.require_account_id()?;
        self.client
            .post_empty(&format!(
                "accounts/{acct}/pages/projects/{project_name}/deployments/{deployment_id}/rollback"
            ))
            .await
    }

    /// `DELETE /accounts/{account_id}/pages/projects/{project_name}/deployments/{deployment_id}`
    pub async fn delete_deployment(
        &self,
        project_name: &str,
        deployment_id: &str,
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .delete_json(&format!(
                "accounts/{acct}/pages/projects/{project_name}/deployments/{deployment_id}"
            ))
            .await
    }

    /// `GET /accounts/{account_id}/pages/projects/{project_name}/deployments/{deployment_id}/history/logs`
    pub async fn get_deployment_logs(
        &self,
        project_name: &str,
        deployment_id: &str,
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_json(
                &format!(
                    "accounts/{acct}/pages/projects/{project_name}/deployments/{deployment_id}/history/logs"
                ),
                &[],
            )
            .await
    }

    /// `GET /accounts/{account_id}/pages/projects/{project_name}/domains`
    pub async fn list_domains(
        &self,
        project_name: &str,
    ) -> Result<ResponseEnvelope<Vec<PagesDomain>>> {
        let acct = self.client.require_account_id()?;
        self.client
            .get_json(&format!("accounts/{acct}/pages/projects/{project_name}/domains"), &[])
            .await
    }

    /// `POST /accounts/{account_id}/pages/projects/{project_name}/domains`
    pub async fn add_domain(
        &self,
        project_name: &str,
        domain_name: &str,
    ) -> Result<ResponseEnvelope<PagesDomain>> {
        let acct = self.client.require_account_id()?;
        self.client
            .post_json(
                &format!("accounts/{acct}/pages/projects/{project_name}/domains"),
                &serde_json::json!({ "name": domain_name }),
            )
            .await
    }

    /// `DELETE /accounts/{account_id}/pages/projects/{project_name}/domains/{domain_name}`
    pub async fn delete_domain(
        &self,
        project_name: &str,
        domain_name: &str,
    ) -> Result<ResponseEnvelope<Value>> {
        let acct = self.client.require_account_id()?;
        self.client
            .delete_json(&format!(
                "accounts/{acct}/pages/projects/{project_name}/domains/{domain_name}"
            ))
            .await
    }
}
