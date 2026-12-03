//! Cloudflare v4 JSON response envelope, pagination metadata, and structured error mapping.

use andon_cloud_core::http::parse_retry_after;
use andon_cloud_core::{CloudError, Result};
use reqwest::{Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Provider slug used across errors and plans.
pub const PROVIDER_ID: &str = "cloudflare";

/// Standard Cloudflare v4 response envelope (`{ success, errors, messages, result, result_info }`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseEnvelope<T> {
    /// Whether Cloudflare reported the request as successful.
    pub success: bool,
    /// Structured error objects returned by Cloudflare.
    #[serde(default)]
    pub errors: Vec<CfApiError>,
    /// Advisory messages returned by Cloudflare.
    #[serde(default)]
    pub messages: Vec<CfMessage>,
    /// Payload returned by the endpoint.
    pub result: T,
    /// Optional pagination / total-count metadata.
    #[serde(default)]
    pub result_info: Option<ResultInfo>,
}

/// One error entry inside Cloudflare's `errors` array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfApiError {
    /// Numeric Cloudflare error code.
    pub code: i64,
    /// Human-readable error message.
    pub message: String,
    /// Optional nested error chain.
    #[serde(default)]
    pub error_chain: Vec<Value>,
}

/// One message entry inside Cloudflare's `messages` array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CfMessage {
    /// Structured `{ code, message }` entry.
    Structured {
        /// Numeric message code.
        code: i64,
        /// Message text.
        message: String,
    },
    /// Plain string message returned by some endpoints.
    Text(String),
}

/// Pagination metadata returned by Cloudflare v4 list endpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultInfo {
    /// Current 1-based page number.
    #[serde(default)]
    pub page: Option<u32>,
    /// Items per page.
    #[serde(default)]
    pub per_page: Option<u32>,
    /// Number of items in this response.
    #[serde(default)]
    pub count: Option<u64>,
    /// Total items across all pages.
    #[serde(default)]
    pub total_count: Option<u64>,
    /// Total pages available.
    #[serde(default)]
    pub total_pages: Option<u32>,
    /// Cursor token for cursor-paginated endpoints (such as KV keys or R2).
    #[serde(default)]
    pub cursor: Option<String>,
}

/// Decode a Cloudflare v4 HTTP response into a [`ResponseEnvelope<T>`], mapping HTTP and
/// Cloudflare error codes into rich [`CloudError`] variants.
pub(crate) async fn decode_envelope<T: DeserializeOwned>(
    resp: Response,
    resource_hint: &str,
) -> Result<ResponseEnvelope<T>> {
    let status = resp.status();
    let retry_after = parse_retry_after(resp.headers());
    let body = resp.text().await?;

    if !status.is_success() {
        return Err(map_error_body(status, retry_after, &body, resource_hint));
    }

    let envelope: ResponseEnvelope<T> = serde_json::from_str(&body).map_err(|err| {
        if let Ok(failed) = serde_json::from_str::<ResponseEnvelope<Option<Value>>>(&body)
            && !failed.success
        {
            return map_cf_errors(status, retry_after, &failed.errors, resource_hint);
        }
        CloudError::Json(err)
    })?;

    if !envelope.success {
        return Err(map_cf_errors(status, retry_after, &envelope.errors, resource_hint));
    }

    Ok(envelope)
}

/// Decode a plain-text Cloudflare response (such as BIND DNS export or KV value read).
pub(crate) async fn decode_text(resp: Response, resource_hint: &str) -> Result<String> {
    let status = resp.status();
    let retry_after = parse_retry_after(resp.headers());
    let body = resp.text().await?;
    if !status.is_success() {
        return Err(map_error_body(status, retry_after, &body, resource_hint));
    }
    Ok(body)
}

fn map_error_body(
    status: StatusCode,
    retry_after: Option<std::time::Duration>,
    body: &str,
    resource_hint: &str,
) -> CloudError {
    if let Ok(failed) = serde_json::from_str::<ResponseEnvelope<Option<Value>>>(body)
        && !failed.errors.is_empty()
    {
        return map_cf_errors(status, retry_after, &failed.errors, resource_hint);
    }
    let snippet = body.chars().take(240).collect::<String>();
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => CloudError::Auth {
            provider: PROVIDER_ID,
            message: if snippet.is_empty() { status.to_string() } else { snippet },
        },
        StatusCode::NOT_FOUND => CloudError::NotFound {
            provider: PROVIDER_ID,
            resource: resource_hint.to_string(),
        },
        StatusCode::CONFLICT => CloudError::Conflict {
            provider: PROVIDER_ID,
            message: snippet,
        },
        StatusCode::TOO_MANY_REQUESTS => CloudError::RateLimited {
            provider: PROVIDER_ID,
            retry_after,
            message: snippet,
        },
        _ => CloudError::Api {
            provider: PROVIDER_ID,
            status: status.as_u16(),
            code: None,
            message: if snippet.is_empty() { status.to_string() } else { snippet },
        },
    }
}

fn map_cf_errors(
    status: StatusCode,
    retry_after: Option<std::time::Duration>,
    errors: &[CfApiError],
    resource_hint: &str,
) -> CloudError {
    let first = errors.first();
    let code = first.map(|e| e.code);
    let message = errors
        .iter()
        .map(|e| format!("[{}] {}", e.code, e.message))
        .collect::<Vec<_>>()
        .join("; ");
    let low = message.to_ascii_lowercase();

    if status == StatusCode::UNAUTHORIZED
        || status == StatusCode::FORBIDDEN
        || matches!(code, Some(9103 | 9106 | 9109 | 10000))
    {
        return CloudError::Auth { provider: PROVIDER_ID, message };
    }
    if status == StatusCode::TOO_MANY_REQUESTS || code == Some(971) {
        return CloudError::RateLimited { provider: PROVIDER_ID, retry_after, message };
    }
    if low.contains("quota") || low.contains("exceeded") || matches!(code, Some(1406 | 1417 | 10021)) {
        return CloudError::QuotaExceeded {
            provider: PROVIDER_ID,
            quota: resource_hint.to_string(),
            message,
        };
    }
    if status == StatusCode::NOT_FOUND || matches!(code, Some(7003 | 81044 | 10007)) {
        return CloudError::NotFound {
            provider: PROVIDER_ID,
            resource: format!("{resource_hint}: {message}"),
        };
    }
    if status == StatusCode::CONFLICT || matches!(code, Some(1406 | 81057 | 81058)) {
        return CloudError::Conflict { provider: PROVIDER_ID, message };
    }

    CloudError::Api {
        provider: PROVIDER_ID,
        status: status.as_u16(),
        code: code.map(|c| c.to_string()),
        message,
    }
}
