//! Rich, structured error types shared across all `andon-cloud` provider crates.

use std::time::Duration;
use thiserror::Error;

/// Convenience result alias for all `andon-cloud` operations.
pub type Result<T> = std::result::Result<T, CloudError>;

/// Unified error type returned by every provider crate in `andon-cloud`.
#[derive(Debug, Error)]
pub enum CloudError {
    /// Authentication or authorization failed (`401` / `403`).
    #[error("{provider} authentication failed: {message}")]
    Auth {
        /// Provider identifier (for example `"cloudflare"`).
        provider: &'static str,
        /// Sanitized error message (never contains secret material).
        message: String,
    },

    /// The requested resource was not found (`404`).
    #[error("{provider} resource not found: {resource}")]
    NotFound {
        /// Provider identifier.
        provider: &'static str,
        /// Human-readable description of the missing resource.
        resource: String,
    },

    /// Resource conflict or duplicate (`409`).
    #[error("{provider} conflict: {message}")]
    Conflict {
        /// Provider identifier.
        provider: &'static str,
        /// Conflict explanation.
        message: String,
    },

    /// Provider rate limit hit (`429`).
    #[error("{provider} rate limited (retry after {retry_after:?}): {message}")]
    RateLimited {
        /// Provider identifier.
        provider: &'static str,
        /// Provider-supplied `Retry-After` hint, if any.
        retry_after: Option<Duration>,
        /// Error detail.
        message: String,
    },

    /// Account or zone quota exceeded (for example custom-hostname cap or plan limit).
    #[error("{provider} quota exceeded on {quota}: {message}")]
    QuotaExceeded {
        /// Provider identifier.
        provider: &'static str,
        /// Name of the exceeded quota.
        quota: String,
        /// Error detail.
        message: String,
    },

    /// Invalid caller input or configuration before making a network call.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Structured API error returned by the upstream provider.
    #[error("{provider} API error (HTTP {status}, code {code:?}): {message}")]
    Api {
        /// Provider identifier.
        provider: &'static str,
        /// HTTP status code.
        status: u16,
        /// Provider-specific numeric or string error code, if any.
        code: Option<String>,
        /// Upstream error message.
        message: String,
    },

    /// Underlying HTTP transport failure (DNS, TLS, timeout, connection reset).
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),

    /// Failed to serialize or deserialize JSON payloads.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Failed to build a request URL.
    #[error("invalid URL: {0}")]
    Url(#[from] url::ParseError),

    /// Requested capability is not supported by this provider.
    #[error("{provider} does not support capability: {capability}")]
    Unsupported {
        /// Provider identifier.
        provider: &'static str,
        /// Capability name.
        capability: &'static str,
    },
}

impl CloudError {
    /// Returns `true` when retrying the operation may succeed (rate limits, 5xx, transport timeouts).
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::RateLimited { .. } => true,
            Self::Api { status, .. } => *status == 408 || *status == 429 || *status >= 500,
            Self::Transport(err) => is_retryable_transport_err(err),
            _ => false,
        }
    }

    /// Returns `true` when this error is specifically an authentication/authorization failure.
    pub fn is_auth(&self) -> bool {
        matches!(self, Self::Auth { .. })
    }

    /// Returns `true` when the target resource was not found.
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound { .. })
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn is_retryable_transport_err(err: &reqwest::Error) -> bool {
    err.is_timeout() || err.is_connect() || err.is_request()
}

#[cfg(target_arch = "wasm32")]
fn is_retryable_transport_err(err: &reqwest::Error) -> bool {
    err.is_timeout() || err.is_request()
}
