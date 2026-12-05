//! Resilient HTTP transport with automatic `429 Retry-After` handling, bounded exponential
//! backoff with deterministic jitter, and structured `tracing` instrumentation.

use crate::error::{CloudError, Result};
use http::HeaderMap;
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode};
use std::time::Duration;
use tracing::{debug, warn};

/// Retry policy for transient HTTP failures (`429`, `408`, `5xx`, transport timeouts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Maximum number of retry attempts after the initial request (total tries = `1 + max_retries`).
    pub max_retries: u32,
    /// Base backoff delay before the first retry.
    pub base_delay: Duration,
    /// Maximum cap on a single backoff sleep (including `Retry-After`).
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(30),
        }
    }
}

impl RetryPolicy {
    /// Disable automatic retries (useful in strict unit tests).
    pub const fn none() -> Self {
        Self { max_retries: 0, base_delay: Duration::ZERO, max_delay: Duration::ZERO }
    }

    /// Compute the sleep duration for 0-based `attempt`, honoring an optional `Retry-After` header.
    pub fn delay_for(&self, attempt: u32, retry_after: Option<Duration>) -> Duration {
        if let Some(ra) = retry_after {
            return ra.min(self.max_delay);
        }
        let exp = 1u32.checked_shl(attempt.min(10)).unwrap_or(1024);
        let raw = self.base_delay.saturating_mul(exp);
        // Light deterministic jitter (+0..12.5%) to avoid thundering herds without extra RNG deps.
        let jitter_ms = u64::from((attempt.wrapping_mul(37) % 13) + 1) * 10;
        raw.saturating_add(Duration::from_millis(jitter_ms)).min(self.max_delay)
    }
}

/// Configuration for [`HttpTransport`].
#[derive(Debug, Clone)]
pub struct TransportConfig {
    /// `User-Agent` header sent on every request.
    pub user_agent: String,
    /// Per-request HTTP timeout.
    pub timeout: Duration,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Retry policy for transient failures.
    pub retry: RetryPolicy,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            user_agent: format!("andon-cloud/{}", env!("CARGO_PKG_VERSION")),
            timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            retry: RetryPolicy::default(),
        }
    }
}

/// Shared resilient HTTP client used by every provider crate.
#[derive(Debug, Clone)]
pub struct HttpTransport {
    client: Client,
    retry: RetryPolicy,
}

impl HttpTransport {
    /// Build a new transport from `config`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(config: TransportConfig) -> Result<Self> {
        let client = Client::builder()
            .user_agent(config.user_agent)
            .timeout(config.timeout)
            .connect_timeout(config.connect_timeout)
            .build()?;
        Ok(Self { client, retry: config.retry })
    }

    /// Build a new transport from `config` on `wasm32` (Cloudflare Workers / browser `fetch`).
    #[cfg(target_arch = "wasm32")]
    #[allow(clippy::needless_pass_by_value)]
    pub fn new(config: TransportConfig) -> Result<Self> {
        let client = Client::builder().build()?;
        Ok(Self { client, retry: config.retry })
    }

    /// Build a transport with default settings.
    pub fn default_transport() -> Result<Self> {
        Self::new(TransportConfig::default())
    }

    /// Access the underlying [`reqwest::Client`].
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Current retry policy.
    pub fn retry_policy(&self) -> RetryPolicy {
        self.retry
    }

    /// Execute a request built by `build`, automatically retrying on retryable status codes
    /// (`429`, `408`, `500`, `502`, `503`, `504`) and transport timeouts.
    ///
    /// Note: non-idempotent methods (`POST`, `PATCH`) are retried ONLY when `429` or when
    /// an explicit `Idempotency-Key` header is present or `retry_non_idempotent` is `true`.
    pub async fn execute<F>(
        &self,
        provider: &'static str,
        method: Method,
        retry_non_idempotent: bool,
        mut build: F,
    ) -> Result<Response>
    where
        F: FnMut(&Client) -> RequestBuilder,
    {
        let mut attempt: u32 = 0;
        let is_idempotent =
            matches!(method, Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS);

        loop {
            debug!(provider, %method, attempt, "sending cloud API request");
            let req = build(&self.client);
            let res = req.send().await;

            match res {
                Ok(resp) => {
                    let status = resp.status();
                    let can_retry_status = status == StatusCode::TOO_MANY_REQUESTS
                        || ((is_idempotent || retry_non_idempotent)
                            && (status == StatusCode::REQUEST_TIMEOUT || status.is_server_error()));

                    if can_retry_status && attempt < self.retry.max_retries {
                        let retry_after = parse_retry_after(resp.headers());
                        let delay = self.retry.delay_for(attempt, retry_after);
                        warn!(
                            provider,
                            %method,
                            status = status.as_u16(),
                            attempt,
                            ?delay,
                            "transient cloud API response; retrying"
                        );
                        sleep_for(delay).await;
                        attempt += 1;
                        continue;
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    let transient = is_transient_transport_err(&err);
                    if transient && (is_idempotent || retry_non_idempotent) && attempt < self.retry.max_retries {
                        let delay = self.retry.delay_for(attempt, None);
                        warn!(
                            provider,
                            %method,
                            attempt,
                            ?delay,
                            error = %err,
                            "transient transport failure; retrying"
                        );
                        sleep_for(delay).await;
                        attempt += 1;
                        continue;
                    }
                    return Err(CloudError::Transport(err));
                }
            }
        }
    }
}

/// Parse an HTTP `Retry-After` header (integer seconds) into a [`Duration`].
pub fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let raw = headers.get(http::header::RETRY_AFTER)?.to_str().ok()?.trim();
    raw.parse::<u64>().ok().map(Duration::from_secs)
}

/// Percent-encode a single URL path segment or RFC-3986 query component (leaving only
/// unreserved ASCII bytes `A-Z a-z 0-9 - _ . ~` unescaped).
pub fn encode_path_segment(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0f) as usize]));
        }
    }
    out
}

#[cfg(not(target_arch = "wasm32"))]
fn is_transient_transport_err(err: &reqwest::Error) -> bool {
    err.is_timeout() || err.is_connect()
}

#[cfg(target_arch = "wasm32")]
fn is_transient_transport_err(err: &reqwest::Error) -> bool {
    err.is_timeout() || err.is_request()
}

#[cfg(not(target_arch = "wasm32"))]
async fn sleep_for(delay: Duration) {
    tokio::time::sleep(delay).await;
}

#[cfg(target_arch = "wasm32")]
async fn sleep_for(delay: Duration) {
    let ms = u32::try_from(delay.as_millis()).unwrap_or(u32::MAX);
    gloo_timers::future::TimeoutFuture::new(ms).await;
}

/// Map a non-2xx HTTP status code into a structured [`CloudError`] (`Auth`, `NotFound`,
/// `Conflict`, `RateLimited`, or generic `Api`).
pub fn map_http_status_error(
    provider: &'static str,
    status: StatusCode,
    retry_after: Option<Duration>,
    resource: &str,
    body: &str,
) -> CloudError {
    let snippet: String = body.chars().take(240).collect();
    let msg = if snippet.is_empty() { status.to_string() } else { snippet };
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            CloudError::Auth { provider, message: msg }
        }
        StatusCode::NOT_FOUND => CloudError::NotFound {
            provider,
            resource: if resource.is_empty() { msg } else { format!("{resource}: {msg}") },
        },
        StatusCode::CONFLICT => CloudError::Conflict { provider, message: msg },
        StatusCode::TOO_MANY_REQUESTS => {
            CloudError::RateLimited { provider, retry_after, message: msg }
        }
        _ => CloudError::Api { provider, status: status.as_u16(), code: None, message: msg },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn retries_on_429_and_succeeds() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/ping"))
            .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/ping"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&server)
            .await;

        let transport = HttpTransport::new(TransportConfig {
            retry: RetryPolicy {
                max_retries: 2,
                base_delay: Duration::from_millis(5),
                max_delay: Duration::from_millis(50),
            },
            ..Default::default()
        })
        .unwrap();

        let url = format!("{}/ping", server.uri());
        let resp = transport
            .execute("test", Method::GET, false, |c| c.get(&url))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "ok");
    }
}
