//! Unified pagination primitives supporting both cursor-based and page-number APIs.

use serde::{Deserialize, Serialize};

/// Opaque pagination token returned by a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PageToken {
    /// Cursor string (used by Railway, Vercel, Sentry, Neon, AWS).
    Cursor(String),
    /// 1-based page number (used by Cloudflare v4).
    PageNumber(u32),
}

/// Request parameters for a single paginated API call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRequest {
    /// Maximum items per page.
    pub per_page: Option<u32>,
    /// Continuation token from a previous [`Page`].
    pub token: Option<PageToken>,
}

/// A single page of results plus optional continuation metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    /// Items returned on this page.
    pub items: Vec<T>,
    /// Token to fetch the next page, if more items exist.
    pub next: Option<PageToken>,
    /// Total item count reported by the provider, when available.
    pub total_count: Option<u64>,
}

impl<T> Page<T> {
    /// Construct a single terminal page with no further continuation.
    pub fn single(items: Vec<T>) -> Self {
        let total = u64::try_from(items.len()).ok();
        Self { items, next: None, total_count: total }
    }

    /// Returns `true` if another page is available.
    pub fn has_more(&self) -> bool {
        self.next.is_some()
    }
}
