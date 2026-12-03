//! Zero-leak secret wrapper backed by [`zeroize`].

use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A sensitive credential (API token, secret key, database password) that:
/// - **Zeroizes** its heap buffer automatically when dropped.
/// - **Redacts** itself as `[REDACTED]` in [`fmt::Debug`] and [`fmt::Display`].
/// - Deliberately does **not** implement `serde::Serialize` so secrets cannot accidentally
///   leak into logs, plan diffs, or audit trails.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    /// Wrap a secret string value.
    pub fn new(value: impl Into<String>) -> Self {
        Self { inner: value.into() }
    }

    /// Expose the raw secret strictly at the authentication boundary (for example, building
    /// an HTTP `Authorization` header).
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    /// Returns `true` if the underlying secret is empty or whitespace-only.
    pub fn is_blank(&self) -> bool {
        self.inner.trim().is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretString {
    /// Constant-length-aware equality comparison for test assertions.
    fn eq(&self, other: &Self) -> bool {
        let a = self.inner.as_bytes();
        let b = other.inner.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }
}

impl Eq for SecretString {}

#[cfg(test)]
mod tests {
    use super::SecretString;

    #[test]
    fn secret_never_appears_in_debug_or_display() {
        let s = SecretString::new("super-secret-token-123");
        assert_eq!(format!("{s}"), "[REDACTED]");
        assert_eq!(format!("{s:?}"), "SecretString([REDACTED])");
        assert!(!format!("{s:?}").contains("super-secret"));
        assert_eq!(s.expose_secret(), "super-secret-token-123");
    }
}
