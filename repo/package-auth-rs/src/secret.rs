//! Values that must never be shown: tokens, codes, verifiers, `state`, `nonce` and client secrets.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroize;

use crate::Error;

/// A token or one-time value that must never appear in a log, an error message or `Debug` output.
///
/// Its `Debug` prints only that it is redacted and it has no `Display`, so a `{:?}` or a `tracing` field cannot
/// leak it by accident; the value is read with [`Secret::expose`] at the one place it is sent or stored. Its memory
/// is overwritten with zeros when it is dropped.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    /// Wraps a value, such as a client secret your application loads or a refresh token it kept.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// A new unguessable value: `bytes` random bytes of the operating system in URL-safe base64 without padding,
    /// which uses only the characters RFC 7636 allows in a PKCE verifier and needs no escaping in a query string.
    pub(crate) fn random(bytes: usize) -> Result<Self, Error> {
        let mut buffer = vec![0u8; bytes];
        getrandom::fill(&mut buffer).map_err(|_| Error::Random)?;
        let value = URL_SAFE_NO_PAD.encode(&buffer);
        buffer.zeroize();
        Ok(Self(value))
    }

    /// The value itself, to send it or to store it. Never log what this returns.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether `other` is the same value, compared in a time that does not depend on where they first differ.
    pub fn matches(&self, other: &str) -> bool {
        same_value(&self.0, other)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(redacted)")
    }
}

/// Compares two values in a time that does not depend on where they first differ, so that a caller who guesses a
/// `state` or a `nonce` learns nothing from how fast it is refused. The length is not secret: every value this
/// crate compares has a fixed length.
pub(crate) fn same_value(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_the_value() {
        let secret = Secret::new("a-very-secret-token");
        assert_eq!(format!("{secret:?}"), "Secret(redacted)");
        assert_eq!(secret.expose(), "a-very-secret-token");
    }

    #[test]
    fn values_are_compared_whole() {
        assert!(same_value("abc", "abc"));
        assert!(!same_value("abc", "abd"));
        assert!(!same_value("abc", "abcd"));
        assert!(!same_value("", "a"));
        assert!(Secret::new("abc").matches("abc"));
    }

    #[test]
    fn random_values_are_url_safe_and_differ() {
        let a = Secret::random(32).unwrap();
        let b = Secret::random(32).unwrap();
        assert_eq!(a.expose().len(), 43);
        assert_ne!(a.expose(), b.expose());
        assert!(
            a.expose()
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        );
    }
}
