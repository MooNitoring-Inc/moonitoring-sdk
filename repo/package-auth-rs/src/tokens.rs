//! The tokens the token endpoint issues.

use std::time::{Duration, SystemTime};

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{Error, IdTokenClaims, Secret};

/// The token endpoint's answer (RFC 6749, section 5.1), as received.
#[derive(Deserialize)]
pub(crate) struct TokenResponse {
    access_token: String,
    token_type: String,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(flatten)]
    other: Map<String, Value>,
}

impl TokenResponse {
    /// The tokens, received at `now`, without their ID token's claims yet.
    pub(crate) fn into_tokens(self, now: SystemTime) -> Result<Tokens, Error> {
        if !self.token_type.eq_ignore_ascii_case("bearer") {
            return Err(Error::InvalidResponse {
                endpoint: "token",
                detail: "the token type is not Bearer".into(),
            });
        }
        if self.access_token.is_empty() {
            return Err(Error::InvalidResponse {
                endpoint: "token",
                detail: "the access token is empty".into(),
            });
        }
        Ok(Tokens {
            access_token: Secret::new(self.access_token),
            refresh_token: self.refresh_token.map(Secret::new),
            id_token: self.id_token.map(Secret::new),
            expires_at: self
                .expires_in
                .map(|seconds| now + Duration::from_secs(seconds)),
            scope: self.scope,
            claims: None,
            other: self.other,
        })
    }
}

/// The tokens of a sign-in or a refresh. Never shown by `Debug`.
#[derive(Clone)]
pub struct Tokens {
    access_token: Secret,
    refresh_token: Option<Secret>,
    id_token: Option<Secret>,
    expires_at: Option<SystemTime>,
    scope: Option<String>,
    claims: Option<IdTokenClaims>,
    other: Map<String, Value>,
}

impl Tokens {
    /// The access token, for `Authorization: Bearer`.
    pub fn access_token(&self) -> &Secret {
        &self.access_token
    }

    /// The refresh token, when one was issued. Keep it where only this application reads it: the operating
    /// system's credential store, or the server's session.
    pub fn refresh_token(&self) -> Option<&Secret> {
        self.refresh_token.as_ref()
    }

    /// The ID token as received.
    pub fn id_token(&self) -> Option<&Secret> {
        self.id_token.as_ref()
    }

    /// The claims of the ID token, verified.
    pub fn id_token_claims(&self) -> Option<&IdTokenClaims> {
        self.claims.as_ref()
    }

    /// When the access token expires, when the issuer said.
    pub fn expires_at(&self) -> Option<SystemTime> {
        self.expires_at
    }

    /// Whether the access token expires within `margin` from now: time to refresh it.
    pub fn expires_within(&self, margin: Duration) -> bool {
        self.expires_at
            .is_some_and(|at| SystemTime::now() + margin >= at)
    }

    /// The scopes granted, when the issuer said.
    pub fn scopes(&self) -> impl Iterator<Item = &str> {
        self.scope.as_deref().unwrap_or("").split_whitespace()
    }

    /// Any other member of the token endpoint's answer.
    pub fn extra(&self, name: &str) -> Option<&Value> {
        self.other.get(name)
    }

    pub(crate) fn with_claims(mut self, claims: IdTokenClaims) -> Self {
        self.claims = Some(claims);
        self
    }
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens")
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("has_id_token", &self.id_token.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_bearer_tokens_are_accepted_and_debug_shows_none() {
        let response: TokenResponse = serde_json::from_value(serde_json::json!({
            "access_token": "at-secret", "token_type": "Bearer", "expires_in": 900,
            "refresh_token": "rt-secret", "active_organization": "o1"
        }))
        .unwrap();
        let tokens = response.into_tokens(SystemTime::now()).unwrap();
        let shown = format!("{tokens:?}");
        assert!(!shown.contains("at-secret") && !shown.contains("rt-secret"));
        assert_eq!(
            tokens.extra("active_organization"),
            Some(&Value::from("o1"))
        );
        assert!(!tokens.expires_within(Duration::from_secs(60)));
        assert!(tokens.expires_within(Duration::from_secs(901)));

        let response: TokenResponse = serde_json::from_value(serde_json::json!({
            "access_token": "at", "token_type": "mac"
        }))
        .unwrap();
        assert!(response.into_tokens(SystemTime::now()).is_err());
    }
}
