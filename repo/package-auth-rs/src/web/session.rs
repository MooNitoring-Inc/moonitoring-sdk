//! The session a web app's server keeps for a signed-in person.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{Error, IdTokenError, Secret, Tokens};

/// The session as sealed.
#[derive(Serialize, Deserialize)]
pub(super) struct SealedSession {
    access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    email: Option<String>,
}

impl Drop for SealedSession {
    fn drop(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

/// A signed-in person's session on a web app's server: the tokens, which never reach the page, and who the person
/// is, from the verified ID token. Immutable: a refresh gives a new session. Never shown by `Debug`.
#[derive(Clone)]
pub struct WebSession {
    access_token: Secret,
    refresh_token: Option<Secret>,
    expires_at: Option<u64>,
    subject: String,
    name: Option<String>,
    email: Option<String>,
}

impl WebSession {
    /// The session of a finished sign-in. Its tokens must carry a verified ID token: the session is about a person.
    pub fn from_sign_in(tokens: &Tokens) -> Result<Self, Error> {
        let claims = tokens.id_token_claims().ok_or(IdTokenError::Missing)?;
        Ok(Self {
            access_token: tokens.access_token().clone(),
            refresh_token: tokens.refresh_token().cloned(),
            expires_at: tokens.expires_at().and_then(seconds),
            subject: claims.subject().to_string(),
            name: claims.name().map(str::to_string),
            email: claims.email().map(str::to_string),
        })
    }

    /// The same person with the tokens of a refresh: the new refresh token when the issuer rotated it, else the
    /// one kept. A refresh whose ID token names another person is refused.
    pub fn refreshed(&self, tokens: &Tokens) -> Result<Self, Error> {
        if let Some(claims) = tokens.id_token_claims()
            && claims.subject() != self.subject
        {
            return Err(IdTokenError::SubjectMismatch.into());
        }
        Ok(Self {
            access_token: tokens.access_token().clone(),
            refresh_token: tokens
                .refresh_token()
                .cloned()
                .or_else(|| self.refresh_token.clone()),
            expires_at: tokens.expires_at().and_then(seconds),
            ..self.clone()
        })
    }

    /// The access token, for the calls the server makes on the person's behalf.
    pub fn access_token(&self) -> &Secret {
        &self.access_token
    }

    /// The refresh token.
    pub fn refresh_token(&self) -> Option<&Secret> {
        self.refresh_token.as_ref()
    }

    /// Whether the access token expires within `margin`: refresh it before using it.
    pub fn needs_refresh(&self, margin: Duration) -> bool {
        self.expires_at.is_some_and(|at| {
            SystemTime::now()
                .checked_add(margin)
                .and_then(seconds)
                .is_none_or(|soon| soon >= at)
        })
    }

    /// `sub`: who the person is.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Their name, with the `profile` scope.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Their e-mail, with the `email` scope.
    pub fn email(&self) -> Option<&str> {
        self.email.as_deref()
    }

    pub(super) fn to_sealed(&self) -> SealedSession {
        SealedSession {
            access_token: self.access_token.expose().to_string(),
            refresh_token: self
                .refresh_token
                .as_ref()
                .map(|token| token.expose().to_string()),
            expires_at: self.expires_at,
            subject: self.subject.clone(),
            name: self.name.clone(),
            email: self.email.clone(),
        }
    }

    pub(super) fn from_sealed(sealed: SealedSession) -> Self {
        Self {
            access_token: Secret::new(sealed.access_token.as_str()),
            refresh_token: sealed.refresh_token.as_deref().map(Secret::new),
            expires_at: sealed.expires_at,
            subject: sealed.subject.clone(),
            name: sealed.name.clone(),
            email: sealed.email.clone(),
        }
    }
}

impl std::fmt::Debug for WebSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSession")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

fn seconds(at: SystemTime) -> Option<u64> {
    at.duration_since(UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs())
}
