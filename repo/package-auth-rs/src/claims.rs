//! The claims of a verified ID token.

use serde::Deserialize;
use serde_json::{Map, Value};

/// The `aud` claim: one client, or several.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    /// One audience.
    One(String),
    /// Several audiences.
    Many(Vec<String>),
}

impl Audience {
    /// Whether `client_id` is one of the audiences.
    pub fn contains(&self, client_id: &str) -> bool {
        match self {
            Self::One(audience) => audience == client_id,
            Self::Many(audiences) => audiences.iter().any(|audience| audience == client_id),
        }
    }

    /// Whether there is more than one audience.
    pub fn is_many(&self) -> bool {
        matches!(self, Self::Many(audiences) if audiences.len() > 1)
    }
}

/// Who signed in, as the verified ID token says. The standard claims have getters; any other claim is read with
/// [`IdTokenClaims::claim`].
#[derive(Debug, Clone, Deserialize)]
pub struct IdTokenClaims {
    iss: String,
    sub: String,
    aud: Audience,
    exp: u64,
    #[serde(default)]
    iat: Option<u64>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    auth_time: Option<u64>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    given_name: Option<String>,
    #[serde(default)]
    family_name: Option<String>,
    #[serde(default)]
    picture: Option<String>,
    #[serde(default)]
    locale: Option<String>,
    #[serde(flatten)]
    other: Map<String, Value>,
}

impl IdTokenClaims {
    /// `iss`: the issuer.
    pub fn issuer(&self) -> &str {
        &self.iss
    }

    /// `sub`: the person's stable identifier at the issuer. Use it, never the e-mail, to recognize the person.
    pub fn subject(&self) -> &str {
        &self.sub
    }

    /// `aud`.
    pub fn audience(&self) -> &Audience {
        &self.aud
    }

    /// `exp`, in seconds since the epoch.
    pub fn expires_at(&self) -> u64 {
        self.exp
    }

    /// `iat`, in seconds since the epoch.
    pub fn issued_at(&self) -> u64 {
        // Verification refuses a token without `iat`.
        self.iat.unwrap_or_default()
    }

    /// `auth_time`: when the person last entered their password, in seconds since the epoch.
    pub fn auth_time(&self) -> Option<u64> {
        self.auth_time
    }

    /// `azp`.
    pub fn authorized_party(&self) -> Option<&str> {
        self.azp.as_deref()
    }

    /// `email`, with the `email` scope.
    pub fn email(&self) -> Option<&str> {
        self.email.as_deref()
    }

    /// `email_verified`.
    pub fn email_verified(&self) -> Option<bool> {
        self.email_verified
    }

    /// `name`, with the `profile` scope.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// `given_name`.
    pub fn given_name(&self) -> Option<&str> {
        self.given_name.as_deref()
    }

    /// `family_name`.
    pub fn family_name(&self) -> Option<&str> {
        self.family_name.as_deref()
    }

    /// `picture`.
    pub fn picture(&self) -> Option<&str> {
        self.picture.as_deref()
    }

    /// `locale`.
    pub fn locale(&self) -> Option<&str> {
        self.locale.as_deref()
    }

    /// Any other claim.
    pub fn claim(&self, name: &str) -> Option<&Value> {
        self.other.get(name)
    }

    pub(crate) fn has_issued_at(&self) -> bool {
        self.iat.is_some()
    }

    pub(crate) fn nonce(&self) -> Option<&str> {
        self.nonce.as_deref()
    }
}
