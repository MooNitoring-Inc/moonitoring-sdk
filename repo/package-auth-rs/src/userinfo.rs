//! The userinfo answer (OpenID Connect Core, section 5.3).

use serde::Deserialize;
use serde_json::{Map, Value};

/// The person's claims, as the userinfo endpoint gives them for an access token.
#[derive(Debug, Clone, Deserialize)]
pub struct UserInfo {
    sub: String,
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

impl UserInfo {
    /// `sub`: the person's stable identifier.
    pub fn subject(&self) -> &str {
        &self.sub
    }

    /// `email`.
    pub fn email(&self) -> Option<&str> {
        self.email.as_deref()
    }

    /// `email_verified`.
    pub fn email_verified(&self) -> Option<bool> {
        self.email_verified
    }

    /// `name`.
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
}
