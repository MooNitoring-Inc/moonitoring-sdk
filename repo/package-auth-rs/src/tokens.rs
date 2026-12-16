//! The tokens the token endpoint issues.

use std::time::{Duration, SystemTime};

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::act_as::{ActAsAnswer, is_uuid};
use crate::{ActAs, Error, IdTokenClaims, Secret};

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
    /// The Organization the access token acts in (MooNitoring); absent when the person has several and chose none.
    #[serde(default)]
    active_organization: Option<Value>,
    /// Only for a Log in as session (MooNitoring).
    #[serde(default)]
    act_as: Option<ActAsAnswer>,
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
            active_organization: self
                .active_organization
                .as_ref()
                .and_then(Value::as_str)
                .filter(|organization| is_uuid(organization))
                .map(str::to_string),
            answered_act_as: self.act_as.map(|act_as| act_as.session),
            act_as: None,
            access_subject: None,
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
    active_organization: Option<String>,
    /// The session the answer's `act_as` named, before its token is verified.
    answered_act_as: Option<String>,
    act_as: Option<ActAs>,
    /// The person of a verified access token, for a sign-in without an ID token.
    access_subject: Option<String>,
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

    /// The Organization the access token acts in, as `access` said (`active_organization`, kept only when it is a
    /// UUID); `None` when the person belongs to several and has not chosen one yet: ask them, then
    /// [`Client::switch_organization`](crate::Client::switch_organization).
    pub fn active_organization(&self) -> Option<&str> {
        self.active_organization.as_deref()
    }

    /// Who signed in: the `sub` of the verified ID token; else, for a Log in as session, the person acted as; else,
    /// for an app that asks for Organization access only and gets no ID token, the `sub` of the verified access
    /// token. `None` when the tokens carry nobody this client could verify, such as an opaque access token.
    pub fn subject(&self) -> Option<&str> {
        self.claims
            .as_ref()
            .map(IdTokenClaims::subject)
            .or_else(|| self.act_as.as_ref().map(ActAs::subject))
            .or(self.access_subject.as_deref())
    }

    /// The Log in as session these tokens belong to, verified; `None` for a person's own sign-in.
    pub fn act_as(&self) -> Option<&ActAs> {
        self.act_as.as_ref()
    }

    /// Any other member of the token endpoint's answer.
    pub fn extra(&self, name: &str) -> Option<&Value> {
        self.other.get(name)
    }

    pub(crate) fn with_claims(mut self, claims: IdTokenClaims) -> Self {
        self.claims = Some(claims);
        self
    }

    pub(crate) fn answered_act_as(&self) -> Option<&str> {
        self.answered_act_as.as_deref()
    }

    pub(crate) fn with_access_subject(mut self, subject: String) -> Self {
        self.access_subject = Some(subject);
        self
    }

    pub(crate) fn with_act_as(mut self, act_as: ActAs) -> Self {
        self.act_as = Some(act_as);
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
            .field("active_organization", &self.active_organization)
            .field("act_as", &self.act_as)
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
            "refresh_token": "rt-secret",
            "active_organization": "6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f"
        }))
        .unwrap();
        let tokens = response.into_tokens(SystemTime::now()).unwrap();
        let shown = format!("{tokens:?}");
        assert!(!shown.contains("at-secret") && !shown.contains("rt-secret"));
        assert_eq!(
            tokens.active_organization(),
            Some("6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f")
        );
        assert_eq!(tokens.extra("active_organization"), None);
        assert!(!tokens.expires_within(Duration::from_secs(60)));
        assert!(tokens.expires_within(Duration::from_secs(901)));

        let response: TokenResponse = serde_json::from_value(serde_json::json!({
            "access_token": "at", "token_type": "mac"
        }))
        .unwrap();
        assert!(response.into_tokens(SystemTime::now()).is_err());
    }

    /// The Organization ids every package of the SDK accepts and drops.
    const ORGANIZATION_IDS: &str = include_str!("../../../testdata/organization-ids.json");

    #[test]
    fn an_active_organization_that_is_not_a_uuid_is_dropped() {
        let ids: Value = serde_json::from_str(ORGANIZATION_IDS).unwrap();
        let active = |id: &Value| {
            let response: TokenResponse = serde_json::from_value(serde_json::json!({
                "access_token": "at", "token_type": "Bearer", "active_organization": id
            }))
            .unwrap();
            response
                .into_tokens(SystemTime::now())
                .unwrap()
                .active_organization()
                .map(str::to_string)
        };
        for id in ids["valid"].as_array().unwrap() {
            assert_eq!(active(id).as_deref(), id.as_str(), "{id}");
        }
        for id in ids["invalid"].as_array().unwrap() {
            assert_eq!(active(id), None, "{id}");
        }
        assert_eq!(active(&Value::from(7)), None);
    }
}
