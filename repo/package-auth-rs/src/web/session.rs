//! The session a web app's server keeps for a signed-in person.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroize;

use crate::{ActAs, ActAsError, Error, IdTokenError, Secret, TokenTypeHint, Tokens};

/// A Log in as session as sealed; its person is the session's subject.
#[derive(Serialize, Deserialize)]
pub(super) struct SealedActAs {
    session: String,
    actor: String,
    ends_at: u64,
}

/// The session as sealed. The optional members are values a session may not have; a session sealed in another shape
/// does not open.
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_organization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    act_as: Option<SealedActAs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_data: Option<Value>,
    /// Whether the person came from the access token, so that every renewal must name them again. Required: a
    /// session sealed without it does not open, and the person signs in again.
    subject_from_access_token: bool,
}

impl Drop for SealedSession {
    fn drop(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

/// A signed-in person's session on a web app's server: the tokens, which never reach the page, who the person is
/// (from the verified ID token), the Organization the tokens act in and, for a member of staff who logged in as the
/// person, the Log in as session. Immutable: a refresh gives a new session. Never shown by `Debug`.
#[derive(Clone)]
pub struct WebSession {
    access_token: Secret,
    refresh_token: Option<Secret>,
    expires_at: Option<u64>,
    subject: String,
    name: Option<String>,
    email: Option<String>,
    active_organization: Option<String>,
    act_as: Option<ActAs>,
    app_data: Option<Value>,
    subject_from_access_token: bool,
}

impl WebSession {
    /// The session of a finished sign-in, about the person [`Tokens::subject`] names: from the verified ID token,
    /// or, for an app that asks for Organization access only, from the verified access token; tokens that name
    /// nobody are refused. Name and e-mail come from the ID token only. The tokens of a Log in as session name the
    /// person in their verified access token; the session has no refresh token and ends with the Log in as session.
    pub fn from_sign_in(tokens: &Tokens) -> Result<Self, Error> {
        let subject = tokens.subject().ok_or(IdTokenError::Missing)?.to_string();
        let claims = tokens.id_token_claims();
        let expires_at = tokens.expires_at().and_then(seconds);
        let expires_at = match tokens.act_as() {
            Some(act_as) => {
                Some(expires_at.map_or(act_as.ends_at(), |at| at.min(act_as.ends_at())))
            }
            None => expires_at,
        };
        let name = claims.and_then(|claims| claims.name()).map(str::to_string);
        let email = claims.and_then(|claims| claims.email()).map(str::to_string);
        Ok(Self {
            access_token: tokens.access_token().clone(),
            refresh_token: if tokens.act_as().is_some() {
                None
            } else {
                tokens.refresh_token().cloned()
            },
            expires_at,
            subject,
            name,
            email,
            active_organization: tokens.active_organization().map(str::to_string),
            act_as: tokens.act_as().cloned(),
            app_data: None,
            subject_from_access_token: claims.is_none() && tokens.act_as().is_none(),
        })
    }

    /// The same person with the tokens of a refresh or of a switch of Organization: the new refresh token when the
    /// issuer rotated it, else the one kept, and the Organization the new tokens act in. A refresh whose ID token
    /// names another person (ID token or access token) is refused, and so is one that names nobody when the
    /// session's person came from the access token, and any for a Log in as session, which is never renewed. The
    /// app's data stays.
    pub fn refreshed(&self, tokens: &Tokens) -> Result<Self, Error> {
        if self.act_as.is_some() {
            return Err(ActAsError::Ended.into());
        }
        match tokens.subject() {
            Some(subject) if subject != self.subject => {
                return Err(IdTokenError::SubjectMismatch.into());
            }
            None if self.subject_from_access_token => {
                return Err(IdTokenError::SubjectMismatch.into());
            }
            _ => {}
        }
        Ok(Self {
            access_token: tokens.access_token().clone(),
            refresh_token: tokens
                .refresh_token()
                .cloned()
                .or_else(|| self.refresh_token.clone()),
            expires_at: tokens.expires_at().and_then(seconds),
            active_organization: tokens.active_organization().map(str::to_string),
            ..self.clone()
        })
    }

    /// The same session after a renewal whose answer could not be verified because the issuer's keys could not be
    /// fetched ([`Error::KeysUnavailable`] with its tokens): the new refresh token, since the one sent is spent, and
    /// the access token marked to renew, so that the next request renews again and verifies. Seal it at once.
    pub fn keep_rotated_refresh_token(&self, tokens: &Tokens) -> Self {
        Self {
            refresh_token: tokens
                .refresh_token()
                .cloned()
                .or_else(|| self.refresh_token.clone()),
            expires_at: Some(0),
            ..self.clone()
        }
    }

    /// The same session with `data` of the application, such as the id of this sign-in, kept with the tokens in the
    /// sealed cookie and through every renewal. Keep it small: the whole sealed session must fit in a cookie, and
    /// [`CookieSealer::seal_session`](super::CookieSealer::seal_session) refuses one that does not.
    pub fn with_app_data<T: Serialize>(&self, data: &T) -> Result<Self, Error> {
        let data = serde_json::to_value(data)
            .map_err(|error| Error::Configuration(format!("the app data: {error}")))?;
        Ok(Self {
            app_data: Some(data),
            ..self.clone()
        })
    }

    /// The application's data, read as `T`; `None` when there is none or it is not a `T`.
    pub fn app_data<T: DeserializeOwned>(&self) -> Option<T> {
        self.app_data
            .as_ref()
            .and_then(|data| T::deserialize(data).ok())
    }

    /// The Organization the access token acts in; `None` while the person, who belongs to several, has not chosen.
    pub fn active_organization(&self) -> Option<&str> {
        self.active_organization.as_deref()
    }

    /// The Log in as session, when a member of staff is acting as the person: show a banner on every page that
    /// names who is acting and when it ends. Its Organization is fixed at launch.
    pub fn act_as(&self) -> Option<&ActAs> {
        self.act_as.as_ref()
    }

    /// Whether this is a Log in as session that has ended: it is never renewed, so its token is useless and the
    /// session is over. A person's own session never ends this way; it is renewed.
    pub fn has_ended(&self) -> bool {
        self.act_as.as_ref().is_some_and(|act_as| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(true, |now| now.as_secs() >= act_as.ends_at())
        })
    }

    /// What to revoke at sign-out (RFC 7009): the refresh token, which ends the chain; for a Log in as session, which
    /// has none, the access token, which ends the session at the issuer ("End"). `None` when there is nothing.
    pub fn revocation(&self) -> Option<(&Secret, TokenTypeHint)> {
        match (&self.refresh_token, &self.act_as) {
            (Some(refresh_token), None) => Some((refresh_token, TokenTypeHint::RefreshToken)),
            (_, Some(_)) => Some((&self.access_token, TokenTypeHint::AccessToken)),
            (None, None) => None,
        }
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
            active_organization: self.active_organization.clone(),
            act_as: self.act_as.as_ref().map(|act_as| SealedActAs {
                session: act_as.session().to_string(),
                actor: act_as.actor().to_string(),
                ends_at: act_as.ends_at(),
            }),
            app_data: self.app_data.clone(),
            subject_from_access_token: self.subject_from_access_token,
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
            active_organization: sealed.active_organization.clone(),
            act_as: sealed.act_as.as_ref().map(|act_as| {
                ActAs::restore(
                    act_as.session.clone(),
                    sealed.subject.clone(),
                    act_as.actor.clone(),
                    act_as.ends_at,
                )
            }),
            app_data: sealed.app_data.clone(),
            subject_from_access_token: sealed.subject_from_access_token,
        }
    }
}

impl std::fmt::Debug for WebSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSession")
            .field("expires_at", &self.expires_at)
            .field("active_organization", &self.active_organization)
            .field("act_as", &self.act_as)
            .field("has_app_data", &self.app_data.is_some())
            .finish_non_exhaustive()
    }
}

fn seconds(at: SystemTime) -> Option<u64> {
    at.duration_since(UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs())
}
