//! The authorization request: the address the browser is sent to, and what the application keeps until the
//! browser comes back.

use url::Url;

use crate::act_as::is_uuid;
use crate::pkce::Pkce;
use crate::{ActAsError, Error, ProviderMetadata, Secret};

/// Parameters the client sets itself, which [`AuthorizationOptions::param`] cannot override.
const RESERVED: [&str; 9] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "client_secret",
];

/// What one sign-in asks for, beyond the configuration.
#[derive(Debug, Clone, Default)]
#[must_use]
pub struct AuthorizationOptions {
    redirect_uri: Option<String>,
    scopes: Option<Vec<String>>,
    prompt: Option<String>,
    login_hint: Option<String>,
    extra: Vec<(String, String)>,
    act_as: Option<String>,
}

impl AuthorizationOptions {
    /// The redirect URI of this sign-in, instead of the configured one.
    pub fn redirect_uri(mut self, redirect_uri: impl Into<String>) -> Self {
        self.redirect_uri = Some(redirect_uri.into());
        self
    }

    /// The scopes of this sign-in, instead of the configured ones.
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = Some(scopes.into_iter().map(Into::into).collect());
        self
    }

    /// `prompt`, such as `login` to ask for the password again.
    pub fn prompt(mut self, prompt: impl Into<String>) -> Self {
        self.prompt = Some(prompt.into());
        self
    }

    /// `login_hint`: the account the person is expected to use.
    pub fn login_hint(mut self, hint: impl Into<String>) -> Self {
        self.login_hint = Some(hint.into());
        self
    }

    /// Any other parameter the issuer understands, such as `ui_locales`. The parameters the client sets itself
    /// (`state`, `nonce`, `code_challenge`…) are refused when the request is built.
    pub fn param(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra.push((name.into(), value.into()));
        self
    }

    /// A Log in as sign-in for the session `session`, the `session` of the launch address the Console opened: the
    /// browser goes to the [act-as endpoint](crate::ClientConfig::act_as_endpoint) instead of the authorization
    /// endpoint, and the scopes, `prompt`, `login_hint` and other parameters are not sent. A session that is not a
    /// UUID is refused with [`ActAsError::InvalidSession`].
    pub fn act_as(mut self, session: impl Into<String>) -> Self {
        self.act_as = Some(session.into());
        self
    }
}

/// A sign-in on its way: the address to send the browser to, and what to keep until it comes back.
#[derive(Debug)]
pub struct AuthorizationRequest {
    url: Url,
    pending: PendingAuthorization,
}

impl AuthorizationRequest {
    /// The address of the authorization endpoint with every parameter. It carries the `state`, the `nonce` and the
    /// PKCE challenge: do not log it.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// What the callback needs. Keep it for this browser only, such as in a sealed, HttpOnly cookie, and for a few
    /// minutes at most.
    pub fn pending(&self) -> &PendingAuthorization {
        &self.pending
    }

    /// The address and the pending sign-in, apart.
    pub fn into_parts(self) -> (Url, PendingAuthorization) {
        (self.url, self.pending)
    }
}

/// What the callback of one sign-in needs: the `state` and `nonce` sent, the PKCE verifier and the redirect URI.
/// Never shown by `Debug`.
#[derive(Clone)]
pub struct PendingAuthorization {
    state: Secret,
    nonce: Option<Secret>,
    verifier: Secret,
    redirect_uri: String,
    act_as_session: Option<String>,
}

impl PendingAuthorization {
    /// A pending sign-in restored from where the application kept it, such as a sealed cookie.
    pub fn restore(
        state: Secret,
        nonce: Option<Secret>,
        verifier: Secret,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            state,
            nonce,
            verifier,
            redirect_uri: redirect_uri.into(),
            act_as_session: None,
        }
    }

    /// The same sign-in, launched for the Log in as session `session`, as restored from where it was kept.
    pub fn for_act_as(mut self, session: impl Into<String>) -> Self {
        self.act_as_session = Some(session.into());
        self
    }

    /// The Log in as session the sign-in was launched for; `None` for a person's own sign-in.
    pub fn act_as_session(&self) -> Option<&str> {
        self.act_as_session.as_deref()
    }

    /// The `state` sent.
    pub fn state(&self) -> &Secret {
        &self.state
    }

    /// The `nonce` sent, when the scopes include `openid`.
    pub fn nonce(&self) -> Option<&Secret> {
        self.nonce.as_ref()
    }

    /// The PKCE verifier.
    pub fn verifier(&self) -> &Secret {
        &self.verifier
    }

    /// The redirect URI sent, which the code exchange repeats.
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }
}

impl std::fmt::Debug for PendingAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingAuthorization")
            .field("redirect_uri", &self.redirect_uri)
            .field("act_as_session", &self.act_as_session)
            .finish_non_exhaustive()
    }
}

/// Builds the request: PKCE `S256`, a fresh `state`, and a fresh `nonce` when the scopes include `openid`; for a
/// Log in as session, at `act_as_endpoint`, with the session and without scopes or `nonce`.
pub(crate) fn build(
    metadata: &ProviderMetadata,
    act_as_endpoint: Option<&Url>,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    options: &AuthorizationOptions,
) -> Result<AuthorizationRequest, Error> {
    if let Some(session) = &options.act_as {
        return build_act_as(act_as_endpoint, client_id, redirect_uri, session);
    }
    if let Some((name, _)) = options
        .extra
        .iter()
        .find(|(name, _)| RESERVED.contains(&name.as_str()))
    {
        return Err(Error::Configuration(format!(
            "the parameter {name} is set by the client itself"
        )));
    }
    let pkce = Pkce::generate()?;
    let state = Secret::random(32)?;
    let nonce = if scopes.iter().any(|scope| scope == "openid") {
        Some(Secret::random(32)?)
    } else {
        None
    };
    let mut url = metadata.authorization_endpoint().clone();
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri);
        // An app that asks for Organization access only names no scope: no `scope=` at all, which the Account
        // app refuses.
        if !scopes.is_empty() {
            query.append_pair("scope", &scopes.join(" "));
        }
        query
            .append_pair("state", state.expose())
            .append_pair("code_challenge", pkce.challenge())
            .append_pair("code_challenge_method", "S256");
        if let Some(nonce) = &nonce {
            query.append_pair("nonce", nonce.expose());
        }
        if let Some(prompt) = &options.prompt {
            query.append_pair("prompt", prompt);
        }
        if let Some(hint) = &options.login_hint {
            query.append_pair("login_hint", hint);
        }
        for (name, value) in &options.extra {
            query.append_pair(name, value);
        }
    }
    Ok(AuthorizationRequest {
        url,
        pending: PendingAuthorization {
            state,
            nonce,
            verifier: pkce.into_verifier(),
            redirect_uri: redirect_uri.to_string(),
            act_as_session: None,
        },
    })
}

/// The sign-in of the Log in as session `session`, whose code the Console gives at `endpoint`.
fn build_act_as(
    endpoint: Option<&Url>,
    client_id: &str,
    redirect_uri: &str,
    session: &str,
) -> Result<AuthorizationRequest, Error> {
    if !is_uuid(session) {
        return Err(ActAsError::InvalidSession.into());
    }
    let mut url = endpoint
        .ok_or_else(|| Error::Configuration("no act-as endpoint is configured".into()))?
        .clone();
    let pkce = Pkce::generate()?;
    let state = Secret::random(32)?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_challenge", pkce.challenge())
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", state.expose())
        .append_pair("session", session);
    Ok(AuthorizationRequest {
        url,
        pending: PendingAuthorization {
            state,
            nonce: None,
            verifier: pkce.into_verifier(),
            redirect_uri: redirect_uri.to_string(),
            act_as_session: Some(session.to_string()),
        },
    })
}

/// The redirect URI of one sign-in: the option's, else the configured one.
pub(crate) fn chosen_redirect<'a>(
    options: &'a AuthorizationOptions,
    configured: Option<&'a str>,
) -> Result<&'a str, Error> {
    options
        .redirect_uri
        .as_deref()
        .or(configured)
        .ok_or_else(|| Error::Configuration("no redirect URI is configured".into()))
}

/// The scopes of one sign-in: the option's, else the configured ones.
pub(crate) fn chosen_scopes<'a>(
    options: &'a AuthorizationOptions,
    configured: &'a [String],
) -> &'a [String] {
    options.scopes.as_deref().unwrap_or(configured)
}
