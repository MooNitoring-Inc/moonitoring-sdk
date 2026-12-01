//! The authorization request: the address the browser is sent to, and what the application keeps until the
//! browser comes back.

use url::Url;

use crate::pkce::Pkce;
use crate::{Error, ProviderMetadata, Secret};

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
        }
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
            .finish_non_exhaustive()
    }
}

/// Builds the request: PKCE `S256`, a fresh `state`, and a fresh `nonce` when the scopes include `openid`.
pub(crate) fn build(
    metadata: &ProviderMetadata,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    options: &AuthorizationOptions,
) -> Result<AuthorizationRequest, Error> {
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
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", &scopes.join(" "))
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
