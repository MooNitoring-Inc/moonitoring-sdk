//! The client: discovery once, then sign-ins, refreshes, revocations and userinfo.

use std::time::SystemTime;

use url::Url;

use crate::access_token::{self, Path, Refused, is_jwt};
use crate::act_as::{self, is_uuid};
use crate::authorization::{self, chosen_redirect, chosen_scopes};
use crate::discovery::safe_endpoint;
use crate::http::{self, Auth, Http};
use crate::id_token::{self, Expected};
use crate::jwks::{JwksCache, Lookup};
use crate::tokens::TokenResponse;
use crate::{
    ActAsError, AuthorizationOptions, AuthorizationRequest, CallbackParams, ClientConfig, Error,
    IdTokenClaims, IdTokenError, Issuer, PendingAuthorization, ProviderMetadata,
    RotatedRefreshToken, Secret, Tokens, UserInfo, callback,
};

/// Which kind of token is revoked (RFC 7009, section 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenTypeHint {
    /// A refresh token: revoking it ends the session, and an issuer may revoke its access tokens with it.
    RefreshToken,
    /// An access token.
    AccessToken,
}

impl TokenTypeHint {
    fn as_str(self) -> &'static str {
        match self {
            Self::RefreshToken => "refresh_token",
            Self::AccessToken => "access_token",
        }
    }
}

/// A client of one issuer, built with [`Client::discover`]. Cheap to share behind an `Arc`: it keeps one HTTP
/// connection pool and the issuer's keys.
pub struct Client {
    config: ClientConfig,
    metadata: ProviderMetadata,
    act_as_endpoint: Option<Url>,
    http: Http,
    keys: JwksCache,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("client_id", &self.config.client_id())
            .field("issuer", &self.metadata.issuer())
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Reads the issuer's metadata and builds the client. The document must name the configured issuer exactly.
    pub async fn discover(config: ClientConfig) -> Result<Self, Error> {
        let http = Self::http_of(&config)?;
        let metadata = crate::discovery::discover(&http, config.issuer_of()).await?;
        Self::built(config, metadata, http)
    }

    /// Builds the client with metadata the application keeps itself instead of discovering it
    /// ([`ProviderMetadata::from_json`]), for a server that reaches the issuer's endpoints at an address of its own
    /// while the tokens keep the issuer's name. The document is checked as a discovered one: it names the configured
    /// issuer exactly, and only `https` endpoints, and must announce `iss` in its answers
    /// (`authorization_response_iss_parameter_supported`). Nothing is fetched now.
    pub fn with_metadata(config: ClientConfig, metadata: ProviderMetadata) -> Result<Self, Error> {
        // The callback's `iss` is what ties an answer to this issuer (RFC 9207): metadata the application wrote
        // must announce it, so that an answer without one is refused.
        if !metadata.authorization_response_iss_parameter_supported() {
            return Err(Error::Discovery(
                "the given metadata must announce authorization_response_iss_parameter_supported"
                    .into(),
            ));
        }
        let http = Self::http_of(&config)?;
        let metadata = metadata.check(config.issuer_of())?;
        Self::built(config, metadata, http)
    }

    fn http_of(config: &ClientConfig) -> Result<Http, Error> {
        Http::build(
            config.http_timeout(),
            config.extra_headers(),
            config.source().cloned(),
        )
    }

    fn built(config: ClientConfig, metadata: ProviderMetadata, http: Http) -> Result<Self, Error> {
        let act_as_endpoint = match config.act_as_address() {
            None => None,
            Some(address) => {
                let url = Url::parse(address).map_err(|_| {
                    Error::Configuration("the act-as endpoint is not an absolute URL".into())
                })?;
                if !safe_endpoint(config.issuer_of(), &url) || !url.username().is_empty() {
                    return Err(Error::Configuration(
                        "the act-as endpoint must use https (or http on a loopback address)".into(),
                    ));
                }
                Some(url)
            }
        };
        let keys = JwksCache::new(
            metadata.jwks_uri().cloned(),
            config.keys_age(),
            config.http_timeout(),
        );
        Ok(Self {
            config,
            metadata,
            act_as_endpoint,
            http,
            keys,
        })
    }

    /// The issuer's metadata.
    pub fn metadata(&self) -> &ProviderMetadata {
        &self.metadata
    }

    /// The issuer.
    pub fn issuer(&self) -> &Issuer {
        self.config.issuer_of()
    }

    /// The client id.
    pub fn client_id(&self) -> &str {
        self.config.client_id()
    }

    /// Starts a sign-in: the address to send the browser to, with PKCE `S256`, a fresh `state` and, when the scopes
    /// include `openid`, a fresh `nonce`; and what to keep until the browser comes back. With
    /// [`AuthorizationOptions::act_as`], the sign-in of a Log in as session, at the act-as endpoint.
    pub fn authorization_request(
        &self,
        options: AuthorizationOptions,
    ) -> Result<AuthorizationRequest, Error> {
        let redirect_uri = chosen_redirect(&options, self.config.registered_redirect_uri())?;
        let scopes = chosen_scopes(&options, self.config.scope_list());
        authorization::build(
            &self.metadata,
            self.act_as_endpoint.as_ref(),
            self.config.client_id(),
            redirect_uri,
            scopes,
            &options,
        )
    }

    /// Finishes a sign-in when the browser comes back: checks the answer (`state` in constant time, `iss` as RFC
    /// 9207 asks, the error the person or the issuer gave), exchanges the code with the PKCE verifier, and verifies
    /// the ID token with the sign-in's `nonce`. An ID token is required when the sign-in sent a `nonce`.
    ///
    /// A Log in as sign-in must come back with the token of its session, and any other with a person's own: the
    /// session's access token is verified (the issuer's signature, this app, this session, the member of staff in
    /// `act`) and given as [`Tokens::act_as`]. It has no refresh token and, today, no ID token.
    ///
    /// A person's sign-in that asked for no `openid` (an app with Organization access only) gets no ID token: its
    /// access token, when it is a JWT, is verified as an Organization token of this issuer for this app, and its
    /// `sub` becomes [`Tokens::subject`]; one that is not valid is refused with [`Error::InvalidAccessToken`].
    pub async fn finish_sign_in(
        &self,
        pending: &PendingAuthorization,
        callback: &CallbackParams,
    ) -> Result<Tokens, Error> {
        let code = callback::check(pending, callback, &self.metadata)?;
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code.expose()),
            ("redirect_uri", pending.redirect_uri()),
            ("code_verifier", pending.verifier().expose()),
        ];
        // The keys first: once the code is exchanged, verifying its answer must not depend on the network.
        self.keys.prepare(&self.http).await?;
        let tokens = self.token_request(&form).await?;
        let kept = tokens.clone();
        self.verified_sign_in(pending, tokens)
            .await
            .map_err(|error| with_tokens(error, kept))
    }

    /// The answer to a sign-in's code, verified: the Log in as session, the ID token, else the access token.
    async fn verified_sign_in(
        &self,
        pending: &PendingAuthorization,
        tokens: Tokens,
    ) -> Result<Tokens, Error> {
        let tokens = match (pending.act_as_session(), tokens.answered_act_as()) {
            (None, None) => tokens,
            (None, Some(_)) => return Err(ActAsError::Unexpected.into()),
            (Some(_), None) => return Err(ActAsError::Missing.into()),
            (Some(launched), Some(answered)) if launched != answered => {
                return Err(ActAsError::SessionMismatch.into());
            }
            (Some(launched), Some(_)) => {
                let verified = act_as::verify(
                    tokens.access_token(),
                    launched,
                    tokens.active_organization(),
                    &self.expected(None),
                    &self.keys,
                    &self.http,
                )
                .await?;
                tokens.with_act_as(verified)
            }
        };
        match (tokens.id_token().cloned(), pending.nonce()) {
            (Some(id_token), nonce) => {
                let claims = self.verify(&id_token, nonce).await?;
                Ok(tokens.with_claims(claims))
            }
            (None, Some(_)) => Err(IdTokenError::Missing.into()),
            (None, None) => self.with_access_subject(tokens).await,
        }
    }

    /// The tokens of a person's sign-in without an ID token, with the subject of their access token once it is
    /// verified as an Organization token of this issuer for this app. An opaque token is left as it is.
    async fn with_access_subject(&self, tokens: Tokens) -> Result<Tokens, Error> {
        if tokens.act_as().is_some() || !is_jwt(tokens.access_token().expose()) {
            return Ok(tokens);
        }
        let verified = access_token::verify(
            tokens.access_token(),
            tokens.active_organization(),
            Path::Person,
            &self.expected(None),
            &self.keys,
            &self.http,
        )
        .await;
        match verified {
            Ok(verified) => Ok(tokens.with_access_subject(verified.subject)),
            Err(Refused::Invalid) => Err(Error::InvalidAccessToken),
            Err(Refused::Unavailable(error)) => Err(error),
        }
    }

    /// Renews the tokens with a refresh token. The issuer may rotate it: keep the one the answer carries, when it
    /// carries one. A new ID token, when given, is verified; without one, the access token is, as at the sign-in.
    pub async fn refresh(&self, refresh_token: &Secret) -> Result<Tokens, Error> {
        self.refresh_with(refresh_token, &[]).await
    }

    /// Moves the person's tokens to another of their Organizations: a refresh that names it (`organization_id`). The
    /// refresh token is rotated, so keep the new one. When the issuer refuses, the old tokens are still good: the
    /// refusal is an [`Error::OAuth`] whose [`kind`](crate::OAuthError::kind) is
    /// [`OrganizationNotAdmitted`](crate::OAuthErrorKind::OrganizationNotAdmitted), with its
    /// [`refusal`](crate::OAuthError::refusal). An id that is not a UUID is refused before anything is sent.
    pub async fn switch_organization(
        &self,
        refresh_token: &Secret,
        organization_id: &str,
    ) -> Result<Tokens, Error> {
        if !is_uuid(organization_id) {
            return Err(Error::Configuration(
                "the Organization id is not a UUID".into(),
            ));
        }
        self.refresh_with(refresh_token, &[("organization_id", organization_id)])
            .await
    }

    /// [`Client::refresh`] with other parameters the issuer understands, such as `scope` to ask for less.
    pub async fn refresh_with(
        &self,
        refresh_token: &Secret,
        params: &[(&str, &str)],
    ) -> Result<Tokens, Error> {
        if params.iter().any(|(name, _)| {
            matches!(
                *name,
                "grant_type" | "refresh_token" | "client_id" | "client_secret"
            )
        }) {
            return Err(Error::Configuration(
                "a refresh parameter is set by the client itself".into(),
            ));
        }
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.expose()),
        ];
        form.extend_from_slice(params);
        // The keys first: the refresh token is rotated by the answer, so verifying it must not depend on the network.
        self.keys.prepare(&self.http).await?;
        let tokens = self.token_request(&form).await?;
        let kept = tokens.clone();
        self.verified_renewal(tokens)
            .await
            .map_err(|error| with_tokens(error, kept))
    }

    /// The answer to a refresh, verified: never a Log in as token, the ID token, else the access token.
    async fn verified_renewal(&self, tokens: Tokens) -> Result<Tokens, Error> {
        if tokens.answered_act_as().is_some() {
            // A renewal is a person's: a Log in as session has no refresh token.
            return Err(ActAsError::Unexpected.into());
        }
        match tokens.id_token().cloned() {
            Some(id_token) => {
                let claims = self.verify(&id_token, None).await?;
                Ok(tokens.with_claims(claims))
            }
            None => self.with_access_subject(tokens).await,
        }
    }

    /// Revokes a token (RFC 7009), such as the refresh token at sign-out. An issuer answers success for a token it
    /// does not know, so revoking twice is harmless.
    pub async fn revoke(&self, token: &Secret, hint: TokenTypeHint) -> Result<(), Error> {
        let endpoint = self
            .metadata
            .revocation_endpoint()
            .ok_or_else(|| Error::Configuration("the issuer has no revocation endpoint".into()))?;
        let mut form = vec![
            ("token", token.expose()),
            ("token_type_hint", hint.as_str()),
        ];
        let auth = self.client_auth(&mut form);
        let answer = self
            .http
            .post_form("revocation", endpoint, &form, auth)
            .await?;
        if (200..300).contains(&answer.status) {
            Ok(())
        } else {
            Err(http::error_of("revocation", &answer))
        }
    }

    /// The person's claims from the userinfo endpoint, for an access token.
    pub async fn userinfo(&self, access_token: &Secret) -> Result<UserInfo, Error> {
        let endpoint = self
            .metadata
            .userinfo_endpoint()
            .ok_or_else(|| Error::Configuration("the issuer has no userinfo endpoint".into()))?;
        self.http
            .get_json("userinfo", endpoint, Auth::Bearer(access_token))
            .await
    }

    /// [`Client::userinfo`], refused unless it is about `subject`, the `sub` of the sign-in's ID token (OpenID
    /// Connect Core, section 5.3.4).
    pub async fn userinfo_of(
        &self,
        access_token: &Secret,
        subject: &str,
    ) -> Result<UserInfo, Error> {
        let info = self.userinfo(access_token).await?;
        if info.subject() == subject {
            Ok(info)
        } else {
            Err(IdTokenError::SubjectMismatch.into())
        }
    }

    /// Verifies an ID token: its signature with the issuer's keys, `iss`, `aud`, `azp`, `exp`, `nbf`, `iat` and,
    /// when given, the `nonce` of the sign-in.
    pub async fn verify_id_token(
        &self,
        id_token: &Secret,
        nonce: Option<&Secret>,
    ) -> Result<IdTokenClaims, Error> {
        self.keys.prepare(&self.http).await?;
        let expected = Expected {
            lookup: Lookup::Held {
                max_stale: self.config.keys_staleness(),
            },
            ..self.expected(nonce)
        };
        id_token::verify(id_token, &expected, &self.keys, &self.http).await
    }

    async fn verify(
        &self,
        id_token: &Secret,
        nonce: Option<&Secret>,
    ) -> Result<IdTokenClaims, Error> {
        id_token::verify(id_token, &self.expected(nonce), &self.keys, &self.http).await
    }

    fn expected<'a>(&'a self, nonce: Option<&'a Secret>) -> Expected<'a> {
        Expected {
            issuer: self.metadata.issuer(),
            client_id: self.config.client_id(),
            nonce,
            algorithms: self.metadata.id_token_signing_alg_values_supported(),
            clock_skew: self.config.skew(),
            lookup: Lookup::Grant,
        }
    }

    /// `POST` to the token endpoint, with the client's authentication.
    async fn token_request(&self, form: &[(&str, &str)]) -> Result<Tokens, Error> {
        let mut form = form.to_vec();
        let auth = self.client_auth(&mut form);
        let answer = self
            .http
            .post_form("token", self.metadata.token_endpoint(), &form, auth)
            .await?;
        let response: TokenResponse = http::parse("token", &answer)?;
        response.into_tokens(SystemTime::now())
    }

    /// How the client authenticates: HTTP Basic or `client_secret` in the form for a confidential client, its
    /// `client_id` in the form for a public one.
    fn client_auth<'a>(&'a self, form: &mut Vec<(&'a str, &'a str)>) -> Auth<'a> {
        match self.config.secret() {
            Some(secret) if self.metadata.prefers_basic_auth() => {
                Auth::Basic(self.config.client_id(), secret)
            }
            Some(secret) => {
                form.push(("client_id", self.config.client_id()));
                form.push(("client_secret", secret.expose()));
                Auth::None
            }
            None => {
                form.push(("client_id", self.config.client_id()));
                Auth::None
            }
        }
    }
}

/// A key fetch that failed after a grant was answered carries that answer's refresh token, already rotated: the only
/// thing the application must keep.
fn with_tokens(error: Error, tokens: Tokens) -> Error {
    match error {
        Error::KeysUnavailable {
            detail,
            refresh_token: None,
        } => Error::KeysUnavailable {
            detail,
            refresh_token: tokens
                .refresh_token()
                .cloned()
                .map(RotatedRefreshToken::new),
        },
        other => other,
    }
}
