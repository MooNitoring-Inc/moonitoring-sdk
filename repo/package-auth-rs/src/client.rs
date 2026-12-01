//! The client: discovery once, then sign-ins, refreshes, revocations and userinfo.

use std::time::SystemTime;

use crate::authorization::{self, chosen_redirect, chosen_scopes};
use crate::http::{self, Auth};
use crate::id_token::{self, Expected};
use crate::jwks::JwksCache;
use crate::tokens::TokenResponse;
use crate::{
    AuthorizationOptions, AuthorizationRequest, CallbackParams, ClientConfig, Error, IdTokenClaims,
    IdTokenError, Issuer, PendingAuthorization, ProviderMetadata, Secret, Tokens, UserInfo,
    callback,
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
    http: reqwest::Client,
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
        let http = http::build(config.http_timeout(), config.extra_headers())?;
        let metadata = crate::discovery::discover(&http, config.issuer_of()).await?;
        let keys = JwksCache::new(metadata.jwks_uri().cloned());
        Ok(Self {
            config,
            metadata,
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
    /// include `openid`, a fresh `nonce`; and what to keep until the browser comes back.
    pub fn authorization_request(
        &self,
        options: AuthorizationOptions,
    ) -> Result<AuthorizationRequest, Error> {
        let redirect_uri = chosen_redirect(&options, self.config.registered_redirect_uri())?;
        let scopes = chosen_scopes(&options, self.config.scope_list());
        authorization::build(
            &self.metadata,
            self.config.client_id(),
            redirect_uri,
            scopes,
            &options,
        )
    }

    /// Finishes a sign-in when the browser comes back: checks the answer (`state` in constant time, `iss` as RFC
    /// 9207 asks, the error the person or the issuer gave), exchanges the code with the PKCE verifier, and verifies
    /// the ID token with the sign-in's `nonce`. An ID token is required when the sign-in sent a `nonce`.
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
        let tokens = self.token_request(&form).await?;
        match (tokens.id_token().cloned(), pending.nonce()) {
            (Some(id_token), nonce) => {
                let claims = self.verify(&id_token, nonce).await?;
                Ok(tokens.with_claims(claims))
            }
            (None, Some(_)) => Err(IdTokenError::Missing.into()),
            (None, None) => Ok(tokens),
        }
    }

    /// Renews the tokens with a refresh token. The issuer may rotate it: keep the one the answer carries, when it
    /// carries one. A new ID token, when given, is verified.
    pub async fn refresh(&self, refresh_token: &Secret) -> Result<Tokens, Error> {
        self.refresh_with(refresh_token, &[]).await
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
        let tokens = self.token_request(&form).await?;
        match tokens.id_token().cloned() {
            Some(id_token) => {
                let claims = self.verify(&id_token, None).await?;
                Ok(tokens.with_claims(claims))
            }
            None => Ok(tokens),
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
        let (status, body) =
            http::post_form(&self.http, "revocation", endpoint, &form, auth).await?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(http::error_of("revocation", status, &body))
        }
    }

    /// The person's claims from the userinfo endpoint, for an access token.
    pub async fn userinfo(&self, access_token: &Secret) -> Result<UserInfo, Error> {
        let endpoint = self
            .metadata
            .userinfo_endpoint()
            .ok_or_else(|| Error::Configuration("the issuer has no userinfo endpoint".into()))?;
        http::get_json(&self.http, "userinfo", endpoint, Auth::Bearer(access_token)).await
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
        self.verify(id_token, nonce).await
    }

    async fn verify(
        &self,
        id_token: &Secret,
        nonce: Option<&Secret>,
    ) -> Result<IdTokenClaims, Error> {
        let expected = Expected {
            issuer: self.metadata.issuer(),
            client_id: self.config.client_id(),
            nonce,
            algorithms: self.metadata.id_token_signing_alg_values_supported(),
            clock_skew: self.config.skew(),
        };
        id_token::verify(id_token, &expected, &self.keys, &self.http).await
    }

    /// `POST` to the token endpoint, with the client's authentication.
    async fn token_request(&self, form: &[(&str, &str)]) -> Result<Tokens, Error> {
        let mut form = form.to_vec();
        let auth = self.client_auth(&mut form);
        let (status, body) = http::post_form(
            &self.http,
            "token",
            self.metadata.token_endpoint(),
            &form,
            auth,
        )
        .await?;
        let response: TokenResponse = http::parse("token", status, &body)?;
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
