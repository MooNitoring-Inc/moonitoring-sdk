//! **Sign in with MooNitoring**: an OAuth 2.1 and OpenID Connect client.
//!
//! The crate reads everything it needs from the issuer's discovery document, so it works against any compliant
//! issuer; by default that is MooNitoring's production issuer, `https://access.moonitoring.com`. Stage is chosen
//! only on purpose, with [`Environment::Stage`].
//!
//! What it does for you:
//!
//! - **discovery** (`/.well-known/openid-configuration`, falling back to `/.well-known/oauth-authorization-server`);
//! - **the authorization request** with PKCE `S256`, `state` and `nonce`;
//! - **the callback checks**: `state` compared in constant time, `iss` checked as RFC 9207 asks;
//! - **the code exchange, refresh and revocation**, as a public client or with a client secret;
//! - **ID token verification**: signature against the issuer's JWKS (fetched and cached), `iss`, `aud`, `azp`,
//!   `exp`, `nbf` and `nonce`;
//! - **`userinfo`**;
//! - with the `native` feature, **the sign-in of a native app** (RFC 8252): a one-shot listener on `127.0.0.1` and
//!   the system browser;
//! - with the `web` feature, **the sign-in of a web app's server**: the pending sign-in and the session in cookies
//!   sealed with AES-256-GCM, and the page to return to restricted to this site;
//! - **the active Organization** of the tokens, and the switch to another of the person's Organizations;
//! - **Log in as**: the sign-in of a member of MooNitoring's staff acting as a person, for the first-party web apps
//!   MooNitoring launches, with its session verified and never renewed;
//! - **the issuer's refusals as typed errors** ([`OAuthError`], [`OAuthErrorKind`]), with MooNitoring's `refusal`
//!   and `reason`, and the wait of a `429`;
//! - **headers made before every call** ([`HeaderSource`]), for a gate in front of the issuer whose credential
//!   expires, and **metadata the application keeps itself** ([`Client::with_metadata`]).
//!
//! Tokens, codes, verifiers and client secrets are [`Secret`]s: never shown by `Debug`, wiped from memory when
//! dropped.
//!
//! ```no_run
//! use moonitoring_auth::{AuthorizationOptions, CallbackParams, Client, ClientConfig};
//!
//! # async fn example(query_of_the_callback: &str) -> Result<(), moonitoring_auth::Error> {
//! let client = Client::discover(
//!     ClientConfig::new("my-app").redirect_uri("https://my-app.example/auth/callback"),
//! )
//! .await?;
//! let request = client.authorization_request(AuthorizationOptions::default())?;
//! // Keep `request.pending()` for this browser (for example in a sealed cookie), then send the person to:
//! let _address = request.url();
//! // ...and when they come back to the callback:
//! let callback = CallbackParams::from_query(query_of_the_callback)?;
//! let tokens = client.finish_sign_in(request.pending(), &callback).await?;
//! let person = tokens.id_token_claims().map(|claims| claims.subject());
//! # let _ = person;
//! # Ok(())
//! # }
//! ```

mod access_token;
mod act_as;
mod authorization;
mod callback;
mod claims;
mod client;
mod config;
mod discovery;
mod environment;
mod error;
mod headers;
mod http;
mod id_token;
mod jwks;
#[cfg(feature = "native")]
mod native;
mod pkce;
mod secret;
mod tokens;
mod userinfo;
#[cfg(feature = "web")]
mod web;

pub use act_as::ActAs;
pub use authorization::{AuthorizationOptions, AuthorizationRequest, PendingAuthorization};
pub use callback::CallbackParams;
pub use claims::{Audience, IdTokenClaims};
pub use client::{Client, TokenTypeHint};
pub use config::ClientConfig;
pub use discovery::ProviderMetadata;
pub use environment::{Environment, Issuer};
pub use error::{
    ActAsError, CallbackError, Error, IdTokenError, OAuthError, OAuthErrorKind, RotatedRefreshToken,
};
pub use headers::{HeaderFuture, HeaderSource};
#[cfg(feature = "native")]
pub use native::{Browser, LoopbackListener, NativeSignIn, SystemBrowser};
pub use pkce::Pkce;
pub use secret::Secret;
pub use tokens::Tokens;
pub use userinfo::UserInfo;
#[cfg(feature = "web")]
pub use web::{CookieSealer, WebSession, safe_return_to};
