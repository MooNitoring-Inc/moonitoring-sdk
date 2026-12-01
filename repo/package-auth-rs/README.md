# moonitoring-auth (Rust)

**Sign in with MooNitoring** for Rust: an OAuth 2.1 and OpenID Connect client. It reads everything from the issuer's
discovery document, so it works against any compliant issuer; by default that is MooNitoring's production issuer,
`https://access.moonitoring.com`.

```toml
[dependencies]
moonitoring-auth = { version = "0.1", features = ["native"] }   # a desktop app
# moonitoring-auth = { version = "0.1", features = ["web"] }    # a web app's server
```

Rust 1.88 or later. TLS through rustls. A workspace that also depends on another crate named `moonitoring-auth`
renames one of them: `moonitoring-sdk-auth = { package = "moonitoring-auth", version = "0.1" }`.

## A native app

```rust
use moonitoring_auth::{Client, ClientConfig, NativeSignIn};

let client = Client::discover(ClientConfig::new("my-desktop-app")).await?;
let tokens = client.sign_in_with_browser(NativeSignIn::new()).await?;
// Keep tokens.refresh_token() in the operating system's credential store; renew with client.refresh(..).
```

The app listens on a random port of `127.0.0.1`, opens the system browser, takes only the answer that carries its
`state`, and waits at most ten minutes (`NativeSignIn::timeout`).

## A web app's server

```rust
use moonitoring_auth::{AuthorizationOptions, CallbackParams, Client, ClientConfig, CookieSealer, Secret, WebSession};

let client = Client::discover(
    ClientConfig::new("my-app")
        .client_secret(Secret::new(secret_from_your_store))
        .redirect_uri("https://my-app.example/auth/callback"),
)
.await?;
let sealer = CookieSealer::new(&key_of_32_bytes)?;

// GET /auth/login?returnTo=..
let request = client.authorization_request(AuthorizationOptions::default())?;
let sign_in_cookie = sealer.seal_sign_in(request.pending(), return_to)?;   // HttpOnly, Secure, SameSite=Lax, 10 min
// redirect to request.url()

// GET /auth/callback
let (pending, return_to) = sealer.open_sign_in(&sign_in_cookie).ok_or("start again")?;
let tokens = client.finish_sign_in(&pending, &CallbackParams::from_query(query)?).await?;
let session_cookie = sealer.seal_session(&WebSession::from_sign_in(&tokens)?)?;
// redirect to return_to, always a path of this site
```

## Stage

`ClientConfig::new("my-app").environment(Environment::Stage)`. Stage's hosts admit only MooNitoring's testers; add the
header your access needs with `ClientConfig::header(name, Secret::new(value))`.

## Public API

| | |
| --- | --- |
| `ClientConfig` | `new(client_id)`, `client_secret`, `redirect_uri`, `scopes` (`openid profile email`), `environment` (`Production`), `issuer`, `timeout`, `clock_skew`, `header` |
| `Client` | `discover(config)`, `authorization_request(options)`, `finish_sign_in(pending, callback)`, `refresh(token)`, `refresh_with(token, params)`, `revoke(token, hint)`, `userinfo(token)`, `userinfo_of(token, subject)`, `verify_id_token(token, nonce)`, `metadata()` |
| `AuthorizationOptions` | `redirect_uri`, `scopes`, `prompt`, `login_hint`, `param` |
| `AuthorizationRequest`, `PendingAuthorization` | the address for the browser, and what the callback needs (`restore` rebuilds it) |
| `CallbackParams` | `from_query`, `from_url`: a repeated parameter is refused |
| `Tokens`, `IdTokenClaims`, `UserInfo` | results; `Tokens` never shows a token in `Debug` |
| `Secret`, `Pkce`, `Issuer`, `Environment`, `ProviderMetadata` | values |
| `native`: `NativeSignIn`, `Client::sign_in_with_browser`, `LoopbackListener`, `Browser`, `SystemBrowser` | the native flow (RFC 8252) |
| `web`: `CookieSealer`, `WebSession`, `safe_return_to` | the web flow |
| `Error`, `CallbackError`, `IdTokenError` | why something was refused |

**What is refused**: a wrong or missing `state` (compared in constant time), a repeated parameter, an `iss` of another
issuer or a missing one when the issuer announces it (RFC 9207), an ID token with another `nonce` or none, another
`iss` or `aud`, several audiences without this client as `azp`, expired or not yet valid, without `iat`, signed with
an unknown key, `none` or a shared secret, a discovery document of another issuer or with plain-http endpoints, a
redirect from any endpoint, an answer larger than 256 KiB, and a return path to another site.

## Layout

A client library: `src/lib.rs` exposes the API; one module per concept (`discovery`, `authorization`, `callback`,
`id_token`, `jwks`, `tokens`…), `native/` and `web/` behind their features. Tests across modules are in `tests/`,
against the fake issuer of `tests/common/mod.rs`.

## Development

From the repository root: `cargo fmt --all --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
`cargo test --all-features`.
