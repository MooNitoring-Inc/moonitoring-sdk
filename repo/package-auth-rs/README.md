# moonitoring-auth (Rust)

**Sign in with MooNitoring** for Rust: an OAuth 2.1 and OpenID Connect client. It reads everything from the issuer's
discovery document, so it works against any compliant issuer; by default that is MooNitoring's production issuer,
`https://access.moonitoring.com`.

```toml
[dependencies]
moonitoring-auth = { version = "0.2", features = ["native"] }   # a desktop app
# moonitoring-auth = { version = "0.2", features = ["web"] }    # a web app's server
```

Rust 1.88 or later. TLS through rustls. A workspace that also depends on another crate named `moonitoring-auth`
renames one of them: `moonitoring-sdk-auth = { package = "moonitoring-auth", version = "0.2" }`.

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

## The Organization

**The tokens say which Organization they act in**: `tokens.active_organization()`, a UUID as the contract says
(anything else is dropped). It is `None` when the person belongs to several and has not chosen; the app asks which one and switches to it:

```rust
let tokens = client.switch_organization(tokens.refresh_token().unwrap(), &organization_id).await?;
// a web app: session = session.refreshed(&tokens)?
```

A switch is a refresh that names the Organization (`organization_id`): the refresh token rotates, so keep the new one.
A plain `refresh` keeps the Organization of the chain. `WebSession` keeps it too (`active_organization()`).

**An app that asks for Organization access only** names no scope: `ClientConfig::scopes(Vec::<String>::new())`. The
address then has no `scope` and no `nonce`, and the answer no ID token. The access token is verified instead (the
issuer's key, an Organization token for this app, `org` equal to the answer's Organization, both absent for a person
who has none) and gives `tokens.subject()`; `WebSession::from_sign_in` takes the person from it. One that is not
valid is refused with `Error::InvalidAccessToken`, and so is one that carries `act` or `sid` (whatever their value),
which only a Log in as token has; a token that is not three non-empty parts is left unread. A renewal checks the new
token the same way, and `WebSession::refreshed` refuses one that names nobody when the person came from the access
token.

**The app's own data** goes in the sealed session with the tokens, and stays through every renewal:
`session.with_app_data(&my_data)?` and `session.app_data::<MyData>()`, for anything that serializes, such as the id of
the sign-in. Keep it small: the whole session must fit in a cookie, and `seal_session` refuses one that does not.

## Refusals

**What the issuer refuses comes back with its own code**: `Error::OAuth(OAuthError)`, with `error()` as received,
`kind()` normalized (`OAuthErrorKind::InvalidGrant`, `InvalidClient`, `OrganizationNotAdmitted`,
`RefusedWhileActingAs`…), `description()`, and MooNitoring's `refusal()` (`blocked`, `not_listed`, `not_installed`,
`inactive`, `not_a_member`) and `reason()` (the rule's, with `blocked`). A `429` is `Error::TooManyRequests` with the
`Retry-After` the issuer gave.

```rust
match client.switch_organization(&refresh_token, &organization_id).await {
    Err(Error::OAuth(refused)) if refused.kind() == OAuthErrorKind::OrganizationNotAdmitted => {
        // the session stays as it was; say why, from refused.refusal() and refused.reason()
    }
    other => { /* ... */ }
}
```

## Log in as

**A member of MooNitoring's staff can sign in to a first-party web app as a person**, for at most 30 minutes, from
the Console. Third-party apps and native apps are never launched this way. The Console opens the app's launch address
with `session=<id>`; the app's server starts a sign-in for that session, whose code comes from the Console's
`/act-as/authorize` instead of the authorization endpoint:

```rust
let client = Client::discover(config.act_as_endpoint(console_act_as_authorize)).await?;

// GET /auth/act-as?session=..
let request = client.authorization_request(AuthorizationOptions::default().act_as(session))?;
// seal request.pending() and redirect, as for a sign-in

// GET /auth/callback, unchanged
let tokens = client.finish_sign_in(&pending, &callback).await?;
let act_as = tokens.act_as().unwrap(); // session(), subject() the person, actor() the staff member, ends_at()
```

The session's access token is verified: signed by the issuer, an Organization token (`aud`) of the answer's
Organization (`org`), for this app, for this session, with the member of staff in `act`. It has **no refresh token** and is never renewed: `WebSession::has_ended()` says when it is over, and
`WebSession::revocation()` gives the access token to revoke at "End" (the refresh token for a person's session). A
person's sign-in that comes back with a session's token, or the reverse, is refused (`Error::ActAs`).

## Stage, IAP and other gates

`ClientConfig::new("my-app").environment(Environment::Stage)`. Stage's hosts admit only MooNitoring's testers, behind
Identity-Aware Proxy. **A header whose value expires** goes in a `HeaderSource`, called before every call to the
issuer (discovery, keys, token, revocation, userinfo):

```rust
let config = ClientConfig::new("my-app")
    .environment(Environment::Stage)
    .header_source(move || {
        let gate = gate.clone(); // your own cache of the ID token, renewed before it expires
        async move {
            let id_token = gate.id_token().await.map_err(|_| Error::HeaderSource("no ID token".into()))?;
            Ok(vec![("proxy-authorization".into(), Secret::new(format!("Bearer {id_token}")))])
        }
    });
```

A fixed header goes in `ClientConfig::header(name, Secret::new(value))`; a source's header replaces a fixed one of
the same name. **Neither may set `Authorization`, `Host`, `Content-Length` or `Content-Type`**, which the client sets
itself: a gate's credential goes in `Proxy-Authorization`. **A server that reaches the issuer's endpoints at an
address of its own** gives the metadata instead of discovering it:
`Client::with_metadata(config, ProviderMetadata::from_json(document)?)`. The document is checked as a discovered one
(it names the configured issuer, and only `https` endpoints) and must announce
`authorization_response_iss_parameter_supported`, so that a callback without `iss` is refused.

## When the keys cannot be fetched

**The issuer's keys are fetched before a grant, never only after it.** Before a code exchange, a refresh or a switch,
the client fetches the keys when it has none or they are older than `ClientConfig::keys_max_age` (ten minutes). If
that fetch fails, it keeps **the last good keys** and pauses further fetches (30 seconds, doubling up to ten minutes),
so an outage costs no waiting; with no keys at all it stops there, before the grant, so the refresh token is not
spent. Only one fetch runs at a time, and one while keys are held gives up after two seconds.

**The answer of a grant** is verified with a key the client holds, whatever its age; a key it does not hold is fetched
once more at once. **A token the application holds** (`verify_id_token`) is verified with held keys at most
`ClientConfig::keys_max_stale` old (a day), and an unknown key in it is fetched again at most every 30 seconds.

**Every failed fetch is `Error::KeysUnavailable`**: unreachable, a timeout, a `429`, a `503`, a proxy's `401` (never
read as the app's own `invalid_client`), or a grant's answer signed by a key the issuer does not publish. When it
happens after a grant was answered, the error carries **only the rotated refresh token** (`refresh_token`, a
`RotatedRefreshToken`), since the one sent is spent. **Keep only that refresh token:**

- after a renewal or a switch, in the session: `session.keep_rotated_refresh_token(&rotated)`, which also marks the
  access token to renew, so the next request renews again and verifies; answer this request `503`;
- after a sign-in, nobody is signed in: revoke it (`client.revoke(rotated.secret(), TokenTypeHint::RefreshToken)`)
  and ask the person to sign in again.

## A development issuer in Docker

**Plain `http` is accepted only to this computer** (`127.0.0.1`, `[::1]`, `localhost`), issuer and endpoints alike,
so a token never crosses a network in clear. To reach a development issuer in Docker **on the same computer**, run a
relay that listens on `127.0.0.1` where the app runs and forwards to it, such as socat in the network namespace of
the app's container:

```yaml
access-loopback:
  image: alpine/socat
  command: ["TCP-LISTEN:8100,fork,reuseaddr,bind=127.0.0.1", "TCP:host.docker.internal:8100"]
app:
  network_mode: service:access-loopback
```

The issuer is then `http://127.0.0.1:8100`, which must be the `iss` the development issuer writes. Its discovery
document must name endpoints on the loopback too, or give the metadata yourself with `Client::with_metadata`. **The
relay is for one machine only**: an issuer on another machine needs `https` (TLS), never a relay over a network.

## Public API

| | |
| --- | --- |
| `ClientConfig` | `new(client_id)`, `client_secret`, `redirect_uri`, `scopes` (`openid profile email`), `environment` (`Production`), `issuer`, `timeout`, `clock_skew`, `header`, `header_source`, `act_as_endpoint`, `keys_max_age`, `keys_max_stale` |
| `Client` | `discover(config)`, `with_metadata(config, metadata)`, `authorization_request(options)`, `finish_sign_in(pending, callback)`, `refresh(token)`, `refresh_with(token, params)`, `switch_organization(token, organization_id)`, `revoke(token, hint)`, `userinfo(token)`, `userinfo_of(token, subject)`, `verify_id_token(token, nonce)`, `metadata()` |
| `AuthorizationOptions` | `redirect_uri`, `scopes`, `prompt`, `login_hint`, `param`, `act_as` |
| `AuthorizationRequest`, `PendingAuthorization` | the address for the browser, and what the callback needs (`restore` rebuilds it, `for_act_as` marks a Log in as sign-in) |
| `CallbackParams` | `from_query`, `from_url`: a repeated parameter is refused |
| `Tokens`, `IdTokenClaims`, `UserInfo`, `ActAs` | results; `Tokens` never shows a token in `Debug`; `subject()`, `active_organization()`, `act_as()` |
| `Secret`, `Pkce`, `Issuer`, `Environment`, `ProviderMetadata` | values; `ProviderMetadata::from_json` |
| `HeaderSource`, `HeaderFuture` | headers made before every call |
| `native`: `NativeSignIn`, `Client::sign_in_with_browser`, `LoopbackListener`, `Browser`, `SystemBrowser` | the native flow (RFC 8252) |
| `web`: `CookieSealer`, `WebSession`, `safe_return_to` | the web flow; `WebSession::active_organization`, `act_as`, `has_ended`, `revocation`, `with_app_data`, `app_data`, `keep_rotated_refresh_token` |
| `Error`, `OAuthError`, `OAuthErrorKind`, `CallbackError`, `IdTokenError`, `ActAsError`, `RotatedRefreshToken` | why something was refused |

**What is refused**: a wrong or missing `state` (compared in constant time), a repeated parameter, an `iss` of another
issuer or a missing one when the issuer announces it (RFC 9207), an ID token with another `nonce` or none, another
`iss` or `aud`, several audiences without this client as `azp`, expired or not yet valid, without `iat`, signed with
an unknown key, `none` or a shared secret, a discovery document of another issuer or with plain-http endpoints, a
redirect from any endpoint, an answer larger than 256 KiB, a return path to another site, an Organization id or a
Log in as session that is not a UUID, a Log in as token that is not the session's (another `iss`, `aud`, `org`,
`sid` or `client_id`, no `act`, expired, an unknown key), a person's sign-in or renewal answered with a session's
token and the reverse, a header the client sets itself, and given metadata that does not announce `iss`.

## Layout

A client library: `src/lib.rs` exposes the API; one module per concept (`discovery`, `authorization`, `callback`,
`id_token`, `jwks`, `tokens`, `act_as`, `headers`…), `native/` and `web/` behind their features. Tests across modules
are in `tests/`, against the fake issuer of `tests/common/mod.rs`; `src/http.rs` reads the shared refusals of
`testdata/refusals.json`.

## Development

From the repository root: `cargo fmt --all --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
`cargo test --all-features`.
