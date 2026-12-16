# moonitoring-auth (Python)

**Sign in with MooNitoring** for Python: an OAuth 2.1 and OpenID Connect client. It reads everything from the
issuer's discovery document, so it works against any compliant issuer; by default that is MooNitoring's production
issuer, `https://access.moonitoring.com`.

```sh
uv add moonitoring-auth      # or: pip install moonitoring-auth
```

Python 3.10 or later. Dependencies: `httpx`, `pyjwt[crypto]`, `cryptography`.

## A web app's server

```python
from moonitoring_auth import CallbackParams, Client, ClientConfig, CookieSealer, Secret, WebSession

client = Client.discover(
    ClientConfig(
        "my-app",
        client_secret=Secret(load_secret("moonitoring-client-secret")),
        redirect_uri="https://my-app.example/auth/callback",
    )
)
sealer = CookieSealer(load_key("cookie-key"))  # 32 random bytes, the same on every instance

# GET /auth/login?returnTo=/reports
request = client.authorization_request()
set_cookie("__Host-signin", sealer.seal_sign_in(request.pending, return_to), max_age=600)
redirect(request.url)

# GET /auth/callback
pending, return_to = sealer.open_sign_in(cookie("__Host-signin"))  # None: start again
tokens = client.finish_sign_in(pending, CallbackParams.from_query(query_string))
set_cookie("__Host-session", sealer.seal_session(WebSession.from_sign_in(tokens)))
redirect(return_to)  # always a path of this site
```

Cookies: `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, the `__Host-` prefix. Refresh a session before it expires
with `session.refreshed(client.refresh(session.refresh_token))`; at sign-out, `client.revoke(session.refresh_token)`.

## A native app

```python
from moonitoring_auth import Client, ClientConfig, sign_in_with_browser

with Client.discover(ClientConfig("my-desktop-app")) as client:
    tokens = sign_in_with_browser(client)  # 127.0.0.1 loopback + the system browser
    keep_in_credential_store(tokens.refresh_token)
```

## Stage

Production unless you choose otherwise: `ClientConfig("my-app", environment=Environment.STAGE)`. Stage's hosts admit
only MooNitoring's testers; pass the header your proxy needs with `headers=(("Name", Secret("value")),)`.

## Organization

The tokens name the Organization they work in: `tokens.active_organization`, or `None` when the person has several and
chose none. **An Organization id is a UUID** (36 characters, hexadecimal in either case, dashes at 8, 13, 18 and 23);
an answer's id in another form is dropped. **Switching renews the tokens for another Organization**:

```python
tokens = client.switch_organization(session.refresh_token, organization_id)  # a UUID, else ConfigurationError
session = session.refreshed(tokens)
```

A refusal is an `OAuthError` with `kind == OAuthErrorKind.ORGANIZATION_NOT_ADMITTED` and its `refusal`; the session
held until then stays valid. `session.active_organization` always follows the latest answer.

## Log in as

A MooNitoring staff member can open a first-party web app **as a person**, from the Console. Configure the Console's
address, `ClientConfig(..., act_as_endpoint="https://<console>/act-as/authorize")`, then answer its launch:

```python
# GET /auth/act-as?session=<uuid>
request = client.authorization_request(AuthorizationOptions(act_as_session=session_id))
set_cookie("__Host-signin", sealer.seal_sign_in(request.pending, "/"), max_age=600)
redirect(request.url)  # to the Console
```

The callback is the usual one. `finish_sign_in` checks that the answer is for that session and **verifies its access
token** against the issuer's keys; `tokens.act_as` then gives `session`, `subject` (the person), `actor` (the staff
member) and `ends_at`. The session has no refresh token and is never renewed: `session.has_ended()` says when to sign
out, and `session.revocation()` gives the token to revoke at sign-out (the access token, which ends the session at the
issuer). Every refusal is an `ActAsError` with its `reason`.

## Header source and explicit metadata

`header_source` is a function called **before every call to the issuer**; its headers are added after `headers` and
win over one of the same name. It is how an app sends a credential it renews, such as `Proxy-Authorization`; what it
raises reaches the caller unchanged. An `AsyncClient` also accepts one that returns an awaitable. **`Authorization`,
`Host`, `Content-Length` and `Content-Type` are the client's own**: a fixed one is refused when the client is built, one
from the source when the call is made, with a `ConfigurationError` and nothing sent. A gate's credential goes in
`Proxy-Authorization`.

```python
config = ClientConfig("my-app", header_source=lambda: {"Proxy-Authorization": f"Bearer {gate_token()}"})
```

When the server reaches the issuer at an address of its own, give the issuer's metadata instead of discovering it:
`Client.from_metadata(config, document)`. **The document is checked like a discovered one**: it must name the
configured issuer, and no discovery call is made. It must also announce
`authorization_response_iss_parameter_supported`, so that every callback's `iss` is checked. The client never follows
a redirect, whatever `http_client` it is given.

## Typed refusals

Every refusal of the token and revocation endpoints is an `OAuthError`: `error` as received, `kind` normalized
(`OAuthErrorKind`, the same for `organization_not_admitted` and the Problem Details slug `organization-not-admitted`),
`description`, `refusal`, `reason`, `organization` (a UUID, else none) and `status`. **Status 429 is a
`TooManyRequestsError`**, a `StatusError` with `retry_after` in seconds when the issuer gave 1 to 10 digits; an answer
with no usable code is a `StatusError`. The texts are the issuer's, cut short and without control characters; an
error's message names only the code and the refusal.

## Public API

| | |
| --- | --- |
| `ClientConfig` | `client_id`, `client_secret`, `redirect_uri`, `scopes` (`openid profile email`), `environment` (`PRODUCTION`), `issuer`, `timeout`, `clock_skew`, `headers`, `header_source`, `act_as_endpoint` |
| `Client`, `AsyncClient` | `discover(config, http_client=None)`, `from_metadata(config, document, http_client=None)`, `authorization_request(options)`, `finish_sign_in(pending, callback)`, `refresh(refresh_token, params)`, `switch_organization(refresh_token, organization_id)`, `revoke(token, hint)`, `userinfo(access_token, subject)`, `verify_id_token(id_token, nonce)`, `metadata` |
| `AuthorizationOptions` | `redirect_uri`, `scopes`, `prompt`, `login_hint`, `params`, `act_as_session` |
| `CallbackParams` | `from_query(query)`, `from_url(url)`: a repeated parameter is refused |
| `sign_in_with_browser`, `LoopbackListener` | the native flow (RFC 8252) |
| `CookieSealer`, `WebSession`, `safe_return_to` | the web flow: AES-256-GCM sealed cookies, return paths of this site only; `WebSession.active_organization`, `act_as`, `has_ended()`, `revocation()` |
| `Tokens`, `IdTokenClaims`, `UserInfo`, `ActAs`, `Secret` | results; `Secret` never shows its value in `repr` or `str` |
| Errors | `MoonitoringAuthError` and its subclasses; `CallbackError.reason`, `IdTokenError.reason`, `ActAsError.reason` say why; `OAuthError.kind`, `TooManyRequestsError.retry_after` |

**What is refused**: a wrong or missing `state` (compared in constant time), a repeated parameter, an `iss` of another
issuer or a missing one when the issuer announces it (RFC 9207), an ID token with another `nonce` or none, another
`iss` or `aud`, several audiences without this client as `azp`, expired or not yet valid, without `iat`, signed with
an unknown key, `none` or a shared secret, a discovery document of another issuer or with plain-http endpoints, and a
return path to another site. For Log in as: a session id that is not a UUID, a Console address that is not https, an
answer without the session or for another one, a person's sign-in answered with a session, and a session token with
another signature, issuer, audience than `organization`, `org` than the answer's Organization, `sid` or `client_id`,
without `act.sub`, or expired.

## Development

From the repository root: `uv sync`, `uv run ruff format --check`, `uv run ruff check`, `uv run mypy`, `uv run pytest`.
The tests run against a fake issuer (`tests/conftest.py`) and the synthetic keys of `testdata/`.
