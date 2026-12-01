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

## Public API

| | |
| --- | --- |
| `ClientConfig` | `client_id`, `client_secret`, `redirect_uri`, `scopes` (`openid profile email`), `environment` (`PRODUCTION`), `issuer`, `timeout`, `clock_skew`, `headers` |
| `Client`, `AsyncClient` | `discover(config, http_client=None)`, `authorization_request(options)`, `finish_sign_in(pending, callback)`, `refresh(refresh_token, params)`, `revoke(token, hint)`, `userinfo(access_token, subject)`, `verify_id_token(id_token, nonce)`, `metadata` |
| `AuthorizationOptions` | `redirect_uri`, `scopes`, `prompt`, `login_hint`, `params` |
| `CallbackParams` | `from_query(query)`, `from_url(url)`: a repeated parameter is refused |
| `sign_in_with_browser`, `LoopbackListener` | the native flow (RFC 8252) |
| `CookieSealer`, `WebSession`, `safe_return_to` | the web flow: AES-256-GCM sealed cookies, return paths of this site only |
| `Tokens`, `IdTokenClaims`, `UserInfo`, `Secret` | results; `Secret` never shows its value in `repr` or `str` |
| Errors | `MoonitoringAuthError` and its subclasses; `CallbackError.reason`, `IdTokenError.reason` say why |

**What is refused**: a wrong or missing `state` (compared in constant time), a repeated parameter, an `iss` of another
issuer or a missing one when the issuer announces it (RFC 9207), an ID token with another `nonce` or none, another
`iss` or `aud`, several audiences without this client as `azp`, expired or not yet valid, without `iat`, signed with
an unknown key, `none` or a shared secret, a discovery document of another issuer or with plain-http endpoints, and a
return path to another site.

## Development

From the repository root: `uv sync`, `uv run ruff format --check`, `uv run ruff check`, `uv run mypy`, `uv run pytest`.
The tests run against a fake issuer (`tests/conftest.py`) and the synthetic keys of `testdata/`.
