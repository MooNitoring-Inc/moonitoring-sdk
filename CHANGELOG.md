# Changelog

Each package has its own version, released from a tag `<package>-vX.Y.Z` on `main`
([Semantic Versioning](https://semver.org)).

## Unreleased

0.2.0 is the first release of every package. They do the same, each in its language: discovery, the authorization
request with PKCE `S256`, `state` and `nonce`, the callback checks (`state`, `iss` of RFC 9207), code exchange,
refresh, revocation, userinfo and the ID token verified against the issuer's JWKS; the active Organization and its
switch; apps that ask for Organization access only (no scope, no ID token: the person from the verified access
token); Log in as for MooNitoring's first-party web apps, a person with no Organization included; the issuer's refusals as typed errors (shared cases in
`testdata/`); headers made before every call, which may never set `Authorization`, `Host`, `Content-Length` or
`Content-Type`; and metadata the app keeps itself, which must announce `iss`. The issuer's keys are fetched before a grant when they are old, the last good keys are kept when a fetch
fails, a grant's unknown key is fetched once more, fetches pause after a failure, and a failed fetch after a
grant carries only the rotated refresh token, which the app keeps after a renewal and revokes after a sign-in
(shared cases in `testdata/key-cache.json`).

### moonitoring-auth (Rust) 0.2.0

- `Client::discover` (falling back to the OAuth 2.0 metadata) and `Client::with_metadata`; `authorization_request`,
  `finish_sign_in`, `refresh`, `revoke`, `userinfo`, `verify_id_token`.
- Feature `native`: the sign-in of a native app with a loopback on `127.0.0.1` and the system browser.
- Feature `web`: sealed cookies (AES-256-GCM) for a web app's server, `WebSession`, and `safe_return_to`.
- `Tokens::active_organization`, `Client::switch_organization`; `WebSession::active_organization`.
- `Tokens::subject`: the ID token's, the Log in as person, or the verified access token's;
  `Error::InvalidAccessToken`; `WebSession::with_app_data` and `app_data`.
- Log in as: `ClientConfig::act_as_endpoint`, `AuthorizationOptions::act_as`, `PendingAuthorization::for_act_as`,
  `Tokens::act_as` (`ActAs`), `WebSession::act_as`, `has_ended`, `revocation`.
- `Error::OAuth(OAuthError)` with `kind`, `description`, `refusal`, `reason`, `organization` and `status`;
  `Error::TooManyRequests`, `Error::ActAs`, `Error::HeaderSource`.
- `ClientConfig::header` and `header_source` (`HeaderSource`); `ProviderMetadata::from_json`.

### moonitoring-auth (Python) 0.2.0

- The same client, synchronous (`Client`) and asynchronous (`AsyncClient`), with the native flow and sealed cookies;
  no redirect is ever followed, whatever `httpx` client the app gives.
- `Tokens.active_organization`, `switch_organization`; `WebSession.active_organization`.
- `Tokens.subject`, `AccessTokenError`; `WebSession.app_data` and `with_app_data`.
- Log in as: `ClientConfig(act_as_endpoint=...)`, `AuthorizationOptions(act_as_session=...)`, `Tokens.act_as`
  (`ActAs`), `WebSession.act_as`, `has_ended`, `revocation`, `ActAsError`.
- `OAuthError` with `kind`, `refusal`, `reason`, `organization`, `status`; `TooManyRequestsError`.
- `ClientConfig(headers=..., header_source=...)`; `Client.from_metadata`, `AsyncClient.from_metadata`.

### @moonitoring/auth 0.2.0

- The client for any runtime with Web standard APIs (Cloudflare Workers, Deno, Bun, Node 20+), on `oauth4webapi` and
  `jose`: discovery cached with a TTL or `metadata` given; `createAuthorizationRequest`, `handleCallback` (the secret
  in HTTP Basic or the form), `refresh` (rotation), `revoke`, `userinfo`; timeouts and clock tolerance. No session
  storage: a cookie reference in the README.
- `Tokens.activeOrganization`, `switchOrganization`.
- `Tokens.subject`; the code `access_token_invalid`.
- Log in as: `actAsEndpoint`, `createAuthorizationRequest({ actAs })`, `Tokens.actAs`.
- `MoonitoringAuthError` with `code`, `oauthError`, `oauthKind`, `description`, `refusal`, `reason`, `organization`,
  `retryAfter`; codes such as `oauth`, `too_many_requests` and `act_as_*`.
- `headers` fixed or a function called before every call (`HeaderSource`); `fetch` of your own.

### @moonitoring/auth-nuxt 0.2.0

- `GET /auth/login`, `GET /auth/callback`, `POST /auth/logout`, `GET /auth/session`; the session in a sealed HttpOnly
  cookie, renewed before it expires; `useMoonitoringUser()`; `getMoonitoringAccessToken(event)`,
  `getMoonitoringUser(event)` and `getMoonitoringSession(event)` for the app's server routes. Built on
  `@moonitoring/auth`, with no Node built-in.
- The session keeps the active Organization; `POST /auth/organization` switches it; `useMoonitoringUser()` has
  `activeOrganization`, `actAs` and `switchOrganization`.
- Log in as: `actAsEndpoint`, `GET /auth/act-as?session=<id>`, the session marked with who is acting, never renewed,
  ended at logout by revoking its access token. A new sign-in revokes the session it replaces.
- `configureMoonitoringAuth({ headers, fetch })` from a Nitro plugin; runtime config `metadata`.
- `scopes: []` signs in with Organization access only; `getMoonitoringAppData(event)` and
  `setMoonitoringAppData(event, data)` keep the app's data in the session.
