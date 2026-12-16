# Changelog

Each package has its own version, released from a tag `<package>-vX.Y.Z` on `main`
([Semantic Versioning](https://semver.org)).

## Unreleased

The same in every package: the active Organization and its switch, Log in as for MooNitoring's first-party web apps,
the issuer's refusals as typed errors (shared fixture `testdata/refusals.json`), a header source called before every
call, and metadata the app keeps itself.

### moonitoring-auth (Rust) 0.2.0

- `Tokens::active_organization`, `Client::switch_organization`; `WebSession::active_organization`.
- Log in as: `ClientConfig::act_as_endpoint`, `AuthorizationOptions::act_as`, `PendingAuthorization::for_act_as`,
  `Tokens::act_as` (`ActAs`: session, person, staff member, end), `WebSession::act_as`, `has_ended`, `revocation`.
- `Error::OAuth(OAuthError)` with `kind`, `description`, `refusal`, `reason`, `organization`, `status` (breaking:
  it was a struct variant); `Error::TooManyRequests`; `Error::ActAs`; `Error::HeaderSource`.
- `ClientConfig::header_source` (`HeaderSource`); `Client::with_metadata`, `ProviderMetadata::from_json`.

### moonitoring-auth (Python) 0.2.0

- `Tokens.active_organization`, `switch_organization`; `WebSession.active_organization`.
- Log in as: `ClientConfig(act_as_endpoint=...)`, `AuthorizationOptions(act_as_session=...)`, `Tokens.act_as`
  (`ActAs`), `WebSession.act_as`, `has_ended`, `revocation`, `ActAsError`.
- `OAuthError` with `kind`, `refusal`, `reason`, `organization`, `status`; `TooManyRequestsError`.
- `ClientConfig(header_source=...)`; `Client.from_metadata`, `AsyncClient.from_metadata`.

### @moonitoring/auth 0.2.0

- `Tokens.activeOrganization`, `switchOrganization`.
- Log in as: `actAsEndpoint`, `createAuthorizationRequest({ actAs })`, `Tokens.actAs`.
- `MoonitoringAuthError` with `oauthKind`, `description`, `refusal`, `reason`, `organization`, `retryAfter`; codes
  `too_many_requests` and `act_as_*`.
- `headers` may be a function called before every call (`HeaderSource`); `metadata` the app keeps itself.

### @moonitoring/auth-nuxt 0.2.0

- The session keeps the active Organization; `POST /auth/organization` switches it; `useMoonitoringUser()` gains
  `activeOrganization`, `actAs` and `switchOrganization`; `getMoonitoringSession(event)`.
- Log in as: `actAsEndpoint`, `GET /auth/act-as?session=<id>`, the session marked with who is acting, never renewed,
  ended at logout by revoking its access token.
- `configureMoonitoringAuth({ headers, fetch })` from a Nitro plugin; runtime config `metadata`.

### moonitoring-auth (Rust) 0.1.0

- Discovery with fallback to the OAuth 2.0 metadata; the authorization request with PKCE `S256`, `state` and `nonce`;
  the callback checks (`state`, `iss` of RFC 9207); code exchange, refresh, revocation, userinfo; ID token
  verification against the issuer's JWKS.
- Feature `native`: the sign-in of a native app with a loopback on `127.0.0.1` and the system browser.
- Feature `web`: sealed cookies (AES-256-GCM) for a web app's server, and `safe_return_to`.

### moonitoring-auth (Python) 0.1.0

- The same client, synchronous and asynchronous, with the native flow and sealed cookies.

### @moonitoring/auth 0.1.0

- The client for any runtime with Web standard APIs (Cloudflare Workers, Deno, Bun, Node 20+), on `oauth4webapi` and
  `jose`: discovery cached with a TTL; `createAuthorizationRequest` with PKCE `S256`, `state` and `nonce`;
  `handleCallback` with the checks of `state` and `iss` (RFC 9207), the code exchange with the secret in HTTP Basic or
  the form, and the ID token verified against the issuer's JWKS; `refresh` (rotation), `revoke`, `userinfo`;
  timeouts, clock tolerance and typed errors (`MoonitoringAuthError`). No session storage: a cookie reference in the
  README.

### @moonitoring/auth-nuxt 0.1.0

- `GET /auth/login`, `GET /auth/callback`, `POST /auth/logout`, `GET /auth/session`; the session in a sealed HttpOnly
  cookie, renewed before it expires; `useMoonitoringUser()`; `getMoonitoringAccessToken(event)` and
  `getMoonitoringUser(event)` for the app's server routes.
- The protocol is `@moonitoring/auth`; the module no longer uses Node's `Buffer` or `node:crypto`.
