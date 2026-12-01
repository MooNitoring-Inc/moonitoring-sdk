# Changelog

Each package has its own version, released from a tag `<package>-vX.Y.Z` on `main`
([Semantic Versioning](https://semver.org)).

## Unreleased

### moonitoring-auth (Rust) 0.1.0

- Discovery with fallback to the OAuth 2.0 metadata; the authorization request with PKCE `S256`, `state` and `nonce`;
  the callback checks (`state`, `iss` of RFC 9207); code exchange, refresh, revocation, userinfo; ID token
  verification against the issuer's JWKS.
- Feature `native`: the sign-in of a native app with a loopback on `127.0.0.1` and the system browser.
- Feature `web`: sealed cookies (AES-256-GCM) for a web app's server, and `safe_return_to`.

### moonitoring-auth (Python) 0.1.0

- The same client, synchronous and asynchronous, with the native flow and sealed cookies.

### @moonitoring/auth-nuxt 0.1.0

- `GET /auth/login`, `GET /auth/callback`, `POST /auth/logout`, `GET /auth/session`; the session in a sealed HttpOnly
  cookie, renewed before it expires; `useMoonitoringUser()`; `getMoonitoringAccessToken(event)` and
  `getMoonitoringUser(event)` for the app's server routes.
