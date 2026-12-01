# MooNitoring SDK

Client libraries for the services MooNitoring offers to other applications. The first is **Sign in with
MooNitoring**: OAuth 2.1 and OpenID Connect, so a person signs in to your app with their MooNitoring account and your
app learns only what they allow.

| Package | Language | Install | What it is |
| --- | --- | --- | --- |
| [`repo/package-auth-rs`](repo/package-auth-rs) | Rust | `cargo add moonitoring-auth` | the client; features `native` (desktop apps) and `web` (servers) |
| [`repo/package-auth-py`](repo/package-auth-py) | Python | `uv add moonitoring-auth` | the same client, sync and async |
| [`repo/package-auth-nuxt`](repo/package-auth-nuxt) | Nuxt | `pnpm add @moonitoring/auth-nuxt` | login, callback and logout on the server, `useMoonitoringUser()` |

Every package does the same: **discovery** of the issuer, the **authorization code flow with PKCE `S256`, `state` and
`nonce`**, the **callback checks** (`state` in constant time, `iss` as RFC 9207 asks), **code exchange, refresh and
revocation**, **ID token verification** against the issuer's keys, **userinfo**, the **sign-in of a native app** with a
loopback on `127.0.0.1` and the system browser, and the **sign-in of a web app's server** with the session in a sealed,
HttpOnly cookie and return paths restricted to the app's own site.

## Quickstart

Register your app first to get its client id (and, for a web app's server, its secret).

**Rust**, a desktop app (`features = ["native"]`):

```rust
use moonitoring_auth::{Client, ClientConfig, NativeSignIn};

let client = Client::discover(ClientConfig::new("my-desktop-app")).await?;
let tokens = client.sign_in_with_browser(NativeSignIn::new()).await?;
let person = tokens.id_token_claims().unwrap().subject();
// Keep tokens.refresh_token() in the operating system's credential store.
```

**Python**, a desktop app or a script:

```python
from moonitoring_auth import Client, ClientConfig, sign_in_with_browser

with Client.discover(ClientConfig("my-desktop-app")) as client:
    tokens = sign_in_with_browser(client)
    print(tokens.id_token_claims.subject)
```

**Nuxt**, a web app:

```ts
// nuxt.config.ts; the secrets come from NUXT_MOONITORING_AUTH_CLIENT_SECRET and NUXT_MOONITORING_AUTH_SESSION_PASSWORD
export default defineNuxtConfig({
  modules: ['@moonitoring/auth-nuxt'],
  moonitoringAuth: { clientId: 'my-app', redirectUri: 'https://my-app.example/auth/callback' },
})
```

```vue
<script setup lang="ts">
const { user, loggedIn, login, logout } = useMoonitoringUser()
</script>
```

## Environments

**Production is the default**: `https://access.moonitoring.com`. Stage, `https://stage-access.moonitoring.com`, is
used only when you name it (`Environment::Stage`, `Environment.STAGE`, `environment: 'stage'`), so nobody reaches it
by mistake. Stage's hosts admit only MooNitoring's testers; every package can add the header your access to stage
needs. Any other issuer (your own test server) is accepted if it is `https`, or `http` on a loopback address.

## Development

| | Checks |
| --- | --- |
| Rust | `cargo fmt --all --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-features` |
| Python | `uv sync`, `uv run ruff format --check`, `uv run ruff check`, `uv run mypy`, `uv run pytest` |
| Nuxt | `corepack enable`, `pnpm install`, `pnpm check` (lint, type check, tests, build) |

Every test runs against a fake issuer inside the repository, signing with the synthetic keys of [`testdata/`](testdata).
CI runs the same checks on every pull request ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

Versions are per package (`<package>-vX.Y.Z` tags); see [CHANGELOG.md](CHANGELOG.md).

## Licence

[Apache License 2.0](LICENSE) ([NOTICE](NOTICE)). The MooNitoring name and logo are not licensed:
[TRADEMARKS.md](TRADEMARKS.md). Security reports: [SECURITY.md](SECURITY.md). Contributions, with DCO sign-off:
[CONTRIBUTING.md](CONTRIBUTING.md).
