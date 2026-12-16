# MooNitoring SDK

Client libraries for the services MooNitoring offers to other applications. The first is **Sign in with
MooNitoring**: OAuth 2.1 and OpenID Connect, so a person signs in to your app with their MooNitoring account and your
app learns only what they allow.

| Package | Language | Install | What it is |
| --- | --- | --- | --- |
| [`repo/package-auth-rs`](repo/package-auth-rs) | Rust | `cargo add moonitoring-auth` | the client; features `native` (desktop apps) and `web` (servers) |
| [`repo/package-auth-py`](repo/package-auth-py) | Python | `uv add moonitoring-auth` | the same client, sync and async |
| [`repo/package-auth-ts`](repo/package-auth-ts) | TypeScript | `pnpm add @moonitoring/auth` | the client for any runtime with Web standard APIs: Cloudflare Workers, Deno, Bun, Node 20+ |
| [`repo/package-auth-nuxt`](repo/package-auth-nuxt) | Nuxt | `pnpm add @moonitoring/auth-nuxt` | login, callback and logout on the server, `useMoonitoringUser()`; built on `@moonitoring/auth` |

Every package does the same: **discovery** of the issuer, the **authorization code flow with PKCE `S256`, `state` and
`nonce`**, the **callback checks** (`state` in constant time, `iss` as RFC 9207 asks), **code exchange, refresh and
revocation**, **ID token verification** against the issuer's keys, **userinfo**, the **sign-in of a native app** with a
loopback on `127.0.0.1` and the system browser, and the **sign-in of a web app's server** with the session in a sealed,
HttpOnly cookie and return paths restricted to the app's own site.

They also share what MooNitoring adds to the standards:

- **the active Organization** of the tokens, and the **switch** to another of the person's Organizations (a refresh
  with `organization_id`); the web session keeps it, with a small slot for the app's own data;
- **apps that ask for Organization access only**: no scope and no ID token, the person read from the verified access
  token;
- **the issuer's refusals as typed errors**: the RFC 6749 `error` and `error_description`, a normalized kind, and
  MooNitoring's `refusal` and `reason` when an Organization does not admit the app (`organization_not_admitted`), the
  same for every package ([`testdata/refusals.json`](testdata/refusals.json)), and the `Retry-After` of a `429`;
- **Log in as**, for the first-party web apps MooNitoring launches: a member of staff signs in as a person for a
  session of at most 30 minutes, whose code comes from the Console, whose token is verified and never renewed, and
  which the web session marks with who is acting;
- **a header source**, called before every call to the issuer, for a gate whose credential expires, such as the
  Identity-Aware Proxy in front of stage, and **metadata the app keeps itself**, for a server that reaches the
  issuer's endpoints at an address of its own.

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

**TypeScript**, a web app's server on Cloudflare Workers, Deno, Bun or Node (the full Worker, with the cookies, is in
[its README](repo/package-auth-ts/README.md#a-cloudflare-worker)):

```ts
import { createMoonitoringClient } from '@moonitoring/auth'

const client = createMoonitoringClient({ clientId: 'my-app', clientSecret, redirectUri: 'https://my-app.example/auth/callback' })

// GET /auth/login: keep `pending` on your server, under a random id in a __Host- cookie
const { url, pending } = await client.createAuthorizationRequest()
// GET /auth/callback: checks state and iss, exchanges the code, verifies the ID token
const tokens = await client.handleCallback(pending, request.url)
// later
const renewed = await client.refresh(tokens.refreshToken!)
await client.revoke(renewed.refreshToken!)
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
by mistake. Stage's hosts admit only MooNitoring's testers; every package adds the header your access to stage needs,
fixed or made again before every call (a header source), since a proxy's ID token expires within the hour. Any other
issuer (your own test server) is accepted if it is `https`, or `http` on a loopback address: a development issuer in
Docker is reached through a relay on `127.0.0.1` (each package's README shows one with socat).

## Development

| | Checks |
| --- | --- |
| Rust | `cargo fmt --all --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-features` |
| Python | `uv sync`, `uv run ruff format --check`, `uv run ruff check`, `uv run mypy`, `uv run pytest` |
| TypeScript and Nuxt | `corepack enable`, `pnpm install`, `pnpm check` (lint, type check, tests on Node and in workerd, build) |

Every test runs against a fake issuer inside the repository, signing with the synthetic keys of [`testdata/`](testdata).
CI runs the same checks on every pull request ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

Versions are per package; see [CHANGELOG.md](CHANGELOG.md).

## Publishing

A package is published from a tag `<package>-vX.Y.Z` on a commit of `main`, such as `package-auth-rs-v0.1.0`, by
[`.github/workflows/publish.yml`](.github/workflows/publish.yml) with each registry's **trusted publishing**: no
registry token is stored anywhere. The workflow checks that the tag's version is the manifest's, runs the package's
tests, and waits for the approval of its environment.

**Before the first release**, an owner of the MooNitoring accounts does this once:

1. **Reserve the names**, from the company's accounts with two-factor authentication:
    - crates.io: publish `moonitoring-auth` once by hand (crates.io has no reservation; the first publish creates the
      crate), then add the company's GitHub team as owner;
    - PyPI: create a **pending publisher** for the project `moonitoring-auth` (Account settings › Publishing), which
      reserves the name until the first publish;
    - npm: create the organization **`moonitoring`**, which owns the scope `@moonitoring` (`@moonitoring/auth` and
      `@moonitoring/auth-nuxt`).
2. **Configure the trusted publisher** of each registry: repository `MooNitoring-Inc/moonitoring-sdk`, workflow
   `publish.yml`, and the environment of the table below.
    - crates.io: the crate's Settings › Trusted Publishing;
    - PyPI: the pending publisher of step 1;
    - npm: each package's Settings › Trusted Publisher (a package exists after its first publish; publish 0.1.0
      once by hand from the organization, then switch to the workflow). `@moonitoring/auth-nuxt` depends on
      `@moonitoring/auth`: publish the core first.
3. **Create the environments** in the repository's Settings › Environments, each with required reviewers and
   deployment limited to tags `package-auth-*-v*`:

    | Environment | Registry |
    | --- | --- |
    | `crates-io` | crates.io |
    | `pypi` | PyPI |
    | `npm` | npm (both packages) |

4. **Turn the workflow on**: the repository variable `PUBLISH_ENABLED` = `true` (Settings › Secrets and variables ›
   Actions › Variables). Until then a tag publishes nothing.

npm signs the package's provenance only for a public repository: publish after the repository is made public.

## Licence

[Apache License 2.0](LICENSE) ([NOTICE](NOTICE)). The MooNitoring name and logo are not licensed:
[TRADEMARKS.md](TRADEMARKS.md). Security reports: [SECURITY.md](SECURITY.md). Contributions, with DCO sign-off:
[CONTRIBUTING.md](CONTRIBUTING.md).
