# @moonitoring/auth

**Sign in with MooNitoring** for any JavaScript runtime with Web standard APIs: **Cloudflare Workers, Deno, Bun and
Node 20+**. It uses only `fetch`, Web Crypto, `URL`, `btoa` and `AbortSignal`, never a Node built-in. The protocol is
[`oauth4webapi`](https://github.com/panva/oauth4webapi)'s and the ID token's signature [`jose`](https://github.com/panva/jose)'s:
no hand-rolled cryptography.

```sh
pnpm add @moonitoring/auth
```

It runs on your app's **server**: `access` sends no CORS headers, so a page in the browser cannot call it. For Nuxt,
[`@moonitoring/auth-nuxt`](../package-auth-nuxt) is built on this package and adds the routes and the session.

## API

```ts
import { createMoonitoringClient } from '@moonitoring/auth'

const client = createMoonitoringClient({
  clientId: 'my-app',
  clientSecret: env.MOONITORING_CLIENT_SECRET, // a web app's server; leave it out for a public client
  redirectUri: 'https://my-app.example/auth/callback',
  // environment: 'stage',                     // production unless named
})
```

| | |
| --- | --- |
| `client.discover()` | the issuer's metadata (`/.well-known/openid-configuration`, else the OAuth 2.0 one), kept for `discoveryTtl` seconds; a failed discovery is retried on the next call |
| `client.createAuthorizationRequest({ prompt?, loginHint?, params? })` | `{ url, pending }`: send the browser to `url` and keep `pending` on your server. PKCE `S256`, a fresh `state` and, with `openid`, a fresh `nonce` |
| `client.handleCallback(pending, url)` | checks `state` (constant time) and `iss` (RFC 9207), exchanges the code with the verifier and the secret (HTTP Basic, or the form when asked or when the issuer takes only that), verifies the ID token: signature against the issuer's JWKS, `iss`, `aud`, `azp`, `exp`, `nbf`, `iat`, `nonce`. Returns `Tokens` |
| `client.refresh(refreshToken, { expectedSubject? })` | new `Tokens`; the refresh token **rotates**, so keep the new one. An ID token about another person is refused |
| `client.revoke(token, hint = 'refresh_token')` | revokes a token; a refresh token ends its whole chain |
| `client.userinfo(accessToken, expectedSubject?)` | the person's claims at `/userinfo` |

`Tokens` is `{ accessToken, refreshToken?, idToken?, expiresAt?, scope?, claims? }`, with `expiresAt` in seconds
since the epoch and `claims` the verified claims of the ID token (`sub`, `email`, `name`, …).

| Option | Default | |
| --- | --- | --- |
| `clientId`, `redirectUri` | required | as registered for your app |
| `clientSecret` | none | a confidential client: a web app's server |
| `clientAuthentication` | `client_secret_basic` | or `client_secret_post` |
| `scopes` | `openid profile email` | |
| `environment` | `production` | `https://access.moonitoring.com`; `stage` is `https://stage-access.moonitoring.com` |
| `issuer` | | another issuer, such as a test server: https, or http on a loopback address |
| `headers` | none | sent with every call to the issuer, such as the one your access to stage needs |
| `fetch` | the runtime's | your own, such as a test double |
| `timeoutMs` | `10000` | for each call to the issuer, the whole answer included |
| `clockTolerance` | `60` | seconds the clocks may disagree on the ID token's times |
| `discoveryTtl` | `3600` | seconds the metadata is kept |

**Every refusal is a `MoonitoringAuthError`** whose `code` says why: `state_mismatch`, `issuer_mismatch`,
`missing_issuer`, `duplicate_parameter`, `access_denied`, `oauth` (with the server's `oauthError`, such as
`invalid_grant`), `status`, `timeout`, `unreachable`, `discovery`, `id_token_signature`, `id_token_expired`,
`id_token_nonce`, `id_token_audience`, … No message ever carries a token, a code, a verifier or a secret.

`safeReturnTo(path)` keeps a path of your own site and turns anything else (`//evil.example`, `https://…`) into `/`,
so the page to return to cannot make your sign-in an open redirect.

## Keeping the sign-in and the session

**The package keeps nothing**: where `pending` and the tokens live is your app's choice. Whatever you choose, follow
this reference:

- **Cookies carry an id, not a token**: a random id that names the record on your server (KV, D1, a Durable Object,
  a database), or a value sealed with authenticated encryption. Never a token or the PKCE verifier in clear, and
  never anything the page can read.
- **`__Host-` names, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`**: `__Host-` binds the cookie to your exact host;
  `Lax`, not `Strict`, so the browser sends it when `access` redirects it back to your callback.
- **The pending sign-in lasts ten minutes** and is deleted at the callback, whether it succeeds or not.
- **Keep the newest refresh token**: an older one is a reuse and ends the chain. A refusal of the refresh (`oauth`,
  `id_token_*`) ends the session.
- **Sign-out is a `POST` from your own site** (`Sec-Fetch-Site: same-origin`, else `Origin`): delete the session, then
  `revoke` its refresh token.

## A Cloudflare Worker

```ts
import { createMoonitoringClient, MoonitoringAuthError, safeReturnTo, type MoonitoringClient, type PendingAuthorization } from '@moonitoring/auth'

interface Env { AUTH: KVNamespace, MOONITORING_CLIENT_ID: string, MOONITORING_CLIENT_SECRET: string }

const cookie = (name: string, value: string, maxAge: number) =>
  `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`

function readCookie(request: Request, name: string): string | undefined {
  for (const part of (request.headers.get('cookie') ?? '').split(';')) {
    const [key, value] = part.trim().split('=')
    if (key === name) return value
  }
}

let client: MoonitoringClient | undefined // one per isolate, so discovery and the keys are cached

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    client ??= createMoonitoringClient({
      clientId: env.MOONITORING_CLIENT_ID,
      clientSecret: env.MOONITORING_CLIENT_SECRET,
      redirectUri: 'https://my-app.example/auth/callback',
    })
    const url = new URL(request.url)

    if (url.pathname === '/auth/login') {
      const { url: to, pending } = await client.createAuthorizationRequest()
      const id = crypto.randomUUID()
      const returnTo = safeReturnTo(url.searchParams.get('returnTo'))
      await env.AUTH.put(`sign-in:${id}`, JSON.stringify({ pending, returnTo }), { expirationTtl: 600 })
      return new Response(null, { status: 302, headers: { 'location': to, 'set-cookie': cookie('__Host-sign-in', id, 600) } })
    }

    if (url.pathname === '/auth/callback') {
      const id = readCookie(request, '__Host-sign-in')
      const saved = id ? await env.AUTH.get<{ pending: PendingAuthorization, returnTo: string }>(`sign-in:${id}`, 'json') : null
      if (!saved) return new Response('The sign-in has expired. Start again.', { status: 400 })
      await env.AUTH.delete(`sign-in:${id}`)
      try {
        const tokens = await client.handleCallback(saved.pending, url)
        const session = crypto.randomUUID()
        await env.AUTH.put(`session:${session}`, JSON.stringify({
          sub: tokens.claims!.sub, refreshToken: tokens.refreshToken, accessToken: tokens.accessToken, expiresAt: tokens.expiresAt,
        }), { expirationTtl: 30 * 24 * 3600 })
        const headers = new Headers({ location: saved.returnTo })
        headers.append('set-cookie', cookie('__Host-sign-in', '', 0))
        headers.append('set-cookie', cookie('__Host-session', session, 30 * 24 * 3600))
        return new Response(null, { status: 302, headers })
      }
      catch (error) {
        if (!(error instanceof MoonitoringAuthError)) throw error
        return new Response('The sign-in could not be completed.', { status: error.code === 'access_denied' ? 403 : 400 })
      }
    }

    return new Response('Not found', { status: 404 })
  },
}
```

## Development

From the repository root: `corepack enable`, `pnpm install`, then in this folder:

| | |
| --- | --- |
| `pnpm typecheck` | the source with no Node types (a Node API does not compile), then the tests |
| `pnpm test:node` | the tests on Node, with `test/strictWorker.node.test.ts`: the package bundled for a neutral platform and run in workerd **without `nodejs_compat`** |
| `pnpm test:workers` | the same tests inside workerd with `@cloudflare/vitest-plugin` |
| `pnpm build` | `dist/`, ES modules with their types |

The tests run against the mock provider of [`test/mockProvider.ts`](test/mockProvider.ts), a `fetch` function made of
Web APIs only, with keys made for each run.
