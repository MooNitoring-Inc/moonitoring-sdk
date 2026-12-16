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
| `client.refresh(refreshToken, { expectedSubject?, requireSubject? })` | new `Tokens`; the refresh token **rotates**, so keep the new one. An ID token about another person is refused |
| `client.switchOrganization(refreshToken, organizationId, { expectedSubject?, requireSubject? })` | a refresh that moves the tokens to another Organization of the person (see below) |
| `client.revoke(token, hint = 'refresh_token')` | revokes a token; a refresh token ends its whole chain |
| `client.userinfo(accessToken, expectedSubject?)` | the person's claims at `/userinfo` |

`Tokens` is `{ accessToken, refreshToken?, idToken?, expiresAt?, scope?, claims?, subject?, activeOrganization?,
actAs? }`, with `expiresAt` in seconds since the epoch and `claims` the verified claims of the ID token (`sub`,
`email`, `name`, …). `subject` is whom the tokens are about: the ID token's `sub`, else the Log in as session's
person, else the access token's (below).

## Organization access only

**An app may ask for no scope at all** (`scopes: []`): the address then carries no `scope` and no `nonce`, and no ID
token comes. The subject is then the access token's: when it is a JWT (exactly three parts, none empty), it is
verified as an **Organization token of this issuer** (the issuer's keys, `iss`, `exp` and `nbf`, `aud` exactly
`organization`, `client_id` this app, a `sub`, `org` a string equal to the answer's active Organization or absent with
none, and neither `act` nor `sid`, which only Log in as tokens carry). A claim is present whatever its value: `"org":
null` is not an absent `org`. A token that fails is `access_token_invalid`. An access token that is not a JWT is
another issuer's to read: no subject, no error. A sign-in that sent a `nonce` still needs its ID token. With
`expectedSubject`, a refresh about anyone else is refused (`subject_mismatch`), whichever token says it; with
`requireSubject: true`, one that names nobody is refused too, as a session whose person came from the access token
needs.

| Option | Default | |
| --- | --- | --- |
| `clientId`, `redirectUri` | required | as registered for your app |
| `clientSecret` | none | a confidential client: a web app's server |
| `clientAuthentication` | `client_secret_basic` | or `client_secret_post` |
| `scopes` | `openid profile email` | |
| `environment` | `production` | `https://access.moonitoring.com`; `stage` is `https://stage-access.moonitoring.com` |
| `issuer` | | another issuer, such as a test server: https, or http on a loopback address (see "A dev issuer in Docker") |
| `headers` | none | sent with every call to the issuer, such as the one your access to stage needs; or a `HeaderSource` (below) |
| `metadata` | discovered | the issuer's metadata, given instead of discovered (below) |
| `actAsEndpoint` | none | the Console's `/act-as/authorize` address, for Log in as (below) |
| `fetch` | the runtime's | your own, such as a test double |
| `timeoutMs` | `10000` | for each call to the issuer, the whole answer included |
| `clockTolerance` | `60` | seconds the clocks may disagree on the ID token's times |
| `discoveryTtl` | `3600` | seconds the metadata is kept |
| `keysMaxAge` | `600` | seconds the issuer's keys are used before a grant fetches them again (below) |

**Every refusal is a `MoonitoringAuthError`** whose `code` says why: `state_mismatch`, `issuer_mismatch`,
`missing_issuer`, `duplicate_parameter`, `access_denied`, `oauth` (with the server's `oauthError`, such as
`invalid_grant`), `status`, `too_many_requests`, `timeout`, `unreachable`, `discovery`, `id_token_signature`,
`id_token_expired`, `id_token_nonce`, `id_token_audience`, `act_as_*`, `keys_unavailable`, … No message ever carries
a token, a code, a verifier or a secret.

`safeReturnTo(path)` keeps a path of your own site and turns anything else (`//evil.example`, `https://…`) into `/`,
so the page to return to cannot make your sign-in an open redirect.

## When the keys cannot be fetched

**A failing keys endpoint never costs the person their sign-in.** Before a code exchange, a refresh or a switch, keys
missing or older than `keysMaxAge` are fetched first. If that fails, the last good keys are kept and refetching
pauses (30 seconds, doubling at each failure that follows, at most 10 minutes; a success resets it), so an outage
costs no waiting. Only with no keys at all does the call stop, before anything is sent: the refresh token is not
spent. One fetch runs at a time, and one made while keys are cached waits at most 2 seconds.

A key the client holds verifies a grant's answer however old the keys are. An unknown key fetches the keys once more
at once; if it is still unknown, or the fetch fails, the error is `keys_unavailable`, as is every failure of a fetch
(unreachable, timeout, a status that is not 2xx, a proxy's 401 included, a body that is not a key set), with the cause
in `cause`.

**When it comes after the grant was answered, the error carries the refresh token the issuer rotated to** in
`rotatedRefreshToken`, and nothing else: the one you sent is spent. **Keep only that refresh token**: after a refresh
or a switch, keep it in the session and renew with it once the keys are back; after a sign-in the person is not
signed in, so revoke it (`revoke(rotatedRefreshToken)`) and start again. It is not enumerable, so a logged error does
not show it.

## Typed refusals

**An issuer's refusal has the same fields whatever form it came in**: an RFC 6749 error (`{ error,
error_description }`) or a Problem Details document (`{ type: "urn:moonitoring:problem:<slug>", title }`), at the
token endpoint, the revocation endpoint or the callback.

| Property | |
| --- | --- |
| `code` | `oauth`, `too_many_requests` (a 429) or `status` (an answer with no usable error code) |
| `oauthError` | the code as it came, such as `invalid_grant` or `organization-not-admitted` |
| `oauthKind` | the normalized kind: `invalid_grant`, `organization_not_admitted`, `refused_while_acting_as`, …, `other` |
| `description` | `error_description`, or the Problem's `title`: no control characters, at most 300 characters |
| `refusal`, `reason` | why an Organization did not admit the app (`blocked`, `not_listed`, `not_installed`, `inactive`, `not_a_member`) and, with `blocked`, its reason |
| `organization` | the Organization a Problem names, kept only when it is a UUID |
| `retryAfter` | with `too_many_requests`: the seconds to wait, when `Retry-After` is 1 to 10 digits with no sign |
| `status` | the HTTP status; none at the callback |

The message names the code and the refusal, never the text the server wrote.

## Organizations

**The tokens work in one Organization**: `tokens.activeOrganization`, absent when the person has several and chose
none. **An Organization id is a UUID** (36 characters, hexadecimal digits in either case, dashes at 8, 13, 18 and 23):
an `active_organization` that is not one is dropped, as if absent. A refresh keeps it.
`switchOrganization(refreshToken, organizationId)` moves to another: it is a refresh with `organization_id`, so the
refresh token rotates and a new ID token is verified. An id that is not a UUID is a `configuration` error and nothing
is sent. A refusal is `oauth` with `oauthKind: 'organization_not_admitted'` and its
`refusal`; the old refresh token still works.

## Log in as

**A staff member acts as a person from the Console**, for a first-party web app marked launchable. The Console opens
the app's launch address with `?session=<uuid>`; the app starts the sign-in with that session:

```ts
const client = createMoonitoringClient({ /* … */, actAsEndpoint: 'https://console.example/act-as/authorize' })
const { url, pending } = await client.createAuthorizationRequest({ actAs: session })
```

The browser goes to the Console with PKCE and a `state` only: no scope, no nonce. The callback accepts an answer with
no `iss`, since the Console sends none, and the answer must carry the same session (`act_as_missing`,
`act_as_session_mismatch`). The access token is verified against the issuer's keys like an ID token (`iss`, `exp`, `aud`
`organization`, `org` the answer's active Organization (a person with no Organization has neither), its `sid`, `client_id`, `sub` and `act.sub`; else
`act_as_invalid_token`). `tokens.actAs` is then `{ session, subject,
actor, endsAt }`. **There is no refresh token and no ID token**: the session ends at `endsAt`, or when the app
revokes the access token (`revoke(accessToken, 'access_token')`). A person's sign-in answered as a Log in as is
`act_as_unexpected`; a session that is not a UUID is `act_as_invalid_session`.

## An issuer behind a gate

**`headers` may be a function**, a `HeaderSource`, asked before every call to the issuer (discovery, keys, token,
revocation, userinfo). Its headers win over static ones of the same name, and what it throws reaches you as it was
thrown. **`Authorization`, `Host`, `Content-Length` and `Content-Type` are the client's own**: a fixed header with one
of these names is a `configuration` error when the client is made, and one from a header source is refused on that
call, before anything is sent. A gate's credential goes in `Proxy-Authorization`. The package has no code for any gate
in particular:

```ts
const client = createMoonitoringClient({
  // …
  headers: async () => ({ 'Proxy-Authorization': `Bearer ${await gateToken()}` }),
})
```

**`metadata` gives the issuer's metadata instead of discovering it**, for a server that reaches the endpoints at an
address of its own while the tokens keep the public issuer. It is checked like a discovered document (the
configured issuer, PKCE `S256`, https endpoints), once, and the keys come from its `jwks_uri`. It must also announce
`authorization_response_iss_parameter_supported: true`, so the callback's `iss` is always checked; else `discovery`. No discovery call is
made.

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
- **A Log in as session is never renewed**: it ends at `actAs.endsAt`, and its sign-out revokes the access token.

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

## A dev issuer in Docker

**Plain http is allowed only on this computer** (`127.0.0.1`, `::1`, `localhost`). To reach a dev issuer that runs in
Docker **on the same machine** (the developer's computer), run a relay that listens on `127.0.0.1` where the app runs and forwards to it, such as
`socat TCP-LISTEN:8100,fork,reuseaddr,bind=127.0.0.1 TCP:host.docker.internal:8100` in the app container's network
namespace. Use `http://127.0.0.1:8100` as the issuer: it must be the `iss` the dev issuer writes. Or give its
`metadata`, whose endpoints must then be on the loopback too. **The relay is for one machine only**: an issuer on
another machine is reached over `https` (TLS), never through a relay across a network.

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
