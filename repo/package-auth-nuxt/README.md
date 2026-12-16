# @moonitoring/auth-nuxt

**Sign in with MooNitoring** for Nuxt 3.13+ and Nuxt 4: the sign-in runs on your app's server, the session lives in a
sealed, HttpOnly cookie, and the page never sees a token.

```sh
pnpm add @moonitoring/auth-nuxt
```

```ts
// nuxt.config.ts
export default defineNuxtConfig({
  modules: ['@moonitoring/auth-nuxt'],
  moonitoringAuth: {
    clientId: 'my-app',
    redirectUri: 'https://my-app.example/auth/callback',
    // environment: 'stage',   // production unless named
  },
})
```

The secrets come from the environment, never from `nuxt.config`:

| Variable | |
| --- | --- |
| `NUXT_MOONITORING_AUTH_CLIENT_SECRET` | the app's client secret |
| `NUXT_MOONITORING_AUTH_SESSION_PASSWORD` | at least 32 random characters, the same on every instance; changing it signs everyone out |

Any other option can be set the same way (`NUXT_MOONITORING_AUTH_CLIENT_ID`, `…_REDIRECT_URI`, `…_ENVIRONMENT`,
`…_ISSUER`, `…_HEADERS` for the header your access to stage needs, `…_ACT_AS_ENDPOINT`, `…_METADATA` as JSON, `…_KEYS_MAX_AGE` in seconds, 600 by default).

## In the pages

```vue
<script setup lang="ts">
const { user, loggedIn, login, logout, activeOrganization, actAs, switchOrganization } = useMoonitoringUser()
</script>

<template>
  <button v-if="!loggedIn" @click="login()">Sign in with MooNitoring</button>
  <p v-else>{{ user?.name }} <button @click="logout()">Sign out</button></p>
</template>
```

`login(returnTo?)` comes back to the current page, or to `returnTo` when it is a path of this site; anything else
(`//evil.example`, `/\evil.example`, `https://evil.example`) comes back to `/`.

## In your server routes

```ts
export default defineEventHandler(async (event) => {
  const token = await getMoonitoringAccessToken(event)   // renewed before it expires; null when signed out
  if (!token) throw createError({ statusCode: 401 })
  return $fetch('https://api.example/…', { headers: { Authorization: `Bearer ${token}` } })
})
```

`getMoonitoringSession(event)` gives `{ user, activeOrganization, actAs }`, or `null` when nobody is signed in;
`getMoonitoringUser(event)` the person alone.

**The app may keep a small value of its own in the sealed session**: `setMoonitoringAppData(event, data)` (JSON;
`null` clears it; 401 when nobody is signed in) and `getMoonitoringAppData(event)` (`null` when there is none). It is
kept across renewals, cleared by a new sign-in and by sign-out, and never sent to the page. A value that would make
the cookie too large for a browser is refused.

## Organization access only

**`scopes: []` asks for Organization access only**: no `scope`, no `nonce`, no ID token. The session's `user` is
then `{ sub }` from the access token, verified as this issuer's Organization token; a sign-in that gives no subject is
refused (400). A renewal or a switch about another person, about nobody, or with an access token that is not valid
ends the session (401 for a switch). A renewal or switch that makes the session too large for its cookie ends it too,
with a `configuration` error, rather than a cookie the browser would drop.

## When the keys cannot be fetched

**A failing keys endpoint never signs the person out.** Keys missing or older than `keysMaxAge` are fetched before a
renewal or a switch; a failure keeps the last good keys and pauses refetching, so an outage costs no waiting. When
the new tokens cannot be verified for want of keys, the module keeps **only** the refresh token the issuer rotated
to, marks the access token to renew, and answers the request 503: the next request renews and verifies again. At a
sign-in it revokes that refresh token, keeps nothing and answers 503, so the person starts again. **Renewals of one
session run one at a time**: requests that ask while one runs wait for it and share its answer, and for two minutes
after it a request that still carries the spent refresh token gets the same answer, so neither a burst nor a late
request ever sends one refresh token twice. This holds within one server instance: keep a browser on one instance
(session affinity) when there are several.

## Routes

| Route | |
| --- | --- |
| `GET /auth/login?returnTo=/path` | starts a sign-in: PKCE `S256`, `state` and `nonce` in a sealed cookie for ten minutes |
| `GET /auth/callback` | checks `state` (constant time) and `iss` (RFC 9207), exchanges the code, verifies the ID token, opens the session |
| `POST /auth/logout` | from this site only (`Sec-Fetch-Site` or `Origin`): revokes the refresh token and ends the session |
| `GET /auth/act-as?session=<uuid>` | the launch address of Log in as: starts a sign-in at the Console (404 without `actAsEndpoint`) |
| `POST /auth/organization` | from this site only, `{ organizationId }`: switches the active Organization |
| `GET /auth/session` | `{ user, activeOrganization, actAs }` for the pages: `sub`, `name`, `email`, `picture`, the Organization, `{ actor, endsAt }`; never a token |

Cookies are `HttpOnly`, `SameSite=Lax`, `Secure` outside `nuxt dev`. A refused renewal (revoked, expired) ends the
session, and so does a cookie that does not say where its person came from: the person signs in again. **A new sign-in replaces the session this browser had**:
its token is revoked first (the refresh token of a person's session, the access token of a Log in as one).

## Organizations

**The session works in one Organization**: `activeOrganization`, `null` when the person has several and chose none.
Its id is a UUID; anything else the issuer sends is dropped.
A renewal keeps the Organization of the latest answer. `switchOrganization(id)` posts to `/auth/organization`: a
switch the issuer refuses answers 403 with `data: { code, oauthError, refusal, reason }` and **the session stays as
it was**. A renewal refused with `organization_not_admitted` revokes the refresh token and ends the session.

## Log in as

**A staff member acts as a person from the Console**, for a first-party web app marked launchable. Set the Console's
address:

```ts
moonitoringAuth: { actAsEndpoint: 'https://console.example/act-as/authorize' }
```

The Console opens `/auth/act-as?session=<uuid>`; the module sends the browser to the Console, and its callback opens
a session as the person with `actAs: { actor, endsAt }`. **It has no refresh token and is never renewed**: past
`endsAt` it is over, its Organization cannot be switched (409), and sign-out revokes its access token. A refused
sign-in answers 403 for `access_denied` and `organization_not_admitted`, 400 otherwise, with `data: { code,
oauthError?, refusal?, reason? }`.

## An issuer behind a gate

**The runtime config cannot carry a function**, so a header renewed for each call, or your own `fetch`, comes from a
Nitro plugin:

```ts
// server/plugins/moonitoring-auth.ts
export default defineNitroPlugin(() => {
  configureMoonitoringAuth({
    headers: async () => ({ 'Proxy-Authorization': `Bearer ${await gateToken()}` }),
  })
})
```

`headers` is asked before every call to the issuer and wins over the runtime config's `headers` of the same name.
`Authorization`, `Host`, `Content-Length` and `Content-Type` are refused in both: a gate's credential goes in
`Proxy-Authorization`.
**`metadata` in the runtime config gives the issuer's metadata instead of discovering it**, for a server that reaches
the issuer at an address of its own: it is checked like a discovered document, must announce
`authorization_response_iss_parameter_supported: true`, and no discovery call is made.

## A dev issuer in Docker

**Plain http is allowed only on this computer** (`127.0.0.1`, `::1`, `localhost`). For a dev issuer in Docker **on the
same machine** (the developer's computer), run a relay on `127.0.0.1` where the app runs, such as `socat
TCP-LISTEN:8100,fork,reuseaddr,bind=127.0.0.1 TCP:host.docker.internal:8100` in the app container's network
namespace, and set `issuer: 'http://127.0.0.1:8100'`, which must be the `iss` the dev issuer writes. Or give its
`metadata`, whose endpoints must then be on the loopback too. **The relay is for one machine only**: an issuer on
another machine is reached over `https` (TLS), never through a relay across a network.

## Layout

`src/module.ts` registers the routes, the composable and the server utilities. The protocol is
[`@moonitoring/auth`](../package-auth-ts), the core for any runtime: `src/runtime/server/lib/client.ts` adapts it,
`handlers.ts` holds the routes on h3 and the sealed session. `playground/` is a small app that uses the module.

## Development

From the repository root: `corepack enable`, `pnpm install`, `pnpm check` (lint, type check, tests, build). The tests
run the routes on a real h3 server against the fake issuer of `test/fakeIssuer.ts`.
