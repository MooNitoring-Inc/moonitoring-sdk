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
`…_ISSUER`, `…_HEADERS` for the header your access to stage needs).

## In the pages

```vue
<script setup lang="ts">
const { user, loggedIn, login, logout } = useMoonitoringUser()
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

## Routes

| Route | |
| --- | --- |
| `GET /auth/login?returnTo=/path` | starts a sign-in: PKCE `S256`, `state` and `nonce` in a sealed cookie for ten minutes |
| `GET /auth/callback` | checks `state` (constant time) and `iss` (RFC 9207), exchanges the code, verifies the ID token, opens the session |
| `POST /auth/logout` | from this site only (`Sec-Fetch-Site` or `Origin`): revokes the refresh token and ends the session |
| `GET /auth/session` | `{ user }` for the pages: `sub`, `name`, `email`, `picture`; never a token |

Cookies are `HttpOnly`, `SameSite=Lax`, `Secure` outside `nuxt dev`. A refused renewal (revoked, expired) ends the
session.

## Layout

`src/module.ts` registers the routes, the composable and the server utilities. `src/runtime/server/lib/` holds the
protocol, with no Nuxt dependency: `client.ts` (discovery, tokens, userinfo), `authorization.ts`, `idToken.ts` (with
`jose`), `handlers.ts` (the routes on h3). `playground/` is a small app that uses the module.

## Development

From the repository root: `corepack enable`, `pnpm install`, `pnpm check` (lint, type check, tests, build). The tests
run the routes on a real h3 server against the fake issuer of `test/fakeIssuer.ts`.
