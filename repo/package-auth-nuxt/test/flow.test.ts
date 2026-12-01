/** The server routes of the module on a real h3 server, against the fake issuer. */
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { createApp, createRouter, eventHandler, toNodeListener } from 'h3'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { createAuthHandlers, type AuthHandlers } from '../src/runtime/server/lib/handlers'
import { CLIENT_ID, CLIENT_SECRET, startFakeIssuer, SUBJECT, type FakeIssuer, type IdTokenMode } from './fakeIssuer'

let fake: FakeIssuer
let app: Server
let base: string
let handlers: AuthHandlers
const jar = new Map<string, string>()

async function startApp(options: { clientSecret?: string } = {}) {
  handlers = createAuthHandlers({
    clientId: CLIENT_ID,
    clientSecret: options.clientSecret,
    issuer: fake.issuer,
    redirectUri: 'http://127.0.0.1/auth/callback',
    sessionPassword: 'a-test-password-of-at-least-32-characters',
    secureCookies: false,
  })
  const router = createRouter()
    .get('/auth/login', eventHandler(event => handlers.login(event)))
    .get('/auth/callback', eventHandler(event => handlers.callback(event)))
    .post('/auth/logout', eventHandler(event => handlers.logout(event)))
    .get('/auth/session', eventHandler(event => handlers.session(event)))
    .get('/api/token', eventHandler(async event => ({ token: await handlers.accessToken(event) })))
  app = createServer(toNodeListener(createApp().use(router)))
  await new Promise<void>(resolve => app.listen(0, '127.0.0.1', resolve))
  base = `http://127.0.0.1:${(app.address() as AddressInfo).port}`
}

/** A request with the browser's cookies, which keeps the cookies the answer sets. */
async function browse(path: string, init: RequestInit = {}): Promise<Response> {
  const cookie = [...jar].map(([name, value]) => `${name}=${value}`).join('; ')
  const response = await fetch(`${base}${path}`, {
    ...init,
    redirect: 'manual',
    headers: { ...(init.headers as Record<string, string>), cookie },
  })
  for (const line of response.headers.getSetCookie()) {
    const [pair] = line.split(';')
    const index = pair!.indexOf('=')
    const name = pair!.slice(0, index)
    const value = pair!.slice(index + 1)
    if (value === '' || /max-age=0/i.test(line)) jar.delete(name)
    else jar.set(name, value)
  }
  return response
}

/** Login, the issuer's page, then the callback with the answer `rewrite` gives. */
async function signIn(rewrite: (query: URLSearchParams) => URLSearchParams = query => query, returnTo = '/reports') {
  const login = await browse(`/auth/login?returnTo=${encodeURIComponent(returnTo)}`)
  expect(login.status).toBe(302)
  const answer = rewrite(new URLSearchParams(fake.authorize(login.headers.get('location')!)))
  return browse(`/auth/callback?${answer}`)
}

async function errorCode(response: Response): Promise<string | undefined> {
  return ((await response.json()) as { data?: { code?: string } }).data?.code
}

beforeEach(async () => {
  jar.clear()
  fake = await startFakeIssuer()
  await startApp()
})

afterEach(async () => {
  await new Promise(resolve => app.close(resolve))
  await fake.close()
})

describe('a sign-in', () => {
  it('signs the person in, keeps the tokens on the server and returns to the page asked for', async () => {
    const callback = await signIn()
    expect(callback.status).toBe(302)
    expect(callback.headers.get('location')).toBe('/reports')
    const cookies = [...jar.values()].join(' ')
    expect(cookies).not.toContain('access-0')
    expect(cookies).not.toContain('refresh-0')
    const session = await (await browse('/auth/session')).json()
    expect(session).toEqual({ user: { sub: SUBJECT, name: 'A Person', email: 'person@example.com' } })
  })

  it('sends PKCE S256, state, nonce and the scopes', async () => {
    const login = await browse('/auth/login')
    const query = new URL(login.headers.get('location')!).searchParams
    expect(query.get('code_challenge_method')).toBe('S256')
    expect(query.get('scope')).toBe('openid profile email')
    expect(query.get('state')).toBeTruthy()
    expect(query.get('nonce')).toBeTruthy()
    const signInCookie = jar.get('moonitoring-session-signin')!
    expect(signInCookie).not.toContain(query.get('state'))
  })

  it.each(['//evil.example', '/\\evil.example', 'https://evil.example', 'javascript:alert(1)'])(
    'never returns to another site (%s)',
    async (returnTo) => {
      const callback = await signIn(query => query, returnTo)
      expect(callback.headers.get('location')).toBe('/')
    },
  )

  it('authenticates a confidential client with its secret', async () => {
    await new Promise(resolve => app.close(resolve))
    await startApp({ clientSecret: CLIENT_SECRET })
    expect((await signIn()).status).toBe(302)
    expect(fake.knobs.basicAuthSeen).toBe(true)
  })

  it('renews the access token before it expires and keeps the rotated refresh token', async () => {
    fake.knobs.expiresIn = 30
    await signIn()
    expect(await (await browse('/api/token')).json()).toEqual({ token: 'access-1' })
    expect(await (await browse('/api/token')).json()).toEqual({ token: 'access-2' })
  })

  it('ends the session when the refresh token is refused', async () => {
    fake.knobs.expiresIn = 30
    await signIn()
    fake.knobs.refreshCounter = 99
    expect(await (await browse('/api/token')).json()).toEqual({ token: null })
    expect(await (await browse('/auth/session')).json()).toEqual({ user: null })
  })

  it('signs out only from this site, revoking the refresh token', async () => {
    await signIn()
    const foreign = await browse('/auth/logout', { method: 'POST', headers: { 'sec-fetch-site': 'cross-site' } })
    expect(foreign.status).toBe(403)
    const noOrigin = await browse('/auth/logout', { method: 'POST' })
    expect(noOrigin.status).toBe(403)
    const own = await browse('/auth/logout', { method: 'POST', headers: { 'sec-fetch-site': 'same-origin' } })
    expect(own.status).toBe(204)
    expect(fake.knobs.revoked).toEqual(['refresh-0'])
    expect(await (await browse('/auth/session')).json()).toEqual({ user: null })
  })

  it('passes an extra header to the issuer', async () => {
    await new Promise(resolve => app.close(resolve))
    handlers = createAuthHandlers({
      clientId: CLIENT_ID,
      issuer: fake.issuer,
      redirectUri: 'http://127.0.0.1/auth/callback',
      sessionPassword: 'a-test-password-of-at-least-32-characters',
      headers: { 'x-gate': 'pass' },
    })
    await handlers.auth.metadata()
    expect(fake.knobs.gateHeader).toBe('pass')
    await startApp()
  })
})

describe('refusals', () => {
  it('refuses a callback without a sign-in started in this browser', async () => {
    const response = await browse('/auth/callback?code=c&state=s')
    expect(response.status).toBe(400)
  })

  it.each([
    ['a bad state', (q: URLSearchParams) => (q.set('state', 'forged'), q), 'state_mismatch'],
    ['a missing state', (q: URLSearchParams) => (q.delete('state'), q), 'missing_state'],
    ['another issuer', (q: URLSearchParams) => (q.set('iss', 'https://evil.example'), q), 'issuer_mismatch'],
    ['a missing issuer', (q: URLSearchParams) => (q.delete('iss'), q), 'missing_issuer'],
    ['a repeated code', (q: URLSearchParams) => (q.append('code', 'another'), q), 'duplicate_parameter'],
  ])('refuses %s', async (_, rewrite, code) => {
    const response = await signIn(rewrite)
    expect(response.status).toBe(400)
    expect(await errorCode(response)).toBe(code)
    expect(await (await browse('/auth/session')).json()).toEqual({ user: null })
  })

  it('reports a declined sign-in', async () => {
    const response = await signIn(q => new URLSearchParams({ state: q.get('state')!, iss: q.get('iss')!, error: 'access_denied' }))
    expect(response.status).toBe(403)
  })

  it.each<[IdTokenMode, string]>([
    ['wrong_nonce', 'id_token_nonce'],
    ['no_nonce', 'id_token_missing_nonce'],
    ['expired', 'id_token_expired'],
    ['not_yet_valid', 'id_token_not_yet_valid'],
    ['wrong_audience', 'id_token_audience'],
    ['many_audiences', 'id_token_authorized_party'],
    ['wrong_issuer', 'id_token_issuer'],
    ['no_iat', 'id_token_missing_claim'],
    ['other_key', 'id_token_signature'],
    ['alg_none', 'id_token_algorithm'],
    ['shared_secret', 'id_token_algorithm'],
    ['none', 'id_token_missing'],
  ])('refuses an ID token: %s', async (mode, code) => {
    fake.knobs.idToken = mode
    const response = await signIn()
    expect(response.status).toBe(400)
    expect(await errorCode(response)).toBe(code)
  })

  it('refuses a discovery document that names another issuer', async () => {
    fake.knobs.metadataIssuer = 'https://evil.example'
    await expect(handlers.auth.metadata()).rejects.toMatchObject({ code: 'discovery' })
  })

  it('falls back to the OAuth metadata', async () => {
    fake.knobs.openidDocument = false
    await expect(handlers.auth.metadata()).resolves.toMatchObject({ issuer: fake.issuer })
  })
})
