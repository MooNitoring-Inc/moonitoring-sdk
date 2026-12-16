/** The server routes of the module on a real h3 server, against the fake issuer. */
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { createApp, createRouter, eventHandler, getQuery, readBody, toNodeListener, useSession } from 'h3'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { combineHeaders } from '../src/runtime/server/lib/client'
import { createAuthHandlers, type AuthHandlers, type HandlerConfig } from '../src/runtime/server/lib/handlers'
import accessTokens from '../../../testdata/access-tokens.json' with { type: 'json' }
import headerNames from '../../../testdata/headers.json' with { type: 'json' }
import keyCache from '../../../testdata/key-cache.json' with { type: 'json' }
import {
  CLIENT_ID, CLIENT_SECRET, ORGANIZATION, OTHER_ORGANIZATION, SESSION, STAFF, startFakeIssuer, SUBJECT,
  type ActAsMode, type FakeIssuer, type IdTokenMode,
} from './fakeIssuer'

const PASSWORD = 'a-test-password-of-at-least-32-characters'
const SAME_SITE = { 'sec-fetch-site': 'same-origin' }

let fake: FakeIssuer
let app: Server
let base: string
let handlers: AuthHandlers
const jar = new Map<string, string>()

async function startApp(options: Partial<HandlerConfig> = {}) {
  handlers = createAuthHandlers({
    clientId: CLIENT_ID,
    issuer: fake.issuer,
    redirectUri: 'http://127.0.0.1/auth/callback',
    sessionPassword: PASSWORD,
    secureCookies: false,
    ...options,
  })
  const router = createRouter()
    .get('/auth/login', eventHandler(event => handlers.login(event)))
    .get('/auth/act-as', eventHandler(event => handlers.actAs(event)))
    .get('/auth/callback', eventHandler(event => handlers.callback(event)))
    .post('/auth/logout', eventHandler(event => handlers.logout(event)))
    .post('/auth/organization', eventHandler(event => handlers.organization(event)))
    .get('/auth/session', eventHandler(event => handlers.session(event)))
    .get('/api/token', eventHandler(async event => ({ token: await handlers.accessToken(event) })))
    .get('/api/session', eventHandler(async event => ({ session: await handlers.getSession(event) })))
    .get('/api/app-data', eventHandler(async event => ({ data: await handlers.appData(event) })))
    .post('/api/app-data', eventHandler(async (event) => {
      await handlers.setAppData(event, (await readBody<{ data: unknown }>(event)).data)
      return 'kept'
    }))
    // A session sealed by version 0.1.0, which had no Organization and no Log in as.
    .get('/test/old-session', eventHandler(async (event) => {
      const session = await useSession(event, { name: 'moonitoring-session', password: PASSWORD, cookie: { secure: false } })
      await session.update({
        accessToken: 'access-0', refreshToken: 'refresh-0', expiresAt: Math.floor(Date.now() / 1000) + 900, user: { sub: SUBJECT },
        ...(getQuery(event).complete === undefined ? {} : { subjectFromAccessToken: false }),
      })
      return 'sealed'
    }))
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

async function restart(options: Partial<HandlerConfig> = {}) {
  await new Promise(resolve => app.close(resolve))
  await startApp(options)
}

async function session() {
  return (await browse('/auth/session')).json()
}

const SIGNED_OUT = { user: null, activeOrganization: null, actAs: null }

/** The Console's launch address, the Console's page, then the callback with the answer `rewrite` gives. */
async function actAs(rewrite: (query: URLSearchParams) => URLSearchParams = query => query) {
  const start = await browse(`/auth/act-as?session=${SESSION}`)
  expect(start.status).toBe(302)
  const answer = rewrite(new URLSearchParams(fake.authorizeActAs(start.headers.get('location')!)))
  return browse(`/auth/callback?${answer}`)
}

function switchTo(organizationId: unknown, headers: Record<string, string> = SAME_SITE) {
  return browse('/auth/organization', {
    method: 'POST',
    headers: { ...headers, 'content-type': 'application/json' },
    body: JSON.stringify({ organizationId }),
  })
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
    expect(await session()).toEqual({
      user: { sub: SUBJECT, name: 'A Person', email: 'person@example.com' }, activeOrganization: ORGANIZATION, actAs: null,
    })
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
    await restart({ clientSecret: CLIENT_SECRET })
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
    expect(await session()).toEqual(SIGNED_OUT)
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
    expect(await session()).toEqual(SIGNED_OUT)
  })

  it('passes an extra header to the issuer', async () => {
    await new Promise(resolve => app.close(resolve))
    handlers = createAuthHandlers({
      clientId: CLIENT_ID,
      issuer: fake.issuer,
      redirectUri: 'http://127.0.0.1/auth/callback',
      sessionPassword: PASSWORD,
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
    expect(await session()).toEqual(SIGNED_OUT)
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

describe('the active Organization', () => {
  it('is absent when the person chose none', async () => {
    fake.knobs.activeOrganization = undefined
    await signIn()
    expect((await session()).activeOrganization).toBeNull()
  })

  it('switches from this site only, and the session follows', async () => {
    await signIn()
    expect((await switchTo(OTHER_ORGANIZATION, { 'sec-fetch-site': 'cross-site' })).status).toBe(403)
    const switched = await switchTo(OTHER_ORGANIZATION)
    expect(switched.status).toBe(200)
    expect(await switched.json()).toEqual({ activeOrganization: OTHER_ORGANIZATION })
    expect((await session()).activeOrganization).toBe(OTHER_ORGANIZATION)
    expect(await (await browse('/api/token')).json()).toEqual({ token: 'access-1' })
  })

  it('needs a session and an id that is a UUID', async () => {
    expect((await switchTo(OTHER_ORGANIZATION)).status).toBe(401)
    await signIn()
    expect((await switchTo('not-a-uuid')).status).toBe(400)
    expect((await switchTo(42)).status).toBe(400)
    expect(fake.knobs.refreshCounter).toBe(0)
  })

  it('answers a refused switch with the refusal, and the session stays as it was', async () => {
    await signIn()
    fake.knobs.refuseSwitch = true
    const refused = await switchTo(OTHER_ORGANIZATION)
    expect(refused.status).toBe(403)
    expect(((await refused.json()) as { data: unknown }).data).toEqual({
      code: 'oauth', oauthError: 'organization_not_admitted', refusal: 'blocked', reason: 'Only insurance brokers',
    })
    expect((await session()).activeOrganization).toBe(ORGANIZATION)
    expect(await (await browse('/api/token')).json()).toEqual({ token: 'access-0' })
  })

  it('answers too many requests with the wait', async () => {
    await signIn()
    fake.knobs.tooManyRequests = '9'
    const answer = await switchTo(OTHER_ORGANIZATION)
    expect(answer.status).toBe(429)
    expect(answer.headers.get('retry-after')).toBe('9')
  })

  it('keeps the Organization of the latest answer when the token is renewed', async () => {
    fake.knobs.expiresIn = 30
    await signIn()
    fake.knobs.activeOrganization = OTHER_ORGANIZATION
    await browse('/api/token')
    expect((await session()).activeOrganization).toBe(OTHER_ORGANIZATION)
  })

  it('ends the session and revokes the refresh token when the app is no longer admitted', async () => {
    fake.knobs.expiresIn = 30
    await signIn()
    fake.knobs.refuseRefresh = true
    expect(await (await browse('/api/token')).json()).toEqual({ token: null })
    expect(fake.knobs.revoked).toEqual(['refresh-0'])
    expect(await session()).toEqual(SIGNED_OUT)
  })

  it('answers a sign-in the Organization refuses with 403 and the refusal', async () => {
    const response = await signIn(q => new URLSearchParams({
      state: q.get('state')!, iss: q.get('iss')!, error: 'organization_not_admitted', refusal: 'not_installed',
    }))
    expect(response.status).toBe(403)
    expect(((await response.json()) as { data: unknown }).data).toEqual({
      code: 'oauth', oauthError: 'organization_not_admitted', refusal: 'not_installed',
    })
  })

  it('does not open a session that does not say where its person came from', async () => {
    expect(await (await browse('/test/old-session')).text()).toBe('sealed')
    expect(await session()).toEqual(SIGNED_OUT)
    expect(await (await browse('/api/session')).json()).toEqual({ session: null })
  })

  it('opens a session with only the members it must have', async () => {
    expect(await (await browse('/test/old-session?complete')).text()).toBe('sealed')
    expect(await session()).toEqual({ user: { sub: SUBJECT }, activeOrganization: null, actAs: null })
  })
})

describe('Log in as', () => {
  beforeEach(async () => {
    await restart({ actAsEndpoint: fake.actAsEndpoint })
  })

  it('answers 404 when the act-as endpoint is not configured', async () => {
    await restart()
    expect((await browse(`/auth/act-as?session=${SESSION}`)).status).toBe(404)
  })

  it.each(['', 'not-a-uuid', `${SESSION}0`])('refuses the session %j', async (value) => {
    const response = await browse(`/auth/act-as?session=${value}`)
    expect(response.status).toBe(400)
    expect(jar.has('moonitoring-session-signin')).toBe(false)
  })

  it('sends the browser to the Console, then opens a session as the person, never renewed', async () => {
    const start = await browse(`/auth/act-as?session=${SESSION}`)
    const location = new URL(start.headers.get('location')!)
    expect(`${location.origin}${location.pathname}`).toBe(fake.actAsEndpoint)
    expect(location.searchParams.get('session')).toBe(SESSION)
    expect(location.searchParams.has('scope')).toBe(false)
    const callback = await browse(`/auth/callback?${fake.authorizeActAs(location.toString())}`)
    expect(callback.status).toBe(302)
    expect(callback.headers.get('location')).toBe('/')
    const answer = await session() as { user: unknown, activeOrganization: string, actAs: { actor: string, endsAt: number } }
    expect(answer).toMatchObject({ user: { sub: SUBJECT }, activeOrganization: ORGANIZATION, actAs: { actor: STAFF } })
    expect(answer.actAs.endsAt).toBeGreaterThan(Date.now() / 1000)
    expect(Object.keys(answer.actAs)).toEqual(['actor', 'endsAt'])
    const token = ((await (await browse('/api/token')).json()) as { token: string }).token
    expect(token.split('.')).toHaveLength(3)
    expect(fake.knobs.refreshCounter).toBe(0)
  })

  it('keeps the Organization of a Log in as session', async () => {
    await actAs()
    expect((await switchTo(OTHER_ORGANIZATION)).status).toBe(409)
  })

  it('ends the session at its end', async () => {
    fake.knobs.actAsSeconds = -5
    expect((await actAs()).status).toBe(302)
    expect(await (await browse('/api/token')).json()).toEqual({ token: null })
    expect(await session()).toEqual(SIGNED_OUT)
  })

  it('signs out by revoking the access token', async () => {
    await actAs()
    const token = ((await (await browse('/api/token')).json()) as { token: string }).token
    expect((await browse('/auth/logout', { method: 'POST', headers: SAME_SITE })).status).toBe(204)
    expect(fake.knobs.revoked).toEqual([token])
    expect(fake.knobs.revocationHints).toEqual(['access_token'])
  })

  it.each<[ActAsMode, string]>([
    ['no_act_as', 'act_as_missing'],
    ['wrong_sid', 'act_as_invalid_token'],
    ['no_act', 'act_as_invalid_token'],
    ['wrong_client', 'act_as_invalid_token'],
    ['expired', 'act_as_invalid_token'],
    ['other_key', 'act_as_invalid_token'],
    ['wrong_aud', 'act_as_invalid_token'],
    ['wrong_org', 'act_as_invalid_token'],
    ['wrong_iss', 'act_as_invalid_token'],
  ])('refuses an answer: %s', async (mode, code) => {
    fake.knobs.actAs = mode
    const response = await actAs()
    expect(response.status).toBe(400)
    expect(await errorCode(response)).toBe(code)
    expect(await session()).toEqual(SIGNED_OUT)
  })

  it('revokes the refresh token of the person\'s session it replaces', async () => {
    fake.knobs.expiresIn = 30
    await signIn()
    await browse('/api/token')
    await actAs()
    expect(fake.knobs.revoked).toEqual(['refresh-1'])
    expect(fake.knobs.revocationHints).toEqual(['refresh_token'])
    expect((await session()).actAs).toMatchObject({ actor: STAFF })
    // Nothing of the person's session is left: sign-out revokes the Log in as access token alone.
    await browse('/auth/logout', { method: 'POST', headers: SAME_SITE })
    expect(fake.knobs.revocationHints).toEqual(['refresh_token', 'access_token'])
  })

  it('revokes the access token of the Log in as session a sign-in replaces', async () => {
    await actAs()
    const token = ((await (await browse('/api/token')).json()) as { token: string }).token
    await actAs()
    expect((await signIn()).status).toBe(302)
    expect(fake.knobs.revoked).toEqual([token, expect.any(String)])
    expect(fake.knobs.revoked[1]).not.toBe(token)
    expect(fake.knobs.revocationHints).toEqual(['access_token', 'access_token'])
    expect((await session()).actAs).toBeNull()
  })

  it('refuses a Log in as answer to a person\'s sign-in', async () => {
    fake.knobs.actAsOnPersonCode = true
    const response = await signIn()
    expect(response.status).toBe(400)
    expect(await errorCode(response)).toBe('act_as_unexpected')
  })
})

describe('the issuer behind a gate', () => {
  it('asks the header source before every call: discovery, keys, token and userinfo', async () => {
    let counter = 0
    await restart({ headers: () => ({ 'x-gate': `gate-${++counter}` }) })
    await signIn()
    await handlers.auth.userinfo('access-0')
    const seen = fake.knobs.gateSeen
    for (const path of ['/.well-known/openid-configuration', '/jwks', '/token', '/userinfo']) {
      expect(seen.some(call => call.path === path && call.value?.startsWith('gate-'))).toBe(true)
    }
    expect(new Set(seen.map(call => call.value)).size).toBe(seen.length)
  })

  it.each(headerNames.refused)('refuses the fixed header %s', (name) => {
    expect(() => createAuthHandlers({
      clientId: CLIENT_ID, issuer: fake.issuer, redirectUri: 'http://127.0.0.1/auth/callback', sessionPassword: PASSWORD, headers: { [name]: 'v' },
    })).toThrow(expect.objectContaining({ code: 'configuration', message: expect.stringContaining('Proxy-Authorization') }))
  })

  it.each(headerNames.refused)('refuses the header %s through configureMoonitoringAuth, fixed or from a source, sending nothing', async (name) => {
    for (const headers of [combineHeaders({ [name]: 'v' }, () => ({})), combineHeaders({}, () => ({ [name]: 'v' }))]) {
      await restart({ headers })
      await expect(handlers.auth.metadata()).rejects.toMatchObject({ code: 'configuration' })
    }
    expect(fake.knobs.gateSeen).toEqual([])
  })

  it.each(headerNames.accepted)('sends the header %s, fixed or from a source', async (name) => {
    await restart({ headers: { [name]: 'fixed' } })
    await handlers.auth.metadata()
    await restart({ headers: combineHeaders({}, () => ({ [name]: 'source' })) })
    await handlers.auth.metadata()
    expect(fake.knobs.gateSeen).toHaveLength(2)
  })

  it('lets a source header replace a fixed one of the same name', async () => {
    await restart({ headers: combineHeaders({ 'x-gate': 'fixed' }, () => ({ 'X-Gate': 'source' })) })
    await signIn()
    expect(fake.knobs.gateSeen.length).toBeGreaterThan(2)
    expect(fake.knobs.gateSeen.every(call => call.value === 'source')).toBe(true)
  })

  it('refuses given metadata that does not announce the iss of the callback', async () => {
    const issuer = fake.issuer
    await restart({ metadata: { issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token` } })
    await expect(handlers.auth.metadata()).rejects.toMatchObject({ code: 'discovery' })
  })

  it('takes the issuer\'s metadata from the configuration, without a discovery call', async () => {
    const issuer = fake.issuer
    await restart({
      metadata: {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        revocation_endpoint: `${issuer}/revoke`,
        userinfo_endpoint: `${issuer}/userinfo`,
        jwks_uri: `${issuer}/jwks`,
        code_challenge_methods_supported: ['S256'],
        id_token_signing_alg_values_supported: ['ES256'],
        authorization_response_iss_parameter_supported: true,
      },
    })
    expect((await signIn()).status).toBe(302)
    expect(fake.knobs.gateSeen.some(call => call.path.startsWith('/.well-known/'))).toBe(false)
  })

  it('refuses metadata that names another issuer', async () => {
    await restart({ metadata: { issuer: 'https://evil.example', authorization_endpoint: 'https://evil.example/a', token_endpoint: 'https://evil.example/t' } })
    await expect(handlers.auth.metadata()).rejects.toMatchObject({ code: 'discovery' })
  })
})

/** The claims of a case of `testdata/access-tokens.json`: the base with its members, `null` ones left out. */
function claimsOf(changes: Record<string, unknown> = {}): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000)
  const fill = (value: unknown): unknown => {
    if (value === '$issuer') return fake.issuer
    if (value === '$client_id') return CLIENT_ID
    if (value === '$session') return SESSION
    if (value === '$null') return null
    if (value === '$now') return now
    const match = typeof value === 'string' ? /^\$now([+-])(\d+)$/.exec(value) : null
    return match ? now + (match[1] === '+' ? 1 : -1) * Number(match[2]) : value
  }
  return Object.fromEntries(Object.entries({ ...accessTokens.base, ...changes })
    .filter(([, value]) => value !== null).map(([name, value]) => [name, fill(value)]))
}

function setAppData(data: unknown) {
  return browse('/api/app-data', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ data }) })
}

describe('Organization access only', () => {
  beforeEach(async () => {
    fake.knobs.idToken = 'none'
    await restart({ scopes: [] })
  })

  it.each(accessTokens.cases.map(entry => [entry.name, entry] as const))('%s', async (_, entry) => {
    const claims = claimsOf('claims' in entry ? entry.claims as Record<string, unknown> : {})
    fake.knobs.accessToken = 'opaque' in entry ? entry.opaque : await fake.sign(claims, 'signed_by' in entry ? 'other' : 'issuer')
    fake.knobs.activeOrganization = entry.active_organization ?? undefined
    const login = await browse('/auth/login')
    const query = new URL(login.headers.get('location')!).searchParams
    expect(query.has('scope')).toBe(false)
    expect(query.has('nonce')).toBe(false)
    const callback = await browse(`/auth/callback?${fake.authorize(login.headers.get('location')!)}`)
    if (entry.expect === 'subject') {
      expect(callback.status).toBe(302)
      expect(await session()).toEqual({ user: { sub: entry.subject }, activeOrganization: entry.active_organization, actAs: null })
    }
    else {
      // An opaque token gives no subject, and a person's session needs one.
      expect(callback.status).toBe(400)
      expect(await errorCode(callback)).toBe(entry.expect === 'invalid' ? 'access_token_invalid' : undefined)
      expect(await session()).toEqual(SIGNED_OUT)
    }
  })

  const named = accessTokens.cases.map(entry => [entry.name, entry] as const)
  type Entry = typeof accessTokens.cases[number]

  /** The next token answer: the case's access token and active Organization. */
  async function answerWith(entry: Entry) {
    const claims = claimsOf('claims' in entry ? entry.claims as Record<string, unknown> : {})
    fake.knobs.accessToken = 'opaque' in entry ? entry.opaque : await fake.sign(claims, 'signed_by' in entry ? 'other' : 'issuer')
    fake.knobs.activeOrganization = entry.active_organization ?? undefined
  }

  /** A session from the first, good case, whose token is renewed at once. */
  async function signedIn() {
    fake.knobs.expiresIn = 30
    await answerWith(accessTokens.cases[0]!)
    expect((await signIn()).status).toBe(302)
  }

  // A renewal or a switch that names nobody (an opaque token) ends a session whose person came from the access token.
  it.each(named)('at a renewal: %s', async (_, entry) => {
    await signedIn()
    await answerWith(entry)
    const token = ((await (await browse('/api/token')).json()) as { token: string | null }).token
    if (entry.expect === 'subject') {
      expect(token).toBe(fake.knobs.accessToken)
      expect((await session()).user).toEqual({ sub: entry.subject })
    }
    else {
      expect(token).toBeNull()
      expect(await session()).toEqual(SIGNED_OUT)
    }
  })

  it.each(named)('at a switch: %s', async (_, entry) => {
    await signedIn()
    fake.knobs.expiresIn = 900
    await answerWith(entry)
    fake.knobs.fixedOrganization = true
    const answer = await switchTo(OTHER_ORGANIZATION)
    if (entry.expect === 'subject') {
      expect(answer.status).toBe(200)
      expect(await answer.json()).toEqual({ activeOrganization: entry.active_organization })
    }
    else {
      expect(answer.status).toBe(401)
      expect(await errorCode(answer)).toBe(entry.expect === 'invalid' ? 'access_token_invalid' : 'subject_mismatch')
      expect(await session()).toEqual(SIGNED_OUT)
    }
  })

  it.each(accessTokens.act_as_cases.map(entry => [entry.name, entry] as const))('through Log in as: %s', async (_, entry) => {
    await restart({ scopes: [], actAsEndpoint: fake.actAsEndpoint })
    fake.knobs.accessToken = await fake.sign(claimsOf(entry.claims as Record<string, unknown>))
    fake.knobs.activeOrganization = entry.active_organization ?? undefined
    const callback = await actAs()
    if (entry.expect === 'act_as') {
      expect(callback.status).toBe(302)
      expect(await session()).toMatchObject({ user: { sub: SUBJECT }, activeOrganization: entry.active_organization, actAs: { actor: entry.actor } })
    }
    else {
      expect(callback.status).toBe(400)
      expect(await errorCode(callback)).toBe('act_as_invalid_token')
    }
  })

  it.each([
    ['an expired token', { exp: '$now-3600' }],
    ['a token of another Organization', { org: OTHER_ORGANIZATION }],
  ])('ends the session on a renewal or a switch answered with %s', async (_, changes) => {
    await signedIn()
    fake.knobs.accessToken = await fake.sign(claimsOf(changes))
    expect(await (await browse('/api/token')).json()).toEqual({ token: null })
    expect(await session()).toEqual(SIGNED_OUT)
    await signedIn()
    fake.knobs.expiresIn = 900
    await answerWith(accessTokens.cases[0]!)
    await browse('/api/token')
    fake.knobs.accessToken = await fake.sign(claimsOf(changes))
    fake.knobs.fixedOrganization = true
    const answer = await switchTo(OTHER_ORGANIZATION)
    expect(answer.status).toBe(401)
    expect(await errorCode(answer)).toBe('access_token_invalid')
    expect(await session()).toEqual(SIGNED_OUT)
  })

  it('ends the session when a renewal names another person', async () => {
    fake.knobs.expiresIn = 30
    fake.knobs.accessToken = await fake.sign(claimsOf())
    await signIn()
    fake.knobs.accessToken = await fake.sign(claimsOf({ sub: 'person-2' }))
    expect(await (await browse('/api/token')).json()).toEqual({ token: null })
    expect(await session()).toEqual(SIGNED_OUT)
  })

  it('opens a Log in as session for a person with no Organization', async () => {
    await restart({ scopes: [], actAsEndpoint: fake.actAsEndpoint })
    fake.knobs.actAs = 'no_organization'
    const start = await browse(`/auth/act-as?session=${SESSION}`)
    expect((await browse(`/auth/callback?${fake.authorizeActAs(start.headers.get('location')!)}`)).status).toBe(302)
    expect(await session()).toMatchObject({ user: { sub: SUBJECT }, activeOrganization: null, actAs: { actor: STAFF } })
  })
})

describe('the app\'s data', () => {
  it('is kept in the session, across renewals, and never sent to the page', async () => {
    fake.knobs.expiresIn = 30
    await signIn()
    expect(await (await browse('/api/app-data')).json()).toEqual({ data: null })
    expect(await (await setAppData({ farm: 'farm-1', tabs: [1, 2] })).text()).toBe('kept')
    const before = fake.knobs.refreshCounter
    expect(((await (await browse('/api/token')).json()) as { token: string | null }).token).toBeTruthy()
    expect(fake.knobs.refreshCounter).toBeGreaterThan(before)
    expect(await (await browse('/api/app-data')).json()).toEqual({ data: { farm: 'farm-1', tabs: [1, 2] } })
    expect(JSON.stringify(await session())).not.toContain('farm-1')
    expect([...jar.values()].join(' ')).not.toContain('farm-1')
  })

  it('needs somebody signed in', async () => {
    expect((await setAppData({ a: 1 })).status).toBe(401)
    expect(await (await browse('/api/app-data')).json()).toEqual({ data: null })
  })

  it('is cleared by null, by a new sign-in and by sign-out', async () => {
    await signIn()
    await setAppData({ a: 1 })
    await setAppData(null)
    expect(await (await browse('/api/app-data')).json()).toEqual({ data: null })
    await setAppData({ a: 2 })
    await signIn()
    expect(await (await browse('/api/app-data')).json()).toEqual({ data: null })
    await setAppData({ a: 3 })
    await browse('/auth/logout', { method: 'POST', headers: SAME_SITE })
    await signIn()
    expect(await (await browse('/api/app-data')).json()).toEqual({ data: null })
  })

  it('refuses data too large for the cookie, and keeps what it had', async () => {
    await signIn()
    await setAppData({ a: 1 })
    expect((await setAppData({ big: 'x'.repeat(5000) })).status).toBe(500)
    expect(await (await browse('/api/app-data')).json()).toEqual({ data: { a: 1 } })
  })

  it('has no app data in a session that never set it', async () => {
    await browse('/test/old-session?complete')
    expect(await (await browse('/api/app-data')).json()).toEqual({ data: null })
  })
})

describe('a renewal that names nobody', () => {
  it('is accepted for a session whose person came from the ID token', async () => {
    fake.knobs.expiresIn = 30
    await signIn()
    fake.knobs.idToken = 'none'
    fake.knobs.accessToken = 'an-opaque-token'
    expect(await (await browse('/api/token')).json()).toEqual({ token: 'an-opaque-token' })
    expect((await session()).user).toMatchObject({ sub: SUBJECT })
  })

  it('ends a session that does not say where its person came from, at a switch too', async () => {
    await browse('/test/old-session')
    expect((await switchTo(OTHER_ORGANIZATION)).status).toBe(401)
    expect(await session()).toEqual(SIGNED_OUT)
  })
})

describe('the size of the session', () => {
  it('ends a session that a renewal makes too large for its cookie, loudly', async () => {
    fake.knobs.expiresIn = 30
    await signIn()
    fake.knobs.accessToken = 'x'.repeat(4000)
    expect((await browse('/api/token')).status).toBe(500)
    expect(await session()).toEqual(SIGNED_OUT)
  })

  it('ends a session that a switch makes too large', async () => {
    await signIn()
    fake.knobs.accessToken = 'x'.repeat(4000)
    expect((await switchTo(OTHER_ORGANIZATION)).status).toBe(500)
    expect(await session()).toEqual(SIGNED_OUT)
  })
})

describe('the issuer\'s keys', () => {
  interface Scenario {
    name: string
    path?: 'refresh' | 'verify'
    cache: 'empty' | 'fresh' | 'stale'
    keys_endpoint: FakeIssuer['knobs']['keysEndpoint']
    token_key: 'issuer-key' | 'new-key'
    no_id_token?: boolean
    times?: number
    expect: {
      result: 'verified' | 'keys_unavailable' | 'unknown_key'
      grant_sent?: boolean
      refresh_token_in_error?: boolean
      keys_calls: number
      keys_calls_after?: number
    }
  }

  const calls = (path: string) => fake.knobs.gateSeen.filter(call => call.path === path).length

  /** An Organization token of the test app, signed with `key`. */
  const organizationToken = (key: 'issuer-key' | 'new-key') => fake.sign(claimsOf(), key === 'new-key' ? 'new-key' : 'issuer')

  // The `verify` scenarios are the call that verifies an ID token the app holds: Rust's and Python's only.
  const refreshes = (keyCache.scenarios as Scenario[]).filter(scenario => (scenario.path ?? 'refresh') === 'refresh')

  it.each(refreshes.map(scenario => [scenario.name, scenario] as const))('%s', async (_, scenario) => {
    await restart({ timeoutMs: 300, ...(scenario.cache === 'stale' ? { keysMaxAge: 0 } : {}), ...(scenario.no_id_token ? { scopes: [] } : {}) })
    if (scenario.no_id_token) {
      fake.knobs.idToken = 'none'
      fake.knobs.accessToken = await organizationToken('issuer-key')
    }
    let sent = 'refresh-0'
    if (scenario.cache !== 'empty') {
      expect((await signIn()).status).toBe(302)
      sent = `refresh-${fake.knobs.refreshCounter}`
    }
    fake.knobs.keysEndpoint = scenario.keys_endpoint
    fake.knobs.tokenKey = scenario.token_key
    if (scenario.no_id_token) fake.knobs.accessToken = await organizationToken(scenario.token_key)
    fake.knobs.gateSeen = []
    const wanted = scenario.expect
    let grants = 0
    for (let time = 0; time < (scenario.times ?? 1); time += 1) {
      if (time === 1) {
        expect(calls('/jwks')).toBe(wanted.keys_calls)
        grants += calls('/token')
        fake.knobs.gateSeen = []
      }
      const refresh = handlers.auth.refresh(sent, { expectedSubject: SUBJECT })
      if (wanted.result === 'verified') {
        const tokens = await refresh
        expect(tokens.subject).toBe(SUBJECT)
        sent = tokens.refreshToken!
        continue
      }
      const error = await refresh.then(() => undefined, (failure: unknown) => failure as { code: string, rotatedRefreshToken?: string })
      expect(error?.code).toBe(wanted.result)
      if (wanted.refresh_token_in_error) {
        expect(error?.rotatedRefreshToken).toMatch(/^refresh-/)
        expect(error?.rotatedRefreshToken).not.toBe(sent)
      }
      else {
        expect(error?.rotatedRefreshToken).toBeUndefined()
      }
    }
    expect(grants + calls('/token') > 0).toBe(wanted.grant_sent)
    expect(calls('/jwks')).toBe((scenario.times ?? 1) > 1 ? wanted.keys_calls_after : wanted.keys_calls)
  })

  it('sends one grant for renewals that ask at the same time, and all of them get its token', async () => {
    fake.knobs.expiresIn = 30
    await signIn()
    fake.knobs.gateSeen = []
    const answers = await Promise.all(Array.from({ length: 5 }, () => browse('/api/token')))
    expect(calls('/token')).toBe(1)
    for (const answer of answers) expect(await answer.json()).toEqual({ token: 'access-1' })
  })

  it('shares a finished renewal with a request that arrives late with the spent refresh token', async () => {
    fake.knobs.expiresIn = 30
    await signIn()
    const before = new Map(jar)
    fake.knobs.gateSeen = []
    expect(await (await browse('/api/token')).json()).toEqual({ token: 'access-1' })
    // A request the browser sent before the renewed cookie arrived.
    jar.clear()
    for (const [name, value] of before) jar.set(name, value)
    expect(await (await browse('/api/token')).json()).toEqual({ token: 'access-1' })
    expect(calls('/token')).toBe(1)
  })

  it('sends one grant for renewals after a 503, and they share its answer', async () => {
    await restart({ keysMaxAge: 0 })
    fake.knobs.expiresIn = 30
    await signIn()
    fake.knobs.keysEndpoint = '503'
    fake.knobs.tokenKey = 'new-key'
    expect((await browse('/api/token')).status).toBe(503)
    fake.knobs.keysEndpoint = 'ok'
    fake.knobs.gateSeen = []
    const answers = await Promise.all(Array.from({ length: 4 }, () => browse('/api/token')))
    expect(calls('/token')).toBe(1)
    for (const answer of answers) expect(await answer.json()).toEqual({ token: 'access-2' })
  })

  it('answers a renewal whose keys cannot be fetched 503, keeps the rotated refresh token, and renews with it next', async () => {
    await restart({ keysMaxAge: 0 })
    fake.knobs.expiresIn = 30
    await signIn()
    fake.knobs.keysEndpoint = '503'
    fake.knobs.tokenKey = 'new-key'
    const failed = await browse('/api/token')
    expect(failed.status).toBe(503)
    expect(await errorCode(failed)).toBe('keys_unavailable')
    // The issuer rotated to refresh-1 with that answer; the session keeps it, and the old one is never sent again.
    fake.knobs.keysEndpoint = 'ok'
    expect(await (await browse('/api/token')).json()).toEqual({ token: 'access-2' })
    expect(await session()).toMatchObject({ user: { sub: SUBJECT } })
  })

  it('answers a switch whose keys cannot be fetched 503 and keeps the rotated refresh token', async () => {
    await restart({ keysMaxAge: 0 })
    await signIn()
    fake.knobs.keysEndpoint = '429'
    fake.knobs.tokenKey = 'new-key'
    const failed = await switchTo(OTHER_ORGANIZATION)
    expect(failed.status).toBe(503)
    fake.knobs.keysEndpoint = 'ok'
    // Marked to renew: the next request renews with refresh-1, in the Organization of the switch.
    expect(await (await browse('/api/token')).json()).toEqual({ token: 'access-2' })
    expect((await session()).activeOrganization).toBe(OTHER_ORGANIZATION)
  })

  it('answers 503 at a sign-in whose keys cannot be fetched, and keeps nothing', async () => {
    fake.knobs.keysEndpoint = '503'
    const callback = await signIn()
    expect(callback.status).toBe(503)
    expect(await session()).toEqual(SIGNED_OUT)
    expect(fake.knobs.gateSeen.some(call => call.path === '/token')).toBe(false)
  })

  it('revokes the refresh token a sign-in rotated to when its answer cannot be verified, and answers 503', async () => {
    await restart({ keysMaxAge: 0 })
    // A first sign-in fills the key cache; then another browser signs in.
    await signIn()
    jar.clear()
    fake.knobs.revoked = []
    fake.knobs.keysEndpoint = '503'
    fake.knobs.tokenKey = 'new-key'
    // Its exchange is answered, and its ID token's key cannot be fetched.
    const callback = await signIn()
    expect(callback.status).toBe(503)
    expect(await errorCode(callback)).toBe('keys_unavailable')
    expect(fake.knobs.revoked).toEqual(['refresh-0'])
    expect(fake.knobs.revocationHints.at(-1)).toBe('refresh_token')
    expect(await session()).toEqual(SIGNED_OUT)
  })
})
