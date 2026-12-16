/** The client against the mock provider. The same file runs on Node and in the Workers runtime. */
import { beforeEach, describe, expect, it } from 'vitest'
import { createMoonitoringClient, MoonitoringAuthError, type ClientConfig, type MoonitoringClient } from '../src/index.ts'
import { CLIENT_ID, CLIENT_SECRET, createMockProvider, REDIRECT_URI, SUBJECT, type IdTokenMode, type MockProvider } from './mockProvider.ts'

let provider: MockProvider
let client: MoonitoringClient

function clientWith(config: Partial<ClientConfig> = {}): MoonitoringClient {
  return createMoonitoringClient({
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    redirectUri: REDIRECT_URI,
    issuer: provider.issuer,
    fetch: provider.fetch,
    ...config,
  })
}

/** A sign-in up to the callback, with the answer `rewrite` gives. */
async function signIn(rewrite: (query: URLSearchParams) => URLSearchParams = query => query, on = client) {
  const { url, pending } = await on.createAuthorizationRequest()
  const answer = rewrite(new URLSearchParams(provider.authorize(url)))
  return on.handleCallback(pending, `${REDIRECT_URI}?${answer}`)
}

async function refusal(promise: Promise<unknown>): Promise<MoonitoringAuthError> {
  try {
    await promise
  }
  catch (error) {
    expect(error).toBeInstanceOf(MoonitoringAuthError)
    return error as MoonitoringAuthError
  }
  throw new Error('the call was not refused')
}

beforeEach(async () => {
  provider = await createMockProvider()
  client = clientWith()
})

describe('discovery', () => {
  it('reads the metadata once and keeps it', async () => {
    await client.discover()
    await client.discover()
    await signIn()
    expect(provider.knobs.calls.get('/.well-known/openid-configuration')).toBe(1)
  })

  it('reads it again once its time is over', async () => {
    const short = clientWith({ discoveryTtl: 0 })
    await short.discover()
    await short.discover()
    expect(provider.knobs.calls.get('/.well-known/openid-configuration')).toBe(2)
  })

  it('asks again after a failure', async () => {
    provider.knobs.down.add('/.well-known/openid-configuration')
    expect((await refusal(client.discover())).code).toBe('unreachable')
    provider.knobs.down.clear()
    await expect(client.discover()).resolves.toMatchObject({ issuer: provider.issuer })
  })

  it('falls back to the OAuth metadata', async () => {
    provider.knobs.openidDocument = false
    await expect(client.discover()).resolves.toMatchObject({ issuer: provider.issuer })
  })

  it('refuses a document that names another issuer', async () => {
    provider.knobs.metadataIssuer = 'https://evil.example'
    expect((await refusal(client.discover())).code).toBe('discovery')
  })

  it('passes the configured headers to every call', async () => {
    await signIn(query => query, clientWith({ headers: { 'x-gate': 'pass' } }))
    expect(provider.knobs.headersSeen.length).toBeGreaterThan(2)
    for (const headers of provider.knobs.headersSeen) expect(headers.get('x-gate')).toBe('pass')
  })
})

describe('the authorization request', () => {
  it('sends PKCE S256, state, nonce and the scopes, and keeps what the callback needs', async () => {
    const { url, pending } = await client.createAuthorizationRequest({ prompt: 'login' })
    const query = new URL(url).searchParams
    expect(url.startsWith(`${provider.issuer}/authorize?`)).toBe(true)
    expect(query.get('response_type')).toBe('code')
    expect(query.get('client_id')).toBe(CLIENT_ID)
    expect(query.get('redirect_uri')).toBe(REDIRECT_URI)
    expect(query.get('scope')).toBe('openid profile email')
    expect(query.get('code_challenge_method')).toBe('S256')
    expect(query.get('code_challenge')).not.toBe(pending.verifier)
    expect(query.get('state')).toBe(pending.state)
    expect(query.get('nonce')).toBe(pending.nonce)
    expect(query.get('prompt')).toBe('login')
    expect(pending.verifier.length).toBeGreaterThanOrEqual(43)
  })

  it('makes fresh values for every sign-in', async () => {
    const first = await client.createAuthorizationRequest()
    const second = await client.createAuthorizationRequest()
    expect(first.pending.state).not.toBe(second.pending.state)
    expect(first.pending.verifier).not.toBe(second.pending.verifier)
  })

  it('refuses to let extra parameters replace its own', async () => {
    expect((await refusal(client.createAuthorizationRequest({ params: { state: 'mine' } }))).code).toBe('configuration')
  })
})

describe('the callback', () => {
  it('signs the person in with verified claims', async () => {
    const tokens = await signIn()
    expect(tokens).toMatchObject({ accessToken: 'access-0', refreshToken: 'refresh-0', scope: 'openid profile email' })
    expect(tokens.claims).toMatchObject({ sub: SUBJECT, email: 'person@example.com', aud: CLIENT_ID })
    expect(tokens.expiresAt).toBeGreaterThan(Date.now() / 1000)
  })

  it('accepts the callback as a URL, its query or a string', async () => {
    const { url, pending } = await client.createAuthorizationRequest()
    const answer = provider.authorize(url)
    await expect(client.handleCallback(pending, new URLSearchParams(answer))).resolves.toMatchObject({ accessToken: 'access-0' })
    const again = await client.createAuthorizationRequest()
    await expect(client.handleCallback(again.pending, new URL(`${REDIRECT_URI}?${provider.authorize(again.url)}`))).resolves.toBeTruthy()
  })

  it.each([
    ['a wrong state', (q: URLSearchParams) => (q.set('state', 'forged'), q), 'state_mismatch'],
    ['a missing state', (q: URLSearchParams) => (q.delete('state'), q), 'missing_state'],
    ['a wrong issuer', (q: URLSearchParams) => (q.set('iss', 'https://evil.example'), q), 'issuer_mismatch'],
    ['a missing issuer', (q: URLSearchParams) => (q.delete('iss'), q), 'missing_issuer'],
    ['a repeated code', (q: URLSearchParams) => (q.append('code', 'another'), q), 'duplicate_parameter'],
    ['a missing code', (q: URLSearchParams) => (q.delete('code'), q), 'missing_code'],
    ['a declined sign-in', (q: URLSearchParams) => (q.delete('code'), q.set('error', 'access_denied'), q), 'access_denied'],
    ['an error of the issuer', (q: URLSearchParams) => (q.delete('code'), q.set('error', 'server_error'), q), 'oauth'],
  ])('refuses %s', async (_, rewrite, code) => {
    expect((await refusal(signIn(rewrite))).code).toBe(code)
    expect(provider.knobs.calls.get('/token')).toBeUndefined()
  })

  it.each<[IdTokenMode, string]>([
    ['other_key', 'id_token_signature'],
    // A grant's answer signed by a key the issuer does not publish, even after fetching the keys once more.
    ['unknown_key', 'keys_unavailable'],
    ['expired', 'id_token_expired'],
    ['not_yet_valid', 'id_token_not_yet_valid'],
    ['wrong_nonce', 'id_token_nonce'],
    ['no_nonce', 'id_token_missing_nonce'],
    ['wrong_audience', 'id_token_audience'],
    ['many_audiences', 'id_token_authorized_party'],
    ['wrong_issuer', 'id_token_issuer'],
    ['no_iat', 'id_token_missing_claim'],
    ['alg_none', 'id_token_algorithm'],
    ['shared_secret', 'id_token_algorithm'],
    ['none', 'id_token_missing'],
  ])('refuses an ID token: %s', async (mode, code) => {
    provider.knobs.idToken = mode
    expect((await refusal(signIn())).code).toBe(code)
  })

  it('allows the configured clock tolerance, and no more', async () => {
    provider.knobs.idToken = 'expired_slightly'
    await expect(signIn()).resolves.toMatchObject({ accessToken: 'access-0' })
    expect((await refusal(signIn(query => query, clientWith({ clockTolerance: 5 })))).code).toBe('id_token_expired')
  })

  it('refuses a code used twice', async () => {
    const { url, pending } = await client.createAuthorizationRequest()
    const answer = provider.authorize(url)
    await client.handleCallback(pending, answer)
    const error = await refusal(client.handleCallback(pending, answer))
    expect(error).toMatchObject({ code: 'oauth', oauthError: 'invalid_grant', status: 400 })
  })
})

describe('client authentication', () => {
  it('sends the secret with HTTP Basic by default, each part form-encoded', async () => {
    await signIn()
    expect(provider.knobs.authSeen).toEqual(['basic'])
  })

  it('sends it in the form when asked, or when the issuer takes only that', async () => {
    await signIn(query => query, clientWith({ clientAuthentication: 'client_secret_post' }))
    provider.knobs.authMethods = ['client_secret_post']
    await signIn(query => query, clientWith())
    expect(provider.knobs.authSeen).toEqual(['post', 'post'])
  })

  it('sends only the client id for a public client', async () => {
    await signIn(query => query, clientWith({ clientSecret: undefined }))
    expect(provider.knobs.authSeen).toEqual(['none'])
  })

  it('reports a refused client as an OAuth error', async () => {
    const error = await refusal(signIn(query => query, clientWith({ clientSecret: 'wrong' })))
    expect(error).toMatchObject({ code: 'oauth', oauthError: 'invalid_client', status: 401 })
  })
})

describe('refresh', () => {
  it('rotates the refresh token, and the old one is refused', async () => {
    const tokens = await signIn()
    const renewed = await client.refresh(tokens.refreshToken!, { expectedSubject: SUBJECT })
    expect(renewed).toMatchObject({ accessToken: 'access-1', refreshToken: 'refresh-1' })
    expect(renewed.claims?.sub).toBe(SUBJECT)
    const reused = await refusal(client.refresh(tokens.refreshToken!))
    expect(reused).toMatchObject({ code: 'oauth', oauthError: 'invalid_grant' })
    await expect(client.refresh(renewed.refreshToken!)).resolves.toMatchObject({ refreshToken: 'refresh-2' })
  })

  it('refuses an ID token about another person', async () => {
    const tokens = await signIn()
    provider.knobs.idToken = 'other_subject'
    expect((await refusal(client.refresh(tokens.refreshToken!, { expectedSubject: SUBJECT }))).code).toBe('subject_mismatch')
  })

  it('verifies the ID token of a refresh too', async () => {
    const tokens = await signIn()
    provider.knobs.idToken = 'other_key'
    expect((await refusal(client.refresh(tokens.refreshToken!))).code).toBe('id_token_signature')
  })
})

describe('revocation', () => {
  it('revokes the refresh token with its hint and the client\'s credentials', async () => {
    const tokens = await signIn()
    await client.revoke(tokens.refreshToken!)
    await client.revoke(tokens.accessToken, 'access_token')
    expect(provider.knobs.revoked).toEqual([
      { token: 'refresh-0', hint: 'refresh_token' },
      { token: 'access-0', hint: 'access_token' },
    ])
    expect(provider.knobs.authSeen.slice(-2)).toEqual(['basic', 'basic'])
  })

  it('reports a failed revocation', async () => {
    provider.knobs.revocationStatus = 503
    expect(await refusal(client.revoke('refresh-0'))).toMatchObject({ code: 'status', status: 503 })
  })
})

describe('userinfo', () => {
  it('reads the person\'s claims', async () => {
    const tokens = await signIn()
    await expect(client.userinfo(tokens.accessToken, SUBJECT)).resolves.toEqual({ sub: SUBJECT, name: 'A Person' })
  })

  it('refuses an answer about another person', async () => {
    const tokens = await signIn()
    provider.knobs.idToken = 'other_subject'
    expect((await refusal(client.userinfo(tokens.accessToken, SUBJECT))).code).toBe('subject_mismatch')
  })

  it('reports a refused access token', async () => {
    expect(await refusal(client.userinfo('access-9'))).toMatchObject({ code: 'oauth', oauthError: 'invalid_token', status: 401 })
  })
})

describe('timeouts and the network', () => {
  it.each([
    ['discovery', '/.well-known/openid-configuration'],
    ['the token endpoint', '/token'],
    ['the keys', '/jwks'],
  ])('gives up on %s after the timeout', async (_, path) => {
    const quick = clientWith({ timeoutMs: 50 })
    if (path !== '/.well-known/openid-configuration') await quick.discover()
    provider.knobs.hang.add(path)
    const started = Date.now()
    // The keys are fetched before the code exchange: with none, their timeout is a key fetch that failed.
    const error = await refusal(signIn(query => query, quick))
    expect(error.code).toBe(path === '/jwks' ? 'keys_unavailable' : 'timeout')
    if (path === '/jwks') expect(error.cause).toMatchObject({ code: 'timeout' })
    expect(Date.now() - started).toBeLessThan(2000)
  })

  it('gives up on a revocation after the timeout', async () => {
    const quick = clientWith({ timeoutMs: 50 })
    await quick.discover()
    provider.knobs.hang.add('/revocations')
    expect((await refusal(quick.revoke('refresh-0'))).code).toBe('timeout')
  })

  it('reports an issuer it cannot reach', async () => {
    await client.discover()
    provider.knobs.down.add('/token')
    expect((await refusal(signIn())).code).toBe('unreachable')
  })
})

describe('what errors say', () => {
  it('never carries a token, a code, a verifier or the secret', async () => {
    const messages: string[] = []
    const { url, pending } = await client.createAuthorizationRequest()
    const answer = new URLSearchParams(provider.authorize(url))
    const code = answer.get('code')!
    answer.set('state', 'forged-state-value')
    messages.push((await refusal(client.handleCallback(pending, answer))).message)
    messages.push((await refusal(signIn(query => query, clientWith({ clientSecret: 'wrong-secret-value' })))).message)
    messages.push((await refusal(client.refresh('refresh-secret-value'))).message)
    for (const message of messages) {
      for (const value of [code, pending.verifier, pending.state, 'forged-state-value', 'wrong-secret-value', 'refresh-secret-value', CLIENT_SECRET]) {
        expect(message).not.toContain(value)
      }
    }
  })
})
