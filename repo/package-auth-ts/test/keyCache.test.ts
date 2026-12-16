/** The key cache: the shared scenarios of `testdata/key-cache.json`, then the cooldown and the tokens to keep. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import fixture from '../../../testdata/key-cache.json' with { type: 'json' }
import type { MoonitoringClient } from '../src/index.ts'
import { CLIENT_ID, createMockProvider, ISSUER, ORGANIZATION, SUBJECT, type MockProvider } from './mockProvider.ts'
import { clientOf, refusal, signIn } from './support.ts'

interface Scenario {
  name: string
  cache: 'empty' | 'fresh' | 'stale'
  keys_endpoint: 'ok' | 'ok_old' | '503' | '429' | '401' | 'timeout' | 'unreachable'
  token_key: 'issuer-key' | 'new-key'
  no_id_token?: boolean
  expect: { result: 'verified' | 'keys_unavailable' | 'unknown_key', grant_sent: boolean, tokens_in_error?: boolean, keys_calls: number }
}

let provider: MockProvider

/** An Organization token of the test app, signed with `key`. */
function accessToken(key: 'issuer-key' | 'new-key') {
  const now = Math.floor(Date.now() / 1000)
  return provider.sign(
    { iss: ISSUER, sub: SUBJECT, aud: 'organization', client_id: CLIENT_ID, org: ORGANIZATION, iat: now, exp: now + 900 },
    key === 'new-key' ? 'new-key' : 'issuer',
  )
}

/** A client whose key cache is as the scenario says, and the refresh token it will send. */
async function setUp(scenario: Scenario): Promise<{ client: MoonitoringClient, refreshToken: string }> {
  const config = { timeoutMs: 300, ...(scenario.cache === 'stale' ? { keysMaxAge: 0 } : {}), ...(scenario.no_id_token ? { scopes: [] } : {}) }
  const client = clientOf(provider, config)
  if (scenario.no_id_token) {
    provider.knobs.idToken = 'none'
    provider.knobs.accessToken = await accessToken('issuer-key')
  }
  if (scenario.cache === 'empty') return { client, refreshToken: 'refresh-0' }
  const tokens = await signIn(provider, client)
  return { client, refreshToken: tokens.refreshToken! }
}

function breakKeys(endpoint: Scenario['keys_endpoint']) {
  if (endpoint === 'timeout') provider.knobs.hang.add('/jwks')
  else if (endpoint === 'unreachable') provider.knobs.down.add('/jwks')
  else provider.knobs.keysEndpoint = endpoint
}

beforeEach(async () => {
  provider = await createMockProvider()
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('the shared scenarios', () => {
  it.each((fixture.scenarios as Scenario[]).map(scenario => [scenario.name, scenario] as const))('%s', async (_, scenario) => {
    const { client, refreshToken } = await setUp(scenario)
    breakKeys(scenario.keys_endpoint)
    provider.knobs.tokenKey = scenario.token_key
    if (scenario.no_id_token) provider.knobs.accessToken = await accessToken(scenario.token_key)
    provider.knobs.calls.clear()
    const refresh = client.refresh(refreshToken, { expectedSubject: SUBJECT })
    const wanted = scenario.expect
    if (wanted.result === 'verified') {
      expect((await refresh).subject).toBe(SUBJECT)
    }
    else {
      const error = await refusal(refresh)
      const unknown = scenario.no_id_token ? 'access_token_invalid' : 'id_token_unknown_key'
      expect(error.code).toBe(wanted.result === 'unknown_key' ? unknown : 'keys_unavailable')
      if (wanted.result === 'keys_unavailable') expect(error.cause).toBeInstanceOf(Error)
      if (wanted.tokens_in_error) {
        expect(error.tokens?.refreshToken).toBeDefined()
        expect(error.tokens!.refreshToken).not.toBe(refreshToken)
        expect(error.tokens!.claims).toBeUndefined()
        expect(error.tokens!.subject).toBeUndefined()
      }
      else {
        expect(error.tokens).toBeUndefined()
      }
    }
    expect((provider.knobs.calls.get('/token') ?? 0) > 0).toBe(wanted.grant_sent)
    expect(provider.knobs.calls.get('/jwks') ?? 0).toBe(wanted.keys_calls)
  })
})

describe('the tokens a failed key fetch carries', () => {
  it('are kept by the app: the next refresh, with the keys back, uses their refresh token', async () => {
    const client = clientOf(provider, { keysMaxAge: 0 })
    const first = await signIn(provider, client)
    provider.knobs.keysEndpoint = '503'
    provider.knobs.tokenKey = 'new-key'
    const error = await refusal(client.refresh(first.refreshToken!))
    const kept = error.tokens!.refreshToken!
    expect(kept).toBe('refresh-1')
    // The old one is spent (the issuer refuses it); the kept one goes on.
    expect(await refusal(client.refresh(first.refreshToken!))).toMatchObject({ code: 'oauth', oauthError: 'invalid_grant' })
    provider.knobs.keysEndpoint = 'ok'
    await expect(client.refresh(kept, { expectedSubject: SUBJECT })).resolves.toMatchObject({ subject: SUBJECT, refreshToken: 'refresh-2' })
  })

  it('are neither in the message nor printed with the error', async () => {
    const client = clientOf(provider, { keysMaxAge: 0 })
    const first = await signIn(provider, client)
    provider.knobs.keysEndpoint = '503'
    provider.knobs.tokenKey = 'new-key'
    const error = await refusal(client.refresh(first.refreshToken!))
    expect(error.message).not.toContain('refresh-1')
    expect(Object.keys(error)).not.toContain('tokens')
    expect(JSON.stringify(error)).not.toContain('refresh-1')
  })

  it('come with a code exchange too, whose keys fail to verify a rotated key', async () => {
    const client = clientOf(provider, { keysMaxAge: 0 })
    await signIn(provider, client)
    provider.knobs.keysEndpoint = '429'
    provider.knobs.tokenKey = 'new-key'
    const error = await refusal(signIn(provider, client))
    expect(error.code).toBe('keys_unavailable')
    expect(error.tokens).toMatchObject({ accessToken: 'access-0', refreshToken: 'refresh-0' })
  })
})

describe('an unknown key', () => {
  it('fetches the keys again only past the cooldown', async () => {
    const client = clientOf(provider)
    const first = await signIn(provider, client)
    provider.knobs.keysEndpoint = 'ok'
    provider.knobs.tokenKey = 'new-key'
    provider.knobs.calls.clear()
    // Fetched at the sign-in, a moment ago: no new fetch, the key is unknown.
    expect((await refusal(client.refresh(first.refreshToken!))).code).toBe('id_token_unknown_key')
    expect(provider.knobs.calls.get('/jwks')).toBeUndefined()
    const now = Date.now()
    vi.spyOn(Date, 'now').mockReturnValue(now + 31_000)
    await expect(client.refresh('refresh-1')).resolves.toMatchObject({ subject: SUBJECT })
    expect(provider.knobs.calls.get('/jwks')).toBe(1)
  })

  it('keeps the keys across a new discovery of the same address', async () => {
    const client = clientOf(provider, { discoveryTtl: 0 })
    const first = await signIn(provider, client)
    provider.knobs.calls.clear()
    await client.refresh(first.refreshToken!)
    expect(provider.knobs.calls.get('/jwks')).toBeUndefined()
  })
})
