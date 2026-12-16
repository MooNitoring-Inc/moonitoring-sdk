/** The key cache: the shared scenarios of `testdata/key-cache.json`, then the pause, the single fetch and the order. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import fixture from '../../../testdata/key-cache.json' with { type: 'json' }
import { KeyCache } from '../src/keys.ts'
import { createMoonitoringClient, type MoonitoringClient } from '../src/index.ts'
import { CLIENT_ID, createMockProvider, ISSUER, ORGANIZATION, REDIRECT_URI, SUBJECT, type MockProvider } from './mockProvider.ts'
import { clientOf, refusal, signIn } from './support.ts'

interface Scenario {
  name: string
  path?: 'refresh' | 'verify'
  cache: 'empty' | 'fresh' | 'stale'
  max_stale?: 'zero'
  keys_endpoint: 'ok' | 'ok_old' | 'ok_new' | '503' | '429' | '401' | 'timeout' | 'unreachable'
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

let provider: MockProvider

/** An Organization token of the test app, signed with `key`. */
function accessToken(key: 'issuer-key' | 'new-key') {
  const now = Math.floor(Date.now() / 1000)
  return provider.sign(
    { iss: ISSUER, sub: SUBJECT, aud: 'organization', client_id: CLIENT_ID, org: ORGANIZATION, iat: now, exp: now + 900 },
    key === 'new-key' ? 'new-key' : 'issuer',
  )
}

/** A client whose key cache is as the scenario says, and the refresh token it will send first. */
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

const keysCalls = () => provider.knobs.calls.get('/jwks') ?? 0

beforeEach(async () => {
  provider = await createMockProvider()
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('the shared scenarios', () => {
  // TypeScript has no call that verifies an ID token the app holds: the `verify` scenarios are Rust's and Python's.
  const refreshes = (fixture.scenarios as Scenario[]).filter(scenario => (scenario.path ?? 'refresh') === 'refresh')

  it.each(refreshes.map(scenario => [scenario.name, scenario] as const))('%s', async (_, scenario) => {
    const { client, refreshToken } = await setUp(scenario)
    breakKeys(scenario.keys_endpoint)
    provider.knobs.tokenKey = scenario.token_key
    if (scenario.no_id_token) provider.knobs.accessToken = await accessToken(scenario.token_key)
    provider.knobs.calls.clear()
    const wanted = scenario.expect
    let sent = refreshToken
    for (let time = 0; time < (scenario.times ?? 1); time += 1) {
      if (time === 1) {
        expect(keysCalls()).toBe(wanted.keys_calls)
        provider.knobs.calls.clear()
      }
      const refresh = client.refresh(sent, { expectedSubject: SUBJECT })
      if (wanted.result === 'verified') {
        const tokens = await refresh
        expect(tokens.subject).toBe(SUBJECT)
        sent = tokens.refreshToken!
        continue
      }
      const error = await refusal(refresh)
      expect(error.code).toBe(wanted.result)
      if (wanted.refresh_token_in_error) {
        expect(error.rotatedRefreshToken).toMatch(/^refresh-/)
        expect(error.rotatedRefreshToken).not.toBe(sent)
      }
      else {
        expect(error.rotatedRefreshToken).toBeUndefined()
      }
      expect('tokens' in error).toBe(false)
    }
    expect((provider.knobs.calls.get('/token') ?? 0) > 0).toBe(wanted.grant_sent)
    expect(keysCalls()).toBe((scenario.times ?? 1) > 1 ? wanted.keys_calls_after : wanted.keys_calls)
  })
})

describe('the rotated refresh token a failed key fetch carries', () => {
  it('is kept by the app: the next refresh, with the keys back, uses it', async () => {
    const client = clientOf(provider, { keysMaxAge: 0 })
    const first = await signIn(provider, client)
    provider.knobs.keysEndpoint = '503'
    provider.knobs.tokenKey = 'new-key'
    const error = await refusal(client.refresh(first.refreshToken!))
    const kept = error.rotatedRefreshToken!
    expect(kept).toBe('refresh-1')
    // The old one is spent (the issuer refuses it); the kept one goes on.
    expect(await refusal(client.refresh(first.refreshToken!))).toMatchObject({ code: 'oauth', oauthError: 'invalid_grant' })
    provider.knobs.keysEndpoint = 'ok'
    await expect(client.refresh(kept, { expectedSubject: SUBJECT })).resolves.toMatchObject({ subject: SUBJECT, refreshToken: 'refresh-2' })
  })

  it('is neither in the message nor printed with the error, and comes alone', async () => {
    const client = clientOf(provider, { keysMaxAge: 0 })
    const first = await signIn(provider, client)
    provider.knobs.keysEndpoint = '503'
    provider.knobs.tokenKey = 'new-key'
    const error = await refusal(client.refresh(first.refreshToken!))
    expect(error.rotatedRefreshToken).toBe('refresh-1')
    expect(error.message).not.toContain('refresh-1')
    expect(Object.keys(error)).not.toContain('rotatedRefreshToken')
    expect(JSON.stringify(error)).not.toContain('refresh-1')
    expect(JSON.stringify(error)).not.toContain('access-1')
  })

  it('comes with a code exchange too, whose keys fail to verify a rotated key', async () => {
    const client = clientOf(provider, { keysMaxAge: 0 })
    await signIn(provider, client)
    provider.knobs.keysEndpoint = '429'
    provider.knobs.tokenKey = 'new-key'
    const error = await refusal(signIn(provider, client))
    expect(error.code).toBe('keys_unavailable')
    expect(error.rotatedRefreshToken).toBe('refresh-0')
  })
})

describe('an unknown key in a grant\'s answer', () => {
  it('fetches the keys once more at once, whatever their age', async () => {
    const client = clientOf(provider)
    const first = await signIn(provider, client)
    provider.knobs.keysEndpoint = 'ok'
    provider.knobs.tokenKey = 'new-key'
    provider.knobs.calls.clear()
    // Fetched at the sign-in a moment ago, and fetched again: the issuer has rotated its keys.
    await expect(client.refresh(first.refreshToken!)).resolves.toMatchObject({ subject: SUBJECT })
    expect(keysCalls()).toBe(1)
  })

  it('keeps the keys across a new discovery of the same address', async () => {
    const client = clientOf(provider, { discoveryTtl: 0 })
    const first = await signIn(provider, client)
    provider.knobs.calls.clear()
    await client.refresh(first.refreshToken!)
    expect(keysCalls()).toBe(0)
  })
})

describe('the key cache', () => {
  const set = { keys: [{ kty: 'EC', crv: 'P-256', x: 'uKGCPcOWMItRCr8S66FN2EaT-rxoILVdJ9XNyb6bSAI', y: 'uh6onlpwil_GI-X5Hjd-HfwSknOV_-pjbDFnPBRh6Vg', kid: 'k1', alg: 'ES256' }] }
  const answer = (status: number) => status === 200 ? Response.json(set) : new Response(null, { status })

  it('pauses refetching after a failure with keys cached, doubling, and a success resets it', async () => {
    let status = 200
    let calls = 0
    const fetcher = async () => (calls += 1, answer(status))
    const cache = new KeyCache('https://id.example/jwks', fetcher, fetcher, 0)
    let now = 1_000_000
    vi.spyOn(Date, 'now').mockImplementation(() => now)
    await cache.prepare()
    status = 503
    const at = async (ms: number) => {
      now += ms
      await cache.prepare()
      return calls
    }
    expect(await at(1)).toBe(2) // fails: a pause of 30 s
    expect(await at(29_000)).toBe(2)
    expect(await at(1_500)).toBe(3) // fails again: 60 s
    expect(await at(59_000)).toBe(3)
    expect(await at(1_500)).toBe(4) // 120 s
    expect(await at(119_000)).toBe(4)
    status = 200
    expect(await at(1_500)).toBe(5) // a success resets the pause
    status = 503
    expect(await at(1)).toBe(6)
    expect(await at(29_000)).toBe(6)
    expect(await at(1_500)).toBe(7)
  })

  it('never pauses longer than ten minutes', async () => {
    let calls = 0
    let status = 200
    const fetcher = async () => (calls += 1, answer(status))
    const cache = new KeyCache('https://id.example/jwks', fetcher, fetcher, 0)
    let now = 1_000_000
    vi.spyOn(Date, 'now').mockImplementation(() => now)
    await cache.prepare()
    status = 503
    for (let failure = 0; failure < 8; failure += 1) {
      now += 700_000
      await cache.prepare()
    }
    const before = calls
    now += 600_001
    await cache.prepare()
    expect(calls).toBe(before + 1)
  })

  it('always tries when no keys are cached', async () => {
    let calls = 0
    const fetcher = async () => (calls += 1, answer(503))
    const cache = new KeyCache('https://id.example/jwks', fetcher, fetcher, 600)
    expect((await refusal(cache.prepare())).code).toBe('keys_unavailable')
    expect((await refusal(cache.prepare())).code).toBe('keys_unavailable')
    expect(calls).toBe(2)
  })

  it('makes one fetch for callers that ask at the same time', async () => {
    let calls = 0
    let release!: () => void
    const gate = new Promise<void>(resolve => (release = resolve))
    const fetcher = async () => {
      calls += 1
      await gate
      return answer(200)
    }
    const cache = new KeyCache('https://id.example/jwks', fetcher, fetcher, 600)
    const both = Promise.all([cache.prepare(), cache.prepare()])
    release()
    await both
    expect(calls).toBe(1)
  })

  it('reads any 2xx as the set, and uses the shorter timeout while keys are cached', async () => {
    const used: string[] = []
    const cache = new KeyCache(
      'https://id.example/jwks',
      async () => (used.push('long'), new Response(JSON.stringify(set), { status: 203 })),
      async () => (used.push('quick'), answer(200)),
      0,
    )
    await cache.prepare()
    await cache.prepare()
    expect(used).toEqual(['long', 'quick'])
  })

  it('is never replaced by a fetch that started before the one that stored it', async () => {
    let release!: () => void
    const late = new Promise<void>(resolve => (release = resolve))
    const other = { keys: [{ ...set.keys[0]!, kid: 'k2' }] }
    let call = 0
    const fetcher = async () => {
      call += 1
      if (call === 1) {
        await late
        return Response.json(other)
      }
      return answer(200)
    }
    const cache = new KeyCache('https://id.example/jwks', fetcher, fetcher, 600)
    // Two fetches past the single-fetch guard, as two instances racing would make them: the older ends last.
    const inner = cache as unknown as { fetchKeys(): Promise<void>, lookup(header: object, token: object): Promise<unknown> }
    const older = inner.fetchKeys()
    await inner.fetchKeys()
    release()
    await older
    const token = { payload: '', signature: '' }
    await expect(inner.lookup({ alg: 'ES256', kid: 'k1' }, token)).resolves.toBeTruthy()
    await expect(inner.lookup({ alg: 'ES256', kid: 'k2' }, token)).resolves.toBeUndefined()
  })
})

describe('the configuration', () => {
  it.each([-1, Number.NaN, Number.POSITIVE_INFINITY, '600' as unknown as number])('refuses keysMaxAge %s', (keysMaxAge) => {
    expect(() => createMoonitoringClient({ clientId: CLIENT_ID, redirectUri: REDIRECT_URI, keysMaxAge })).toThrow(expect.objectContaining({ code: 'configuration' }))
  })

  it('accepts zero', () => {
    expect(() => createMoonitoringClient({ clientId: CLIENT_ID, redirectUri: REDIRECT_URI, keysMaxAge: 0 })).not.toThrow()
  })
})
