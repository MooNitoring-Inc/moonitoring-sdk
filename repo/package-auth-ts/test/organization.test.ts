/** The active Organization and its switch, the header source and metadata given by the app. */
import { beforeEach, describe, expect, it } from 'vitest'
import headerNames from '../../../testdata/headers.json' with { type: 'json' }
import organizationIds from '../../../testdata/organization-ids.json' with { type: 'json' }
import { createMockProvider, ISSUER, ORGANIZATION, OTHER_ORGANIZATION, SUBJECT, type MockProvider } from './mockProvider.ts'
import { clientOf, refusal, signIn } from './support.ts'

let provider: MockProvider

beforeEach(async () => {
  provider = await createMockProvider()
})

describe('the active Organization', () => {
  it('comes with the tokens, and is absent when the person chose none', async () => {
    const client = clientOf(provider)
    expect((await signIn(provider, client)).activeOrganization).toBe(ORGANIZATION)
    provider.knobs.activeOrganization = undefined
    expect((await signIn(provider, client)).activeOrganization).toBeUndefined()
  })

  it('switches with a refresh, which verifies the new ID token', async () => {
    const client = clientOf(provider)
    const tokens = await signIn(provider, client)
    const switched = await client.switchOrganization(tokens.refreshToken!, OTHER_ORGANIZATION, { expectedSubject: SUBJECT })
    expect(switched).toMatchObject({ activeOrganization: OTHER_ORGANIZATION, refreshToken: 'refresh-1' })
    expect(switched.claims?.sub).toBe(SUBJECT)
    provider.knobs.idToken = 'other_subject'
    expect((await refusal(client.switchOrganization(switched.refreshToken!, ORGANIZATION, { expectedSubject: SUBJECT }))).code).toBe('subject_mismatch')
  })

  it.each(organizationIds.invalid)('refuses the id %j and sends nothing', async (id) => {
    const client = clientOf(provider)
    expect((await refusal(client.switchOrganization('refresh-0', id))).code).toBe('configuration')
    expect(provider.knobs.calls.get('/token')).toBeUndefined()
  })

  it.each(organizationIds.valid)('switches to the id %s', async (id) => {
    const client = clientOf(provider)
    const tokens = await signIn(provider, client)
    expect((await client.switchOrganization(tokens.refreshToken!, id)).activeOrganization).toBe(id)
  })

  it.each(organizationIds.invalid)('drops an active Organization %j that is not a UUID', async (id) => {
    provider.knobs.activeOrganization = id
    const tokens = await signIn(provider, clientOf(provider))
    expect(tokens.activeOrganization).toBeUndefined()
    expect('activeOrganization' in tokens).toBe(false)
  })

  it.each(organizationIds.valid)('keeps the active Organization %s', async (id) => {
    provider.knobs.activeOrganization = id
    expect((await signIn(provider, clientOf(provider))).activeOrganization).toBe(id)
  })

  it('keeps the chain\'s own Organization on a plain refresh', async () => {
    const client = clientOf(provider)
    const tokens = await signIn(provider, client)
    const switched = await client.switchOrganization(tokens.refreshToken!, OTHER_ORGANIZATION)
    expect((await client.refresh(switched.refreshToken!)).activeOrganization).toBe(OTHER_ORGANIZATION)
  })
})

describe('header names', () => {
  it.each(headerNames.refused)('refuses the fixed header %s when the client is made', (name) => {
    expect(() => clientOf(provider, { headers: { [name]: 'value' } })).toThrow(expect.objectContaining({
      code: 'configuration', message: expect.stringContaining('Proxy-Authorization'),
    }))
  })

  it.each(headerNames.refused)('refuses the header %s from a header source, and sends nothing', async (name) => {
    const client = clientOf(provider, { headers: () => ({ [name]: 'secret-header-value' }) })
    const error = await refusal(client.discover())
    expect(error.code).toBe('configuration')
    expect(error.message).toContain('Proxy-Authorization')
    expect(error.message).not.toContain('secret-header-value')
    expect(provider.knobs.calls.size).toBe(0)
  })

  it.each(headerNames.accepted)('sends the header %s, fixed or from a header source', async (name) => {
    await clientOf(provider, { headers: { [name]: 'fixed' } }).discover()
    await clientOf(provider, { headers: async () => ({ [name]: 'source' }) }).discover()
    expect(provider.knobs.headersSeen.map(headers => headers.get(name))).toEqual(['fixed', 'source'])
  })
})

describe('the header source', () => {
  it('is asked before every call, and its header wins over a static one', async () => {
    let counter = 0
    const client = clientOf(provider, { headers: () => ({ 'x-gate': `gate-${++counter}` }) })
    const tokens = await signIn(provider, client)
    await client.userinfo(tokens.accessToken)
    await client.revoke(tokens.refreshToken!)
    const seen = provider.knobs.headersSeen.map(headers => headers.get('x-gate'))
    expect(provider.knobs.calls.get('/jwks')).toBe(1)
    expect(seen.length).toBeGreaterThanOrEqual(5)
    expect(new Set(seen).size).toBe(seen.length)
    expect(seen.every(value => value?.startsWith('gate-'))).toBe(true)
  })

  it('may answer asynchronously', async () => {
    const client = clientOf(provider, { headers: async () => ({ 'proxy-authorization': 'Bearer gate' }) })
    await client.discover()
    expect(provider.knobs.headersSeen[0]!.get('proxy-authorization')).toBe('Bearer gate')
  })

  it('passes its own error on as it was thrown', async () => {
    class GateError extends Error {}
    const failure = new GateError('no gate token')
    const client = clientOf(provider, {
      headers: () => {
        throw failure
      },
    })
    await expect(client.discover()).rejects.toBe(failure)
    expect(provider.knobs.calls.size).toBe(0)
  })

  it('passes its error on from the keys too', async () => {
    const failure = new Error('no gate token')
    let failing = false
    const client = clientOf(provider, {
      headers: () => {
        if (failing) throw failure
        return {}
      },
      // The token call succeeds; the call for the keys that follows has no gate token.
      fetch: async (input, init) => {
        const response = await provider.fetch(input, init)
        if (new URL(input).pathname === '/token') failing = true
        return response
      },
    })
    const { url, pending } = await client.createAuthorizationRequest()
    await expect(client.handleCallback(pending, provider.authorize(url))).rejects.toBe(failure)
    expect(provider.knobs.calls.get('/jwks')).toBeUndefined()
  })
})

describe('metadata given by the app', () => {
  const document = (issuer = ISSUER) => ({
    issuer,
    authorization_endpoint: `${ISSUER}/authorize`,
    token_endpoint: `${ISSUER}/token`,
    userinfo_endpoint: `${ISSUER}/userinfo`,
    revocation_endpoint: `${ISSUER}/revocations`,
    jwks_uri: `${ISSUER}/jwks`,
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: ['ES256'],
    authorization_response_iss_parameter_supported: true,
  })

  it('is used without any discovery call, and kept', async () => {
    const client = clientOf(provider, { metadata: document(), discoveryTtl: 0 })
    await signIn(provider, client)
    await client.discover()
    expect(provider.knobs.calls.get('/.well-known/openid-configuration')).toBeUndefined()
    expect(provider.knobs.calls.get('/.well-known/oauth-authorization-server')).toBeUndefined()
    expect(provider.knobs.calls.get('/jwks')).toBe(1)
  })

  it('is refused when it does not announce the iss of the callback', async () => {
    const client = clientOf(provider, { metadata: { ...document(), authorization_response_iss_parameter_supported: false } })
    expect((await refusal(client.discover())).code).toBe('discovery')
    const { authorization_response_iss_parameter_supported: _, ...without } = document()
    expect((await refusal(clientOf(provider, { metadata: without }).discover())).code).toBe('discovery')
    expect(provider.knobs.calls.size).toBe(0)
  })

  it('is refused when it names another issuer', async () => {
    const client = clientOf(provider, { metadata: document('https://evil.example') })
    expect((await refusal(client.discover())).code).toBe('discovery')
  })

  it('is refused with an endpoint that is not https', async () => {
    const client = clientOf(provider, { metadata: { ...document(), token_endpoint: 'http://10.0.0.1/token' } })
    expect((await refusal(client.discover())).code).toBe('discovery')
  })
})
