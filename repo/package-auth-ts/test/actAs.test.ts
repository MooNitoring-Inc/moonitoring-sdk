/** Log in as: the start at the Console, the callback without `iss`, the act-as answer and its access token. */
import { beforeEach, describe, expect, it } from 'vitest'
import { createMoonitoringClient, type MoonitoringClient } from '../src/index.ts'
import {
  ACT_AS_ENDPOINT, CLIENT_ID, createMockProvider, ORGANIZATION, REDIRECT_URI, SESSION, STAFF, SUBJECT,
  type ActAsMode, type MockProvider,
} from './mockProvider.ts'
import { clientOf, refusal, signIn } from './support.ts'

let provider: MockProvider
let client: MoonitoringClient

/** A Log in as sign-in up to the callback, with the answer `rewrite` gives. */
async function actAs(rewrite: (query: URLSearchParams) => URLSearchParams = query => query) {
  const { url, pending } = await client.createAuthorizationRequest({ actAs: SESSION })
  return client.handleCallback(pending, rewrite(new URLSearchParams(provider.authorizeActAs(url))))
}

beforeEach(async () => {
  provider = await createMockProvider()
  client = clientOf(provider, { actAsEndpoint: ACT_AS_ENDPOINT })
})

describe('the start', () => {
  it('sends the browser to the Console with exactly the parameters of a Log in as', async () => {
    const { url, pending } = await client.createAuthorizationRequest({ actAs: SESSION, prompt: 'login', loginHint: 'a', params: { x: 'y' } })
    expect(url.startsWith(`${ACT_AS_ENDPOINT}?`)).toBe(true)
    const query = new URL(url).searchParams
    expect([...query.keys()]).toEqual(['response_type', 'client_id', 'redirect_uri', 'code_challenge', 'code_challenge_method', 'state', 'session'])
    expect(Object.fromEntries(query)).toMatchObject({
      response_type: 'code', client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge_method: 'S256', state: pending.state, session: SESSION,
    })
    expect(pending.nonce).toBeUndefined()
    expect(pending.actAsSession).toBe(SESSION)
  })

  it('refuses a session that is not a UUID, and builds nothing', async () => {
    expect((await refusal(client.createAuthorizationRequest({ actAs: 'not-a-session' }))).code).toBe('act_as_invalid_session')
    expect(provider.knobs.calls.size).toBe(0)
  })

  it('needs the act-as endpoint', async () => {
    expect((await refusal(clientOf(provider).createAuthorizationRequest({ actAs: SESSION }))).code).toBe('configuration')
  })

  it.each(['http://console.example/act-as/authorize', 'not a url', '/act-as/authorize'])('refuses the act-as endpoint %s', (endpoint) => {
    expect(() => clientOf(provider, { actAsEndpoint: endpoint })).toThrow(expect.objectContaining({ code: 'configuration' }))
  })

  it('takes a loopback act-as endpoint only for a loopback issuer', () => {
    const loopback = { clientId: CLIENT_ID, redirectUri: REDIRECT_URI, issuer: 'http://127.0.0.1:8100', actAsEndpoint: 'http://127.0.0.1:8200/act-as/authorize' }
    expect(() => createMoonitoringClient(loopback)).not.toThrow()
    expect(() => createMoonitoringClient({ ...loopback, issuer: 'https://id.example' })).toThrow()
  })
})

describe('the callback', () => {
  it('signs the staff member in as the person, with no refresh token', async () => {
    const tokens = await actAs()
    expect(tokens.refreshToken).toBeUndefined()
    expect(tokens.idToken).toBeUndefined()
    expect(tokens.claims).toBeUndefined()
    expect(tokens.activeOrganization).toBe(ORGANIZATION)
    expect(tokens.actAs).toMatchObject({ session: SESSION, subject: SUBJECT, actor: STAFF })
    expect(tokens.actAs!.endsAt).toBeGreaterThan(Date.now() / 1000)
  })

  it('accepts the issuer when the Console names it, and refuses another', async () => {
    await expect(actAs(query => (query.set('iss', provider.issuer), query))).resolves.toBeTruthy()
    expect((await refusal(actAs(query => (query.set('iss', 'https://evil.example'), query)))).code).toBe('issuer_mismatch')
  })

  it('still checks the state', async () => {
    expect((await refusal(actAs(query => (query.set('state', 'forged'), query)))).code).toBe('state_mismatch')
  })

  it.each<[ActAsMode, string]>([
    ['no_act_as', 'act_as_missing'],
    ['other_session', 'act_as_session_mismatch'],
    ['wrong_sid', 'act_as_invalid_token'],
    ['no_act', 'act_as_invalid_token'],
    ['wrong_client', 'act_as_invalid_token'],
    ['expired', 'act_as_invalid_token'],
    ['other_key', 'act_as_invalid_token'],
    ['wrong_iss', 'act_as_invalid_token'],
    ['wrong_aud', 'act_as_invalid_token'],
    ['many_aud', 'act_as_invalid_token'],
    ['wrong_org', 'act_as_invalid_token'],
    ['no_org', 'act_as_invalid_token'],
  ])('refuses an answer: %s', async (mode, code) => {
    provider.knobs.actAs = mode
    expect((await refusal(actAs())).code).toBe(code)
  })

  it('accepts an audience given as an array of organization alone', async () => {
    provider.knobs.actAs = 'aud_array'
    await expect(actAs()).resolves.toMatchObject({ actAs: { session: SESSION } })
  })

  it('refuses a renewal answered with act_as', async () => {
    const tokens = await signIn(provider, client)
    provider.knobs.actAsOnPersonCode = true
    expect((await refusal(client.refresh(tokens.refreshToken!))).code).toBe('act_as_unexpected')
  })

  it('refuses a Log in as answer to a person\'s sign-in', async () => {
    provider.knobs.actAsOnPersonCode = true
    expect((await refusal(signIn(provider, client))).code).toBe('act_as_unexpected')
  })

  it('ends the session by revoking its access token', async () => {
    const tokens = await actAs()
    await client.revoke(tokens.accessToken, 'access_token')
    expect(provider.knobs.revoked).toEqual([{ token: tokens.accessToken, hint: 'access_token' }])
  })
})
