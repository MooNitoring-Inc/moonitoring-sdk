/** A sign-in with no ID token (Organization access only): the subject from the access token, and the `org` rule. */
import type { JWTPayload } from 'jose'
import { beforeEach, describe, expect, it } from 'vitest'
import fixture from '../../../testdata/access-tokens.json' with { type: 'json' }
import { ACT_AS_ENDPOINT, CLIENT_ID, createMockProvider, ISSUER, REDIRECT_URI, SESSION, SUBJECT, type ActAsMode, type MockProvider } from './mockProvider.ts'
import { clientOf, refusal, signIn } from './support.ts'

interface Case {
  name: string
  claims?: Record<string, unknown>
  signed_by?: 'other'
  opaque?: string
  active_organization: string | null
  expect: 'subject' | 'invalid' | 'unverified'
  subject?: string
}

/** The claims of a case: the base with the case's members, `null` ones left out, the placeholders filled. */
function claimsOf(entry: Case): JWTPayload {
  const now = Math.floor(Date.now() / 1000)
  const fill = (value: unknown): unknown => {
    if (value === '$issuer') return ISSUER
    if (value === '$client_id') return CLIENT_ID
    if (value === '$now') return now
    if (typeof value === 'string') {
      const match = /^\$now([+-])(\d+)$/.exec(value)
      if (match) return now + (match[1] === '+' ? 1 : -1) * Number(match[2])
    }
    return value
  }
  const merged: Record<string, unknown> = { ...fixture.base, ...entry.claims }
  return Object.fromEntries(Object.entries(merged).filter(([, value]) => value !== null).map(([name, value]) => [name, fill(value)]))
}

let provider: MockProvider

beforeEach(async () => {
  provider = await createMockProvider()
  provider.knobs.idToken = 'none'
})

describe('the shared fixture', () => {
  it.each((fixture.cases as Case[]).map(entry => [entry.name, entry] as const))('%s', async (_, entry) => {
    provider.knobs.accessToken = entry.opaque ?? await provider.sign(claimsOf(entry), entry.signed_by ?? 'issuer')
    provider.knobs.activeOrganization = entry.active_organization ?? undefined
    const client = clientOf(provider, { scopes: [] })
    if (entry.expect === 'invalid') {
      const error = await refusal(signIn(provider, client))
      expect(error.code).toBe('access_token_invalid')
      expect(error.message).not.toContain(provider.knobs.accessToken)
      return
    }
    const tokens = await signIn(provider, client)
    expect(tokens.claims).toBeUndefined()
    if (entry.expect === 'subject') expect(tokens.subject).toBe(entry.subject)
    else expect('subject' in tokens).toBe(false)
  })
})

describe('a sign-in with no scope', () => {
  it('writes neither scope nor nonce, and needs no ID token', async () => {
    const client = clientOf(provider, { scopes: [] })
    const { url, pending } = await client.createAuthorizationRequest()
    const query = new URL(url).searchParams
    expect(query.has('scope')).toBe(false)
    expect(query.has('nonce')).toBe(false)
    expect(pending.nonce).toBeUndefined()
    const tokens = await client.handleCallback(pending, `${REDIRECT_URI}?${provider.authorize(url)}`)
    expect(tokens.subject).toBeUndefined()
  })

  it('still needs the ID token of a sign-in that sent a nonce', async () => {
    provider.knobs.accessToken = await provider.sign(claimsOf({ name: '', active_organization: null, expect: 'subject', claims: {} }))
    expect((await refusal(signIn(provider, clientOf(provider)))).code).toBe('id_token_missing')
  })

  it('takes the subject of a refresh from its access token, and refuses another person', async () => {
    const client = clientOf(provider, { scopes: [] })
    const base = { name: '', active_organization: null, expect: 'subject' as const }
    provider.knobs.activeOrganization = '6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f'
    provider.knobs.accessToken = await provider.sign(claimsOf({ ...base, claims: {} }))
    const tokens = await signIn(provider, client)
    expect(tokens.subject).toBe(SUBJECT)
    await expect(client.refresh(tokens.refreshToken!, { expectedSubject: SUBJECT })).resolves.toMatchObject({ subject: SUBJECT })
    provider.knobs.accessToken = await provider.sign(claimsOf({ ...base, claims: { sub: 'person-2' } }))
    expect((await refusal(client.refresh('refresh-1', { expectedSubject: SUBJECT }))).code).toBe('subject_mismatch')
  })

  it('passes on a network failure while the keys are fetched', async () => {
    const client = clientOf(provider, { scopes: [] })
    provider.knobs.accessToken = await provider.sign(claimsOf({ name: '', active_organization: null, expect: 'subject', claims: { org: null } }))
    provider.knobs.down.add('/jwks')
    expect((await refusal(signIn(provider, client))).code).toBe('unreachable')
  })

  it('takes the subject from a verified ID token first', async () => {
    provider.knobs.idToken = 'good'
    expect((await signIn(provider, clientOf(provider))).subject).toBe(SUBJECT)
  })
})

describe('the org rule of Log in as', () => {
  it.each<[ActAsMode, string | undefined]>([
    ['good', undefined],
    ['no_organization', undefined],
    ['no_active_organization', 'act_as_invalid_token'],
    ['no_org', 'act_as_invalid_token'],
    ['wrong_org', 'act_as_invalid_token'],
  ])('%s', async (mode, code) => {
    provider.knobs.actAs = mode
    const client = clientOf(provider, { actAsEndpoint: ACT_AS_ENDPOINT })
    const { url, pending } = await client.createAuthorizationRequest({ actAs: SESSION })
    const callback = client.handleCallback(pending, provider.authorizeActAs(url))
    if (code) {
      expect((await refusal(callback)).code).toBe(code)
      return
    }
    const tokens = await callback
    expect(tokens.subject).toBe(SUBJECT)
    expect(tokens.activeOrganization).toBe(mode === 'no_organization' ? undefined : '6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f')
  })
})
