/** Typed refusals: the shared fixture of `testdata/`, then the token and revocation endpoints of the mock provider. */
import { beforeEach, describe, expect, it } from 'vitest'
import { refusalOf } from '../src/refusals.ts'
import fixture from '../../../testdata/refusals.json' with { type: 'json' }
import { createMockProvider, ORGANIZATION, type MockProvider } from './mockProvider.ts'
import { clientOf, refusal, signIn } from './support.ts'

interface Case {
  name: string
  status: number
  headers?: Record<string, string>
  content_type?: string
  body?: unknown
  raw_body?: string
  expect: {
    kind: 'oauth' | 'too_many_requests' | 'status'
    error?: string
    error_kind?: string
    description?: string
    refusal?: string
    reason?: string
    organization?: string
    retry_after?: number
    status: number
  }
}

describe('the shared fixture', () => {
  it.each((fixture.cases as Case[]).map(entry => [entry.name, entry] as const))('reads %s', async (_, entry) => {
    const headers = new Headers(entry.headers)
    headers.set('content-type', entry.content_type ?? 'application/json')
    const body = entry.raw_body ?? JSON.stringify(entry.body)
    const error = await refusalOf(new Response(body, { status: entry.status, headers }), 'token')
    const wanted = entry.expect
    expect(error.code).toBe(wanted.kind)
    expect({
      oauthError: error.oauthError,
      oauthKind: error.oauthKind,
      description: error.description,
      refusal: error.refusal,
      reason: error.reason,
      organization: error.organization,
      retryAfter: error.retryAfter,
      status: error.status,
    }).toEqual({
      oauthError: wanted.error,
      oauthKind: wanted.error_kind,
      description: wanted.description,
      refusal: wanted.refusal,
      reason: wanted.reason,
      organization: wanted.organization,
      retryAfter: wanted.retry_after,
      status: wanted.status,
    })
    expect(error.message).toContain(wanted.kind === 'oauth' ? wanted.error! : String(wanted.status))
    if (wanted.reason) expect(error.message).not.toContain(wanted.reason)
    if (wanted.description) expect(error.message).not.toContain(wanted.description)
  })
})

describe('the text the server writes', () => {
  it('cuts a description at 300 characters and drops a refusal or an Organization that is not valid', async () => {
    const body = { error: 'invalid_request', error_description: 'x'.repeat(400), refusal: 'bad"one', reason: 'a\u0007b', organization: 'o'.repeat(65) }
    const error = await refusalOf(new Response(JSON.stringify(body), { status: 400 }), 'token')
    expect(error.description).toBe('x'.repeat(300))
    expect(error.refusal).toBeUndefined()
    expect(error.reason).toBe('ab')
    expect(error.organization).toBeUndefined()
  })

  it('takes a Retry-After that is not a whole number of seconds as none', async () => {
    const error = await refusalOf(new Response(null, { status: 429, headers: { 'retry-after': '-3' } }), 'token')
    expect(error).toMatchObject({ code: 'too_many_requests', status: 429 })
    expect(error.retryAfter).toBeUndefined()
  })
})

describe('the endpoints', () => {
  let provider: MockProvider

  beforeEach(async () => {
    provider = await createMockProvider()
  })

  it('reports too many requests at the token endpoint, with the wait', async () => {
    const client = clientOf(provider)
    const tokens = await signIn(provider, client)
    provider.knobs.tooManyRequests = '12'
    expect(await refusal(client.refresh(tokens.refreshToken!))).toMatchObject({ code: 'too_many_requests', status: 429, retryAfter: 12 })
  })

  it('reads a Problem Details refusal of the revocation endpoint', async () => {
    const client = clientOf(provider)
    provider.knobs.revocationStatus = 403
    provider.knobs.revocationBody = { type: 'urn:moonitoring:problem:refused-while-acting-as', title: 'Refused while acting as a person', status: 403 }
    expect(await refusal(client.revoke('refresh-0'))).toMatchObject({
      code: 'oauth', oauthError: 'refused-while-acting-as', oauthKind: 'refused_while_acting_as', status: 403,
    })
  })

  it('reads the refusal of a switch, with its reason, and the tokens stay usable', async () => {
    const client = clientOf(provider)
    const tokens = await signIn(provider, client)
    expect(tokens.activeOrganization).toBe(ORGANIZATION)
    provider.knobs.refuseSwitch = true
    const error = await refusal(client.switchOrganization(tokens.refreshToken!, '0b1c2d3e-4f5a-4b6c-9d7e-8f9a0b1c2d3e'))
    expect(error).toMatchObject({
      code: 'oauth', oauthError: 'organization_not_admitted', oauthKind: 'organization_not_admitted', refusal: 'blocked',
      reason: 'Only insurance brokers', status: 403,
    })
    expect(error.message).toContain('organization_not_admitted (blocked)')
    await expect(client.refresh(tokens.refreshToken!)).resolves.toMatchObject({ activeOrganization: ORGANIZATION })
  })

  it('gives an error of the callback its kind and description', async () => {
    const client = clientOf(provider)
    const { url, pending } = await client.createAuthorizationRequest()
    const answer = new URLSearchParams(provider.authorize(url))
    answer.delete('code')
    answer.set('error', 'temporarily_unavailable')
    answer.set('error_description', 'try\tagain')
    const error = await refusal(client.handleCallback(pending, answer))
    expect(error).toMatchObject({ code: 'oauth', oauthError: 'temporarily_unavailable', oauthKind: 'temporarily_unavailable', description: 'tryagain' })
    expect(error.status).toBeUndefined()
  })
})
