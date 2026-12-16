/**
 * A fake issuer as a `fetch` function, with Web standard APIs only, so the same tests run on Node and in the Workers
 * runtime: discovery, JWKS, token, userinfo and revocation, the active Organization and its switch, and the Console's
 * Log in as, with knobs that make it misbehave in the ways the client must refuse. Its keys are made for each run.
 */
import { exportJWK, generateKeyPair, SignJWT, type CryptoKey, type JWTPayload } from 'jose'

export const ISSUER = 'https://id.example'
export const CLIENT_ID = 'test-app'
export const CLIENT_SECRET = 'test secret:with/odd+chars'
export const SUBJECT = 'person-1'
export const REDIRECT_URI = 'https://app.example/auth/callback'
/** The Console's `/act-as/authorize`, which is not in the issuer's metadata. */
export const ACT_AS_ENDPOINT = 'https://console.example/act-as/authorize'
export const ORGANIZATION = '6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f'
export const OTHER_ORGANIZATION = '0b1c2d3e-4f5a-4b6c-9d7e-8f9a0b1c2d3e'
export const SESSION = '3a4b5c6d-7e8f-4a0b-8c1d-2e3f4a5b6c7d'
export const STAFF = 'staff-1'

/** How the answer to a Log in as code is wrong. */
export type ActAsMode
  = | 'good' | 'wrong_sid' | 'no_act' | 'wrong_client' | 'expired' | 'other_key' | 'no_act_as' | 'other_session'
    | 'wrong_aud' | 'aud_array' | 'many_aud' | 'wrong_org' | 'no_org' | 'wrong_iss' | 'no_active_organization'
    | 'no_organization'

export type IdTokenMode
  = | 'good' | 'none' | 'wrong_nonce' | 'no_nonce' | 'wrong_audience' | 'many_audiences' | 'wrong_issuer'
    | 'expired' | 'expired_slightly' | 'not_yet_valid' | 'no_iat' | 'other_key' | 'unknown_key' | 'shared_secret'
    | 'alg_none' | 'other_subject'

export interface Knobs {
  openidDocument: boolean
  metadataIssuer?: string
  issSupported: boolean
  authMethods: string[]
  idToken: IdTokenMode
  expiresIn: number
  /** The generation of the refresh chain: `refresh-<n>` is the only refresh token accepted. */
  refreshCounter: number
  revoked: Array<{ token: string, hint: string | null }>
  revocationStatus: number
  /** Paths that never answer (until the caller gives up). */
  hang: Set<string>
  /**
   * How the keys endpoint answers (`/jwks` in `hang` or `down` for a timeout or an unreachable one): `ok_old` (the
   * default) publishes `issuer-key`, `ok` also `new-key`, `ok_new` only `new-key`, the others answer that status.
   */
  keysEndpoint: 'ok' | 'ok_old' | 'ok_new' | '503' | '429' | '401'
  /** The key that signs the ID tokens of the `good` mode: `issuer-key`, or `new-key`, which `ok` alone publishes. */
  tokenKey: 'issuer-key' | 'new-key'
  /** Paths whose call fails as if the network were down. */
  down: Set<string>
  /** How the client authenticated at the token endpoint. */
  authSeen: Array<'basic' | 'post' | 'none'>
  /** The headers the issuer was called with. */
  headersSeen: Headers[]
  calls: Map<string, number>
  /** The Organization the token answers name, as it is sent; `undefined` for a person with several who chose none. */
  activeOrganization?: string
  /** Refuses a switch of Organization with `organization_not_admitted`, `blocked` and a reason. */
  refuseSwitch: boolean
  /** The token endpoint answers 429 with this `Retry-After`. */
  tooManyRequests?: string
  /** What the revocation endpoint answers instead of 200, as JSON. */
  revocationBody?: unknown
  actAs: ActAsMode
  /** The access token of every answer (a person's or a Log in as one), instead of the usual one. */
  accessToken?: string
  /** A switch leaves `activeOrganization` as the knob says, instead of the Organization asked for. */
  fixedOrganization?: boolean
  /** A person's code, or a refresh, is answered with `act_as`, as if it were a Log in as one. */
  actAsOnPersonCode: boolean
}

export interface MockProvider {
  issuer: string
  knobs: Knobs
  /** Signs `claims` as the issuer (`issuer-key`), or with a key it never published. */
  sign(claims: JWTPayload, signedBy?: 'issuer' | 'other' | 'new-key'): Promise<string>
  fetch: (input: string, init?: RequestInit) => Promise<Response>
  /** What the issuer's sign-in page does: records the request and gives the query of its redirect. */
  authorize(url: string): string
  /** What the Console's act-as page does: a code bound to the `session` asked for, and the `state`; no `iss`. */
  authorizeActAs(url: string): string
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

/** The form of a request, read as bytes: workerd warns when a form body is read with `text()`. */
async function formOf(request: Request): Promise<URLSearchParams> {
  return new URLSearchParams(new TextDecoder().decode(await request.arrayBuffer()))
}

function json(status: number, value: unknown): Response {
  return new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json' } })
}

export async function createMockProvider(): Promise<MockProvider> {
  const issuerKeys = await generateKeyPair('ES256', { extractable: true })
  const otherKeys = await generateKeyPair('ES256', { extractable: true })
  const publicJwk = { ...(await exportJWK(issuerKeys.publicKey)), kid: 'issuer-key', alg: 'ES256', use: 'sig' }
  // The issuer's next key: the other key pair, published under its own kid once the issuer rotates.
  const newJwk = { ...(await exportJWK(otherKeys.publicKey)), kid: 'new-key', alg: 'ES256', use: 'sig' }
  const codes = new Map<string, { challenge: string, nonce?: string, redirect: string, session?: string }>()
  const knobs: Knobs = {
    openidDocument: true,
    issSupported: true,
    authMethods: ['client_secret_basic', 'client_secret_post', 'none'],
    idToken: 'good',
    expiresIn: 900,
    refreshCounter: 0,
    revoked: [],
    revocationStatus: 200,
    keysEndpoint: 'ok_old',
    tokenKey: 'issuer-key',
    hang: new Set(),
    down: new Set(),
    authSeen: [],
    headersSeen: [],
    calls: new Map(),
    activeOrganization: ORGANIZATION,
    refuseSwitch: false,
    actAs: 'good',
    actAsOnPersonCode: false,
  }

  const metadata = () => ({
    issuer: knobs.metadataIssuer ?? ISSUER,
    authorization_endpoint: `${ISSUER}/authorize`,
    token_endpoint: `${ISSUER}/token`,
    userinfo_endpoint: `${ISSUER}/userinfo`,
    revocation_endpoint: `${ISSUER}/revocations`,
    jwks_uri: `${ISSUER}/jwks`,
    response_types_supported: ['code'],
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: ['ES256'],
    token_endpoint_auth_methods_supported: knobs.authMethods,
    authorization_response_iss_parameter_supported: knobs.issSupported,
  })

  /** The client's credentials: Basic (each part form-encoded, RFC 6749 2.3.1), the form, or none. */
  const clientOk = (authorization: string | null, form: URLSearchParams): boolean => {
    if (authorization?.startsWith('Basic ')) {
      knobs.authSeen.push('basic')
      const [id, secret] = atob(authorization.slice(6)).split(':').map(part => decodeURIComponent(part.replaceAll('+', ' ')))
      return id === CLIENT_ID && secret === CLIENT_SECRET
    }
    if (form.has('client_secret')) {
      knobs.authSeen.push('post')
      return form.get('client_id') === CLIENT_ID && form.get('client_secret') === CLIENT_SECRET
    }
    knobs.authSeen.push('none')
    return form.get('client_id') === CLIENT_ID
  }

  const idToken = async (nonce: string | undefined): Promise<string | undefined> => {
    const mode = knobs.idToken
    const now = Math.floor(Date.now() / 1000)
    const claims: JWTPayload & Record<string, unknown> = {
      iss: ISSUER, sub: SUBJECT, aud: CLIENT_ID, iat: now, exp: now + 300, email: 'person@example.com', email_verified: true, name: 'A Person',
    }
    if (nonce !== undefined) claims.nonce = nonce
    if (mode === 'none') return undefined
    if (mode === 'wrong_nonce') claims.nonce = 'another'
    if (mode === 'no_nonce') delete claims.nonce
    if (mode === 'wrong_audience') claims.aud = 'another-app'
    if (mode === 'many_audiences') claims.aud = [CLIENT_ID, 'another-app']
    if (mode === 'wrong_issuer') claims.iss = 'https://evil.example'
    if (mode === 'expired') claims.exp = now - 3600
    if (mode === 'expired_slightly') claims.exp = now - 30
    if (mode === 'not_yet_valid') claims.nbf = now + 3600
    if (mode === 'no_iat') delete claims.iat
    if (mode === 'other_subject') claims.sub = 'person-2'
    if (mode === 'alg_none') {
      const encode = (value: unknown) => base64url(new TextEncoder().encode(JSON.stringify(value)))
      return `${encode({ alg: 'none' })}.${encode(claims)}.`
    }
    if (mode === 'shared_secret') {
      return new SignJWT(claims).setProtectedHeader({ alg: 'HS256' }).sign(new TextEncoder().encode(CLIENT_SECRET.repeat(4)))
    }
    const rotated = mode === 'good' && knobs.tokenKey === 'new-key'
    const key: CryptoKey = mode === 'other_key' || mode === 'unknown_key' || rotated ? otherKeys.privateKey : issuerKeys.privateKey
    const kid = mode === 'unknown_key' ? 'unknown-key' : rotated ? 'new-key' : 'issuer-key'
    return new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid }).sign(key)
  }

  /** The access token of a Log in as session: a JWT of the issuer, with the session's end as `exp`. */
  const actAsToken = async (session: string, endsAt: number): Promise<string> => {
    const now = Math.floor(Date.now() / 1000)
    const mode = knobs.actAs
    const claims: JWTPayload & Record<string, unknown> = {
      iss: ISSUER, sub: SUBJECT, aud: 'organization', org: ORGANIZATION, iat: now, exp: endsAt, jti: crypto.randomUUID(),
      auth_time: now, client_id: CLIENT_ID, act: { sub: STAFF }, sid: session,
    }
    if (mode === 'wrong_sid') claims.sid = crypto.randomUUID()
    if (mode === 'no_act') delete claims.act
    if (mode === 'wrong_client') claims.client_id = 'another-app'
    if (mode === 'expired') claims.exp = now - 3600
    if (mode === 'wrong_aud') claims.aud = 'test-app'
    if (mode === 'aud_array') claims.aud = ['organization']
    if (mode === 'many_aud') claims.aud = ['organization', 'test-app']
    if (mode === 'wrong_org') claims.org = OTHER_ORGANIZATION
    if (mode === 'no_org' || mode === 'no_organization') delete claims.org
    if (mode === 'wrong_iss') claims.iss = 'https://evil.example'
    const key = mode === 'other_key' ? otherKeys.privateKey : issuerKeys.privateKey
    return new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid: 'issuer-key', typ: 'at+jwt' }).sign(key)
  }

  const challengeOf = async (verifier: string) =>
    base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))))

  const handle = async (request: Request): Promise<Response> => {
    const url = new URL(request.url)
    switch (url.pathname) {
      case '/.well-known/openid-configuration':
        return knobs.openidDocument ? json(200, metadata()) : json(404, {})
      case '/.well-known/oauth-authorization-server':
        return json(200, metadata())
      case '/jwks':
        if (knobs.keysEndpoint === '401') return json(401, { error: 'invalid_client' })
        if (knobs.keysEndpoint === '503' || knobs.keysEndpoint === '429') return json(Number(knobs.keysEndpoint), {})
        if (knobs.keysEndpoint === 'ok_new') return json(200, { keys: [newJwk] })
        return json(200, { keys: knobs.keysEndpoint === 'ok' ? [publicJwk, newJwk] : [publicJwk] })
      case '/userinfo':
        if (request.headers.get('authorization') !== `Bearer access-${knobs.refreshCounter}`) {
          return new Response(null, { status: 401, headers: { 'www-authenticate': 'Bearer error="invalid_token"' } })
        }
        return json(200, { sub: knobs.idToken === 'other_subject' ? 'person-2' : SUBJECT, name: 'A Person' })
      case '/revocations': {
        const form = await formOf(request)
        if (!clientOk(request.headers.get('authorization'), form)) return json(401, { error: 'invalid_client' })
        if (knobs.revocationStatus !== 200) return json(knobs.revocationStatus, knobs.revocationBody ?? {})
        knobs.revoked.push({ token: form.get('token') ?? '', hint: form.get('token_type_hint') })
        return new Response(null, { status: 200 })
      }
      case '/token': {
        const form = await formOf(request)
        if (!clientOk(request.headers.get('authorization'), form)) return json(401, { error: 'invalid_client' })
        if (knobs.tooManyRequests !== undefined) {
          return new Response(null, { status: 429, headers: { 'retry-after': knobs.tooManyRequests } })
        }
        let nonce: string | undefined
        if (form.get('grant_type') === 'authorization_code') {
          const issued = codes.get(form.get('code') ?? '')
          codes.delete(form.get('code') ?? '')
          if (!issued || await challengeOf(form.get('code_verifier') ?? '') !== issued.challenge || form.get('redirect_uri') !== issued.redirect) {
            return json(400, { error: 'invalid_grant' })
          }
          if (issued.session !== undefined) {
            // A Log in as answer: no refresh token, no ID token.
            const endsAt = Math.floor(Date.now() / 1000) + 1800
            const answer: Record<string, unknown> = {
              access_token: await actAsToken(issued.session, endsAt),
              token_type: 'Bearer',
              expires_in: knobs.expiresIn,
              ...(knobs.actAs === 'no_active_organization' || knobs.actAs === 'no_organization' ? {} : { active_organization: ORGANIZATION }),
              act_as: { session: knobs.actAs === 'other_session' ? crypto.randomUUID() : issued.session, ends_at: new Date(endsAt * 1000).toISOString() },
            }
            if (knobs.actAs === 'no_act_as') delete answer.act_as
            if (knobs.accessToken !== undefined) {
              // A token of the shared fixture, with the answer's Organization of the knobs.
              answer.access_token = knobs.accessToken
              delete answer.active_organization
              if (knobs.activeOrganization !== undefined) answer.active_organization = knobs.activeOrganization
            }
            return json(200, answer)
          }
          nonce = issued.nonce
        }
        else if (form.get('grant_type') === 'refresh_token') {
          // Rotation: only the newest refresh token of the chain is accepted; an older one is a reuse.
          if (form.get('refresh_token') !== `refresh-${knobs.refreshCounter}`) return json(400, { error: 'invalid_grant' })
          const organization = form.get('organization_id')
          if (organization !== null && knobs.refuseSwitch) {
            return json(403, {
              error: 'organization_not_admitted',
              error_description: 'the app may not work in this Organization',
              refusal: 'blocked',
              reason: 'Only insurance brokers',
            })
          }
          if (organization !== null && !knobs.fixedOrganization) knobs.activeOrganization = organization
          knobs.refreshCounter += 1
        }
        else {
          return json(400, { error: 'unsupported_grant_type' })
        }
        const answer: Record<string, unknown> = {
          access_token: knobs.accessToken ?? `access-${knobs.refreshCounter}`,
          token_type: 'Bearer',
          expires_in: knobs.expiresIn,
          refresh_token: `refresh-${knobs.refreshCounter}`,
          scope: 'openid profile email',
        }
        if (knobs.activeOrganization !== undefined) answer.active_organization = knobs.activeOrganization
        if (knobs.actAsOnPersonCode) answer.act_as = { session: SESSION, ends_at: new Date(Date.now() + 1_800_000).toISOString() }
        const token = await idToken(nonce)
        if (token) answer.id_token = token
        return json(200, answer)
      }
      default:
        return json(404, {})
    }
  }

  return {
    issuer: ISSUER,
    knobs,
    sign: (claims, signedBy = 'issuer') =>
      new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid: signedBy === 'new-key' ? 'new-key' : 'issuer-key', typ: 'at+jwt' })
        .sign(signedBy === 'issuer' ? issuerKeys.privateKey : otherKeys.privateKey),
    async fetch(input, init = {}) {
      const request = new Request(input, init)
      const path = new URL(request.url).pathname
      knobs.calls.set(path, (knobs.calls.get(path) ?? 0) + 1)
      knobs.headersSeen.push(request.headers)
      if (knobs.down.has(path)) throw new TypeError('fetch failed')
      if (knobs.hang.has(path)) {
        return new Promise<Response>((_, reject) => {
          const signal = init.signal
          if (!signal) return
          if (signal.aborted) reject(signal.reason)
          signal.addEventListener('abort', () => reject(signal.reason), { once: true })
        })
      }
      return handle(request)
    },
    authorize(address) {
      const query = new URL(address).searchParams
      const code = `code-${codes.size}-${crypto.randomUUID()}`
      codes.set(code, {
        challenge: query.get('code_challenge') ?? '',
        nonce: query.get('nonce') ?? undefined,
        redirect: query.get('redirect_uri') ?? '',
      })
      return new URLSearchParams({ code, state: query.get('state') ?? '', iss: ISSUER }).toString()
    },
    authorizeActAs(address) {
      const query = new URL(address).searchParams
      const code = `act-as-code-${codes.size}-${crypto.randomUUID()}`
      codes.set(code, {
        challenge: query.get('code_challenge') ?? '',
        redirect: query.get('redirect_uri') ?? '',
        session: query.get('session') ?? '',
      })
      return new URLSearchParams({ code, state: query.get('state') ?? '' }).toString()
    },
  }
}
