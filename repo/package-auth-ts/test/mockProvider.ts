/**
 * A fake issuer as a `fetch` function, with Web standard APIs only, so the same tests run on Node and in the Workers
 * runtime: discovery, JWKS, token, userinfo and revocation, with knobs that make it misbehave in the ways the client
 * must refuse. Its keys are made for each run.
 */
import { exportJWK, generateKeyPair, SignJWT, type CryptoKey, type JWTPayload } from 'jose'

export const ISSUER = 'https://id.example'
export const CLIENT_ID = 'test-app'
export const CLIENT_SECRET = 'test secret:with/odd+chars'
export const SUBJECT = 'person-1'
export const REDIRECT_URI = 'https://app.example/auth/callback'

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
  /** Paths whose call fails as if the network were down. */
  down: Set<string>
  /** How the client authenticated at the token endpoint. */
  authSeen: Array<'basic' | 'post' | 'none'>
  /** The headers the issuer was called with. */
  headersSeen: Headers[]
  calls: Map<string, number>
}

export interface MockProvider {
  issuer: string
  knobs: Knobs
  fetch: (input: string, init?: RequestInit) => Promise<Response>
  /** What the issuer's sign-in page does: records the request and gives the query of its redirect. */
  authorize(url: string): string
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
  const codes = new Map<string, { challenge: string, nonce?: string, redirect: string }>()
  const knobs: Knobs = {
    openidDocument: true,
    issSupported: true,
    authMethods: ['client_secret_basic', 'client_secret_post', 'none'],
    idToken: 'good',
    expiresIn: 900,
    refreshCounter: 0,
    revoked: [],
    revocationStatus: 200,
    hang: new Set(),
    down: new Set(),
    authSeen: [],
    headersSeen: [],
    calls: new Map(),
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
    const key: CryptoKey = mode === 'other_key' || mode === 'unknown_key' ? otherKeys.privateKey : issuerKeys.privateKey
    const kid = mode === 'unknown_key' ? 'unknown-key' : 'issuer-key'
    return new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid }).sign(key)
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
        return json(200, { keys: [publicJwk] })
      case '/userinfo':
        if (request.headers.get('authorization') !== `Bearer access-${knobs.refreshCounter}`) {
          return new Response(null, { status: 401, headers: { 'www-authenticate': 'Bearer error="invalid_token"' } })
        }
        return json(200, { sub: knobs.idToken === 'other_subject' ? 'person-2' : SUBJECT, name: 'A Person' })
      case '/revocations': {
        const form = await formOf(request)
        if (!clientOk(request.headers.get('authorization'), form)) return json(401, { error: 'invalid_client' })
        if (knobs.revocationStatus !== 200) return json(knobs.revocationStatus, {})
        knobs.revoked.push({ token: form.get('token') ?? '', hint: form.get('token_type_hint') })
        return new Response(null, { status: 200 })
      }
      case '/token': {
        const form = await formOf(request)
        if (!clientOk(request.headers.get('authorization'), form)) return json(401, { error: 'invalid_client' })
        let nonce: string | undefined
        if (form.get('grant_type') === 'authorization_code') {
          const issued = codes.get(form.get('code') ?? '')
          codes.delete(form.get('code') ?? '')
          if (!issued || await challengeOf(form.get('code_verifier') ?? '') !== issued.challenge || form.get('redirect_uri') !== issued.redirect) {
            return json(400, { error: 'invalid_grant' })
          }
          nonce = issued.nonce
        }
        else if (form.get('grant_type') === 'refresh_token') {
          // Rotation: only the newest refresh token of the chain is accepted; an older one is a reuse.
          if (form.get('refresh_token') !== `refresh-${knobs.refreshCounter}`) return json(400, { error: 'invalid_grant' })
          knobs.refreshCounter += 1
        }
        else {
          return json(400, { error: 'unsupported_grant_type' })
        }
        const answer: Record<string, unknown> = {
          access_token: `access-${knobs.refreshCounter}`,
          token_type: 'Bearer',
          expires_in: knobs.expiresIn,
          refresh_token: `refresh-${knobs.refreshCounter}`,
          scope: 'openid profile email',
        }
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
  }
}
