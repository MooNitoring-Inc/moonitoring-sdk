/**
 * A fake issuer on 127.0.0.1: discovery, JWKS, token, userinfo and revocation, with knobs that make it misbehave in
 * the ways the module must refuse. It signs with the synthetic key of `testdata/`.
 */
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { fileURLToPath } from 'node:url'
import { importPKCS8, SignJWT, type JWTPayload } from 'jose'

const testdata = (name: string) => readFileSync(fileURLToPath(new URL(`../../../testdata/${name}`, import.meta.url)), 'utf8')
const ISSUER_KEY = testdata('issuer-es256.pem')
const OTHER_KEY = testdata('other-es256.pem')
const ISSUER_JWK = JSON.parse(testdata('issuer-es256.jwk.json')) as Record<string, string>

export const CLIENT_ID = 'test-app'
export const CLIENT_SECRET = 'test-secret'
export const SUBJECT = 'person-1'

export type IdTokenMode
  = | 'good' | 'none' | 'wrong_nonce' | 'no_nonce' | 'wrong_audience' | 'many_audiences' | 'wrong_issuer'
    | 'expired' | 'not_yet_valid' | 'no_iat' | 'other_key' | 'shared_secret' | 'alg_none'

export interface FakeIssuer {
  issuer: string
  knobs: {
    openidDocument: boolean
    metadataIssuer?: string
    issSupported: boolean
    idToken: IdTokenMode
    expiresIn: number
    refreshCounter: number
    revoked: string[]
    basicAuthSeen: boolean
    gateHeader?: string
  }
  /** What the issuer's page does: records the request and gives the query of its redirect. */
  authorize(url: string): string
  close(): Promise<void>
}

function body(request: IncomingMessage): Promise<URLSearchParams> {
  return new Promise((resolve) => {
    let text = ''
    request.on('data', (chunk: Buffer) => (text += chunk.toString()))
    request.on('end', () => resolve(new URLSearchParams(text)))
  })
}

export async function startFakeIssuer(): Promise<FakeIssuer> {
  const codes = new Map<string, { challenge: string, nonce?: string, redirect: string }>()
  const knobs: FakeIssuer['knobs'] = {
    openidDocument: true,
    issSupported: true,
    idToken: 'good',
    expiresIn: 900,
    refreshCounter: 0,
    revoked: [],
    basicAuthSeen: false,
  }
  let issuer = ''

  const metadata = () => ({
    issuer: knobs.metadataIssuer ?? issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    userinfo_endpoint: `${issuer}/userinfo`,
    revocation_endpoint: `${issuer}/revoke`,
    jwks_uri: `${issuer}/jwks`,
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: ['ES256'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    authorization_response_iss_parameter_supported: knobs.issSupported,
  })

  const clientOk = (authorization: string | undefined, form: URLSearchParams) => {
    if (authorization?.startsWith('Basic ')) {
      knobs.basicAuthSeen = true
      // RFC 6749, section 2.3.1: each part is form-encoded before it is joined, so each is decoded here.
      const [id, secret] = Buffer.from(authorization.slice(6), 'base64').toString().split(':')
        .map(part => decodeURIComponent(part.replaceAll('+', ' ')))
      return id === CLIENT_ID && secret === CLIENT_SECRET
    }
    return form.get('client_id') === CLIENT_ID
  }

  const idToken = async (nonce: string | undefined): Promise<string | undefined> => {
    const mode = knobs.idToken
    const now = Math.floor(Date.now() / 1000)
    const claims: JWTPayload & Record<string, unknown> = {
      iss: issuer, sub: SUBJECT, aud: CLIENT_ID, iat: now, exp: now + 300, email: 'person@example.com', name: 'A Person',
    }
    if (nonce !== undefined) claims.nonce = nonce
    if (mode === 'none') return undefined
    if (mode === 'wrong_nonce') claims.nonce = 'another'
    if (mode === 'no_nonce') delete claims.nonce
    if (mode === 'wrong_audience') claims.aud = 'another-app'
    if (mode === 'many_audiences') claims.aud = [CLIENT_ID, 'another-app']
    if (mode === 'wrong_issuer') claims.iss = 'https://evil.example'
    if (mode === 'expired') claims.exp = now - 3600
    if (mode === 'not_yet_valid') claims.nbf = now + 3600
    if (mode === 'no_iat') delete claims.iat
    if (mode === 'alg_none') {
      const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
      return `${encode({ alg: 'none' })}.${encode(claims)}.`
    }
    if (mode === 'shared_secret') {
      return new SignJWT(claims).setProtectedHeader({ alg: 'HS256' }).sign(new TextEncoder().encode(CLIENT_SECRET.repeat(4)))
    }
    const key = await importPKCS8(mode === 'other_key' ? OTHER_KEY : ISSUER_KEY, 'ES256')
    return new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid: 'issuer-key' }).sign(key)
  }

  const server: Server = createServer(async (request, response) => {
    const url = new URL(request.url ?? '/', issuer)
    const json = (status: number, value: unknown) => {
      response.writeHead(status, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify(value))
    }
    switch (url.pathname) {
      case '/.well-known/openid-configuration':
        knobs.gateHeader = request.headers['x-gate'] as string | undefined
        return knobs.openidDocument ? json(200, metadata()) : json(404, {})
      case '/.well-known/oauth-authorization-server':
        return json(200, metadata())
      case '/jwks':
        return json(200, { keys: [ISSUER_JWK] })
      case '/userinfo':
        if (request.headers.authorization !== `Bearer access-${knobs.refreshCounter}`) return json(401, {})
        return json(200, { sub: SUBJECT, name: 'A Person' })
      case '/revoke': {
        const form = await body(request)
        if (!clientOk(request.headers.authorization, form)) return json(400, { error: 'invalid_client' })
        knobs.revoked.push(form.get('token') ?? '')
        response.writeHead(200)
        return response.end()
      }
      case '/token': {
        const form = await body(request)
        if (!clientOk(request.headers.authorization, form)) return json(400, { error: 'invalid_client' })
        let nonce: string | undefined
        if (form.get('grant_type') === 'authorization_code') {
          const issued = codes.get(form.get('code') ?? '')
          codes.delete(form.get('code') ?? '')
          const computed = createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url')
          if (!issued || computed !== issued.challenge || form.get('redirect_uri') !== issued.redirect) {
            return json(400, { error: 'invalid_grant' })
          }
          nonce = issued.nonce
        }
        else if (form.get('grant_type') === 'refresh_token') {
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
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

  return {
    get issuer() {
      return issuer
    },
    knobs,
    authorize(address) {
      const query = new URL(address).searchParams
      const code = `code-${codes.size}-${Math.random().toString(36).slice(2)}`
      codes.set(code, {
        challenge: query.get('code_challenge') ?? '',
        nonce: query.get('nonce') ?? undefined,
        redirect: query.get('redirect_uri') ?? '',
      })
      return new URLSearchParams({ code, state: query.get('state') ?? '', iss: issuer }).toString()
    },
    close: () => new Promise(resolve => server.close(() => resolve())),
  }
}
