/**
 * A fake issuer on 127.0.0.1: discovery, JWKS, token, userinfo and revocation, the active Organization and its
 * switch, and the Console's Log in as, with knobs that make it misbehave in the ways the module must refuse. It signs
 * with the synthetic key of `testdata/`.
 */
import { createHash, randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { fileURLToPath } from 'node:url'
import { importPKCS8, SignJWT, type JWTPayload } from 'jose'

const testdata = (name: string) => readFileSync(fileURLToPath(new URL(`../../../testdata/${name}`, import.meta.url)), 'utf8')
const ISSUER_KEY = testdata('issuer-es256.pem')
const OTHER_KEY = testdata('other-es256.pem')
const ISSUER_JWK = JSON.parse(testdata('issuer-es256.jwk.json')) as Record<string, string>
/** The issuer's next key: the other test key, published under its own kid once the issuer rotates. */
const NEW_JWK = { ...(JSON.parse(testdata('other-es256.jwk.json')) as Record<string, string>), kid: 'new-key' }

export const CLIENT_ID = 'test-app'
export const CLIENT_SECRET = 'test-secret'
export const SUBJECT = 'person-1'
export const ORGANIZATION = '6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f'
export const OTHER_ORGANIZATION = '0b1c2d3e-4f5a-4b6c-9d7e-8f9a0b1c2d3e'
export const SESSION = '3a4b5c6d-7e8f-4a0b-8c1d-2e3f4a5b6c7d'
export const STAFF = 'staff-1'

/** How the answer to a Log in as code is wrong. */
export type ActAsMode
  = | 'good' | 'wrong_sid' | 'no_act' | 'wrong_client' | 'expired' | 'other_key' | 'no_act_as' | 'wrong_aud' | 'wrong_org'
    | 'wrong_iss' | 'no_organization'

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
    /** The `x-gate` header of every call, with its path. */
    gateSeen: Array<{ path: string, value?: string }>
    /** The hint of every revocation. */
    revocationHints: string[]
    /** The Organization the token answers name; `undefined` for a person with several who chose none. */
    activeOrganization?: string
    /** Refuses a switch of Organization with `organization_not_admitted`, `blocked` and a reason. */
    refuseSwitch: boolean
    /** Refuses a refresh with `organization_not_admitted`. */
    refuseRefresh: boolean
    /** The token endpoint answers 429 with this `Retry-After`. */
    tooManyRequests?: string
    actAs: ActAsMode
    /** Seconds until the end of a Log in as session. */
    actAsSeconds: number
    /** A person's code is answered with `act_as`, as if it were a Log in as one. */
    actAsOnPersonCode: boolean
    /** The access token of a person's sign-in or renewal, instead of `access-<n>`. */
    accessToken?: string
    /**
     * How the keys endpoint answers: `ok_old` (the default) publishes `issuer-key`, `ok` also `new-key`, `ok_new` only
     * `new-key`; a status;
     * `timeout` never answers; `unreachable` closes the connection.
     */
    keysEndpoint: 'ok' | 'ok_old' | 'ok_new' | '503' | '429' | '401' | 'timeout' | 'unreachable'
    /** The key that signs the ID tokens of the `good` mode: `issuer-key`, or `new-key`, which `ok` alone publishes. */
    tokenKey: 'issuer-key' | 'new-key'
    /** A switch leaves `activeOrganization` as the knob says, instead of the Organization asked for. */
    fixedOrganization?: boolean
  }
  /** The Console's address of Log in as, on this server (which never answers it: `authorizeActAs` does). */
  actAsEndpoint: string
  /** What the issuer's page does: records the request and gives the query of its redirect. */
  authorize(url: string): string
  /** What the Console's act-as page does: a code bound to the `session` asked for, and the `state`; no `iss`. */
  authorizeActAs(url: string): string
  /** Signs `claims` with the issuer's key (`issuer-key`), or with the key it never published. */
  sign(claims: JWTPayload, signedBy?: 'issuer' | 'other' | 'new-key'): Promise<string>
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
  const codes = new Map<string, { challenge: string, nonce?: string, redirect: string, session?: string }>()
  const knobs: FakeIssuer['knobs'] = {
    openidDocument: true,
    issSupported: true,
    idToken: 'good',
    expiresIn: 900,
    refreshCounter: 0,
    revoked: [],
    basicAuthSeen: false,
    gateSeen: [],
    revocationHints: [],
    activeOrganization: ORGANIZATION,
    refuseSwitch: false,
    refuseRefresh: false,
    actAs: 'good',
    actAsSeconds: 1800,
    actAsOnPersonCode: false,
    keysEndpoint: 'ok_old',
    tokenKey: 'issuer-key',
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
    const rotated = mode === 'good' && knobs.tokenKey === 'new-key'
    const key = await importPKCS8(mode === 'other_key' || rotated ? OTHER_KEY : ISSUER_KEY, 'ES256')
    return new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid: rotated ? 'new-key' : 'issuer-key' }).sign(key)
  }

  /** The access token of a Log in as session: a JWT of the issuer, with the session's end as `exp`. */
  const actAsToken = async (session: string, endsAt: number): Promise<string> => {
    const now = Math.floor(Date.now() / 1000)
    const mode = knobs.actAs
    const claims: JWTPayload & Record<string, unknown> = {
      iss: issuer, sub: SUBJECT, aud: 'organization', org: ORGANIZATION, iat: now, exp: endsAt, jti: randomUUID(),
      auth_time: now, client_id: CLIENT_ID, act: { sub: STAFF }, sid: session,
    }
    if (mode === 'wrong_sid') claims.sid = randomUUID()
    if (mode === 'no_act') delete claims.act
    if (mode === 'wrong_client') claims.client_id = 'another-app'
    if (mode === 'expired') claims.exp = now - 3600
    if (mode === 'wrong_aud') claims.aud = CLIENT_ID
    if (mode === 'wrong_org') claims.org = OTHER_ORGANIZATION
    if (mode === 'wrong_iss') claims.iss = 'https://evil.example'
    if (mode === 'no_organization') delete claims.org
    const key = await importPKCS8(mode === 'other_key' ? OTHER_KEY : ISSUER_KEY, 'ES256')
    return new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid: 'issuer-key', typ: 'at+jwt' }).sign(key)
  }

  const server: Server = createServer(async (request, response) => {
    const url = new URL(request.url ?? '/', issuer)
    const json = (status: number, value: unknown) => {
      response.writeHead(status, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify(value))
    }
    knobs.gateSeen.push({ path: url.pathname, value: request.headers['x-gate'] as string | undefined })
    switch (url.pathname) {
      case '/.well-known/openid-configuration':
        knobs.gateHeader = request.headers['x-gate'] as string | undefined
        return knobs.openidDocument ? json(200, metadata()) : json(404, {})
      case '/.well-known/oauth-authorization-server':
        return json(200, metadata())
      case '/jwks':
        if (knobs.keysEndpoint === 'timeout') return
        if (knobs.keysEndpoint === 'unreachable') return request.socket.destroy()
        if (knobs.keysEndpoint === '401') return json(401, { error: 'invalid_client' })
        if (knobs.keysEndpoint === '503' || knobs.keysEndpoint === '429') return json(Number(knobs.keysEndpoint), {})
        if (knobs.keysEndpoint === 'ok_new') return json(200, { keys: [NEW_JWK] })
        return json(200, { keys: knobs.keysEndpoint === 'ok' ? [ISSUER_JWK, NEW_JWK] : [ISSUER_JWK] })
      case '/userinfo':
        if (request.headers.authorization !== `Bearer access-${knobs.refreshCounter}`) return json(401, {})
        return json(200, { sub: SUBJECT, name: 'A Person' })
      case '/revoke': {
        const form = await body(request)
        if (!clientOk(request.headers.authorization, form)) return json(400, { error: 'invalid_client' })
        knobs.revoked.push(form.get('token') ?? '')
        knobs.revocationHints.push(form.get('token_type_hint') ?? '')
        response.writeHead(200)
        return response.end()
      }
      case '/token': {
        const form = await body(request)
        if (!clientOk(request.headers.authorization, form)) return json(400, { error: 'invalid_client' })
        if (knobs.tooManyRequests !== undefined) {
          response.writeHead(429, { 'Retry-After': knobs.tooManyRequests })
          return response.end()
        }
        let nonce: string | undefined
        if (form.get('grant_type') === 'authorization_code') {
          const issued = codes.get(form.get('code') ?? '')
          codes.delete(form.get('code') ?? '')
          const computed = createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url')
          if (!issued || computed !== issued.challenge || form.get('redirect_uri') !== issued.redirect) {
            return json(400, { error: 'invalid_grant' })
          }
          if (issued.session !== undefined) {
            // A Log in as answer: no refresh token, no ID token.
            const endsAt = Math.floor(Date.now() / 1000) + knobs.actAsSeconds
            const answer: Record<string, unknown> = {
              access_token: await actAsToken(issued.session, endsAt),
              token_type: 'Bearer',
              expires_in: knobs.expiresIn,
              ...(knobs.actAs === 'no_organization' ? {} : { active_organization: ORGANIZATION }),
              act_as: { session: issued.session, ends_at: new Date(endsAt * 1000).toISOString() },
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
          if (form.get('refresh_token') !== `refresh-${knobs.refreshCounter}`) return json(400, { error: 'invalid_grant' })
          const organization = form.get('organization_id')
          if ((organization !== null && knobs.refuseSwitch) || knobs.refuseRefresh) {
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
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

  return {
    get issuer() {
      return issuer
    },
    knobs,
    get actAsEndpoint() {
      return `${issuer}/console/act-as/authorize`
    },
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
    authorizeActAs(address) {
      const query = new URL(address).searchParams
      const code = `act-as-code-${codes.size}-${Math.random().toString(36).slice(2)}`
      codes.set(code, {
        challenge: query.get('code_challenge') ?? '',
        redirect: query.get('redirect_uri') ?? '',
        session: query.get('session') ?? '',
      })
      return new URLSearchParams({ code, state: query.get('state') ?? '' }).toString()
    },
    sign: async (claims, signedBy = 'issuer') =>
      new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid: signedBy === 'new-key' ? 'new-key' : 'issuer-key', typ: 'at+jwt' })
        .sign(await importPKCS8(signedBy === 'issuer' ? ISSUER_KEY : OTHER_KEY, 'ES256')),
    close: () => new Promise((resolve) => {
      // A keys endpoint that never answered still holds its connection.
      server.closeAllConnections()
      server.close(() => resolve())
    }),
  }
}
