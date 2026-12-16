import { decodeProtectedHeader, errors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from 'jose'
import type { ProviderMetadata } from './discovery.ts'
import { isLoopback } from './environment.ts'
import { fail, MoonitoringAuthError } from './errors.ts'
import { isCallerError } from './http.ts'
import { acceptedAlgorithms } from './idToken.ts'

/** A Log in as session: a staff member acting as a person, until `endsAt`. */
export interface ActAs {
  /** The Log in as session's id. */
  session: string
  /** The person acted as: the access token's `sub`. */
  subject: string
  /** The staff member acting: the access token's `act.sub`. */
  actor: string
  /** When the session ends, in seconds since the epoch: the access token's `exp`. */
  endsAt: number
}

/** The Console's `/act-as/authorize` address: absolute, https, or http on a loopback address for a loopback issuer. */
export function checkActAsEndpoint(endpoint: string, issuer: string): string {
  let url: URL
  try {
    url = new URL(endpoint)
  }
  catch {
    fail('configuration', 'the act-as endpoint is not an absolute URL')
  }
  const allowed = url.protocol === 'https:' || (url.protocol === 'http:' && isLoopback(issuer) && isLoopback(endpoint))
  if (!allowed) fail('configuration', 'the act-as endpoint must use https (or http on a loopback address for a loopback issuer)')
  return endpoint
}

/**
 * The `act_as` of a token answer, checked against the pending sign-in: absent for a person's sign-in (else
 * `act_as_unexpected`), present with the pending session for a Log in as one (else `act_as_missing` or
 * `act_as_session_mismatch`).
 */
export function checkActAsAnswer(answer: unknown, session: string | undefined): void {
  if (session === undefined) {
    if (answer !== undefined && answer !== null) fail('act_as_unexpected', 'the answer is a Log in as one, but no Log in as was started')
    return
  }
  if (answer === null || typeof answer !== 'object') fail('act_as_missing', 'the answer carries no Log in as session')
  if ((answer as { session?: unknown }).session !== session) {
    fail('act_as_session_mismatch', 'the answer names another Log in as session')
  }
}

/**
 * Verifies the access token of a Log in as session like an ID token, as an access token: the signature with the
 * issuer's keys (the same algorithms), `iss`, `exp` and `nbf` with the clock tolerance; then `aud` (`organization`),
 * `org` (the answer's active Organization), `sid` (the session), `client_id` (this client), `sub` and `act.sub`. Any failure of the token is `act_as_invalid_token`.
 */
export async function verifyActAsToken(
  token: string,
  metadata: ProviderMetadata,
  keys: JWTVerifyGetKey,
  expected: { clientId: string, session: string, organization: string | undefined, clockTolerance: number },
): Promise<ActAs> {
  const algorithms = acceptedAlgorithms(metadata)
  let payload: JWTPayload
  try {
    const alg = decodeProtectedHeader(token).alg
    if (typeof alg !== 'string' || !algorithms.includes(alg)) throw new Error('algorithm')
    ;({ payload } = await jwtVerify(token, keys, {
      issuer: metadata.issuer,
      algorithms,
      clockTolerance: expected.clockTolerance,
      requiredClaims: ['iss', 'exp', 'sub'],
    }))
  }
  catch (error) {
    // The network's failures (and the header source's) are not the token's.
    if (isCallerError(error) || error instanceof MoonitoringAuthError) throw error
    if (error instanceof errors.JWKSTimeout) fail('timeout', 'the issuer\'s keys did not arrive in time')
    fail('act_as_invalid_token', 'the Log in as access token was refused')
  }
  const claims = payload as JWTPayload & { sid?: unknown, client_id?: unknown, org?: unknown, act?: { sub?: unknown } }
  const actor = claims.act?.sub
  const audience = Array.isArray(claims.aud) && claims.aud.length === 1 ? claims.aud[0] : claims.aud
  if (
    audience !== 'organization'
    || expected.organization === undefined || claims.org !== expected.organization
    || claims.sid !== expected.session
    || claims.client_id !== expected.clientId
    || typeof claims.sub !== 'string' || claims.sub === ''
    || typeof actor !== 'string' || actor === ''
    || typeof claims.exp !== 'number'
  ) {
    fail('act_as_invalid_token', 'the Log in as access token was refused')
  }
  return { session: expected.session, subject: claims.sub, actor, endsAt: claims.exp }
}
