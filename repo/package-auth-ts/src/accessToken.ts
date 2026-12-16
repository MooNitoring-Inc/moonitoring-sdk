import { decodeProtectedHeader, errors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from 'jose'
import type { ProviderMetadata } from './discovery.ts'
import { fail, MoonitoringAuthError, type AuthErrorCode } from './errors.ts'
import { isCallerError } from './http.ts'
import { acceptedAlgorithms } from './idToken.ts'

/** The claims of a verified Organization token of this issuer. */
export interface OrganizationTokenClaims extends JWTPayload {
  sub: string
  exp: number
  client_id: string
  org?: string
  sid?: unknown
  act?: { sub?: unknown }
}

/** Whether `token` has the shape of a JWT: three parts separated by dots. */
export function looksLikeJwt(token: string): boolean {
  return token.split('.').length === 3
}

/**
 * Verifies an Organization token of this issuer, the access token of a sign-in or of a Log in as session: the
 * signature with the issuer's keys (the ID token's algorithm rules), `iss`, `exp` and `nbf` with the clock tolerance,
 * `aud` exactly `organization` (or a list of it alone), `client_id` this client, `sub` a non-empty string, and `org`
 * equal to the answer's active Organization, both absent being equal. Any failure of the token is `code`; the
 * network's failures (and the header source's) are passed on.
 */
export async function verifyOrganizationToken(
  token: string,
  metadata: ProviderMetadata,
  keys: JWTVerifyGetKey,
  expected: { clientId: string, organization: string | undefined, clockTolerance: number },
  code: AuthErrorCode,
  message: string,
): Promise<OrganizationTokenClaims> {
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
    if (isCallerError(error) || error instanceof MoonitoringAuthError) throw error
    if (error instanceof errors.JWKSTimeout) fail('timeout', 'the issuer\'s keys did not arrive in time')
    fail(code, message)
  }
  const claims = payload as JWTPayload & { client_id?: unknown, org?: unknown }
  const audience = Array.isArray(claims.aud) && claims.aud.length === 1 ? claims.aud[0] : claims.aud
  if (
    audience !== 'organization'
    || claims.client_id !== expected.clientId
    || typeof claims.sub !== 'string' || claims.sub === ''
    || typeof claims.exp !== 'number'
    || claims.org !== expected.organization
  ) {
    fail(code, message)
  }
  return claims as OrganizationTokenClaims
}
