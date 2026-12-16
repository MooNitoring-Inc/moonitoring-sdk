import { decodeProtectedHeader, errors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from 'jose'
import { sameValue } from './compare.ts'
import type { ProviderMetadata } from './discovery.ts'
import { fail, MoonitoringAuthError } from './errors.ts'
import { isCallerError } from './http.ts'

/** Accepted when the issuer names none: never `none`, never a shared secret. */
const DEFAULT_ALGORITHMS = ['ES256', 'RS256', 'EdDSA']
const ASYMMETRIC = new Set(['ES256', 'ES384', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'EdDSA'])

/** The claims of a verified ID token. */
export interface IdTokenClaims extends JWTPayload {
  sub: string
  email?: string
  email_verified?: boolean
  name?: string
  given_name?: string
  family_name?: string
  picture?: string
  locale?: string
  nonce?: string
  azp?: string
}

export interface Expected {
  clientId: string
  /** The sign-in's `nonce`; absent for a token from a refresh. */
  nonce?: string
  /** Seconds the clocks may disagree on `exp`, `nbf` and `iat`. */
  clockTolerance: number
}

/** The algorithms a token of the issuer may be signed with: the asymmetric ones it announces, else ES256, RS256, EdDSA. */
export function acceptedAlgorithms(metadata: ProviderMetadata): string[] {
  const announced = metadata.id_token_signing_alg_values_supported ?? []
  return (announced.length > 0 ? announced : DEFAULT_ALGORITHMS).filter(alg => ASYMMETRIC.has(alg))
}

/**
 * Verifies the signature with the issuer's keys (an asymmetric algorithm the issuer announces), then `iss`, `aud`,
 * `azp`, `exp`, `nbf`, `iat` and `nonce`. Returns the claims and the algorithm that signed them.
 */
export async function verifyIdToken(
  token: string,
  metadata: ProviderMetadata,
  keys: JWTVerifyGetKey,
  expected: Expected,
): Promise<{ claims: IdTokenClaims, alg: string }> {
  const algorithms = acceptedAlgorithms(metadata)
  let alg: unknown
  try {
    alg = decodeProtectedHeader(token).alg
  }
  catch {
    fail('id_token_malformed', 'the ID token is malformed')
  }
  if (typeof alg !== 'string' || !algorithms.includes(alg)) {
    fail('id_token_algorithm', 'the ID token is signed with an algorithm that is not accepted')
  }
  let payload: JWTPayload
  try {
    ({ payload } = await jwtVerify(token, keys, {
      issuer: metadata.issuer,
      audience: expected.clientId,
      algorithms,
      clockTolerance: expected.clockTolerance,
      requiredClaims: ['iss', 'aud', 'exp', 'iat', 'sub'],
    }))
  }
  catch (error) {
    if (isCallerError(error)) throw error
    throw refusal(error)
  }
  const claims = payload as IdTokenClaims
  const many = Array.isArray(claims.aud) && claims.aud.length > 1
  if ((many || claims.azp !== undefined) && claims.azp !== expected.clientId) {
    fail('id_token_authorized_party', 'the ID token\'s authorized party is another client')
  }
  if (expected.nonce !== undefined) {
    if (typeof claims.nonce !== 'string') fail('id_token_missing_nonce', 'the ID token carries no nonce')
    if (!sameValue(claims.nonce, expected.nonce)) fail('id_token_nonce', 'the ID token\'s nonce is not the one sent')
  }
  return { claims, alg }
}

function refusal(error: unknown): MoonitoringAuthError {
  if (error instanceof MoonitoringAuthError) return error
  if (error instanceof errors.JWTExpired) return new MoonitoringAuthError('id_token_expired', 'the ID token has expired')
  if (error instanceof errors.JWTClaimValidationFailed) {
    if (error.claim === 'iss') return new MoonitoringAuthError('id_token_issuer', 'the ID token was issued by another issuer')
    if (error.claim === 'aud') return new MoonitoringAuthError('id_token_audience', 'the ID token was issued for another client')
    if (error.claim === 'nbf' || error.claim === 'iat') {
      if (error.reason === 'missing') return new MoonitoringAuthError('id_token_missing_claim', `the ID token has no ${error.claim} claim`)
      return new MoonitoringAuthError('id_token_not_yet_valid', 'the ID token is not valid yet')
    }
    return new MoonitoringAuthError('id_token_missing_claim', `the ID token has no valid ${error.claim} claim`)
  }
  if (error instanceof errors.JOSEAlgNotAllowed || error instanceof errors.JOSENotSupported) {
    return new MoonitoringAuthError('id_token_algorithm', 'the ID token is signed with an algorithm that is not accepted')
  }
  if (error instanceof errors.JWKSNoMatchingKey || error instanceof errors.JWKSMultipleMatchingKeys) {
    return new MoonitoringAuthError('id_token_unknown_key', 'the ID token is signed with an unknown key')
  }
  if (error instanceof errors.JWSSignatureVerificationFailed) {
    return new MoonitoringAuthError('id_token_signature', 'the ID token\'s signature is invalid')
  }
  if (error instanceof errors.JWKSTimeout) {
    return new MoonitoringAuthError('timeout', 'the issuer\'s keys did not arrive in time')
  }
  if (error instanceof errors.JWKSInvalid || !(error instanceof errors.JOSEError)) {
    return new MoonitoringAuthError('invalid_response', 'the issuer\'s keys could not be read')
  }
  return new MoonitoringAuthError('id_token_malformed', 'the ID token is malformed')
}
