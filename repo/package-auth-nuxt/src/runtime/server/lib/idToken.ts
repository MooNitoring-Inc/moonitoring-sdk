import { createRemoteJWKSet, decodeProtectedHeader, errors, jwtVerify, type JWTPayload } from 'jose'
import type { ProviderMetadata } from './discovery'
import { fail, MoonitoringAuthError } from './errors'
import { sameValue } from './random'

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
  clockSkew: number
}

/** The issuer's keys, fetched when needed and kept ten minutes; an unknown key is looked for at most every 30 s. */
export function remoteKeys(metadata: ProviderMetadata, headers: Record<string, string>): ReturnType<typeof createRemoteJWKSet> {
  if (!metadata.jwks_uri) fail('discovery', 'the issuer publishes no jwks_uri')
  return createRemoteJWKSet(new URL(metadata.jwks_uri), { cacheMaxAge: 600_000, cooldownDuration: 30_000, headers })
}

/** Verifies the signature with the issuer's keys, then `iss`, `aud`, `azp`, `exp`, `nbf`, `iat` and `nonce`. */
export async function verifyIdToken(
  token: string,
  metadata: ProviderMetadata,
  keys: Parameters<typeof jwtVerify>[1],
  expected: Expected,
): Promise<IdTokenClaims> {
  const announced = metadata.id_token_signing_alg_values_supported ?? []
  const algorithms = (announced.length > 0 ? announced : DEFAULT_ALGORITHMS).filter(alg => ASYMMETRIC.has(alg))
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
    ({ payload } = await jwtVerify(token, keys as Parameters<typeof jwtVerify>[1] & CryptoKey, {
      issuer: metadata.issuer,
      audience: expected.clientId,
      algorithms,
      clockTolerance: expected.clockSkew,
      requiredClaims: ['iss', 'aud', 'exp', 'iat', 'sub'],
    }))
  }
  catch (error) {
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
  return claims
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
  return new MoonitoringAuthError('id_token_malformed', 'the ID token is malformed')
}
