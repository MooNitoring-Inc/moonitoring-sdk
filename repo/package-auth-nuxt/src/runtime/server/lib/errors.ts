/** Why a sign-in was refused. No error ever carries a token, a code, a verifier or a secret. */
export type AuthErrorCode
  = | 'configuration'
    | 'discovery'
    | 'unreachable'
    | 'status'
    | 'oauth'
    | 'invalid_response'
    | 'missing_state'
    | 'state_mismatch'
    | 'missing_issuer'
    | 'issuer_mismatch'
    | 'missing_code'
    | 'duplicate_parameter'
    | 'access_denied'
    | 'id_token_missing'
    | 'id_token_malformed'
    | 'id_token_algorithm'
    | 'id_token_unknown_key'
    | 'id_token_signature'
    | 'id_token_issuer'
    | 'id_token_audience'
    | 'id_token_authorized_party'
    | 'id_token_expired'
    | 'id_token_not_yet_valid'
    | 'id_token_missing_nonce'
    | 'id_token_nonce'
    | 'id_token_missing_claim'
    | 'subject_mismatch'

/** An error of Sign in with MooNitoring. `code` says why; `oauthError` is the server's OAuth error code, if any. */
export class MoonitoringAuthError extends Error {
  readonly code: AuthErrorCode
  readonly oauthError?: string
  readonly status?: number

  constructor(code: AuthErrorCode, message: string, oauthError?: string, status?: number) {
    super(message)
    this.name = 'MoonitoringAuthError'
    this.code = code
    this.oauthError = oauthError
    this.status = status
  }
}

export function fail(code: AuthErrorCode, message: string, oauthError?: string): never {
  throw new MoonitoringAuthError(code, message, oauthError)
}
