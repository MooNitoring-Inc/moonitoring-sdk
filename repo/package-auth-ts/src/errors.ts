/**
 * Why a call was refused. No error's message ever carries a token, a code, a verifier or a secret; only the
 * `rotatedRefreshToken` of a `keys_unavailable` error, which the app must keep (or revoke), holds one.
 */
export type AuthErrorCode
  = | 'configuration'
    | 'discovery'
    | 'unreachable'
    | 'timeout'
    | 'status'
    | 'too_many_requests'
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
    | 'access_token_invalid'
    | 'keys_unavailable'
    | 'act_as_invalid_session'
    | 'act_as_missing'
    | 'act_as_unexpected'
    | 'act_as_session_mismatch'
    | 'act_as_invalid_token'
    | 'act_as_ended'

/**
 * The kind of an issuer's refusal, whatever form it came in: an RFC 6749 code, or the slug of a Problem Details
 * type (`organization-not-admitted` is `organization_not_admitted`). `other` for a code this package does not know.
 */
export type OAuthErrorKind
  = | 'invalid_request'
    | 'invalid_client'
    | 'invalid_grant'
    | 'unauthorized_client'
    | 'unsupported_grant_type'
    | 'invalid_scope'
    | 'invalid_target'
    | 'access_denied'
    | 'server_error'
    | 'temporarily_unavailable'
    | 'organization_not_admitted'
    | 'reauthentication_required'
    | 'refused_while_acting_as'
    | 'other'

/** What an issuer's refusal says beyond its code; every field is cleaned before it is kept. */
export interface RefusalDetails {
  oauthKind?: OAuthErrorKind
  /** `error_description`, or the Problem's `title`: no control characters, at most 300 characters. */
  description?: string
  /** Why an Organization did not admit the app: `blocked`, `not_listed`, `not_installed`, `inactive`, `not_a_member`. */
  refusal?: string
  /** The reason of a `blocked` refusal, as the Organization wrote it. */
  reason?: string
  /** The Organization a Problem names, when it is a UUID. */
  organization?: string
  /** With `too_many_requests`: the seconds to wait, when the issuer said. */
  retryAfter?: number
}

/**
 * An error of Sign in with MooNitoring. `code` says why; `oauthError` is the server's OAuth error code, if any, and
 * `oauthKind` its normalized kind.
 */
export class MoonitoringAuthError extends Error {
  /**
   * With `keys_unavailable` after a grant was answered: the refresh token the issuer rotated to, the only thing kept
   * of an answer that could not be verified. The one sent is spent: after a renewal keep this one in the session,
   * after a sign-in revoke it. Not enumerable, so a logged or serialized error does not show it.
   */
  declare readonly rotatedRefreshToken?: string

  readonly code: AuthErrorCode
  readonly oauthError?: string
  readonly status?: number
  readonly oauthKind?: OAuthErrorKind
  readonly description?: string
  readonly refusal?: string
  readonly reason?: string
  readonly organization?: string
  readonly retryAfter?: number

  constructor(
    code: AuthErrorCode,
    message: string,
    oauthError?: string,
    status?: number,
    details: RefusalDetails = {},
    extra: { cause?: unknown, rotatedRefreshToken?: string } = {},
  ) {
    super(message, extra.cause === undefined ? undefined : { cause: extra.cause })
    if (extra.rotatedRefreshToken !== undefined) {
      Object.defineProperty(this, 'rotatedRefreshToken', { value: extra.rotatedRefreshToken, enumerable: false })
    }
    this.name = 'MoonitoringAuthError'
    this.code = code
    this.oauthError = oauthError
    this.status = status
    this.oauthKind = details.oauthKind
    this.description = details.description
    this.refusal = details.refusal
    this.reason = details.reason
    this.organization = details.organization
    this.retryAfter = details.retryAfter
  }
}

export function fail(code: AuthErrorCode, message: string, oauthError?: string): never {
  throw new MoonitoringAuthError(code, message, oauthError)
}

/** An OAuth error code as RFC 6749 allows it (printable ASCII, no `"` or `\`), else `undefined`. */
export function safeOAuthError(value: unknown): string | undefined {
  return typeof value === 'string' && /^[\x20\x21\x23-\x5B\x5D-\x7E]{1,128}$/.test(value) ? value : undefined
}
