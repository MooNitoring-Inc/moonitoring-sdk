import * as oauth from 'oauth4webapi'
import { MoonitoringAuthError, safeOAuthError } from './errors.ts'
import { isCallerError } from './http.ts'
import { oauthKindOf, oauthRefusal } from './refusals.ts'

/**
 * The `MoonitoringAuthError` an error of `oauth4webapi` means: the server's OAuth error (`oauth`), a status with no
 * OAuth error (`status`), or an answer that breaks the protocol (`invalid_response`). The message names the endpoint
 * and the server's error code only, never a value from the request or the answer. What the caller's header source
 * threw is passed on as it is.
 */
export function fromOAuth(error: unknown, endpoint: string): unknown {
  if (error instanceof MoonitoringAuthError || isCallerError(error)) return error
  if (error instanceof oauth.ResponseBodyError) return oauthError(endpoint, error.error, error.status)
  if (error instanceof oauth.WWWAuthenticateChallengeError) {
    const code = error.cause.map(challenge => challenge.parameters.error).find(value => value !== undefined)
    return oauthError(endpoint, code, error.status)
  }
  if (error instanceof oauth.OperationProcessingError && error.code === oauth.RESPONSE_IS_NOT_CONFORM && error.cause instanceof Response) {
    const status = error.cause.status
    if (status < 200 || status >= 300) {
      return new MoonitoringAuthError('status', `the ${endpoint} endpoint answered with status ${status}`, undefined, status)
    }
  }
  return new MoonitoringAuthError('invalid_response', `the ${endpoint} endpoint's answer was refused (${codeOf(error)})`)
}

function oauthError(endpoint: string, value: unknown, status: number): MoonitoringAuthError {
  const code = safeOAuthError(value)
  if (code === undefined) {
    return new MoonitoringAuthError('status', `the ${endpoint} endpoint answered with status ${status}`, undefined, status)
  }
  return oauthRefusal(code, { oauthKind: oauthKindOf(code) }, status)
}

/** The error's code (`OAUTH_…`), never its message, which may quote the answer. */
function codeOf(error: unknown): string {
  const code = (error as { code?: unknown } | null)?.code
  return typeof code === 'string' && /^[\w.-]{1,80}$/.test(code) ? code : 'unknown'
}
