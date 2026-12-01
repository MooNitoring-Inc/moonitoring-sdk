import * as oauth from 'oauth4webapi'
import { MoonitoringAuthError, safeOAuthError } from './errors.ts'

/**
 * The `MoonitoringAuthError` an error of `oauth4webapi` means: the server's OAuth error (`oauth`), a status with no
 * OAuth error (`status`), or an answer that breaks the protocol (`invalid_response`). The message names the endpoint
 * and the server's error code only, never a value from the request or the answer.
 */
export function fromOAuth(error: unknown, endpoint: string): MoonitoringAuthError {
  if (error instanceof MoonitoringAuthError) return error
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
  return new MoonitoringAuthError('oauth', `the authorization server refused the request: ${code}`, code, status)
}

/** The error's code (`OAUTH_…`), never its message, which may quote the answer. */
function codeOf(error: unknown): string {
  const code = (error as { code?: unknown } | null)?.code
  return typeof code === 'string' && /^[\w.-]{1,80}$/.test(code) ? code : 'unknown'
}
