import * as oauth from 'oauth4webapi'
import { sameValue } from './compare.ts'
import type { ProviderMetadata } from './discovery.ts'
import { fail, safeOAuthError } from './errors.ts'

const RESERVED = new Set([
  'response_type',
  'client_id',
  'redirect_uri',
  'scope',
  'state',
  'nonce',
  'code_challenge',
  'code_challenge_method',
  'client_secret',
])

/**
 * What the callback of one sign-in needs: keep it on your server for this browser only, such as in a sealed,
 * HttpOnly cookie or under a random id in your store, for about ten minutes. It holds the PKCE verifier: never send
 * it to the page.
 */
export interface PendingAuthorization {
  state: string
  nonce?: string
  verifier: string
  redirectUri: string
}

export interface AuthorizationOptions {
  clientId: string
  redirectUri: string
  scopes: string[]
  prompt?: string
  loginHint?: string
  params?: Record<string, string>
}

/** The address to send the browser to, with PKCE `S256`, a fresh `state` and, with `openid`, a fresh `nonce`. */
export async function authorizationRequest(
  metadata: ProviderMetadata,
  options: AuthorizationOptions,
): Promise<{ url: string, pending: PendingAuthorization }> {
  for (const name of Object.keys(options.params ?? {})) {
    if (RESERVED.has(name)) fail('configuration', `the parameter ${name} is set by the client itself`)
  }
  const verifier = oauth.generateRandomCodeVerifier()
  const state = oauth.generateRandomState()
  const nonce = options.scopes.includes('openid') ? oauth.generateRandomNonce() : undefined
  const url = new URL(metadata.authorization_endpoint)
  const query = url.searchParams
  query.append('response_type', 'code')
  query.append('client_id', options.clientId)
  query.append('redirect_uri', options.redirectUri)
  query.append('scope', options.scopes.join(' '))
  query.append('state', state)
  query.append('code_challenge', await oauth.calculatePKCECodeChallenge(verifier))
  query.append('code_challenge_method', 'S256')
  if (nonce) query.append('nonce', nonce)
  if (options.prompt) query.append('prompt', options.prompt)
  if (options.loginHint) query.append('login_hint', options.loginHint)
  for (const [name, value] of Object.entries(options.params ?? {})) query.append(name, value)
  return { url: url.toString(), pending: { state, nonce, verifier, redirectUri: options.redirectUri } }
}

/**
 * Checks the answer at the callback: no parameter twice, the `state` sent (constant time), the issuer's `iss`
 * (required when the issuer announces it, RFC 9207), no `error`, and a `code`. `oauth4webapi` checks it again and
 * gives the parameters its code exchange takes.
 */
export function checkCallback(
  pending: PendingAuthorization,
  query: URLSearchParams,
  metadata: ProviderMetadata,
  client: oauth.Client,
): URLSearchParams {
  const names = [...query.keys()]
  if (new Set(names).size !== names.length) fail('duplicate_parameter', 'the answer repeats a parameter')
  const state = query.get('state')
  if (state === null) fail('missing_state', 'the answer carries no state')
  if (!sameValue(state, pending.state)) fail('state_mismatch', 'the answer\'s state is not the one sent')
  const iss = query.get('iss')
  if (iss !== null && iss !== metadata.issuer) fail('issuer_mismatch', 'the answer names another issuer')
  if (iss === null && metadata.authorization_response_iss_parameter_supported === true) {
    fail('missing_issuer', 'the answer carries no issuer')
  }
  const error = query.get('error')
  if (error !== null) {
    if (error === 'access_denied') fail('access_denied', 'the person declined the sign-in')
    const code = safeOAuthError(error) ?? 'invalid_error_code'
    fail('oauth', `the authorization server refused the sign-in: ${code}`, code)
  }
  if (!query.get('code')) fail('missing_code', 'the answer carries no code')
  try {
    return oauth.validateAuthResponse(metadata, client, query, pending.state)
  }
  catch {
    fail('invalid_response', 'the answer at the callback was refused')
  }
}
