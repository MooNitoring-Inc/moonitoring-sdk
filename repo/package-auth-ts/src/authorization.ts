import * as oauth from 'oauth4webapi'
import { sameValue } from './compare.ts'
import type { ProviderMetadata } from './discovery.ts'
import { fail } from './errors.ts'
import { callbackRefusal } from './refusals.ts'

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
  /** The Log in as session this sign-in was started for; absent for a person's own sign-in. */
  actAsSession?: string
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
  // No `scope` at all when none is asked for: an empty one is refused.
  if (options.scopes.length > 0) query.append('scope', options.scopes.join(' '))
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
 * The address of a Log in as sign-in, at the Console's act-as endpoint: exactly `response_type=code`, `client_id`,
 * `redirect_uri`, PKCE `S256`, a fresh `state` and the `session`. No scope, no nonce, no other parameter.
 */
export async function actAsAuthorizationRequest(
  endpoint: string,
  options: { clientId: string, redirectUri: string, session: string },
): Promise<{ url: string, pending: PendingAuthorization }> {
  const verifier = oauth.generateRandomCodeVerifier()
  const state = oauth.generateRandomState()
  const url = new URL(endpoint)
  const query = url.searchParams
  query.append('response_type', 'code')
  query.append('client_id', options.clientId)
  query.append('redirect_uri', options.redirectUri)
  query.append('code_challenge', await oauth.calculatePKCECodeChallenge(verifier))
  query.append('code_challenge_method', 'S256')
  query.append('state', state)
  query.append('session', options.session)
  return { url: url.toString(), pending: { state, verifier, redirectUri: options.redirectUri, actAsSession: options.session } }
}

/**
 * Checks the answer at the callback: no parameter twice, the `state` sent (constant time), the issuer's `iss`
 * (required when the issuer announces it, RFC 9207; the Console of a Log in as sends none, so there it may be
 * absent), no `error`, and a `code`. `oauth4webapi` checks it again and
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
  const actAs = pending.actAsSession !== undefined
  const iss = query.get('iss')
  if (iss !== null && iss !== metadata.issuer) fail('issuer_mismatch', 'the answer names another issuer')
  if (iss === null && !actAs && metadata.authorization_response_iss_parameter_supported === true) {
    fail('missing_issuer', 'the answer carries no issuer')
  }
  const refusal = callbackRefusal(query)
  if (refusal) throw refusal
  if (!query.get('code')) fail('missing_code', 'the answer carries no code')
  try {
    const checked = actAs ? { ...metadata, authorization_response_iss_parameter_supported: false } : metadata
    return oauth.validateAuthResponse(checked, client, query, pending.state)
  }
  catch {
    fail('invalid_response', 'the answer at the callback was refused')
  }
}
