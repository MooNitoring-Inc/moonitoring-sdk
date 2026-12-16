import * as oauth from 'oauth4webapi'
import { isLoopback } from './environment.ts'
import { fail, MoonitoringAuthError } from './errors.ts'
import { fromOAuth } from './oauthErrors.ts'

/** The issuer's metadata, with what this package uses. */
export interface ProviderMetadata extends oauth.AuthorizationServer {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
}

/**
 * Reads the issuer's metadata (`/.well-known/openid-configuration`, else the OAuth 2.0 one) and checks that it names
 * `issuer` exactly, supports PKCE `S256` and names only https endpoints (or loopback ones for a loopback issuer).
 */
export async function discover(issuer: string, options: oauth.DiscoveryRequestOptions): Promise<ProviderMetadata> {
  const url = new URL(issuer)
  let response: Response
  try {
    response = await oauth.discoveryRequest(url, { ...options, algorithm: 'oidc' })
    if (response.status === 404) response = await oauth.discoveryRequest(url, { ...options, algorithm: 'oauth2' })
  }
  catch (error) {
    throw fromOAuth(error, 'discovery')
  }
  let document: oauth.AuthorizationServer
  try {
    document = await oauth.processDiscoveryResponse(url, response)
  }
  catch (error) {
    const refusal = fromOAuth(error, 'discovery')
    if (!(refusal instanceof MoonitoringAuthError) || refusal.code === 'status') throw refusal
    fail('discovery', 'the issuer\'s metadata was refused')
  }
  return checkMetadata(document as unknown as Record<string, unknown>, issuer)
}

/**
 * Checks the issuer's metadata, discovered or given by the app: it names `issuer` exactly, has the authorization and
 * token endpoints, supports PKCE `S256` when it announces methods, and names only https endpoints (or loopback ones
 * for a loopback issuer).
 */
export function checkMetadata(document: Record<string, unknown>, issuer: string): ProviderMetadata {
  const metadata = document as unknown as ProviderMetadata
  if (metadata.issuer !== issuer) fail('discovery', 'the document names another issuer')
  for (const name of ['authorization_endpoint', 'token_endpoint'] as const) {
    if (typeof metadata[name] !== 'string') fail('discovery', `the document has no ${name}`)
  }
  const methods = metadata.code_challenge_methods_supported
  if (Array.isArray(methods) && methods.length > 0 && !methods.includes('S256')) {
    fail('discovery', 'the issuer does not support PKCE S256')
  }
  const endpoints = [
    metadata.authorization_endpoint,
    metadata.token_endpoint,
    metadata.revocation_endpoint,
    metadata.userinfo_endpoint,
    metadata.jwks_uri,
    metadata.end_session_endpoint,
  ]
  for (const endpoint of endpoints) {
    if (endpoint === undefined) continue
    let protocol: string
    try {
      protocol = new URL(endpoint).protocol
    }
    catch {
      fail('discovery', 'the document names an endpoint that is not a URL')
    }
    const allowed = protocol === 'https:' || (protocol === 'http:' && isLoopback(issuer) && isLoopback(endpoint))
    if (!allowed) fail('discovery', 'the document names an endpoint that is not https')
  }
  return metadata
}
