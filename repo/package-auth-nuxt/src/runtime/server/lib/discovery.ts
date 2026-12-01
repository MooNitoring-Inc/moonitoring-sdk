import { isLoopback } from './environment'
import { fail, MoonitoringAuthError } from './errors'
import { callJson, type Fetch } from './http'

/** The issuer's metadata, with what this module uses. */
export interface ProviderMetadata {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  revocation_endpoint?: string
  userinfo_endpoint?: string
  jwks_uri?: string
  end_session_endpoint?: string
  code_challenge_methods_supported?: string[]
  token_endpoint_auth_methods_supported?: string[]
  id_token_signing_alg_values_supported?: string[]
  authorization_response_iss_parameter_supported?: boolean
}

function wellKnown(issuer: string, suffix: string, insert: boolean): string {
  const url = new URL(issuer)
  const path = url.pathname.replace(/\/+$/, '')
  url.pathname = insert ? `${suffix}${path}` : `${path}${suffix}`
  return url.toString()
}

/**
 * Reads the issuer's metadata (`/.well-known/openid-configuration`, else the OAuth 2.0 one) and checks that it names
 * `issuer` exactly, supports PKCE `S256` and names only https endpoints (or loopback ones for a loopback issuer).
 */
export async function discover(fetcher: Fetch, issuer: string, headers: Record<string, string> = {}): Promise<ProviderMetadata> {
  let document: Record<string, unknown>
  try {
    document = await callJson(fetcher, 'discovery', wellKnown(issuer, '/.well-known/openid-configuration', false), { headers })
  }
  catch (error) {
    if (!(error instanceof MoonitoringAuthError) || error.code !== 'status' || error.status !== 404) throw error
    document = await callJson(fetcher, 'discovery', wellKnown(issuer, '/.well-known/oauth-authorization-server', true), { headers })
  }
  return checkMetadata(document, issuer)
}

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
