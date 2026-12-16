import {
  createMoonitoringClient,
  type Fetch,
  type HeaderSource,
  type MoonitoringEnvironment,
  type PendingAuthorization,
  type ProviderMetadata,
  type RefreshOptions,
  type Tokens,
} from '@moonitoring/auth'

export type { Tokens } from '@moonitoring/auth'

/** The server-side configuration of the module (never sent to the browser). */
export interface AuthConfig {
  clientId: string
  /** The client secret of a confidential client: a web app's server. */
  clientSecret?: string
  /** The exact redirect URI registered for the app, such as `https://my-app.example/auth/callback`. */
  redirectUri: string
  scopes?: string[]
  /** `production` (the default) or `stage`. */
  environment?: MoonitoringEnvironment
  /** Another issuer, such as a test server of your own. */
  issuer?: string
  /**
   * Headers sent with every call to the issuer, such as the one that passes the gate in front of stage; or a
   * `HeaderSource`, asked before each call.
   */
  headers?: Record<string, string> | HeaderSource
  /** The issuer's metadata, given instead of discovered; an empty object means none. */
  metadata?: Record<string, unknown>
  /** The Console's `/act-as/authorize` address, for Log in as; empty means Log in as is off. */
  actAsEndpoint?: string
  /** Seconds the clocks may disagree on the ID token's times (default 60). */
  clockSkew?: number
  /** How old the issuer's keys may be before a grant fetches them again, in seconds (default 600). */
  keysMaxAge?: number
  /** How long one call to the issuer may take, in milliseconds (default 10 000). */
  timeoutMs?: number
}

/** A client of one issuer: discovery once, then sign-ins, refreshes, revocations and userinfo. */
export interface MoonitoringAuth {
  metadata(): Promise<ProviderMetadata>
  authorizationRequest(options?: { prompt?: string, loginHint?: string, params?: Record<string, string>, actAs?: string }): Promise<{ url: string, pending: PendingAuthorization }>
  finishSignIn(pending: PendingAuthorization, query: URLSearchParams): Promise<Tokens>
  /** A renewal; tokens about anyone else, or (with `requireSubject`) about nobody, are refused (`subject_mismatch`). */
  refresh(refreshToken: string, options?: RefreshOptions): Promise<Tokens>
  switchOrganization(refreshToken: string, organizationId: string, options?: RefreshOptions): Promise<Tokens>
  revoke(token: string, hint?: 'refresh_token' | 'access_token'): Promise<void>
  userinfo(accessToken: string, subject?: string): Promise<Record<string, unknown>>
}

/** The module's client: the core of `@moonitoring/auth`, under the names the handlers use. */
export function createMoonitoringAuth(config: AuthConfig, fetcher?: Fetch): MoonitoringAuth {
  const metadata = config.metadata && Object.keys(config.metadata).length > 0 ? config.metadata : undefined
  const client = createMoonitoringClient({
    clientId: config.clientId,
    clientSecret: config.clientSecret || undefined,
    redirectUri: config.redirectUri,
    scopes: config.scopes,
    environment: config.environment,
    issuer: config.issuer || undefined,
    headers: config.headers,
    metadata,
    actAsEndpoint: config.actAsEndpoint || undefined,
    clockTolerance: config.clockSkew,
    keysMaxAge: config.keysMaxAge,
    timeoutMs: config.timeoutMs,
    fetch: fetcher,
  })
  return {
    metadata: () => client.discover(),
    authorizationRequest: options => client.createAuthorizationRequest(options),
    finishSignIn: (pending, query) => client.handleCallback(pending, query),
    refresh: (refreshToken, options) => client.refresh(refreshToken, options),
    switchOrganization: (refreshToken, organizationId, options) => client.switchOrganization(refreshToken, organizationId, options),
    revoke: (token, hint) => client.revoke(token, hint),
    userinfo: (accessToken, subject) => client.userinfo(accessToken, subject),
  }
}

/**
 * The static headers of the runtime config with the app's own (from `configureMoonitoringAuth`): the app's win on the
 * same name, and a header source among them is asked for each call. The core refuses, in both, a header it sets
 * itself (`Authorization`, `Host`, `Content-Length`, `Content-Type`): fixed ones when the client is made, the ones of
 * a source on each call, before anything is sent.
 */
export function combineHeaders(fixed: Record<string, string> = {}, extra?: Record<string, string> | HeaderSource): Record<string, string> | HeaderSource {
  if (!extra) return fixed
  if (typeof extra !== 'function') return { ...fixed, ...extra }
  return async () => {
    const combined = new Headers(fixed)
    for (const [name, value] of Object.entries(await extra())) combined.set(name, value)
    return Object.fromEntries(combined.entries())
  }
}
