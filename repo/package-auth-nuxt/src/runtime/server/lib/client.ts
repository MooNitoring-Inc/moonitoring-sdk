import {
  createMoonitoringClient,
  type Fetch,
  type MoonitoringEnvironment,
  type PendingAuthorization,
  type ProviderMetadata,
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
  /** Headers sent with every call to the issuer, such as the one that passes the proxy in front of stage. */
  headers?: Record<string, string>
  /** Seconds the clocks may disagree on the ID token's times (default 60). */
  clockSkew?: number
}

/** A client of one issuer: discovery once, then sign-ins, refreshes, revocations and userinfo. */
export interface MoonitoringAuth {
  metadata(): Promise<ProviderMetadata>
  authorizationRequest(options?: { prompt?: string, loginHint?: string, params?: Record<string, string> }): Promise<{ url: string, pending: PendingAuthorization }>
  finishSignIn(pending: PendingAuthorization, query: URLSearchParams): Promise<Tokens>
  refresh(refreshToken: string): Promise<Tokens>
  revoke(token: string, hint?: 'refresh_token' | 'access_token'): Promise<void>
  userinfo(accessToken: string, subject?: string): Promise<Record<string, unknown>>
}

/** The module's client: the core of `@moonitoring/auth`, under the names the handlers use. */
export function createMoonitoringAuth(config: AuthConfig, fetcher?: Fetch): MoonitoringAuth {
  const client = createMoonitoringClient({
    clientId: config.clientId,
    clientSecret: config.clientSecret || undefined,
    redirectUri: config.redirectUri,
    scopes: config.scopes,
    environment: config.environment,
    issuer: config.issuer || undefined,
    headers: config.headers,
    clockTolerance: config.clockSkew,
    fetch: fetcher,
  })
  return {
    metadata: () => client.discover(),
    authorizationRequest: options => client.createAuthorizationRequest(options),
    finishSignIn: (pending, query) => client.handleCallback(pending, query),
    refresh: refreshToken => client.refresh(refreshToken),
    revoke: (token, hint) => client.revoke(token, hint),
    userinfo: (accessToken, subject) => client.userinfo(accessToken, subject),
  }
}
