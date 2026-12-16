/**
 * **Sign in with MooNitoring** for any JavaScript runtime with Web standard APIs (fetch, Web Crypto, `URL`):
 * Cloudflare Workers, Deno, Bun and Node 20+. No Node built-in is used.
 *
 * The protocol is `oauth4webapi`'s, the ID token's signature `jose`'s. The package keeps no session: where the
 * pending sign-in and the tokens live is the app's choice (see the README for a cookie reference).
 */
export { createMoonitoringClient } from './client.ts'
export type { AuthorizationRequestOptions, ClientConfig, MoonitoringClient, RefreshOptions, Tokens } from './client.ts'
export type { ActAs } from './actAs.ts'
export type { PendingAuthorization } from './authorization.ts'
export type { ProviderMetadata } from './discovery.ts'
export { isLoopback, resolveIssuer } from './environment.ts'
export type { MoonitoringEnvironment } from './environment.ts'
export { MoonitoringAuthError } from './errors.ts'
export type { AuthErrorCode, OAuthErrorKind, RefusalDetails } from './errors.ts'
export type { Fetch, HeaderSource } from './http.ts'
export type { IdTokenClaims } from './idToken.ts'
export { safeReturnTo } from './returnTo.ts'
