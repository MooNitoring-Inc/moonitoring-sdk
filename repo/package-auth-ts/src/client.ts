import * as oauth from 'oauth4webapi'
import { looksLikeJwt, verifyOrganizationToken } from './accessToken.ts'
import { checkActAsAnswer, checkActAsEndpoint, verifyActAsToken, type ActAs } from './actAs.ts'
import { actAsAuthorizationRequest, authorizationRequest, checkCallback, type PendingAuthorization } from './authorization.ts'
import { checkMetadata, discover, type ProviderMetadata } from './discovery.ts'
import { isLoopback, resolveIssuer, type MoonitoringEnvironment } from './environment.ts'
import { fail, MoonitoringAuthError } from './errors.ts'
import { checkHeaders, guardedFetch, type Fetch, type HeaderSource } from './http.ts'
import { verifyIdToken, type IdTokenClaims } from './idToken.ts'
import { DEFAULT_KEYS_MAX_AGE_SECONDS, KeyCache } from './keys.ts'
import { fromOAuth } from './oauthErrors.ts'
import { refusalOf } from './refusals.ts'
import { isUuid } from './uuid.ts'

const DEFAULT_SCOPES = ['openid', 'profile', 'email']
/** Every answer of `access` comes within ten seconds; a call that hangs must never hold a request longer. */
const DEFAULT_TIMEOUT_MS = 10_000
const DEFAULT_CLOCK_TOLERANCE_SECONDS = 60
const DEFAULT_DISCOVERY_TTL_SECONDS = 3600

/** How a client is set up. Only `clientId` and `redirectUri` are required; the rest has safe defaults. */
export interface ClientConfig {
  clientId: string
  /** The client secret of a confidential client: a web app's server. Without it the client is public. */
  clientSecret?: string
  /**
   * How the secret is sent: HTTP Basic (the default, unless the issuer announces only `client_secret_post`) or in
   * the form.
   */
  clientAuthentication?: 'client_secret_basic' | 'client_secret_post'
  /** The exact redirect URI registered for the app, such as `https://my-app.example/auth/callback`. */
  redirectUri: string
  /** The scopes asked for; `openid profile email` by default. */
  scopes?: string[]
  /** `production` (the default) or `stage`. Stage is used only when it is named. */
  environment?: MoonitoringEnvironment
  /** Another issuer, such as a test server of your own: https, or http on a loopback address. */
  issuer?: string
  /**
   * Headers sent with every call to the issuer, such as the one your access to stage needs; or a `HeaderSource`, a
   * function asked before each call, for a header that is renewed (such as `Proxy-Authorization`).
   */
  headers?: Record<string, string> | HeaderSource
  /**
   * The issuer's metadata, given instead of discovered: for a server that reaches the issuer's endpoints at an
   * address of its own. Checked like a discovered document, and never fetched.
   */
  metadata?: Record<string, unknown>
  /** The Console's `/act-as/authorize` address, for Log in as: https, or http on a loopback address for a loopback issuer. */
  actAsEndpoint?: string
  /** The `fetch` to call the issuer with; the runtime's by default. */
  fetch?: Fetch
  /** How long one call to the issuer may take, in milliseconds (default 10 000). */
  timeoutMs?: number
  /** How far the clocks may disagree on the ID token's times, in seconds (default 60). */
  clockTolerance?: number
  /**
   * How old the issuer's keys may be before a grant fetches them again, in seconds (default 600). A failed fetch keeps
   * the last good keys; see the README, "When the keys cannot be fetched".
   */
  keysMaxAge?: number
  /** How long the issuer's metadata is kept, in seconds (default 3600); a failed discovery is retried at once. */
  discoveryTtl?: number
}

/** The tokens of a sign-in or a refresh. */
export interface Tokens {
  accessToken: string
  /** A new refresh token; the issuer rotates it on every refresh, so keep the new one. */
  refreshToken?: string
  idToken?: string
  /** Seconds since the epoch. */
  expiresAt?: number
  scope?: string
  /** The verified claims of the ID token, when one was issued. */
  claims?: IdTokenClaims
  /**
   * Whom the tokens are about: the verified ID token's `sub`, else the Log in as session's person, else the `sub` of
   * an access token verified as this issuer's Organization token; absent when none of them says.
   */
  subject?: string
  /** The Organization the tokens work in; absent when the person has several and chose none. */
  activeOrganization?: string
  /** The Log in as session, for a sign-in started with `actAs`; its tokens have no refresh token and no ID token. */
  actAs?: ActAs
}

export interface AuthorizationRequestOptions {
  /** `login` asks the person to sign in again, `consent` to allow the app again. */
  prompt?: string
  loginHint?: string
  /** Extra parameters of the authorization request; the ones the client sets itself are refused. */
  params?: Record<string, string>
  /**
   * The Log in as session the Console's launch address named: the sign-in goes to the act-as endpoint instead, with
   * no scope, no nonce and none of the options above.
   */
  actAs?: string
}

/** What a refresh or a switch checks about whom the new tokens are about. */
export interface RefreshOptions {
  /** Tokens about anyone else (by any source of `subject`) are refused: `subject_mismatch`. */
  expectedSubject?: string
  /**
   * Tokens that name nobody are refused too (`subject_mismatch`): for a session whose person came from the access
   * token, which a renewal must name again.
   */
  requireSubject?: boolean
}

/** A client of one issuer: discovery (cached), then sign-ins, refreshes, revocations and userinfo. */
export interface MoonitoringClient {
  /** The issuer this client talks to. */
  readonly issuer: string
  /** The issuer's metadata, read once and kept for `discoveryTtl` seconds. */
  discover(): Promise<ProviderMetadata>
  /** Where to send the browser, and what to keep for the callback (never in the page). */
  createAuthorizationRequest(options?: AuthorizationRequestOptions): Promise<{ url: string, pending: PendingAuthorization }>
  /**
   * The callback: checks `state` and `iss`, exchanges the code with the PKCE verifier (and the secret), verifies the
   * ID token. `callback` is the URL the browser came back to, or its query.
   */
  handleCallback(pending: PendingAuthorization, callback: URL | URLSearchParams | string): Promise<Tokens>
  /** A new access token. With `expectedSubject`, tokens about anyone else (by any source of `subject`) are refused. */
  refresh(refreshToken: string, options?: RefreshOptions): Promise<Tokens>
  /**
   * A refresh that moves the tokens to another Organization of the person. A refusal is an `oauth` error, such as
   * `organization_not_admitted` with its `refusal`.
   */
  switchOrganization(refreshToken: string, organizationId: string, options?: RefreshOptions): Promise<Tokens>
  /** Revokes a token: a refresh token ends its whole chain, the access token of a Log in as session the session. */
  revoke(token: string, hint?: 'refresh_token' | 'access_token'): Promise<void>
  /** The person's claims at `/userinfo`. With `expectedSubject`, an answer about anyone else is refused. */
  userinfo(accessToken: string, expectedSubject?: string): Promise<Record<string, unknown>>
}

interface Discovered {
  metadata: Promise<ProviderMetadata>
  keys: Promise<KeyCache | undefined>
  until: number
}

/** A client of Sign in with MooNitoring, with Web standard APIs only. */
export function createMoonitoringClient(config: ClientConfig): MoonitoringClient {
  if (!config.clientId) fail('configuration', 'the client id is required')
  const issuer = resolveIssuer(config.environment, config.issuer)
  const scopes = config.scopes ?? DEFAULT_SCOPES
  const timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS
  const clockTolerance = config.clockTolerance ?? DEFAULT_CLOCK_TOLERANCE_SECONDS
  const ttl = config.discoveryTtl ?? DEFAULT_DISCOVERY_TTL_SECONDS
  const keysMaxAge = config.keysMaxAge ?? DEFAULT_KEYS_MAX_AGE_SECONDS
  const base: Fetch = config.fetch ?? ((input, init) => globalThis.fetch(input, init))
  const headers = config.headers ?? {}
  // Fixed headers are checked now; a header source's, on each call.
  const fetcher = guardedFetch(base, timeoutMs, typeof headers === 'function' ? headers : checkHeaders({ ...headers }))
  const actAsEndpoint = config.actAsEndpoint === undefined ? undefined : checkActAsEndpoint(config.actAsEndpoint, issuer)
  const options = {
    [oauth.customFetch]: fetcher,
    ...(new URL(issuer).protocol === 'http:' && isLoopback(issuer) ? { [oauth.allowInsecureRequests]: true } : {}),
  }
  let discovered: Discovered | undefined
  let keyCache: { uri: string, cache: KeyCache } | undefined

  const discovery = (): Discovered => {
    const now = Date.now() / 1000
    if (discovered && now < discovered.until) return discovered
    const metadata = config.metadata
      ? Promise.resolve().then(() => givenMetadata(config.metadata!, issuer))
      : discover(issuer, options)
    // The key cache outlives a new discovery of the same keys address, so a renewed document keeps the keys.
    const keys = metadata.then((found) => {
      if (!found.jwks_uri) return undefined
      if (keyCache?.uri !== found.jwks_uri) keyCache = { uri: found.jwks_uri, cache: new KeyCache(found.jwks_uri, fetcher, keysMaxAge) }
      return keyCache.cache
    })
    // Metadata given by the app is checked once and kept.
    const entry: Discovered = { metadata, keys, until: config.metadata ? Number.POSITIVE_INFINITY : now + ttl }
    // A failed discovery is asked again on the next call.
    const forget = () => {
      if (discovered === entry) discovered = undefined
    }
    metadata.catch(forget)
    keys.catch(forget)
    discovered = entry
    return entry
  }

  const clientOf = (alg?: string): oauth.Client => ({
    client_id: config.clientId,
    [oauth.clockTolerance]: clockTolerance,
    ...(alg ? { id_token_signed_response_alg: alg } : {}),
  })

  /** The client's credentials: HTTP Basic or the form for a confidential client, `client_id` for a public one. */
  const authenticationOf = (metadata: ProviderMetadata): oauth.ClientAuth => {
    if (!config.clientSecret) return oauth.None()
    const methods = metadata.token_endpoint_auth_methods_supported ?? []
    const post = config.clientAuthentication === 'client_secret_post'
      || (config.clientAuthentication === undefined && methods.includes('client_secret_post') && !methods.includes('client_secret_basic'))
    return post ? oauth.ClientSecretPost(config.clientSecret) : oauth.ClientSecretBasic(config.clientSecret)
  }

  /**
   * The answer of the token endpoint: the ID token verified first with `jose` (signature against the issuer's keys,
   * then the claims), then the whole answer checked by `oauth4webapi`.
   */
  const verifiedTokensOf = async (
    response: Response,
    kind: 'code' | 'refresh',
    expected: Expected,
  ): Promise<Tokens> => {
    const metadata = await discovery().metadata
    let verified: { claims: IdTokenClaims, alg: string } | undefined
    let document: { id_token?: unknown, active_organization?: unknown, act_as?: unknown } | null
    try {
      document = await response.clone().json()
    }
    catch {
      fail('invalid_response', 'the token endpoint did not answer JSON')
    }
    const idToken = document?.id_token
    if (typeof idToken === 'string') {
      const keys = await keysOf()
      verified = await verifyIdToken(idToken, metadata, keys, { clientId: config.clientId, nonce: expected.nonce, clockTolerance })
    }
    else if (expected.requireIdToken) {
      fail('id_token_missing', 'no ID token was issued')
    }
    let result: oauth.TokenEndpointResponse
    try {
      const client = clientOf(verified?.alg)
      result = kind === 'code'
        ? await oauth.processAuthorizationCodeResponse(metadata, client, response, {
            expectedNonce: expected.nonce ?? oauth.expectNoNonce,
            requireIdToken: expected.requireIdToken,
          })
        : await oauth.processRefreshTokenResponse(metadata, client, response)
    }
    catch (error) {
      throw fromOAuth(error, 'token')
    }
    checkActAsAnswer(document?.act_as, expected.actAsSession)
    // Only a UUID is an Organization id; anything else is dropped, as if absent.
    const organization = isUuid(document?.active_organization) ? document.active_organization : undefined
    let actAs: ActAs | undefined
    if (expected.actAsSession !== undefined) {
      const keys = await keysOf()
      actAs = await verifyActAsToken(result.access_token, metadata, keys, {
        clientId: config.clientId, session: expected.actAsSession, organization, clockTolerance,
      })
    }
    // A person's sign-in with no ID token (Organization access only): the subject is the access token's, when it is a
    // JWT of this issuer. A token that is not a JWT is another issuer's to read: no subject, no error.
    let accessSubject: string | undefined
    if (!verified && !actAs && looksLikeJwt(result.access_token)) {
      const keys = await keysOf()
      const claims = await verifyOrganizationToken(result.access_token, metadata, keys, {
        clientId: config.clientId, organization, clockTolerance,
      }, 'person', 'access_token_invalid', 'the access token was refused')
      accessSubject = claims.sub
    }
    const subject = verified?.claims.sub ?? actAs?.subject ?? accessSubject
    if (expected.subject !== undefined && subject !== undefined && subject !== expected.subject) {
      fail('subject_mismatch', 'the tokens are about another subject')
    }
    // A session whose person came from the access token must be told whom a renewal is about.
    if (expected.requireSubject && subject === undefined) fail('subject_mismatch', 'the tokens name no subject')
    return {
      accessToken: result.access_token,
      refreshToken: result.refresh_token,
      idToken: result.id_token,
      expiresAt: typeof result.expires_in === 'number' ? Math.floor(Date.now() / 1000) + result.expires_in : undefined,
      scope: result.scope,
      claims: verified?.claims,
      ...(subject !== undefined ? { subject } : {}),
      ...(organization !== undefined ? { activeOrganization: organization } : {}),
      ...(actAs ? { actAs } : {}),
    }
  }

  /**
   * The answer of a grant. A refusal is read first, so its fields (`refusal`, `reason`, `Retry-After`) are kept. When
   * the keys cannot be fetched to verify an answer, the error carries the new tokens, unverified: the grant was
   * answered and its refresh token is already rotated.
   */
  const tokensOf = async (response: Response, kind: 'code' | 'refresh', expected: Expected): Promise<Tokens> => {
    if (!response.ok) throw await refusalOf(response, 'token')
    const raw = response.clone()
    try {
      return await verifiedTokensOf(response, kind, expected)
    }
    catch (error) {
      if (error instanceof MoonitoringAuthError && error.code === 'keys_unavailable') throw await withRotatedTokens(error, raw)
      throw error
    }
  }

  /** The key cache's lookup for `jose`. */
  const keysOf = async () => {
    const cache = await discovery().keys
    if (!cache) fail('discovery', 'the issuer publishes no jwks_uri')
    return cache.getKey
  }

  /** Before a grant whose answer is verified: keys missing or too old are fetched now, before anything is spent. */
  const prepareKeys = async () => {
    await (await discovery().keys)?.prepare()
  }

  const refreshWith = async (refreshToken: string, parameters: Record<string, string>, check: RefreshOptions): Promise<Tokens> => {
    const metadata = await discovery().metadata
    await prepareKeys()
    let response: Response
    try {
      response = await oauth.refreshTokenGrantRequest(metadata, clientOf(), authenticationOf(metadata), refreshToken, {
        ...options,
        additionalParameters: parameters,
      })
    }
    catch (error) {
      throw fromOAuth(error, 'token')
    }
    return tokensOf(response, 'refresh', { requireIdToken: false, subject: check.expectedSubject, requireSubject: check.requireSubject })
  }

  return {
    issuer,

    discover: () => discovery().metadata,

    async createAuthorizationRequest(request = {}) {
      if (request.actAs !== undefined) {
        if (!isUuid(request.actAs)) fail('act_as_invalid_session', 'the Log in as session is not a UUID')
        if (!actAsEndpoint) fail('configuration', 'the act-as endpoint is not configured')
        return actAsAuthorizationRequest(actAsEndpoint, { clientId: config.clientId, redirectUri: config.redirectUri, session: request.actAs })
      }
      const metadata = await discovery().metadata
      return authorizationRequest(metadata, {
        clientId: config.clientId,
        redirectUri: config.redirectUri,
        scopes,
        prompt: request.prompt,
        loginHint: request.loginHint,
        params: request.params,
      })
    },

    async handleCallback(pending, callback) {
      const metadata = await discovery().metadata
      const params = checkCallback(pending, queryOf(callback), metadata, clientOf())
      await prepareKeys()
      let response: Response
      try {
        response = await oauth.authorizationCodeGrantRequest(
          metadata, clientOf(), authenticationOf(metadata), params, pending.redirectUri, pending.verifier, options,
        )
      }
      catch (error) {
        throw fromOAuth(error, 'token')
      }
      const actAsSession = pending.actAsSession
      // A Log in as sign-in has no nonce and no ID token; one that comes anyway is verified without a nonce.
      return tokensOf(response, 'code', {
        nonce: actAsSession === undefined ? pending.nonce : undefined,
        requireIdToken: actAsSession === undefined && pending.nonce !== undefined,
        actAsSession,
      })
    },

    refresh: (refreshToken, refreshOptions = {}) => refreshWith(refreshToken, {}, refreshOptions),

    async switchOrganization(refreshToken, organizationId, switchOptions = {}) {
      if (!isUuid(organizationId)) fail('configuration', 'the Organization id is not a UUID')
      return refreshWith(refreshToken, { organization_id: organizationId }, switchOptions)
    },

    async revoke(token, hint = 'refresh_token') {
      const metadata = await discovery().metadata
      if (!metadata.revocation_endpoint) fail('configuration', 'the issuer has no revocation endpoint')
      try {
        const response = await oauth.revocationRequest(metadata, clientOf(), authenticationOf(metadata), token, {
          ...options,
          additionalParameters: { token_type_hint: hint },
        })
        // RFC 7009 answers 200; any 2xx means the token is gone.
        if (response.status >= 200 && response.status < 300) return
        throw await refusalOf(response, 'revocation')
      }
      catch (error) {
        throw fromOAuth(error, 'revocation')
      }
    },

    async userinfo(accessToken, expectedSubject) {
      const metadata = await discovery().metadata
      if (!metadata.userinfo_endpoint) fail('configuration', 'the issuer has no userinfo endpoint')
      let info: oauth.UserInfoResponse
      try {
        const response = await oauth.userInfoRequest(metadata, clientOf(), accessToken, options)
        info = await oauth.processUserInfoResponse(metadata, clientOf(), oauth.skipSubjectCheck, response)
      }
      catch (error) {
        throw fromOAuth(error, 'userinfo')
      }
      if (expectedSubject !== undefined && info.sub !== expectedSubject) {
        fail('subject_mismatch', 'the userinfo answer is about another subject')
      }
      return info as Record<string, unknown>
    },
  }
}

/**
 * Metadata given by the app: checked like a discovered document, and it must announce the `iss` of the callback
 * (RFC 9207), so a mix-up between issuers is caught.
 */
function givenMetadata(document: Record<string, unknown>, issuer: string): ProviderMetadata {
  if (document.authorization_response_iss_parameter_supported !== true) {
    fail('discovery', 'the given metadata does not announce authorization_response_iss_parameter_supported')
  }
  return checkMetadata({ ...document }, issuer)
}

interface Expected {
  nonce?: string
  requireIdToken: boolean
  subject?: string
  requireSubject?: boolean
  actAsSession?: string
}

/** The error of keys that could not be fetched after a grant, with the grant's tokens as they came (not verified). */
async function withRotatedTokens(error: MoonitoringAuthError, raw: Response): Promise<MoonitoringAuthError> {
  let document: Record<string, unknown>
  try {
    document = await raw.json() as Record<string, unknown>
  }
  catch {
    return error
  }
  if (typeof document?.access_token !== 'string') return error
  const tokens: Tokens = {
    accessToken: document.access_token,
    ...(typeof document.refresh_token === 'string' ? { refreshToken: document.refresh_token } : {}),
    ...(typeof document.id_token === 'string' ? { idToken: document.id_token } : {}),
    ...(typeof document.expires_in === 'number' ? { expiresAt: Math.floor(Date.now() / 1000) + document.expires_in } : {}),
    ...(typeof document.scope === 'string' ? { scope: document.scope } : {}),
    ...(isUuid(document.active_organization) ? { activeOrganization: document.active_organization } : {}),
  }
  return new MoonitoringAuthError(error.code, error.message, undefined, undefined, {}, { cause: error.cause, tokens })
}

/** The query of the URL the browser came back to. */
function queryOf(callback: URL | URLSearchParams | string): URLSearchParams {
  if (callback instanceof URLSearchParams) return callback
  if (callback instanceof URL) return callback.searchParams
  if (/^[a-z][a-z0-9+.-]*:/i.test(callback)) return new URL(callback).searchParams
  return new URLSearchParams(callback.startsWith('?') ? callback.slice(1) : callback)
}
