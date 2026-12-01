import { authorizationRequest, checkCallback, type PendingAuthorization } from './authorization'
import { discover, type ProviderMetadata } from './discovery'
import { resolveIssuer, type MoonitoringEnvironment } from './environment'
import { fail } from './errors'
import { call, callJson, errorOf, type Fetch } from './http'
import { remoteKeys, verifyIdToken, type IdTokenClaims } from './idToken'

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
  clockSkew?: number
}

/** The tokens of a sign-in or a refresh. */
export interface Tokens {
  accessToken: string
  refreshToken?: string
  idToken?: string
  /** Seconds since the epoch. */
  expiresAt?: number
  scope?: string
  claims?: IdTokenClaims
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

function formEncode(value: string): string {
  return new URLSearchParams([['', value]]).toString().slice(1)
}

export function createMoonitoringAuth(config: AuthConfig, fetcher: Fetch = globalThis.fetch): MoonitoringAuth {
  const issuer = resolveIssuer(config.environment, config.issuer)
  const scopes = config.scopes ?? ['openid', 'profile', 'email']
  const headers = config.headers ?? {}
  let discovered: Promise<{ metadata: ProviderMetadata, keys: ReturnType<typeof remoteKeys> | undefined }> | undefined

  const state = () => {
    discovered ??= discover(fetcher, issuer, headers)
      .then(metadata => ({ metadata, keys: metadata.jwks_uri ? remoteKeys(metadata, headers) : undefined }))
      .catch((error: unknown) => {
        discovered = undefined
        throw error
      })
    return discovered
  }

  /** The client's credentials: HTTP Basic or the form for a confidential client, `client_id` for a public one. */
  const authenticate = (metadata: ProviderMetadata, form: Record<string, string>): Record<string, string> => {
    if (!config.clientSecret) {
      form.client_id = config.clientId
      return { ...headers }
    }
    const methods = metadata.token_endpoint_auth_methods_supported ?? []
    if (methods.length === 0 || methods.includes('client_secret_basic') || !methods.includes('client_secret_post')) {
      // RFC 6749, section 2.3.1: each part is form-encoded before it is joined.
      const pair = `${formEncode(config.clientId)}:${formEncode(config.clientSecret)}`
      return { ...headers, Authorization: `Basic ${Buffer.from(pair).toString('base64')}` }
    }
    form.client_id = config.clientId
    form.client_secret = config.clientSecret
    return { ...headers }
  }

  const tokenRequest = async (form: Record<string, string>, nonce: string | undefined, requireIdToken: boolean): Promise<Tokens> => {
    const { metadata, keys } = await state()
    const document = await callJson(fetcher, 'token', metadata.token_endpoint, {
      method: 'POST',
      form,
      headers: authenticate(metadata, form),
    })
    const accessToken = document.access_token
    if (typeof accessToken !== 'string' || !accessToken) fail('invalid_response', 'the token endpoint gave no access token')
    if (String(document.token_type ?? '').toLowerCase() !== 'bearer') fail('invalid_response', 'the token type is not Bearer')
    const tokens: Tokens = {
      accessToken,
      refreshToken: typeof document.refresh_token === 'string' ? document.refresh_token : undefined,
      idToken: typeof document.id_token === 'string' ? document.id_token : undefined,
      expiresAt: typeof document.expires_in === 'number' ? Math.floor(Date.now() / 1000) + document.expires_in : undefined,
      scope: typeof document.scope === 'string' ? document.scope : undefined,
    }
    if (tokens.idToken) {
      if (!keys) fail('discovery', 'the issuer publishes no jwks_uri')
      tokens.claims = await verifyIdToken(tokens.idToken, metadata, keys, {
        clientId: config.clientId,
        nonce,
        clockSkew: config.clockSkew ?? 60,
      })
    }
    else if (requireIdToken) {
      fail('id_token_missing', 'no ID token was issued')
    }
    return tokens
  }

  return {
    metadata: async () => (await state()).metadata,

    async authorizationRequest(options = {}) {
      const { metadata } = await state()
      return authorizationRequest(metadata, { clientId: config.clientId, redirectUri: config.redirectUri, scopes, ...options })
    },

    async finishSignIn(pending, query) {
      const { metadata } = await state()
      const code = checkCallback(pending, query, metadata)
      const form = {
        grant_type: 'authorization_code',
        code,
        redirect_uri: pending.redirectUri,
        code_verifier: pending.verifier,
      }
      return tokenRequest(form, pending.nonce, pending.nonce !== undefined)
    },

    refresh: refreshToken => tokenRequest({ grant_type: 'refresh_token', refresh_token: refreshToken }, undefined, false),

    async revoke(token, hint = 'refresh_token') {
      const { metadata } = await state()
      if (!metadata.revocation_endpoint) fail('configuration', 'the issuer has no revocation endpoint')
      const form = { token, token_type_hint: hint }
      const { status, body } = await call(fetcher, 'revocation', metadata.revocation_endpoint, {
        method: 'POST',
        form,
        headers: authenticate(metadata, form),
      })
      if (status < 200 || status >= 300) throw errorOf('revocation', status, body)
    },

    async userinfo(accessToken, subject) {
      const { metadata } = await state()
      if (!metadata.userinfo_endpoint) fail('configuration', 'the issuer has no userinfo endpoint')
      const info = await callJson(fetcher, 'userinfo', metadata.userinfo_endpoint, {
        headers: { ...headers, Authorization: `Bearer ${accessToken}` },
      })
      if (subject !== undefined && info.sub !== subject) fail('subject_mismatch', 'the userinfo answer is about another subject')
      return info
    },
  }
}
