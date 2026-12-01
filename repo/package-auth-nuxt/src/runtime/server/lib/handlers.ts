import {
  createError,
  getQuery,
  getRequestHeader,
  getRequestURL,
  sendRedirect,
  sendNoContent,
  useSession,
  type H3Event,
} from 'h3'
import type { PendingAuthorization } from './authorization'
import { createMoonitoringAuth, type AuthConfig, type MoonitoringAuth, type Tokens } from './client'
import { MoonitoringAuthError } from './errors'
import { safeReturnTo } from './returnTo'
import type { MoonitoringUser } from '../../types'

export type { MoonitoringUser } from '../../types'

/** How long a sign-in may take at the issuer. */
const SIGN_IN_SECONDS = 600
/** Renew the access token this long before it expires. */
const RENEW_BEFORE_SECONDS = 60

interface SessionData {
  accessToken?: string
  refreshToken?: string
  expiresAt?: number
  user?: MoonitoringUser
}

interface SignInData {
  pending?: PendingAuthorization
  returnTo?: string
}

export interface HandlerConfig extends AuthConfig {
  /** The password that seals the cookies: at least 32 characters, the same on every instance. */
  sessionPassword: string
  /** The name of the session cookie; the sign-in cookie adds `-signin`. */
  cookieName?: string
  /** How long a session lasts, in seconds (default 30 days); the refresh token may end it sooner. */
  sessionMaxAge?: number
  /** Whether the cookies are `Secure`; `true` unless the app runs on http://localhost. */
  secureCookies?: boolean
}

/** The server side of Sign in with MooNitoring: the routes and what the app's own server routes call. */
export interface AuthHandlers {
  auth: MoonitoringAuth
  login(event: H3Event): Promise<void>
  callback(event: H3Event): Promise<void>
  logout(event: H3Event): Promise<void>
  session(event: H3Event): Promise<{ user: MoonitoringUser | null }>
  /** The person's access token, renewed when it is about to expire; `null` when nobody is signed in. */
  accessToken(event: H3Event): Promise<string | null>
  user(event: H3Event): Promise<MoonitoringUser | null>
}

export function createAuthHandlers(config: HandlerConfig, fetcher?: typeof globalThis.fetch): AuthHandlers {
  if (!config.sessionPassword || config.sessionPassword.length < 32) {
    throw new MoonitoringAuthError('configuration', 'the session password must be at least 32 characters')
  }
  const auth = createMoonitoringAuth(config, fetcher)
  const name = config.cookieName ?? 'moonitoring-session'
  const cookie = { httpOnly: true, secure: config.secureCookies ?? true, sameSite: 'lax' as const, path: '/' }
  const sessionOf = (event: H3Event) => useSession<SessionData>(event, {
    name,
    password: config.sessionPassword,
    maxAge: config.sessionMaxAge ?? 30 * 24 * 3600,
    cookie,
  })
  const signInOf = (event: H3Event) => useSession<SignInData>(event, {
    name: `${name}-signin`,
    password: config.sessionPassword,
    maxAge: SIGN_IN_SECONDS,
    cookie,
  })

  const accessToken = async (event: H3Event): Promise<string | null> => {
    const session = await sessionOf(event)
    const data = session.data
    if (!data.accessToken || !data.user) return null
    const now = Math.floor(Date.now() / 1000)
    if (data.expiresAt === undefined || now + RENEW_BEFORE_SECONDS < data.expiresAt) return data.accessToken
    if (!data.refreshToken) {
      await session.clear()
      return null
    }
    let tokens: Tokens
    try {
      tokens = await auth.refresh(data.refreshToken)
    }
    catch (error) {
      // A refused renewal (revoked, expired, reused) ends the session; anything else is passed on.
      if (error instanceof MoonitoringAuthError && (error.code === 'oauth' || error.code.startsWith('id_token'))) {
        await session.clear()
        return null
      }
      throw error
    }
    if (tokens.claims && tokens.claims.sub !== data.user.sub) {
      await session.clear()
      return null
    }
    await session.update({
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken ?? data.refreshToken,
      expiresAt: tokens.expiresAt,
    })
    return tokens.accessToken
  }

  return {
    auth,

    async login(event) {
      const returnTo = safeReturnTo(getQuery(event).returnTo)
      const prompt = getQuery(event).prompt === 'login' ? 'login' : undefined
      const { url, pending } = await auth.authorizationRequest({ prompt })
      const signIn = await signInOf(event)
      await signIn.clear()
      await signIn.update({ pending, returnTo })
      await sendRedirect(event, url, 302)
    },

    async callback(event) {
      const signIn = await signInOf(event)
      const { pending, returnTo } = signIn.data
      await signIn.clear()
      if (!pending) {
        throw createError({ statusCode: 400, statusMessage: 'The sign-in has expired. Start again.' })
      }
      let tokens: Tokens
      try {
        tokens = await auth.finishSignIn(pending, getRequestURL(event).searchParams)
      }
      catch (error) {
        if (error instanceof MoonitoringAuthError) {
          const declined = error.code === 'access_denied'
          throw createError({
            statusCode: declined ? 403 : 400,
            statusMessage: declined ? 'The sign-in was declined.' : 'The sign-in could not be completed.',
            data: { code: error.code },
          })
        }
        throw error
      }
      const claims = tokens.claims
      if (!claims) throw createError({ statusCode: 400, statusMessage: 'The sign-in could not be completed.' })
      const session = await sessionOf(event)
      await session.clear()
      await session.update({
        accessToken: tokens.accessToken,
        refreshToken: tokens.refreshToken,
        expiresAt: tokens.expiresAt,
        user: { sub: claims.sub, name: claims.name, email: claims.email, picture: claims.picture },
      })
      await sendRedirect(event, safeReturnTo(returnTo), 302)
    },

    async logout(event) {
      if (!sameOrigin(event)) throw createError({ statusCode: 403, statusMessage: 'Sign-out is accepted only from this site.' })
      const session = await sessionOf(event)
      const refreshToken = session.data.refreshToken
      await session.clear()
      if (refreshToken) {
        try {
          await auth.revoke(refreshToken)
        }
        catch (error) {
          // The session is gone here; the token expires on its own. Never logged with its value.
          console.warn('moonitoring-auth: the refresh token was forgotten but not revoked', (error as Error).message)
        }
      }
      sendNoContent(event, 204)
    },

    async session(event) {
      return { user: (await accessToken(event)) ? ((await sessionOf(event)).data.user ?? null) : null }
    },

    accessToken,

    async user(event) {
      return (await accessToken(event)) ? ((await sessionOf(event)).data.user ?? null) : null
    },
  }
}

/** Whether a request that changes something comes from this site: `Sec-Fetch-Site`, else `Origin`. */
function sameOrigin(event: H3Event): boolean {
  const site = getRequestHeader(event, 'sec-fetch-site')
  if (site) return site === 'same-origin'
  const origin = getRequestHeader(event, 'origin')
  return origin !== undefined && origin === getRequestURL(event).origin
}
