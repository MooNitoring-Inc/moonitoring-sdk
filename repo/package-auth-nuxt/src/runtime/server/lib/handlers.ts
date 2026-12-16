import {
  createError,
  getQuery,
  getRequestHeader,
  getRequestURL,
  readBody,
  sealSession,
  sendRedirect,
  sendNoContent,
  setResponseHeader,
  useSession,
  type H3Event,
} from 'h3'
import { MoonitoringAuthError, safeReturnTo, type Fetch, type PendingAuthorization } from '@moonitoring/auth'
import { createMoonitoringAuth, type AuthConfig, type MoonitoringAuth, type Tokens } from './client'
import type { MoonitoringSession, MoonitoringSessionAnswer, MoonitoringUser } from '../../types'

export type { MoonitoringActAs, MoonitoringSession, MoonitoringSessionAnswer, MoonitoringUser } from '../../types'

/** How long a sign-in may take at the issuer. */
const SIGN_IN_SECONDS = 600
/** Renew the access token this long before it expires. */
const RENEW_BEFORE_SECONDS = 60

/** The sealed session. Every member is optional, so a cookie sealed by an older version still opens. */
interface SessionData {
  accessToken?: string
  refreshToken?: string
  expiresAt?: number
  user?: MoonitoringUser
  activeOrganization?: string
  /** A Log in as session: no refresh token, never renewed, over at `endsAt`. */
  actAs?: { session: string, actor: string, endsAt: number }
  /** The app's own small slot, JSON; kept across renewals, never sent to the page. */
  appData?: unknown
  /**
   * Whether the person came from the access token (no ID token at the sign-in): a renewal must then name them again.
   * Required in a signed-in session: one without it does not open, and the person signs in again.
   */
  subjectFromAccessToken?: boolean
}

/** Whether a signed-in session says where its person came from, which every session sealed by this module does. */
function isComplete(data: SessionData): data is SessionData & { subjectFromAccessToken: boolean } {
  return typeof data.subjectFromAccessToken === 'boolean'
}

/** How long the result of a renewal is shared with the requests that still carry its spent refresh token. */
const ROTATION_WINDOW_MS = 120_000

/** The largest sealed session cookie: browsers keep cookies of up to 4096 bytes, name and attributes included. */
const MAX_SEALED_SESSION = 3800

/**
 * Every member of the session, unset: h3 merges an update into the session the request's cookie holds, even after a
 * `clear()`, so a new session names every member to leave nothing of the one it replaces.
 */
const NO_SESSION: { [K in keyof Required<SessionData>]: undefined } = {
  accessToken: undefined,
  refreshToken: undefined,
  expiresAt: undefined,
  user: undefined,
  activeOrganization: undefined,
  actAs: undefined,
  appData: undefined,
  subjectFromAccessToken: undefined,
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
  /** The Console's launch address of Log in as: starts a sign-in at the Console for `?session=<uuid>`. */
  actAs(event: H3Event): Promise<void>
  callback(event: H3Event): Promise<void>
  logout(event: H3Event): Promise<void>
  /** `POST { organizationId }`: switches the session's active Organization. */
  organization(event: H3Event): Promise<{ activeOrganization: string | null }>
  session(event: H3Event): Promise<MoonitoringSessionAnswer>
  /** The person's access token, renewed when it is about to expire; `null` when nobody is signed in. */
  accessToken(event: H3Event): Promise<string | null>
  user(event: H3Event): Promise<MoonitoringUser | null>
  /** The session as the app's server may see it (never a token), or `null`. */
  getSession(event: H3Event): Promise<MoonitoringSession | null>
  /** The app's data in the session, or `null` when there is none or nobody is signed in. */
  appData(event: H3Event): Promise<unknown | null>
  /** Keeps JSON `data` in the sealed session (`null` clears it); 401 when nobody is signed in. */
  setAppData(event: H3Event, data: unknown): Promise<void>
}

/** What an error answer may say about a refusal: never a token, never the server's free text but the reason. */
function refusalData(error: MoonitoringAuthError): Record<string, string> {
  const data: Record<string, string> = { code: error.code }
  if (error.oauthError) data.oauthError = error.oauthError
  if (error.refusal) data.refusal = error.refusal
  if (error.reason) data.reason = error.reason
  return data
}

/** The answer while the issuer's keys cannot be fetched: try again later. */
function keysUnavailableError() {
  return createError({ statusCode: 503, statusMessage: 'Sign in with MooNitoring is unavailable for a moment. Try again.', data: { code: 'keys_unavailable' } })
}

/** Refusals of a renewal that end the session: the refresh token is spent or refused. */
function endsSession(error: unknown): error is MoonitoringAuthError {
  return error instanceof MoonitoringAuthError
    && (error.code === 'oauth' || error.code === 'subject_mismatch' || error.code === 'access_token_invalid'
      || error.code.startsWith('id_token') || error.code.startsWith('act_as'))
}

export function createAuthHandlers(config: HandlerConfig, fetcher?: Fetch): AuthHandlers {
  if (!config.sessionPassword || config.sessionPassword.length < 32) {
    throw new MoonitoringAuthError('configuration', 'the session password must be at least 32 characters')
  }
  const auth = createMoonitoringAuth(config, fetcher)
  const name = config.cookieName ?? 'moonitoring-session'
  const cookie = { httpOnly: true, secure: config.secureCookies ?? true, sameSite: 'lax' as const, path: '/' }
  const sessionConfig = {
    name,
    password: config.sessionPassword,
    maxAge: config.sessionMaxAge ?? 30 * 24 * 3600,
    cookie,
  }
  const sessionOf = (event: H3Event) => useSession<SessionData>(event, sessionConfig)

  /**
   * Fails loudly when the session no longer fits in its cookie (larger tokens after a renewal, say): the session is
   * cleared and a `configuration` error thrown, rather than a cookie the browser would drop without a word.
   */
  /**
   * A renewal or a switch whose answer could not be verified for want of the issuer's keys: the issuer already
   * rotated the refresh token, so the new one is kept, the access token marked to renew (the next request renews and
   * verifies again), and the request answered 503. Before the grant (no tokens) nothing changes, and still 503.
   */
  const keepRotatedRefreshToken = async (event: H3Event, error: unknown) => {
    if (!(error instanceof MoonitoringAuthError) || error.code !== 'keys_unavailable') return
    const rotated = error.rotatedRefreshToken
    if (rotated) {
      await (await sessionOf(event)).update({ refreshToken: rotated, expiresAt: 0 })
      await ensureFits(event)
    }
    throw keysUnavailableError()
  }

  /**
   * One renewal at a time per refresh token: requests that ask while one runs (a burst after a 503, a page that loads
   * many things) wait for it and share its answer, so one refresh token is never sent twice.
   */
  /**
   * One renewal per refresh token: the requests that carry it share the renewal running, and, for
   * `ROTATION_WINDOW_MS` after it, its result, since a request that arrives late still carries the cookie with the
   * spent refresh token and would otherwise send it again (which revokes the chain). A failure that rotated nothing
   * is forgotten at once, so the next request tries again. Within one instance of the server.
   */
  const renewals = new Map<string, { renewal: Promise<Tokens>, until: number }>()
  const renewOnce = (refreshToken: string, options: Parameters<MoonitoringAuth['refresh']>[1]): Promise<Tokens> => {
    const now = Date.now()
    for (const [token, entry] of renewals) {
      if (entry.until <= now) renewals.delete(token)
    }
    const running = renewals.get(refreshToken)
    if (running) return running.renewal
    const entry = { renewal: auth.refresh(refreshToken, options), until: Number.POSITIVE_INFINITY }
    renewals.set(refreshToken, entry)
    entry.renewal.then(
      () => {
        entry.until = Date.now() + ROTATION_WINDOW_MS
      },
      (error: unknown) => {
        if (error instanceof MoonitoringAuthError && error.rotatedRefreshToken !== undefined) {
          entry.until = Date.now() + ROTATION_WINDOW_MS
        }
        else if (renewals.get(refreshToken) === entry) {
          renewals.delete(refreshToken)
        }
      },
    )
    return entry.renewal
  }

  const ensureFits = async (event: H3Event) => {
    if ((await sealSession(event, sessionConfig)).length <= MAX_SEALED_SESSION) return
    await (await sessionOf(event)).clear()
    throw new MoonitoringAuthError('configuration', 'the session is too large for its cookie')
  }
  const signInOf = (event: H3Event) => useSession<SignInData>(event, {
    name: `${name}-signin`,
    password: config.sessionPassword,
    maxAge: SIGN_IN_SECONDS,
    cookie,
  })

  const revokeQuietly = async (token: string, hint: 'refresh_token' | 'access_token') => {
    try {
      await auth.revoke(token, hint)
    }
    catch (error) {
      // The session is gone here; the token expires on its own. Never logged with its value.
      console.warn(`moonitoring-auth: the ${hint === 'access_token' ? 'access' : 'refresh'} token was forgotten but not revoked`, (error as Error).message)
    }
  }

  const startSignIn = async (event: H3Event, request: { url: string, pending: PendingAuthorization }, returnTo: string) => {
    const signIn = await signInOf(event)
    await signIn.clear()
    await signIn.update({ pending: request.pending, returnTo })
    await sendRedirect(event, request.url, 302)
  }

  const accessToken = async (event: H3Event): Promise<string | null> => {
    const session = await sessionOf(event)
    const data = session.data
    if (!data.accessToken || !data.user) return null
    if (!isComplete(data)) {
      // A session that does not say where its person came from does not open: the person signs in again.
      await session.clear()
      return null
    }
    const now = Math.floor(Date.now() / 1000)
    if (data.actAs) {
      // A Log in as session is never renewed: past its end it is over.
      if (now >= data.actAs.endsAt || (data.expiresAt !== undefined && now >= data.expiresAt)) {
        await session.clear()
        return null
      }
      return data.accessToken
    }
    if (data.expiresAt === undefined || now + RENEW_BEFORE_SECONDS < data.expiresAt) return data.accessToken
    if (!data.refreshToken) {
      await session.clear()
      return null
    }
    let tokens: Tokens
    try {
      tokens = await renewOnce(data.refreshToken, { expectedSubject: data.user.sub, requireSubject: data.subjectFromAccessToken })
    }
    catch (error) {
      await keepRotatedRefreshToken(event, error)
      // A refused renewal (revoked, expired, reused, no longer admitted) ends the session; anything else is passed on.
      if (endsSession(error)) {
        if (error.oauthKind === 'organization_not_admitted') await revokeQuietly(data.refreshToken, 'refresh_token')
        await session.clear()
        return null
      }
      throw error
    }
    await session.update({
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken ?? data.refreshToken,
      expiresAt: tokens.expiresAt,
      activeOrganization: tokens.activeOrganization,
    })
    await ensureFits(event)
    return tokens.accessToken
  }

  const getSession = async (event: H3Event): Promise<MoonitoringSession | null> => {
    if (!(await accessToken(event))) return null
    const data = (await sessionOf(event)).data
    if (!data.user) return null
    return {
      user: data.user,
      activeOrganization: data.activeOrganization ?? null,
      actAs: data.actAs ? { actor: data.actAs.actor, endsAt: data.actAs.endsAt } : null,
    }
  }

  return {
    auth,

    async login(event) {
      const returnTo = safeReturnTo(getQuery(event).returnTo)
      const prompt = getQuery(event).prompt === 'login' ? 'login' : undefined
      await startSignIn(event, await auth.authorizationRequest({ prompt }), returnTo)
    },

    async actAs(event) {
      if (!config.actAsEndpoint) throw createError({ statusCode: 404, statusMessage: 'Log in as is not available.' })
      const session = getQuery(event).session
      let request: { url: string, pending: PendingAuthorization }
      try {
        request = await auth.authorizationRequest({ actAs: typeof session === 'string' ? session : '' })
      }
      catch (error) {
        if (error instanceof MoonitoringAuthError && error.code === 'act_as_invalid_session') {
          throw createError({ statusCode: 400, statusMessage: 'The Log in as session is not valid.', data: { code: error.code } })
        }
        throw error
      }
      await startSignIn(event, request, '/')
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
        // The person is not signed in and starts again: the refresh token the exchange rotated to is revoked, not kept.
        if (error instanceof MoonitoringAuthError && error.code === 'keys_unavailable') {
          if (error.rotatedRefreshToken) await revokeQuietly(error.rotatedRefreshToken, 'refresh_token')
          throw keysUnavailableError()
        }
        if (error instanceof MoonitoringAuthError) {
          const declined = error.code === 'access_denied' || error.oauthKind === 'access_denied'
          const notAdmitted = error.oauthKind === 'organization_not_admitted'
          throw createError({
            statusCode: declined || notAdmitted ? 403 : 400,
            statusMessage: declined
              ? 'The sign-in was declined.'
              : notAdmitted ? 'The app may not work in this Organization.' : 'The sign-in could not be completed.',
            data: refusalData(error),
          })
        }
        throw error
      }
      // A person's session needs a subject: the ID token's, or the access token's when the app asks for no scope.
      const subject = tokens.subject
      if (!tokens.actAs && !subject) throw createError({ statusCode: 400, statusMessage: 'The sign-in could not be completed.' })
      const session = await sessionOf(event)
      // A session this browser had is replaced: its token is revoked first, so it cannot outlive it.
      const previous = session.data
      if (previous.actAs && previous.accessToken) await revokeQuietly(previous.accessToken, 'access_token')
      else if (!previous.actAs && previous.refreshToken) await revokeQuietly(previous.refreshToken, 'refresh_token')
      if (tokens.actAs) {
        const { session: id, subject, actor, endsAt } = tokens.actAs
        await session.clear()
        await session.update({
          ...NO_SESSION,
          accessToken: tokens.accessToken,
          expiresAt: Math.min(tokens.expiresAt ?? endsAt, endsAt),
          actAs: { session: id, actor, endsAt },
          user: { sub: subject },
          activeOrganization: tokens.activeOrganization,
          subjectFromAccessToken: false,
        })
        await ensureFits(event)
        await sendRedirect(event, safeReturnTo(returnTo), 302)
        return
      }
      // Name and e-mail come from the ID token only.
      const claims = tokens.claims
      await session.clear()
      await session.update({
        ...NO_SESSION,
        accessToken: tokens.accessToken,
        refreshToken: tokens.refreshToken,
        expiresAt: tokens.expiresAt,
        user: { sub: subject!, name: claims?.name, email: claims?.email, picture: claims?.picture },
        activeOrganization: tokens.activeOrganization,
        subjectFromAccessToken: claims === undefined,
      })
      await ensureFits(event)
      await sendRedirect(event, safeReturnTo(returnTo), 302)
    },

    async logout(event) {
      if (!sameOrigin(event)) throw createError({ statusCode: 403, statusMessage: 'Sign-out is accepted only from this site.' })
      const session = await sessionOf(event)
      const { refreshToken, accessToken: token, actAs } = session.data
      await session.clear()
      // A Log in as session ends when its access token is revoked; a person's, with the refresh token's chain.
      if (actAs && token) await revokeQuietly(token, 'access_token')
      else if (!actAs && refreshToken) await revokeQuietly(refreshToken, 'refresh_token')
      sendNoContent(event, 204)
    },

    async organization(event) {
      if (!sameOrigin(event)) throw createError({ statusCode: 403, statusMessage: 'A switch is accepted only from this site.' })
      const session = await sessionOf(event)
      const data = session.data
      if (!data.accessToken || !data.user || !isComplete(data)) {
        await session.clear()
        throw createError({ statusCode: 401, statusMessage: 'Nobody is signed in.' })
      }
      if (data.actAs) throw createError({ statusCode: 409, statusMessage: 'A Log in as session keeps its Organization.' })
      const body = await readBody<{ organizationId?: unknown } | undefined>(event).catch(() => undefined)
      const organizationId = body?.organizationId
      if (typeof organizationId !== 'string') throw createError({ statusCode: 400, statusMessage: 'The Organization id is not valid.' })
      if (!data.refreshToken) throw createError({ statusCode: 409, statusMessage: 'This session cannot switch.' })
      let tokens: Tokens
      try {
        tokens = await auth.switchOrganization(data.refreshToken, organizationId, {
          expectedSubject: data.user.sub,
          requireSubject: data.subjectFromAccessToken,
        })
      }
      catch (error) {
        await keepRotatedRefreshToken(event, error)
        if (error instanceof MoonitoringAuthError) {
          if (error.code === 'configuration') {
            throw createError({ statusCode: 400, statusMessage: 'The Organization id is not valid.' })
          }
          // The issuer refused the switch: the session stays as it was.
          if (error.code === 'oauth') {
            throw createError({ statusCode: 403, statusMessage: 'The switch was refused.', data: refusalData(error) })
          }
          if (error.code === 'too_many_requests') {
            if (error.retryAfter !== undefined) setResponseHeader(event, 'retry-after', error.retryAfter)
            throw createError({ statusCode: 429, statusMessage: 'Too many requests.', data: { code: error.code } })
          }
          // The issuer answered but the answer was refused: its refresh token is spent, so the session ends.
          if (endsSession(error)) {
            await session.clear()
            throw createError({ statusCode: 401, statusMessage: 'The session has ended.', data: { code: error.code } })
          }
        }
        throw error
      }
      await session.update({
        accessToken: tokens.accessToken,
        refreshToken: tokens.refreshToken ?? data.refreshToken,
        expiresAt: tokens.expiresAt,
        activeOrganization: tokens.activeOrganization,
      })
      await ensureFits(event)
      return { activeOrganization: tokens.activeOrganization ?? null }
    },

    async session(event) {
      return (await getSession(event)) ?? { user: null, activeOrganization: null, actAs: null }
    },

    accessToken,

    async user(event) {
      return (await getSession(event))?.user ?? null
    },

    getSession,

    async appData(event) {
      if (!(await accessToken(event))) return null
      return (await sessionOf(event)).data.appData ?? null
    },

    async setAppData(event, data) {
      if (!(await accessToken(event))) throw createError({ statusCode: 401, statusMessage: 'Nobody is signed in.' })
      let json: string | undefined
      try {
        json = JSON.stringify(data ?? null)
      }
      catch {
        json = undefined
      }
      if (json === undefined) throw new MoonitoringAuthError('configuration', 'the app data must be JSON')
      const session = await sessionOf(event)
      const previous = session.data.appData
      await session.update({ appData: data === null || data === undefined ? undefined : JSON.parse(json) })
      // A cookie the browser would drop loses the whole session: refuse the data instead.
      if ((await sealSession(event, sessionConfig)).length > MAX_SEALED_SESSION) {
        await session.update({ appData: previous })
        throw new MoonitoringAuthError('configuration', 'the app data is too large for the session cookie')
      }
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
