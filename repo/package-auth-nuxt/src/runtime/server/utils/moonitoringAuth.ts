import type { H3Event } from 'h3'
import type { Fetch, HeaderSource } from '@moonitoring/auth'
import { combineHeaders } from '../lib/client'
import { createAuthHandlers, type AuthHandlers, type HandlerConfig, type MoonitoringSession, type MoonitoringUser } from '../lib/handlers'
import { useRuntimeConfig } from '#imports'

/** What the runtime config cannot carry: functions, given by a Nitro plugin at start. */
export interface MoonitoringAuthOptions {
  /**
   * Headers for every call to the issuer, added to the `headers` of the runtime config (these win on the same name);
   * a `HeaderSource` is asked before each call, such as for a gate's token renewed every hour.
   */
  headers?: Record<string, string> | HeaderSource
  /** The `fetch` the server calls the issuer with. */
  fetch?: Fetch
}

let handlers: AuthHandlers | undefined
let options: MoonitoringAuthOptions = {}

/**
 * Gives the module what the runtime config cannot carry, such as a header source; call it from a Nitro plugin at
 * start. It replaces the handlers built so far.
 */
export function configureMoonitoringAuth(next: MoonitoringAuthOptions): void {
  options = { ...next }
  handlers = undefined
}

/** The module's handlers, built once from the private runtime config `moonitoringAuth`. */
export function useMoonitoringAuth(event?: H3Event): AuthHandlers {
  if (!handlers) {
    const config = useRuntimeConfig(event).moonitoringAuth as HandlerConfig
    const fixed = typeof config.headers === 'function' ? undefined : config.headers
    handlers = createAuthHandlers({ ...config, headers: combineHeaders(fixed, options.headers) }, options.fetch)
  }
  return handlers
}

/**
 * The signed-in person's access token for a call your server makes on their behalf, renewed when it is about to
 * expire; `null` when nobody is signed in. Never send it to the page.
 */
export function getMoonitoringAccessToken(event: H3Event): Promise<string | null> {
  return useMoonitoringAuth(event).accessToken(event)
}

/** The signed-in person, or `null`. */
export function getMoonitoringUser(event: H3Event): Promise<MoonitoringUser | null> {
  return useMoonitoringAuth(event).user(event)
}

/** The session: the person, the active Organization and the Log in as marker (never a token); `null` when signed out. */
export function getMoonitoringSession(event: H3Event): Promise<MoonitoringSession | null> {
  return useMoonitoringAuth(event).getSession(event)
}
