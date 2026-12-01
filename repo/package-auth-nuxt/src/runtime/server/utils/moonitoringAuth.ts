import type { H3Event } from 'h3'
import { createAuthHandlers, type AuthHandlers, type HandlerConfig, type MoonitoringUser } from '../lib/handlers'
import { useRuntimeConfig } from '#imports'

let handlers: AuthHandlers | undefined

/** The module's handlers, built once from the private runtime config `moonitoringAuth`. */
export function useMoonitoringAuth(event?: H3Event): AuthHandlers {
  handlers ??= createAuthHandlers(useRuntimeConfig(event).moonitoringAuth as HandlerConfig)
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
