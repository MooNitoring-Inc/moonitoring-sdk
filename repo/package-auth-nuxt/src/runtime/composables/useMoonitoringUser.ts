import { computed, type ComputedRef, type Ref } from 'vue'
import type { MoonitoringAuthRoutes, MoonitoringUser } from '../types'
import { navigateTo, useRequestFetch, useRoute, useRuntimeConfig, useState } from '#imports'

export interface UseMoonitoringUser {
  /** The signed-in person; `null` when nobody is, `undefined` before the first check. */
  user: Ref<MoonitoringUser | null | undefined>
  loggedIn: ComputedRef<boolean>
  /** Asks the server who is signed in. */
  refresh: () => Promise<void>
  /** Sends the browser to sign in, then back to `returnTo` (a path of this site; the current page by default). */
  login: (returnTo?: string, options?: { prompt?: 'login' }) => Promise<void>
  /** Signs out: the server revokes the refresh token and forgets the session. */
  logout: () => Promise<void>
}

/** Who is signed in with MooNitoring. The page never sees a token: the session lives in a sealed, HttpOnly cookie. */
export function useMoonitoringUser(): UseMoonitoringUser {
  const user = useState<MoonitoringUser | null | undefined>('moonitoring-user', () => undefined)
  const routes = useRuntimeConfig().public.moonitoringAuth.routes as MoonitoringAuthRoutes
  const request = useRequestFetch()
  const route = useRoute()

  return {
    user,
    loggedIn: computed(() => Boolean(user.value)),
    async refresh() {
      const answer = await request<{ user: MoonitoringUser | null }>(routes.session)
      user.value = answer.user
    },
    async login(returnTo, options) {
      const query = new URLSearchParams({ returnTo: returnTo ?? route.fullPath })
      if (options?.prompt) query.set('prompt', options.prompt)
      await navigateTo(`${routes.login}?${query}`, { external: true })
    },
    async logout() {
      await request(routes.logout, { method: 'POST' })
      user.value = null
    },
  }
}
