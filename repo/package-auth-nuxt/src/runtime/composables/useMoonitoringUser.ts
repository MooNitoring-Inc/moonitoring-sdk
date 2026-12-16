import { computed, type ComputedRef, type Ref } from 'vue'
import type { MoonitoringActAs, MoonitoringAuthRoutes, MoonitoringSessionAnswer, MoonitoringUser } from '../types'
import { navigateTo, useRequestFetch, useRoute, useRuntimeConfig, useState } from '#imports'

export interface UseMoonitoringUser {
  /** The signed-in person; `null` when nobody is, `undefined` before the first check. */
  user: Ref<MoonitoringUser | null | undefined>
  loggedIn: ComputedRef<boolean>
  /** The Organization the session works in; `null` when there is none (or nobody is signed in). */
  activeOrganization: Ref<string | null | undefined>
  /** The Log in as session (`{ actor, endsAt }`), or `null` for a person's own sign-in. */
  actAs: Ref<MoonitoringActAs | null | undefined>
  /** Asks the server who is signed in. */
  refresh: () => Promise<void>
  /** Sends the browser to sign in, then back to `returnTo` (a path of this site; the current page by default). */
  login: (returnTo?: string, options?: { prompt?: 'login' }) => Promise<void>
  /** Signs out: the server revokes the refresh token (or ends the Log in as session) and forgets the session. */
  logout: () => Promise<void>
  /**
   * Moves the session to another Organization of the person. A refusal throws (403, with `data.refusal` and
   * `data.reason`) and the session stays as it was.
   */
  switchOrganization: (organizationId: string) => Promise<void>
}

/** Who is signed in with MooNitoring. The page never sees a token: the session lives in a sealed, HttpOnly cookie. */
export function useMoonitoringUser(): UseMoonitoringUser {
  const user = useState<MoonitoringUser | null | undefined>('moonitoring-user', () => undefined)
  const activeOrganization = useState<string | null | undefined>('moonitoring-active-organization', () => undefined)
  const actAs = useState<MoonitoringActAs | null | undefined>('moonitoring-act-as', () => undefined)
  const routes = useRuntimeConfig().public.moonitoringAuth.routes as MoonitoringAuthRoutes
  const request = useRequestFetch()
  const route = useRoute()

  return {
    user,
    loggedIn: computed(() => Boolean(user.value)),
    activeOrganization,
    actAs,
    async refresh() {
      const answer = await request<MoonitoringSessionAnswer>(routes.session)
      user.value = answer.user
      activeOrganization.value = answer.activeOrganization ?? null
      actAs.value = answer.actAs ?? null
    },
    async login(returnTo, options) {
      const query = new URLSearchParams({ returnTo: returnTo ?? route.fullPath })
      if (options?.prompt) query.set('prompt', options.prompt)
      await navigateTo(`${routes.login}?${query}`, { external: true })
    },
    async logout() {
      await request(routes.logout, { method: 'POST' })
      user.value = null
      activeOrganization.value = null
      actAs.value = null
    },
    async switchOrganization(organizationId) {
      const answer = await request<{ activeOrganization: string | null }>(routes.organization, {
        method: 'POST',
        body: { organizationId },
      })
      activeOrganization.value = answer.activeOrganization
    },
  }
}
