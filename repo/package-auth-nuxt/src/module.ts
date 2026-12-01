import { addImports, addPlugin, addServerHandler, addServerImports, createResolver, defineNuxtModule, useLogger } from '@nuxt/kit'
import { defu } from 'defu'
import type { MoonitoringAuthRoutes } from './runtime/types'

export type { MoonitoringAuthRoutes, MoonitoringUser } from './runtime/types'

export interface ModuleOptions {
  /** The app's client id. */
  clientId: string
  /** The exact redirect URI registered for the app, such as `https://my-app.example/auth/callback`. */
  redirectUri: string
  /** `production` (the default) or `stage`. Stage is used only when it is named. */
  environment: 'production' | 'stage'
  /** Another issuer, such as a test server of your own; overrides `environment`. */
  issuer?: string
  /** The scopes asked for. */
  scopes: string[]
  /** The name of the session cookie. */
  cookieName: string
  /** The paths of the server routes. */
  routes: MoonitoringAuthRoutes
}

const logger = useLogger('@moonitoring/auth-nuxt')

/**
 * Sign in with MooNitoring: `GET /auth/login`, `GET /auth/callback`, `POST /auth/logout` and `GET /auth/session` on
 * the server, the session in a sealed HttpOnly cookie, token refresh, and `useMoonitoringUser()` for the pages.
 *
 * The secrets come from the environment, never from `nuxt.config`: `NUXT_MOONITORING_AUTH_CLIENT_SECRET` and
 * `NUXT_MOONITORING_AUTH_SESSION_PASSWORD` (at least 32 characters).
 */
export default defineNuxtModule<ModuleOptions>({
  meta: {
    name: '@moonitoring/auth-nuxt',
    configKey: 'moonitoringAuth',
    compatibility: { nuxt: '>=3.13.0' },
  },
  defaults: {
    clientId: '',
    redirectUri: '',
    environment: 'production',
    scopes: ['openid', 'profile', 'email'],
    cookieName: 'moonitoring-session',
    routes: { login: '/auth/login', callback: '/auth/callback', logout: '/auth/logout', session: '/auth/session' },
  },
  setup(options, nuxt) {
    const resolver = createResolver(import.meta.url)
    if (!options.clientId) logger.warn('moonitoringAuth.clientId is not set')
    if (options.environment === 'stage') logger.info('Sign in with MooNitoring uses stage')

    const config = nuxt.options.runtimeConfig
    config.moonitoringAuth = defu(config.moonitoringAuth as Record<string, unknown> | undefined, {
      clientId: options.clientId,
      clientSecret: '',
      redirectUri: options.redirectUri,
      environment: options.environment,
      issuer: options.issuer ?? '',
      scopes: options.scopes,
      cookieName: options.cookieName,
      sessionPassword: '',
      headers: {} as Record<string, string>,
      secureCookies: !nuxt.options.dev,
    })
    config.public.moonitoringAuth = defu(config.public.moonitoringAuth as Record<string, unknown> | undefined, {
      routes: options.routes,
    })

    const routes: Array<[keyof MoonitoringAuthRoutes, 'get' | 'post']> = [
      ['login', 'get'],
      ['callback', 'get'],
      ['logout', 'post'],
      ['session', 'get'],
    ]
    for (const [name, method] of routes) {
      addServerHandler({
        route: options.routes[name],
        method,
        handler: resolver.resolve(`./runtime/server/routes/${name}.${method}`),
      })
    }
    addServerImports([
      { name: 'getMoonitoringAccessToken', from: resolver.resolve('./runtime/server/utils/moonitoringAuth') },
      { name: 'getMoonitoringUser', from: resolver.resolve('./runtime/server/utils/moonitoringAuth') },
    ])
    addImports({ name: 'useMoonitoringUser', from: resolver.resolve('./runtime/composables/useMoonitoringUser') })
    addPlugin(resolver.resolve('./runtime/plugins/user'))
  },
})
