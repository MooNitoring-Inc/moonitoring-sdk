import { addImports, addPlugin, addServerHandler, addServerImports, createResolver, defineNuxtModule, useLogger } from '@nuxt/kit'
import { defu } from 'defu'
import type { MoonitoringAuthRoutes } from './runtime/types'

export type { MoonitoringActAs, MoonitoringAuthRoutes, MoonitoringSession, MoonitoringUser } from './runtime/types'

export interface ModuleOptions {
  /** The app's client id. */
  clientId: string
  /** The exact redirect URI registered for the app, such as `https://my-app.example/auth/callback`. */
  redirectUri: string
  /** `production` (the default) or `stage`. Stage is used only when it is named. */
  environment: 'production' | 'stage'
  /** Another issuer, such as a test server of your own; overrides `environment`. */
  issuer?: string
  /**
   * The Console's `/act-as/authorize` address, which turns on Log in as for a first-party web app; without it
   * `GET /auth/act-as` answers 404.
   */
  actAsEndpoint?: string
  /**
   * The scopes asked for; `openid profile email` by default. `[]` asks for Organization access only: no ID token,
   * and the session's `user` is `{ sub }` from the access token.
   */
  scopes?: string[]
  /** The name of the session cookie. */
  cookieName: string
  /** The paths of the server routes. */
  routes: MoonitoringAuthRoutes
}

const DEFAULT_SCOPES = ['openid', 'profile', 'email']

const logger = useLogger('@moonitoring/auth-nuxt')

/**
 * Sign in with MooNitoring: `GET /auth/login`, `GET /auth/act-as`, `GET /auth/callback`, `POST /auth/logout`,
 * `POST /auth/organization` and `GET /auth/session` on the server, the session in a sealed HttpOnly cookie, token
 * refresh, and `useMoonitoringUser()` for the pages.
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
    cookieName: 'moonitoring-session',
    routes: {
      login: '/auth/login',
      callback: '/auth/callback',
      logout: '/auth/logout',
      session: '/auth/session',
      actAs: '/auth/act-as',
      organization: '/auth/organization',
    },
  },
  setup(options, nuxt) {
    const resolver = createResolver(import.meta.url)
    if (!options.clientId) logger.warn('moonitoringAuth.clientId is not set')
    if (options.environment === 'stage') logger.info('Sign in with MooNitoring uses stage')

    const config = nuxt.options.runtimeConfig
    const given = config.moonitoringAuth as Record<string, unknown> | undefined
    // Set again after defu, which joins lists: `[]` must stay empty, and one list must not add to the other.
    const scopes = Array.isArray(given?.scopes) ? given.scopes : (options.scopes ?? DEFAULT_SCOPES)
    config.moonitoringAuth = defu(given, {
      clientId: options.clientId,
      clientSecret: '',
      redirectUri: options.redirectUri,
      environment: options.environment,
      issuer: options.issuer ?? '',
      cookieName: options.cookieName,
      sessionPassword: '',
      headers: {} as Record<string, string>,
      // The issuer's metadata given instead of discovered (`NUXT_MOONITORING_AUTH_METADATA` as JSON); empty is none.
      metadata: {} as Record<string, unknown>,
      actAsEndpoint: options.actAsEndpoint ?? '',
      // How old the issuer's keys may be before a grant fetches them again (`NUXT_MOONITORING_AUTH_KEYS_MAX_AGE`).
      keysMaxAge: 600,
      secureCookies: !nuxt.options.dev,
      scopes,
    })
    config.moonitoringAuth.scopes = scopes
    config.public.moonitoringAuth = defu(config.public.moonitoringAuth as Record<string, unknown> | undefined, {
      routes: options.routes,
    })

    const routes: Array<[keyof MoonitoringAuthRoutes, 'get' | 'post']> = [
      ['login', 'get'],
      ['callback', 'get'],
      ['logout', 'post'],
      ['session', 'get'],
      ['actAs', 'get'],
      ['organization', 'post'],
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
      { name: 'getMoonitoringSession', from: resolver.resolve('./runtime/server/utils/moonitoringAuth') },
      { name: 'configureMoonitoringAuth', from: resolver.resolve('./runtime/server/utils/moonitoringAuth') },
      { name: 'getMoonitoringAppData', from: resolver.resolve('./runtime/server/utils/moonitoringAuth') },
      { name: 'setMoonitoringAppData', from: resolver.resolve('./runtime/server/utils/moonitoringAuth') },
    ])
    addImports({ name: 'useMoonitoringUser', from: resolver.resolve('./runtime/composables/useMoonitoringUser') })
    addPlugin(resolver.resolve('./runtime/plugins/user'))
  },
})
