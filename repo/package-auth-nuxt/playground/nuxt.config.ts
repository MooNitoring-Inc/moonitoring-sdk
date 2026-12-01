// A small app that uses the module, for trying it by hand: `pnpm dev:playground` with a test issuer of your own.
export default defineNuxtConfig({
  modules: ['../src/module'],
  compatibilityDate: '2026-11-01',
  moonitoringAuth: {
    clientId: 'playground',
    redirectUri: 'http://localhost:3000/auth/callback',
  },
})
