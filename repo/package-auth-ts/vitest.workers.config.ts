import { cloudflareTest } from '@cloudflare/vitest-plugin'
import { defineConfig } from 'vitest/config'

/**
 * The same tests inside workerd, the Workers runtime: Web Crypto, fetch, `Response` and `AbortSignal` as Workers
 * have them. The pool turns Node compatibility on for Vitest itself; `test/strictWorker.node.test.ts` runs the
 * package with it off.
 */
export default defineConfig({
  plugins: [cloudflareTest({ miniflare: { compatibilityDate: '2026-11-01' } })],
  test: {
    include: ['test/**/*.test.ts'],
    exclude: ['test/**/*.node.test.ts'],
  },
})
