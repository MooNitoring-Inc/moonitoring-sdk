/**
 * The proof that the package needs no Node API: its code, with `oauth4webapi` and `jose`, is bundled for a neutral
 * platform (a `node:` import would not resolve) and runs in workerd with `nodejs_compat` turned off. The Workers pool
 * of `vitest.workers.config.ts` turns Node compatibility on for Vitest itself, so it cannot prove this alone.
 */
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'
import { Miniflare } from 'miniflare'
import { expect, it } from 'vitest'

it('runs in workerd without nodejs_compat', async () => {
  const bundle = await build({
    entryPoints: [fileURLToPath(new URL('./worker/strictWorker.ts', import.meta.url))],
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'neutral',
    mainFields: ['module', 'main'],
    conditions: ['workerd', 'worker', 'browser'],
    target: 'es2022',
    logLevel: 'silent',
  })
  const script = bundle.outputFiles[0]!.text
  expect(script).not.toMatch(/from\s*["']node:/)
  const worker = new Miniflare({
    modules: true,
    script,
    compatibilityDate: '2026-07-01',
    compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
  })
  try {
    const response = await worker.dispatchFetch('https://worker.example/')
    const outcomes = await response.json() as Array<{ name: string, ok: boolean, detail?: string }>
    expect(outcomes.filter(outcome => !outcome.ok)).toEqual([])
    expect(outcomes.length).toBeGreaterThanOrEqual(11)
  }
  finally {
    await worker.dispose()
  }
}, 60_000)
