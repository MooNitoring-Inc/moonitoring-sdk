/**
 * The module's setup on a real Nuxt (the playground, loaded and closed, nothing built): the scopes of the runtime
 * config. defu would join two lists, so the module sets them itself: the runtime config's list wins, else the
 * option's, else the default; `[]` stays empty.
 */
import { fileURLToPath } from 'node:url'
import { loadNuxt } from '@nuxt/kit'
import { describe, expect, it } from 'vitest'

const playground = fileURLToPath(new URL('../playground', import.meta.url))

async function scopesWith(overrides: Record<string, unknown>): Promise<unknown> {
  const nuxt = await loadNuxt({ cwd: playground, dev: false, ready: true, overrides })
  try {
    return (nuxt.options.runtimeConfig.moonitoringAuth as { scopes: unknown }).scopes
  }
  finally {
    await nuxt.close()
  }
}

describe('the scopes of the module', () => {
  it('are the default ones when none are given', async () => {
    expect(await scopesWith({})).toEqual(['openid', 'profile', 'email'])
  })

  it('stay empty with scopes: [] (Organization access only)', async () => {
    expect(await scopesWith({ moonitoringAuth: { scopes: [] } })).toEqual([])
  })

  it('are the runtime config\'s when it names them', async () => {
    expect(await scopesWith({ runtimeConfig: { moonitoringAuth: { scopes: ['openid'] } } })).toEqual(['openid'])
  })

  it('are the runtime config\'s over the option\'s, never the two joined', async () => {
    expect(await scopesWith({ moonitoringAuth: { scopes: ['profile'] }, runtimeConfig: { moonitoringAuth: { scopes: [] } } })).toEqual([])
    expect(await scopesWith({ moonitoringAuth: { scopes: [] }, runtimeConfig: { moonitoringAuth: { scopes: ['email'] } } })).toEqual(['email'])
  })
}, 60_000)
