/**
 * The pure parts the module relies on: environments, return paths and the configuration checks. PKCE, comparisons and
 * the metadata checks are tested with the core, `@moonitoring/auth`.
 */
import { resolveIssuer, safeReturnTo } from '@moonitoring/auth'
import { describe, expect, it } from 'vitest'
import { combineHeaders } from '../src/runtime/server/lib/client'
import { createAuthHandlers } from '../src/runtime/server/lib/handlers'

describe('environments', () => {
  it('uses production unless stage is named', () => {
    expect(resolveIssuer()).toBe('https://access.moonitoring.com')
    expect(resolveIssuer('stage')).toBe('https://stage-access.moonitoring.com')
  })

  it.each(['http://id.example', 'https://id.example/?a=b', 'https://u:p@id.example', 'not a url'])(
    'refuses the unsafe issuer %s',
    (issuer) => {
      expect(() => resolveIssuer('production', issuer)).toThrow()
    },
  )

  it('accepts https and loopback issuers', () => {
    expect(resolveIssuer('production', 'https://id.example')).toBe('https://id.example')
    expect(resolveIssuer('production', 'http://127.0.0.1:8100')).toBe('http://127.0.0.1:8100')
  })
})

describe('return paths', () => {
  it.each(['/', '/herd', '/herd?tab=calvings#top'])('keeps %s', (path) => {
    expect(safeReturnTo(path)).toBe(path)
  })

  it.each(['//evil.example', '/\\evil.example', 'https://evil.example', 'javascript:alert(1)', 'evil', '/\tx', '/\nx', '', undefined, ['/a']])(
    'turns %s into /',
    (path) => {
      expect(safeReturnTo(path)).toBe('/')
    },
  )
})

describe('configuration', () => {
  it('refuses a short session password', () => {
    expect(() => createAuthHandlers({ clientId: 'a', redirectUri: 'https://a/cb', sessionPassword: 'short' })).toThrow()
  })
})

describe('the headers of configureMoonitoringAuth', () => {
  it('adds static headers to the runtime config\'s, the app\'s winning', () => {
    expect(combineHeaders({ 'x-a': '1', 'x-b': '1' }, { 'X-B': '2' })).toEqual({ 'x-a': '1', 'x-b': '1', 'X-B': '2' })
    expect(combineHeaders({ 'x-a': '1' })).toEqual({ 'x-a': '1' })
  })

  it('asks a header source for each call, its headers winning over the static ones', async () => {
    let counter = 0
    const combined = combineHeaders({ 'x-gate': 'static', 'x-a': '1' }, async () => ({ 'X-Gate': `gate-${++counter}` }))
    expect(typeof combined).toBe('function')
    const source = combined as () => Promise<Record<string, string>>
    expect(await source()).toEqual({ 'x-a': '1', 'x-gate': 'gate-1' })
    expect(await source()).toEqual({ 'x-a': '1', 'x-gate': 'gate-2' })
  })
})
