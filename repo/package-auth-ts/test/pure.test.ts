/** The parts with no network: environments, return paths, comparisons, the metadata checks and the configuration. */
import { calculatePKCECodeChallenge } from 'oauth4webapi'
import { describe, expect, it } from 'vitest'
import { sameValue } from '../src/compare.ts'
import { checkMetadata } from '../src/discovery.ts'
import { createMoonitoringClient, resolveIssuer, safeReturnTo } from '../src/index.ts'

describe('environments', () => {
  it('uses production unless stage is named', () => {
    expect(resolveIssuer()).toBe('https://access.moonitoring.com')
    expect(resolveIssuer('stage')).toBe('https://stage-access.moonitoring.com')
    expect(createMoonitoringClient({ clientId: 'a', redirectUri: 'https://a.example/cb' }).issuer).toBe('https://access.moonitoring.com')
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

  it('refuses a client without an id', () => {
    expect(() => createMoonitoringClient({ clientId: '', redirectUri: 'https://a.example/cb' })).toThrow()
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

describe('PKCE and comparisons', () => {
  it('computes the challenge of RFC 7636, appendix B', async () => {
    expect(await calculatePKCECodeChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')
  })

  it('compares whole values', () => {
    expect(sameValue('abc', 'abc')).toBe(true)
    expect(sameValue('abc', 'abd')).toBe(false)
    expect(sameValue('abc', 'abcd')).toBe(false)
  })
})

describe('metadata', () => {
  const base = { issuer: 'https://id.example', authorization_endpoint: 'https://id.example/authorize', token_endpoint: 'https://id.example/token' }

  it('refuses plain http endpoints of a remote issuer', () => {
    expect(() => checkMetadata({ ...base, token_endpoint: 'http://id.example/token' }, 'https://id.example')).toThrow()
  })

  it('refuses an issuer without PKCE S256', () => {
    expect(() => checkMetadata({ ...base, code_challenge_methods_supported: ['plain'] }, 'https://id.example')).toThrow()
  })

  it('refuses an issuer named differently, even by a trailing slash', () => {
    expect(() => checkMetadata({ ...base, issuer: 'https://id.example/' }, 'https://id.example')).toThrow()
  })
})
