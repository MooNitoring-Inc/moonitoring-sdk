/** The pure parts: environments, return paths, PKCE and the configuration checks. */
import { describe, expect, it } from 'vitest'
import { resolveIssuer } from '../src/runtime/server/lib/environment'
import { createAuthHandlers } from '../src/runtime/server/lib/handlers'
import { challengeOf, sameValue } from '../src/runtime/server/lib/random'
import { safeReturnTo } from '../src/runtime/server/lib/returnTo'
import { checkMetadata } from '../src/runtime/server/lib/discovery'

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

describe('PKCE and comparisons', () => {
  it('computes the challenge of RFC 7636, appendix B', () => {
    expect(challengeOf('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')
  })

  it('compares whole values', () => {
    expect(sameValue('abc', 'abc')).toBe(true)
    expect(sameValue('abc', 'abd')).toBe(false)
    expect(sameValue('abc', 'abcd')).toBe(false)
  })
})

describe('configuration', () => {
  it('refuses a short session password', () => {
    expect(() => createAuthHandlers({ clientId: 'a', redirectUri: 'https://a/cb', sessionPassword: 'short' })).toThrow()
  })

  it('refuses plain http endpoints of a remote issuer', () => {
    const document = {
      issuer: 'https://id.example',
      authorization_endpoint: 'https://id.example/authorize',
      token_endpoint: 'http://id.example/token',
    }
    expect(() => checkMetadata(document, 'https://id.example')).toThrow()
  })
})
