import { fail } from './errors.ts'

/** A MooNitoring environment. Production is the default; stage is used only when it is named. */
export type MoonitoringEnvironment = 'production' | 'stage'

const ISSUERS: Record<MoonitoringEnvironment, string> = {
  production: 'https://access.moonitoring.com',
  stage: 'https://stage-access.moonitoring.com',
}

/** Whether `url` names this computer. */
export function isLoopback(url: string): boolean {
  let host: string
  try {
    host = new URL(url).hostname
  }
  catch {
    return false
  }
  return host === 'localhost' || host === '[::1]' || /^127(?:\.\d{1,3}){3}$/.test(host)
}

/**
 * The issuer: `issuer` when given (https, or http on a loopback address), else the environment's. Production unless
 * `environment` is `stage`.
 */
export function resolveIssuer(environment: MoonitoringEnvironment = 'production', issuer?: string): string {
  if (!issuer) {
    if (environment !== 'production' && environment !== 'stage') {
      fail('configuration', 'the environment is production or stage')
    }
    return ISSUERS[environment]
  }
  let url: URL
  try {
    url = new URL(issuer)
  }
  catch {
    fail('configuration', 'the issuer is not an absolute URL')
  }
  if (url.search || url.hash) fail('configuration', 'the issuer has a query or a fragment')
  if (url.username || url.password) fail('configuration', 'the issuer carries credentials')
  if (!(url.protocol === 'https:' || (url.protocol === 'http:' && isLoopback(issuer)))) {
    fail('configuration', 'the issuer must use https (or http on a loopback address)')
  }
  return issuer
}
