import { fail, MoonitoringAuthError } from './errors'

/** The largest answer read from the issuer. */
const MAX_BODY_BYTES = 256 * 1024
const USER_AGENT = 'moonitoring-auth-nuxt/0.1.0'

export type Fetch = typeof globalThis.fetch

export interface CallOptions {
  method?: 'GET' | 'POST'
  form?: Record<string, string>
  headers?: Record<string, string>
}

/** Calls an endpoint of the issuer, never following a redirect, and returns its status and body. */
export async function call(fetcher: Fetch, endpoint: string, url: string, options: CallOptions = {}): Promise<{ status: number, body: string }> {
  const headers: Record<string, string> = { 'Accept': 'application/json', 'User-Agent': USER_AGENT, ...options.headers }
  let body: string | undefined
  if (options.form) {
    headers['Content-Type'] = 'application/x-www-form-urlencoded'
    body = new URLSearchParams(options.form).toString()
  }
  let response: Response
  try {
    response = await fetcher(url, { method: options.method ?? 'GET', headers, body, redirect: 'manual' })
  }
  catch (error) {
    fail('unreachable', `the ${endpoint} endpoint could not be reached: ${(error as Error).name}`)
  }
  const length = Number(response.headers.get('content-length') ?? '0')
  if (length > MAX_BODY_BYTES) fail('invalid_response', `the ${endpoint} endpoint answered more than allowed`)
  const text = await response.text()
  if (text.length > MAX_BODY_BYTES) fail('invalid_response', `the ${endpoint} endpoint answered more than allowed`)
  return { status: response.status, body: text }
}

/** The JSON of a 2xx answer, or the error it means. */
export async function callJson(fetcher: Fetch, endpoint: string, url: string, options: CallOptions = {}): Promise<Record<string, unknown>> {
  const { status, body } = await call(fetcher, endpoint, url, options)
  if (status < 200 || status >= 300) throw errorOf(endpoint, status, body)
  try {
    const parsed: unknown = JSON.parse(body)
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed as Record<string, unknown>
  }
  catch {
    // Reported below.
  }
  fail('invalid_response', `the ${endpoint} endpoint did not answer a JSON object`)
}

/** The OAuth error of an answer, or its status. */
export function errorOf(endpoint: string, status: number, body: string): MoonitoringAuthError {
  try {
    const parsed = JSON.parse(body) as { error?: unknown }
    if (typeof parsed.error === 'string' && /^[\x20\x21\x23-\x5B\x5D-\x7E]{1,128}$/.test(parsed.error)) {
      return new MoonitoringAuthError('oauth', `the authorization server refused the request: ${parsed.error}`, parsed.error, status)
    }
  }
  catch {
    // Not an OAuth error.
  }
  return new MoonitoringAuthError('status', `the ${endpoint} endpoint answered with status ${status}`, undefined, status)
}
