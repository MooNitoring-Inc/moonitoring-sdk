import { fail, MoonitoringAuthError } from './errors.ts'

/** The largest answer read from the issuer. */
const MAX_BODY_BYTES = 256 * 1024
const USER_AGENT = 'moonitoring-auth-js/0.1.0'

/** The `fetch` of the runtime, or one of your own (a test double, a fetch with a proxy). */
export type Fetch = (input: string, init?: RequestInit) => Promise<Response>

/** Statuses whose answer has no body: a `Response` cannot be built with one. */
const NULL_BODY = new Set([101, 204, 205, 304])

/**
 * Every call to the issuer goes through this: the headers of the configuration, a deadline of `timeoutMs` for the
 * whole answer, no redirect followed, at most 256 KiB read. A call that fails or overruns throws a
 * `MoonitoringAuthError` (`unreachable`, `timeout`, `invalid_response`) whose message names no value.
 */
export function guardedFetch(base: Fetch, timeoutMs: number, headers: Record<string, string>): Fetch {
  return async (input, init = {}) => {
    const deadline = AbortSignal.timeout(timeoutMs)
    const signal = init.signal ? AbortSignal.any([init.signal, deadline]) : deadline
    const merged = new Headers(init.headers)
    for (const [name, value] of Object.entries(headers)) {
      if (!merged.has(name)) merged.set(name, value)
    }
    merged.set('user-agent', USER_AGENT)
    let response: Response
    let body: ArrayBuffer
    try {
      response = await base(input, { ...init, headers: merged, redirect: 'manual', signal })
      const length = Number(response.headers.get('content-length') ?? '0')
      if (length > MAX_BODY_BYTES) fail('invalid_response', 'the issuer answered more than allowed')
      body = await response.arrayBuffer()
    }
    catch (error) {
      if (error instanceof MoonitoringAuthError) throw error
      // Our deadline, or the caller's own (jose gives the keys one of the same length).
      if (deadline.aborted || nameOf(signal.reason) === 'TimeoutError') throw new MoonitoringAuthError('timeout', `the issuer did not answer within ${timeoutMs} ms`)
      throw new MoonitoringAuthError('unreachable', `the issuer could not be reached: ${nameOf(error)}`)
    }
    if (body.byteLength > MAX_BODY_BYTES) fail('invalid_response', 'the issuer answered more than allowed')
    const empty = NULL_BODY.has(response.status) || body.byteLength === 0
    return new Response(empty ? null : body, {
      status: response.status,
      statusText: response.statusText,
      headers: new Headers(response.headers),
    })
  }
}

function nameOf(error: unknown): string {
  const name = (error as { name?: unknown } | null)?.name
  return typeof name === 'string' && /^\w{1,40}$/.test(name) ? name : 'Error'
}
