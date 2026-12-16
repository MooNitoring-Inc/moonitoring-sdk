import { fail, MoonitoringAuthError } from './errors.ts'

/** The largest answer read from the issuer. */
const MAX_BODY_BYTES = 256 * 1024
export const USER_AGENT = 'moonitoring-auth-js/0.2.0'

/** The `fetch` of the runtime, or one of your own (a test double, a fetch with a proxy). */
export type Fetch = (input: string, init?: RequestInit) => Promise<Response>

/**
 * Headers made for each call to the issuer, such as a gate's token renewed every hour. Called before every call
 * (discovery, keys, token, revocation, userinfo); what it throws reaches the caller as it was thrown.
 */
export type HeaderSource = () => Record<string, string> | Promise<Record<string, string>>

/** Headers the client sets itself: a fixed header or a header source may not set them. */
const OWN_HEADERS = new Set(['authorization', 'host', 'content-length', 'content-type'])

/**
 * Refuses a header the client sets itself (`Authorization`, `Host`, `Content-Length`, `Content-Type`, in any case):
 * a gate's credential goes in `Proxy-Authorization`. The message names the header, never its value.
 */
export function checkHeaders(headers: Record<string, string>): Record<string, string> {
  for (const name of Object.keys(headers)) {
    if (OWN_HEADERS.has(name.toLowerCase())) {
      fail('configuration', `the header ${name} is set by the client itself; a gate's credential goes in Proxy-Authorization`)
    }
  }
  return headers
}

/** Statuses whose answer has no body: a `Response` cannot be built with one. */
const NULL_BODY = new Set([101, 204, 205, 304])

/** The errors a header source threw, so that every layer passes them on untouched. */
const callerErrors = new WeakSet<object>()

/** Whether `error` was thrown by the caller's header source. */
export function isCallerError(error: unknown): boolean {
  return typeof error === 'object' && error !== null && callerErrors.has(error)
}

async function headersOf(source: Record<string, string> | HeaderSource): Promise<Record<string, string>> {
  if (typeof source !== 'function') return source
  let headers: Record<string, string>
  try {
    headers = await source()
  }
  catch (error) {
    // A value that is not an object cannot be marked; it becomes an Error that names nothing it held.
    const marked = typeof error === 'object' && error !== null ? error : new Error('the header source failed', { cause: error })
    callerErrors.add(marked)
    throw marked
  }
  // Checked for each call, before anything is sent.
  return checkHeaders(headers)
}

/**
 * Every call to the issuer goes through this: the headers of the configuration (a header source is asked for each
 * call), a deadline of `timeoutMs` for the whole answer, no redirect followed, at most 256 KiB read. A call that fails
 * or overruns throws a `MoonitoringAuthError` (`unreachable`, `timeout`, `invalid_response`) whose message names no
 * value.
 */
export function guardedFetch(base: Fetch, timeoutMs: number, headers: Record<string, string> | HeaderSource): Fetch {
  return async (input, init = {}) => {
    // Outside the `try` below, so the header source's own error is not taken for a network failure.
    const extra = await headersOf(headers)
    const deadline = AbortSignal.timeout(timeoutMs)
    const signal = init.signal ? AbortSignal.any([init.signal, deadline]) : deadline
    const merged = new Headers(init.headers)
    for (const [name, value] of Object.entries(extra)) {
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
