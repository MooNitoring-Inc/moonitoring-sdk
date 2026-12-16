import { createLocalJWKSet, errors, type JSONWebKeySet, type JWTVerifyGetKey } from 'jose'
import { MoonitoringAuthError } from './errors.ts'
import { isCallerError, type Fetch } from './http.ts'

/** How long a key set is used before a grant fetches it again, in seconds (configurable). */
export const DEFAULT_KEYS_MAX_AGE_SECONDS = 600
/** A fetch while keys are cached waits at most this long: an outage must not hold a request. */
export const CACHED_FETCH_TIMEOUT_MS = 2000
/** The first pause after a failed fetch; it doubles at each failure that follows, up to the longest. */
const FIRST_PAUSE_MS = 30_000
const LONGEST_PAUSE_MS = 600_000

/**
 * The issuer's keys (JWKS), kept so that a failing keys endpoint never loses a grant already answered.
 *
 * - `prepare()` runs before every grant whose answer is verified. A set that is missing or older than the maximum
 *   age is fetched now; a failure keeps the last good set and pauses refetching (30 s, doubling at each failure that
 *   follows, at most 10 min; a success resets it), so an outage costs no waiting. With no set at all it always tries,
 *   and throws `keys_unavailable` when there is still none: the grant is not sent.
 * - `getKey` is what `jose` verifies a grant's answer with: a key the set holds is used whatever its age; an unknown
 *   key fetches the set once more at once (no pause), and is `keys_unavailable` when it is still unknown.
 *
 * One fetch at a time, shared by every caller; only a fetch that started after the one that stored the current set
 * replaces it. Every failure of a fetch (unreachable, timeout, a status that is not 2xx, a body that is not a key set)
 * is `keys_unavailable`; an error the app's header source threw is passed on as it was.
 */
export class KeyCache {
  private keys?: { local: JWTVerifyGetKey, fetchedAt: number, sequence: number }
  private failures = 0
  private pausedUntil = 0
  private lastError?: MoonitoringAuthError
  private pending?: Promise<void>
  private started = 0

  /**
   * @param url the issuer's `jwks_uri`
   * @param fetcher calls the keys endpoint with the client's timeout, when no keys are cached
   * @param quickFetcher the same with the shorter timeout of a fetch while keys are cached
   * @param maxAgeSeconds how old the keys may be before a grant fetches them again
   */
  constructor(
    private readonly url: string,
    private readonly fetcher: Fetch,
    private readonly quickFetcher: Fetch,
    private readonly maxAgeSeconds: number,
  ) {}

  /** Fetches the set before a grant when there is none or it is too old; throws only when there is still none. */
  async prepare(): Promise<void> {
    const now = Date.now()
    if (this.keys) {
      if (now - this.keys.fetchedAt < this.maxAgeSeconds * 1000) return
      // During the pause after a failure, the cached keys are used without asking.
      if (now < this.pausedUntil) return
    }
    await this.refetch()
    if (!this.keys) throw this.lastError ?? keysUnavailable(undefined)
  }

  /** The key for a token of a grant's answer, for `jose`. */
  readonly getKey: JWTVerifyGetKey = async (header, token) => {
    const held = await this.lookup(header, token)
    if (held) return held
    // An unknown key: the issuer may have rotated its keys. Once more at once, whatever the pause.
    await this.refetch()
    const found = await this.lookup(header, token)
    if (found) return found
    if (this.lastError) throw this.lastError
    throw keysUnavailable(new MoonitoringAuthError('invalid_response', 'the token\'s key is not among the issuer\'s keys'))
  }

  private async lookup(...args: Parameters<JWTVerifyGetKey>) {
    if (!this.keys) return undefined
    try {
      return await this.keys.local(...args)
    }
    catch (error) {
      if (error instanceof errors.JWKSNoMatchingKey) return undefined
      throw error
    }
  }

  /** One fetch at a time: a caller that asks while one runs waits for it and uses its result. */
  private refetch(): Promise<void> {
    this.pending ??= this.fetchKeys().finally(() => {
      this.pending = undefined
    })
    return this.pending
  }

  private async fetchKeys(): Promise<void> {
    const sequence = ++this.started
    const at = Date.now()
    let local: JWTVerifyGetKey
    try {
      local = await this.fetchSet(this.keys ? this.quickFetcher : this.fetcher)
    }
    catch (error) {
      // The app's own header source failed: its error is the app's, passed on as it was.
      if (isCallerError(error)) throw error
      this.lastError = keysUnavailable(error)
      this.failures += 1
      if (this.keys) this.pausedUntil = Date.now() + Math.min(FIRST_PAUSE_MS * 2 ** (this.failures - 1), LONGEST_PAUSE_MS)
      return
    }
    this.lastError = undefined
    this.failures = 0
    this.pausedUntil = 0
    // Only a fetch newer than the one that stored the current set replaces it.
    if (!this.keys || sequence > this.keys.sequence) this.keys = { local, fetchedAt: at, sequence }
  }

  private async fetchSet(fetcher: Fetch): Promise<JWTVerifyGetKey> {
    const response = await fetcher(this.url, { method: 'GET', headers: { accept: 'application/json, application/jwk-set+json' } })
    // Any status but 2xx is a fetch that failed, a 401 of a proxy included: never a refusal of the client.
    if (response.status < 200 || response.status >= 300) {
      throw new MoonitoringAuthError('status', `the keys endpoint answered with status ${response.status}`, undefined, response.status)
    }
    let document: unknown
    try {
      document = await response.json()
    }
    catch {
      throw new MoonitoringAuthError('invalid_response', 'the keys endpoint did not answer JSON')
    }
    if (!Array.isArray((document as { keys?: unknown } | null)?.keys)) {
      throw new MoonitoringAuthError('invalid_response', 'the keys endpoint did not answer a key set')
    }
    try {
      return createLocalJWKSet(document as JSONWebKeySet)
    }
    catch {
      throw new MoonitoringAuthError('invalid_response', 'the keys endpoint did not answer a key set')
    }
  }
}

/** The error of a key fetch that failed; its message names the cause's code, never a value. */
export function keysUnavailable(cause: unknown): MoonitoringAuthError {
  const reason = cause instanceof MoonitoringAuthError ? ` (${cause.code}${cause.status !== undefined ? ` ${cause.status}` : ''})` : ''
  return new MoonitoringAuthError('keys_unavailable', `the issuer's keys could not be fetched${reason}`, undefined, undefined, {}, { cause })
}
