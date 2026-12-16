import { createLocalJWKSet, errors, type JSONWebKeySet, type JWTVerifyGetKey } from 'jose'
import { MoonitoringAuthError } from './errors.ts'
import { isCallerError, type Fetch } from './http.ts'

/** How long a key set is used before it is fetched again ahead of a grant, in seconds (configurable). */
export const DEFAULT_KEYS_MAX_AGE_SECONDS = 600
/** An unknown key fetches the set again only if the last attempt is older than this. */
const REFETCH_COOLDOWN_MS = 30_000

/**
 * The issuer's keys (JWKS), kept so that a failing keys endpoint never loses a grant already answered:
 *
 * - `prepare()` runs before every grant whose answer is verified. A set that is missing or older than the maximum
 *   age is fetched now; a failure keeps the last good set. With no set at all it throws `keys_unavailable`, and the
 *   grant is not sent.
 * - `getKey` is what `jose` verifies with: a key the set holds is used whatever the set's age; an unknown key fetches
 *   the set again only past the cooldown, and is `keys_unavailable` when the last attempt failed.
 *
 * Every failure of a fetch (unreachable, timeout, any status, a body that is not a key set) is `keys_unavailable`;
 * an error the app's header source threw is passed on as it was.
 */
export class KeyCache {
  private keys?: { local: JWTVerifyGetKey, fetchedAt: number }
  private attempt?: { at: number, error?: MoonitoringAuthError }
  private pending?: Promise<void>

  constructor(
    private readonly url: string,
    private readonly fetcher: Fetch,
    private readonly maxAgeSeconds: number,
  ) {}

  /** Fetches the set before a grant when there is none or it is too old; throws only when there is still none. */
  async prepare(): Promise<void> {
    const now = Date.now()
    if (this.keys && now - this.keys.fetchedAt < this.maxAgeSeconds * 1000) return
    await this.refetch()
    if (!this.keys) throw this.attempt?.error ?? keysUnavailable(undefined)
  }

  /** The key for a token's header, for `jose`. */
  readonly getKey: JWTVerifyGetKey = async (header, token) => {
    if (this.keys) {
      try {
        return await this.keys.local(header, token)
      }
      catch (error) {
        if (!(error instanceof errors.JWKSNoMatchingKey)) throw error
      }
    }
    // An unknown key: the issuer may have rotated its keys.
    if (!this.attempt || Date.now() - this.attempt.at >= REFETCH_COOLDOWN_MS) await this.refetch()
    if (this.attempt?.error) throw this.attempt.error
    if (!this.keys) throw keysUnavailable(undefined)
    return this.keys.local(header, token)
  }

  /** One fetch at a time; a success replaces the set, a failure keeps it and is recorded. */
  private refetch(): Promise<void> {
    this.pending ??= this.fetchKeys().finally(() => {
      this.pending = undefined
    })
    return this.pending
  }

  private async fetchKeys(): Promise<void> {
    const at = Date.now()
    try {
      const response = await this.fetcher(this.url, { method: 'GET', headers: { accept: 'application/json, application/jwk-set+json' } })
      // Any status but 200 is a fetch that failed, a 401 of a proxy included: never a refusal of the client.
      if (response.status !== 200) throw new MoonitoringAuthError('status', `the keys endpoint answered with status ${response.status}`, undefined, response.status)
      let document: unknown
      try {
        document = await response.json()
      }
      catch {
        throw new MoonitoringAuthError('invalid_response', 'the keys endpoint did not answer JSON')
      }
      const keys = (document as { keys?: unknown } | null)?.keys
      if (!Array.isArray(keys)) throw new MoonitoringAuthError('invalid_response', 'the keys endpoint did not answer a key set')
      let local: JWTVerifyGetKey
      try {
        local = createLocalJWKSet(document as JSONWebKeySet)
      }
      catch {
        throw new MoonitoringAuthError('invalid_response', 'the keys endpoint did not answer a key set')
      }
      this.keys = { local, fetchedAt: at }
      this.attempt = { at }
    }
    catch (error) {
      // The app's own header source failed: its error is the app's, passed on as it was.
      if (isCallerError(error)) throw error
      this.attempt = { at, error: keysUnavailable(error) }
    }
  }
}

/** The error of a key fetch that failed; its message names the cause's code, never a value. */
export function keysUnavailable(cause: unknown): MoonitoringAuthError {
  const reason = cause instanceof MoonitoringAuthError ? ` (${cause.code}${cause.status !== undefined ? ` ${cause.status}` : ''})` : ''
  return new MoonitoringAuthError('keys_unavailable', `the issuer's keys could not be fetched${reason}`, undefined, undefined, {}, { cause })
}
