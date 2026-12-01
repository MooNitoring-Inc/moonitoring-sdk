import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'

/** `size` random bytes in URL-safe base64 without padding: a `state`, a `nonce` or a PKCE verifier. */
export function randomValue(size = 32): string {
  return randomBytes(size).toString('base64url')
}

/** `BASE64URL(SHA256(verifier))` (RFC 7636, `S256`). */
export function challengeOf(verifier: string): string {
  return createHash('sha256').update(verifier, 'ascii').digest('base64url')
}

/** Whether `a` and `b` are the same, compared in constant time. */
export function sameValue(a: string, b: string): boolean {
  const left = Buffer.from(a)
  const right = Buffer.from(b)
  return left.length === right.length && timingSafeEqual(left, right)
}
