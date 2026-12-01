/**
 * `candidate` when it is a path of this site, else `/`: `//evil.example`, `/\evil.example`, `https://evil.example` and
 * `javascript:` all become `/`, so a link cannot use the sign-in as an open redirect.
 */
export function safeReturnTo(candidate: unknown): string {
  if (
    typeof candidate === 'string'
    && candidate.startsWith('/')
    && !candidate.startsWith('//')
    && !candidate.includes('\\')
    // eslint-disable-next-line no-control-regex
    && !/[\x00-\x1F\x7F]/.test(candidate)
    && candidate.length <= 2048
  ) {
    return candidate
  }
  return '/'
}
