import { MoonitoringAuthError, safeOAuthError, type OAuthErrorKind, type RefusalDetails } from './errors.ts'

const KINDS = new Set<OAuthErrorKind>([
  'invalid_request',
  'invalid_client',
  'invalid_grant',
  'unauthorized_client',
  'unsupported_grant_type',
  'invalid_scope',
  'invalid_target',
  'access_denied',
  'server_error',
  'temporarily_unavailable',
  'organization_not_admitted',
  'reauthentication_required',
  'refused_while_acting_as',
])

const PROBLEM_PREFIX = 'urn:moonitoring:problem:'
const MAX_TEXT = 300

/** The kind of an error code: an RFC 6749 code or a Problem slug (dashes read as underscores), else `other`. */
export function oauthKindOf(code: string): OAuthErrorKind {
  const kind = code.replaceAll('-', '_') as OAuthErrorKind
  return KINDS.has(kind) ? kind : 'other'
}

/** Text from the server: no control characters, at most 300 characters; `undefined` when nothing is left. */
function cleanText(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const text = Array.from(value.replace(/\p{Cc}/gu, '')).slice(0, MAX_TEXT).join('')
  return text === '' ? undefined : text
}

/** An Organization id: at most 64 printable characters, else `undefined`. */
function cleanOrganization(value: unknown): string | undefined {
  return typeof value === 'string' && /^[\x20-\x7E]{1,64}$/.test(value) ? value : undefined
}

function detailsOf(code: string, description: unknown, fields: { refusal?: unknown, reason?: unknown, organization?: unknown }): RefusalDetails {
  return {
    oauthKind: oauthKindOf(code),
    description: cleanText(description),
    refusal: safeOAuthError(fields.refusal),
    reason: cleanText(fields.reason),
    organization: cleanOrganization(fields.organization),
  }
}

/** The error of an issuer's OAuth refusal. Its message names the code and the refusal, nothing the server wrote. */
export function oauthRefusal(code: string, details: RefusalDetails, status?: number): MoonitoringAuthError {
  const refusal = details.refusal ? ` (${details.refusal})` : ''
  return new MoonitoringAuthError('oauth', `the authorization server refused the request: ${code}${refusal}`, code, status, details)
}

/** The refusal an `error` at the callback carries, with its description and refusal; the callback has no status. */
export function callbackRefusal(query: URLSearchParams): MoonitoringAuthError | undefined {
  const error = query.get('error')
  if (error === null) return undefined
  const code = safeOAuthError(error) ?? 'invalid_error_code'
  const details = detailsOf(code, query.get('error_description'), {
    refusal: query.get('refusal') ?? undefined,
    reason: query.get('reason') ?? undefined,
    organization: query.get('organization') ?? undefined,
  })
  if (code === 'access_denied') {
    return new MoonitoringAuthError('access_denied', 'the person declined the sign-in', code, undefined, details)
  }
  return oauthRefusal(code, details)
}

/**
 * The error a non-2xx answer of the token or revocation endpoint means, in this order: 429 is `too_many_requests`
 * (with `Retry-After` in whole seconds when it is one); a JSON object with a valid RFC 6749 `error` is `oauth`; a
 * Problem Details object whose type is `urn:moonitoring:problem:<code>` is `oauth` with that code and its `title`;
 * anything else is `status`.
 */
export async function refusalOf(response: Response, endpoint: string): Promise<MoonitoringAuthError> {
  const status = response.status
  if (status === 429) {
    const header = response.headers.get('retry-after')?.trim()
    const retryAfter = header !== undefined && /^\d{1,10}$/.test(header) ? Number(header) : undefined
    return new MoonitoringAuthError(
      'too_many_requests', `the ${endpoint} endpoint answered with status 429: too many requests`, undefined, status, { retryAfter },
    )
  }
  let document: unknown
  try {
    document = JSON.parse(new TextDecoder().decode(await response.arrayBuffer()))
  }
  catch {
    document = undefined
  }
  if (document !== null && typeof document === 'object' && !Array.isArray(document)) {
    const body = document as Record<string, unknown>
    const error = safeOAuthError(body.error)
    if (error !== undefined) return oauthRefusal(error, detailsOf(error, body.error_description, body), status)
    if (typeof body.type === 'string' && body.type.startsWith(PROBLEM_PREFIX)) {
      const slug = safeOAuthError(body.type.slice(PROBLEM_PREFIX.length))
      if (slug !== undefined) return oauthRefusal(slug, detailsOf(slug, body.title, body), status)
    }
  }
  return new MoonitoringAuthError('status', `the ${endpoint} endpoint answered with status ${status}`, undefined, status)
}
