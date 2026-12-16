import type { JWTVerifyGetKey } from 'jose'
import { verifyOrganizationToken } from './accessToken.ts'
import type { ProviderMetadata } from './discovery.ts'
import { isLoopback } from './environment.ts'
import { fail } from './errors.ts'

/** A Log in as session: a staff member acting as a person, until `endsAt`. */
export interface ActAs {
  /** The Log in as session's id. */
  session: string
  /** The person acted as: the access token's `sub`. */
  subject: string
  /** The staff member acting: the access token's `act.sub`. */
  actor: string
  /** When the session ends, in seconds since the epoch: the access token's `exp`. */
  endsAt: number
}

/** The Console's `/act-as/authorize` address: absolute, https, or http on a loopback address for a loopback issuer. */
export function checkActAsEndpoint(endpoint: string, issuer: string): string {
  let url: URL
  try {
    url = new URL(endpoint)
  }
  catch {
    fail('configuration', 'the act-as endpoint is not an absolute URL')
  }
  const allowed = url.protocol === 'https:' || (url.protocol === 'http:' && isLoopback(issuer) && isLoopback(endpoint))
  if (!allowed) fail('configuration', 'the act-as endpoint must use https (or http on a loopback address for a loopback issuer)')
  return endpoint
}

/**
 * The `act_as` of a token answer, checked against the pending sign-in: absent for a person's sign-in (else
 * `act_as_unexpected`), present with the pending session for a Log in as one (else `act_as_missing` or
 * `act_as_session_mismatch`).
 */
export function checkActAsAnswer(answer: unknown, session: string | undefined): void {
  if (session === undefined) {
    if (answer !== undefined && answer !== null) fail('act_as_unexpected', 'the answer is a Log in as one, but no Log in as was started')
    return
  }
  if (answer === null || typeof answer !== 'object') fail('act_as_missing', 'the answer carries no Log in as session')
  if ((answer as { session?: unknown }).session !== session) {
    fail('act_as_session_mismatch', 'the answer names another Log in as session')
  }
}

/**
 * Verifies the access token of a Log in as session as an Organization token of this issuer (see
 * `verifyOrganizationToken`: `aud`, `client_id`, `sub` and the `org` of the answer's active Organization, both absent
 * being equal), then its `sid` (a string, the session) and `act` (an object whose `sub` is a non-empty string). Any failure of the token is `act_as_invalid_token`.
 */
export async function verifyActAsToken(
  token: string,
  metadata: ProviderMetadata,
  keys: JWTVerifyGetKey,
  expected: { clientId: string, session: string, organization: string | undefined, clockTolerance: number },
): Promise<ActAs> {
  const message = 'the Log in as access token was refused'
  const claims = await verifyOrganizationToken(token, metadata, keys, expected, 'act_as', 'act_as_invalid_token', message)
  const act: unknown = claims.act
  const actor = act !== null && typeof act === 'object' && !Array.isArray(act) ? (act as { sub?: unknown }).sub : undefined
  if (typeof claims.sid !== 'string' || claims.sid !== expected.session || typeof actor !== 'string' || actor === '') {
    fail('act_as_invalid_token', message)
  }
  return { session: expected.session, subject: claims.sub, actor, endsAt: claims.exp }
}
