/**
 * A Worker that runs the client's main paths against the mock provider and answers what happened. `strictWorker.test.ts`
 * bundles it for a neutral platform and runs it in workerd without `nodejs_compat`, where no Node API exists.
 */
import { createMoonitoringClient, MoonitoringAuthError, type ClientConfig } from '../../src/index.ts'
import {
  ACT_AS_ENDPOINT, CLIENT_ID, CLIENT_SECRET, createMockProvider, OTHER_ORGANIZATION, REDIRECT_URI, SESSION, STAFF, SUBJECT, type IdTokenMode,
} from '../mockProvider.ts'

type Outcome = { name: string, ok: boolean, detail?: string }

async function codeOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise
    return 'accepted'
  }
  catch (error) {
    return error instanceof MoonitoringAuthError ? error.code : `unexpected ${(error as Error).name}`
  }
}

async function run(): Promise<Outcome[]> {
  const outcomes: Outcome[] = []
  const check = (name: string, ok: boolean, detail?: string) => outcomes.push({ name, ok, detail })
  const globals = globalThis as { Buffer?: unknown, process?: unknown }
  check('no Buffer, no process', globals.Buffer === undefined && globals.process === undefined)

  const provider = await createMockProvider()
  const clientWith = (config: Partial<ClientConfig> = {}) => createMoonitoringClient({
    clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, redirectUri: REDIRECT_URI, issuer: provider.issuer, fetch: provider.fetch, ...config,
  })
  const client = clientWith()
  const signIn = async (rewrite: (query: URLSearchParams) => URLSearchParams = query => query, on = client) => {
    const { url, pending } = await on.createAuthorizationRequest()
    return on.handleCallback(pending, rewrite(new URLSearchParams(provider.authorize(url))))
  }

  const tokens = await signIn()
  check('sign-in', tokens.claims?.sub === SUBJECT && provider.knobs.authSeen.at(-1) === 'basic')
  const renewed = await client.refresh(tokens.refreshToken!, { expectedSubject: SUBJECT })
  check('refresh rotation', renewed.refreshToken === 'refresh-1' && await codeOf(client.refresh(tokens.refreshToken!)) === 'oauth')
  await client.revoke(renewed.refreshToken!)
  check('revocation', provider.knobs.revoked.at(-1)?.token === 'refresh-1')
  check('userinfo', (await client.userinfo(renewed.accessToken, SUBJECT)).sub === SUBJECT)

  const state = await codeOf(signIn(query => (query.set('state', 'forged'), query)))
  check('wrong state', state === 'state_mismatch', state)
  const iss = await codeOf(signIn(query => (query.set('iss', 'https://evil.example'), query)))
  check('wrong iss', iss === 'issuer_mismatch', iss)
  const modes: Array<[IdTokenMode, string]> = [
    ['other_key', 'id_token_signature'], ['expired', 'id_token_expired'], ['wrong_nonce', 'id_token_nonce'],
  ]
  for (const [mode, expected] of modes) {
    provider.knobs.idToken = mode
    const code = await codeOf(signIn())
    check(`ID token ${mode}`, code === expected, code)
  }
  provider.knobs.idToken = 'good'

  const person = await signIn()
  provider.knobs.refuseSwitch = true
  let refused: unknown
  await client.switchOrganization(person.refreshToken!, OTHER_ORGANIZATION).catch((error: unknown) => (refused = error))
  const typed = refused as MoonitoringAuthError | undefined
  check('typed refusal', typed?.oauthKind === 'organization_not_admitted' && typed.refusal === 'blocked', typed?.code)
  provider.knobs.refuseSwitch = false
  const switched = await client.switchOrganization(person.refreshToken!, OTHER_ORGANIZATION)
  check('switch of Organization', switched.activeOrganization === OTHER_ORGANIZATION)

  const acting = clientWith({ actAsEndpoint: ACT_AS_ENDPOINT })
  const start = await acting.createAuthorizationRequest({ actAs: SESSION })
  const actAs = (await acting.handleCallback(start.pending, provider.authorizeActAs(start.url))).actAs
  check('Log in as', actAs?.session === SESSION && actAs.actor === STAFF && actAs.subject === SUBJECT)

  let counter = 0
  const gated = clientWith({ headers: async () => ({ 'x-gate': `gate-${++counter}` }) })
  await gated.discover()
  check('header source', provider.knobs.headersSeen.at(-1)?.get('x-gate') === 'gate-1')

  provider.knobs.hang.add('/token')
  const timeout = await codeOf(signIn(query => query, clientWith({ timeoutMs: 50 })))
  check('timeout', timeout === 'timeout', timeout)
  return outcomes
}

export default {
  async fetch(): Promise<Response> {
    try {
      return Response.json(await run())
    }
    catch (error) {
      return Response.json([{ name: 'run', ok: false, detail: `${(error as Error).name}: ${(error as Error).message}` }])
    }
  },
}
