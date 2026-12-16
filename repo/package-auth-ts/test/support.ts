/** What the tests of the newer features share: a client of the mock provider, a sign-in and a refusal. */
import { expect } from 'vitest'
import { createMoonitoringClient, MoonitoringAuthError, type ClientConfig, type MoonitoringClient } from '../src/index.ts'
import { CLIENT_ID, CLIENT_SECRET, REDIRECT_URI, type MockProvider } from './mockProvider.ts'

export function clientOf(provider: MockProvider, config: Partial<ClientConfig> = {}): MoonitoringClient {
  return createMoonitoringClient({
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    redirectUri: REDIRECT_URI,
    issuer: provider.issuer,
    fetch: provider.fetch,
    ...config,
  })
}

/** A person's sign-in up to the callback. */
export async function signIn(provider: MockProvider, client: MoonitoringClient) {
  const { url, pending } = await client.createAuthorizationRequest()
  return client.handleCallback(pending, `${REDIRECT_URI}?${provider.authorize(url)}`)
}

export async function refusal(promise: Promise<unknown>): Promise<MoonitoringAuthError> {
  try {
    await promise
  }
  catch (error) {
    expect(error).toBeInstanceOf(MoonitoringAuthError)
    return error as MoonitoringAuthError
  }
  throw new Error('the call was not refused')
}
