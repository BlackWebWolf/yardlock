import { ApiError, makeClient, type Schemas } from './client'

export type APIToken = Schemas['APIToken']

const client = makeClient()
const CSRF = { 'X-Yardlock-CSRF': '1' }

function unwrap<T>({ data, error, response }: { data?: T; error?: unknown; response: Response }): T {
  if (error !== undefined || data === undefined) {
    const e = (error ?? {}) as Partial<Schemas['Error']>
    throw new ApiError(response.status, e.code ?? 'internal', e.message ?? response.statusText, e.request_id)
  }
  return data
}

export async function listMyTokens(signal?: AbortSignal): Promise<APIToken[]> {
  return unwrap(await client.GET('/me/tokens', { signal })).tokens
}

/** Returns the new token and its secret, which the server never shows again. */
export async function createMyToken(name: string, expiresInDays: number): Promise<{ token: APIToken; secret: string }> {
  return unwrap(await client.POST('/me/tokens', { body: { name, expires_in_days: expiresInDays }, headers: CSRF }))
}

export async function revokeMyToken(id: number): Promise<APIToken> {
  return unwrap(await client.POST('/me/tokens/revoke', { body: { id }, headers: CSRF })).token
}

export async function listUserTokens(subject: string, signal?: AbortSignal): Promise<APIToken[]> {
  return unwrap(await client.GET('/admin/tokens', { params: { query: { subject } }, signal })).tokens
}

export async function adminRevokeToken(id: number, reason: string): Promise<APIToken> {
  return unwrap(await client.POST('/admin/tokens/revoke', { body: reason ? { id, reason } : { id }, headers: CSRF })).token
}
