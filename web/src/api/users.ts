import { ApiError, makeClient, type Schemas } from './client'

export type AdminUser = Schemas['AdminUser']
export type AdminUserList = Schemas['AdminUserList']
export type AdminUserGroup = Schemas['AdminUserGroup']
export type UserEvent = Schemas['UserEvent']
export type GroupChange = Schemas['GroupChange']
export type AuthProvider = Schemas['AuthProvider']
export type AccessRequest = Schemas['AccessRequest']
export type AccessGrant = Schemas['AccessGrant']

const client = makeClient()
const CSRF = { 'X-Yardlock-CSRF': '1' }

function unwrap<T>({ data, error, response }: { data?: T; error?: unknown; response: Response }): T {
  if (error !== undefined || data === undefined) {
    const e = (error ?? {}) as Partial<Schemas['Error']>
    throw new ApiError(response.status, e.code ?? 'internal', e.message ?? response.statusText, e.request_id)
  }
  return data
}

export async function listUsers(q: string, signal?: AbortSignal): Promise<AdminUserList> {
  const query = q ? { q, limit: 200 } : { limit: 200 }
  return unwrap(await client.GET('/admin/users', { params: { query }, signal }))
}

export async function listUserEvents(user: { provider: string; email: string; subject?: string }, signal?: AbortSignal): Promise<UserEvent[]> {
  const query = { provider: user.provider, ...(user.email ? { email: user.email } : {}), ...(user.subject ? { subject: user.subject } : {}) }
  return unwrap(await client.GET('/admin/users/events', { params: { query }, signal })).events
}

export async function listAccessRequests(signal?: AbortSignal): Promise<AccessRequest[]> {
  return unwrap(await client.GET('/admin/users/access-requests', { signal })).requests
}

export async function grantAccess(body: AccessGrant): Promise<AdminUser> {
  return unwrap(await client.POST('/admin/users/access-requests/grant', { body, headers: CSRF })).user
}

export async function dismissAccess(provider: string, subject: string, reason: string): Promise<void> {
  const { error, response } = await client.POST('/admin/users/access-requests/dismiss', { body: { provider, subject, reason }, headers: CSRF })
  if (error !== undefined || !response.ok) {
    const e = (error ?? {}) as Partial<Schemas['Error']>
    throw new ApiError(response.status, e.code ?? 'internal', e.message ?? response.statusText, e.request_id)
  }
}

export async function changeGroup(action: 'assign' | 'remove', body: GroupChange): Promise<AdminUser> {
  const res =
    action === 'assign'
      ? await client.POST('/admin/users/groups/assign', { body, headers: CSRF })
      : await client.POST('/admin/users/groups/remove', { body, headers: CSRF })
  return unwrap(res).user
}
