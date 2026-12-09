import { ApiError, makeClient, type Schemas } from './client'

export type AdminUser = Schemas['AdminUser']
export type AdminUserList = Schemas['AdminUserList']
export type AdminUserGroup = Schemas['AdminUserGroup']
export type UserEvent = Schemas['UserEvent']
export type GroupChange = Schemas['GroupChange']
export type AuthProvider = Schemas['AuthProvider']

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

export async function listUserEvents(provider: string, email: string, signal?: AbortSignal): Promise<UserEvent[]> {
  return unwrap(await client.GET('/admin/users/events', { params: { query: { provider, email } }, signal })).events
}

export async function changeGroup(action: 'assign' | 'remove', body: GroupChange): Promise<AdminUser> {
  const res =
    action === 'assign'
      ? await client.POST('/admin/users/groups/assign', { body, headers: CSRF })
      : await client.POST('/admin/users/groups/remove', { body, headers: CSRF })
  return unwrap(res).user
}
