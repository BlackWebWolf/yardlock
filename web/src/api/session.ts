import { SESSION_KEY } from '../mocks/key'
import { ApiError, type Principal } from './client'

// CONTRACT GAP: api/openapi.yaml has no "current user" endpoint, no login route and no logout route.
// These three placeholders assume GET /api/v1/me (returns Principal, 401 when anonymous),
// GET /auth/login and POST /auth/logout. Replace once the spec defines them.
export const PLACEHOLDER_ME_URL = '/api/v1/me'
export const PLACEHOLDER_LOGIN_URL = '/auth/login'
export const PLACEHOLDER_LOGOUT_URL = '/auth/logout'

export async function fetchCurrentUserPlaceholder(): Promise<Principal | null> {
  const res = await fetch(PLACEHOLDER_ME_URL, { credentials: 'same-origin' })
  if (res.status === 401) return null
  if (!res.ok) throw new ApiError(res.status, 'internal', res.statusText)
  return (await res.json()) as Principal
}

const mock = import.meta.env.MODE === 'mock'

export function startLogin(): void {
  if (mock) {
    sessionStorage.setItem(SESSION_KEY, '1')
    window.location.assign('/')
    return
  }
  window.location.assign(PLACEHOLDER_LOGIN_URL)
}

export async function logout(): Promise<void> {
  await fetch(PLACEHOLDER_LOGOUT_URL, { method: 'POST', credentials: 'same-origin' })
  window.location.assign('/')
}
