import { SESSION_KEY } from '../mocks/key'
import { ApiError, type Principal } from './client'

export const ME_URL = '/api/v1/me'
export const LOGIN_URL = '/auth/login'
export const LOGOUT_URL = '/auth/logout'

export async function fetchCurrentUser(): Promise<Principal | null> {
  const res = await fetch(ME_URL, { credentials: 'same-origin' })
  if (res.status === 401) return null
  if (!res.ok) throw new ApiError(res.status, 'internal', res.statusText)
  return (await res.json()) as Principal
}

// Kept so App.tsx (outside this change's scope) keeps compiling; remove with its next edit.
export const fetchCurrentUserPlaceholder = fetchCurrentUser

const mock = import.meta.env.MODE === 'mock'

export function loginUrl(path: string): string {
  return `${LOGIN_URL}?return_to=${encodeURIComponent(path)}`
}

export function startLogin(): void {
  if (mock) {
    sessionStorage.setItem(SESSION_KEY, '1')
    window.location.assign('/')
    return
  }
  const { pathname, search, hash } = window.location
  window.location.assign(loginUrl(pathname + search + hash))
}

export async function logout(): Promise<void> {
  await fetch(LOGOUT_URL, { method: 'POST', credentials: 'same-origin', headers: { 'X-Yardlock-CSRF': '1' } })
  window.location.assign('/')
}
