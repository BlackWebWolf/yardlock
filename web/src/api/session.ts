import { SESSION_KEY } from '../mocks/key'
import { ApiError, type Me } from './client'
import type { AuthProvider } from './users'

export const ME_URL = '/api/v1/me'
export const LOGIN_URL = '/auth/login'
export const LOGOUT_URL = '/auth/logout'
export const PROVIDERS_URL = '/auth/providers'
export const PENDING_URL = '/auth/pending'

export type Session = { user: Me } | { user: null; expired: boolean }

/** The signed-in user, or why there is none: a 401 with code session_expired means the session just ended. */
export async function fetchSession(): Promise<Session> {
  const res = await fetch(ME_URL, { credentials: 'same-origin' })
  if (res.status === 401) {
    const body = (await res.json().catch(() => ({}))) as { code?: string }
    return { user: null, expired: body.code === 'session_expired' }
  }
  if (!res.ok) throw new ApiError(res.status, 'internal', res.statusText)
  return { user: (await res.json()) as Me }
}

export async function fetchCurrentUser(): Promise<Me | null> {
  return (await fetchSession()).user
}

export async function fetchProviders(): Promise<AuthProvider[]> {
  const res = await fetch(PROVIDERS_URL, { credentials: 'same-origin' })
  if (!res.ok) throw new ApiError(res.status, 'unavailable', res.statusText)
  return ((await res.json()) as { providers: AuthProvider[] }).providers
}

/** The email this browser just signed in with but has no access for, if the server still remembers it. */
export async function fetchPendingEmail(): Promise<string | null> {
  const res = await fetch(PENDING_URL, { credentials: 'same-origin' }).catch(() => null)
  if (!res?.ok) return null
  const body = (await res.json().catch(() => ({}))) as { email?: unknown }
  return typeof body.email === 'string' ? body.email : null
}

const mock = import.meta.env.MODE === 'mock'

export function loginUrl(path: string, provider?: string): string {
  const p = provider ? `provider=${encodeURIComponent(provider)}&` : ''
  return `${LOGIN_URL}?${p}return_to=${encodeURIComponent(path)}`
}

/** The return path without the login_error the callback may have appended. */
function returnPath(): string {
  const { pathname, search, hash } = window.location
  const q = new URLSearchParams(search)
  q.delete('login_error')
  const s = q.toString()
  return pathname + (s ? `?${s}` : '') + hash
}

export function startLogin(provider?: string): void {
  if (mock) {
    sessionStorage.setItem(SESSION_KEY, '1')
    window.location.assign('/')
    return
  }
  window.location.assign(loginUrl(returnPath(), provider))
}

export async function logout(): Promise<void> {
  await fetch(LOGOUT_URL, { method: 'POST', credentials: 'same-origin', headers: { 'X-Yardlock-CSRF': '1' } })
  window.location.assign('/')
}
