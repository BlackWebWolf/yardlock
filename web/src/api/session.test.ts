import { http, HttpResponse } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { server } from '../test-setup'
import { fetchCurrentUser, loginUrl, logout } from './session'

describe('session', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('returns null on 401 from /me', async () => {
    server.use(http.get('*/api/v1/me', () => HttpResponse.json({ code: 'unauthenticated', message: 'x' }, { status: 401 })))
    expect(await fetchCurrentUser()).toBeNull()
  })

  it('encodes the current path as return_to', () => {
    expect(loginUrl('/requests/5?tab=a&b=c#x')).toBe('/auth/login?return_to=%2Frequests%2F5%3Ftab%3Da%26b%3Dc%23x')
  })

  it('sends the CSRF header on logout and returns home', async () => {
    let header: string | null = null
    server.use(
      http.post('*/auth/logout', ({ request }) => {
        header = request.headers.get('X-Yardlock-CSRF')
        return new HttpResponse(null, { status: 204 })
      }),
    )
    const assign = vi.fn()
    vi.stubGlobal('location', { href: window.location.href, origin: window.location.origin, assign })
    await logout()
    expect(header).toBe('1')
    expect(assign).toHaveBeenCalledWith('/')
  })
})
