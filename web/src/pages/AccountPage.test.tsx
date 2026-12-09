import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { MeContext } from '../api/me'
import { SESSION_KEY } from '../mocks/key'
import { mockMe } from '../mocks/data'
import { server } from '../test-setup'
import { AccountPage } from './AccountPage'

const renderPage = () =>
  render(
    <MeContext.Provider value={mockMe}>
      <AccountPage />
    </MeContext.Provider>,
  )

describe('AccountPage', () => {
  beforeEach(() => sessionStorage.setItem(SESSION_KEY, 'alice'))
  afterEach(() => {
    vi.unstubAllGlobals()
    sessionStorage.clear()
  })

  it('lists active sessions and marks the current one', async () => {
    renderPage()
    const t = await screen.findByRole('table', { name: 'Active sessions' })
    expect(within(t).getAllByRole('row')).toHaveLength(3)
    expect(within(t).getByRole('rowheader', { name: /Firefox on macOS.*this session/ })).toBeInTheDocument()
    expect(within(t).getByRole('rowheader', { name: 'Chrome on Linux' })).toBeInTheDocument()
    expect(screen.getByText('Alice Example')).toBeInTheDocument()
  })

  it('logs out everywhere with the CSRF header and returns home', async () => {
    let header: string | null = null
    server.use(
      http.post('*/api/v1/me/sessions/revoke-all', ({ request }) => {
        header = request.headers.get('X-Yardlock-CSRF')
        return new HttpResponse(null, { status: 204 })
      }),
    )
    const assign = vi.fn()
    vi.stubGlobal('location', { href: window.location.href, origin: window.location.origin, assign })
    renderPage()
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Log out everywhere' }))
    await vi.waitFor(() => expect(assign).toHaveBeenCalledWith('/'))
    expect(header).toBe('1')
  })

  it('stays put and reports a failed revoke', async () => {
    server.use(http.post('*/api/v1/me/sessions/revoke-all', () => HttpResponse.json({ code: 'unavailable', message: 'x' }, { status: 503 })))
    const assign = vi.fn()
    vi.stubGlobal('location', { href: window.location.href, origin: window.location.origin, assign })
    renderPage()
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Log out everywhere' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not end your sessions.')
    expect(assign).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'Log out everywhere' })).toBeEnabled()
  })

  it('reports a failed session list', async () => {
    server.use(http.get('*/api/v1/me/sessions', () => HttpResponse.json({ code: 'internal', message: 'x' }, { status: 500 })))
    renderPage()
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load your sessions.')
  })
})
