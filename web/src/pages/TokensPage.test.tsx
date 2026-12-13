import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { SESSION_KEY } from '../mocks/key'
import { server } from '../test-setup'
import { TokensPage } from './TokensPage'

describe('TokensPage', () => {
  beforeEach(() => sessionStorage.setItem(SESSION_KEY, 'alice'))
  afterEach(() => sessionStorage.clear())

  it('lists own tokens with prefix, dates and expired state', async () => {
    render(<TokensPage />)
    const t = await screen.findByRole('table', { name: 'Your tokens' })
    const rows = within(t).getAllByRole('row')
    expect(rows).toHaveLength(3)
    expect(within(rows[1]).getByRole('rowheader')).toHaveTextContent('old terraform')
    expect(rows[1]).toHaveTextContent('expired')
    expect(rows[2]).toHaveTextContent('ylk_3fK9qa…')
    expect(rows[2]).toHaveTextContent('2026-12-08 11:40 UTC')
    expect(t).not.toHaveTextContent('bob ci')
  })

  it('creates a token, shows the secret once with snippets, then lists it', async () => {
    let body: unknown
    let csrf: string | null = null
    server.events.on('request:start', async ({ request }) => {
      if (request.method === 'POST' && request.url.endsWith('/api/v1/me/tokens')) {
        body = await request.clone().json()
        csrf = request.headers.get('X-Yardlock-CSRF')
      }
    })
    const user = userEvent.setup()
    render(<TokensPage />)
    await screen.findByRole('table', { name: 'Your tokens' })
    await user.click(screen.getByRole('button', { name: 'Create token' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Give the token a name')
    await user.type(screen.getByLabelText('Name'), 'laptop go')
    await user.selectOptions(screen.getByLabelText('Expires after'), '30')
    await user.click(screen.getByRole('button', { name: 'Create token' }))

    const dialog = await screen.findByRole('dialog', { name: 'Token “laptop go” created' })
    const secret = (within(dialog).getByLabelText('Token') as HTMLInputElement).value
    expect(secret).toMatch(/^ylk_[0-9A-Za-z]{43}$/)
    expect(dialog).toHaveTextContent(`export YARDLOCK_TOKEN=${secret}`)
    expect(dialog).toHaveTextContent('yardlock setup <npm|go|terraform|helm|docker> --feed <feed>')
    expect(dialog).toHaveTextContent('cannot show it again')
    expect(body).toEqual({ name: 'laptop go', expires_in_days: 30 })
    expect(csrf).toBe('1')
    server.events.removeAllListeners()

    await user.click(within(dialog).getByRole('button', { name: 'Done' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    const t = screen.getByRole('table', { name: 'Your tokens' })
    expect(await within(t).findByRole('rowheader', { name: 'laptop go' })).toBeInTheDocument()
    expect(document.body).not.toHaveTextContent(secret)
  })

  it('explains the active-token limit', async () => {
    server.use(http.post('*/api/v1/me/tokens', () => HttpResponse.json({ code: 'too_many_tokens', message: 'x' }, { status: 409 })))
    const user = userEvent.setup()
    render(<TokensPage />)
    await user.type(await screen.findByLabelText('Name'), 'one more')
    await user.click(screen.getByRole('button', { name: 'Create token' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('maximum number of active tokens')
  })

  it('revokes a token after confirmation', async () => {
    const user = userEvent.setup()
    render(<TokensPage />)
    const t = await screen.findByRole('table', { name: 'Your tokens' })
    await user.click(within(t).getByRole('button', { name: 'Revoke laptop npm' }))
    const dialog = screen.getByRole('dialog', { name: 'Revoke “laptop npm”' })
    expect(dialog).toHaveTextContent('stops working at once')
    await user.click(within(dialog).getByRole('button', { name: 'Revoke token' }))
    expect(await screen.findByText(/Revoked “laptop npm”/)).toBeInTheDocument()
    expect(within(screen.getByRole('table', { name: 'Your tokens' })).queryByText('laptop npm')).not.toBeInTheDocument()
  })

  it('shows an empty state and a load error', async () => {
    server.use(http.get('*/api/v1/me/tokens', () => HttpResponse.json({ tokens: [] })))
    const { unmount } = render(<TokensPage />)
    expect(await screen.findByText('No tokens yet')).toBeInTheDocument()
    unmount()
    server.use(http.get('*/api/v1/me/tokens', () => HttpResponse.json({ code: 'unavailable', message: 'x' }, { status: 503 })))
    render(<TokensPage />)
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load your tokens.')
  })
})
