import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, vi } from 'vitest'
import type { Me } from '../api/client'
import { MeContext } from '../api/me'
import { mockMe, MOCK_NOW } from '../mocks/data'
import { server } from '../test-setup'
import { PackagePage } from './PackagePage'

const renderPage = (path: string, me: Me = mockMe) =>
  render(
    <MeContext.Provider value={me}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/packages/:format/:name" element={<PackagePage />} />
        </Routes>
      </MemoryRouter>
    </MeContext.Provider>,
  )

const AWS = '/packages/terraform/hashicorp%2Faws'

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.setSystemTime(new Date(MOCK_NOW))
})
afterEach(() => vi.useRealTimers())

const row = (version: string) => screen.getByRole('row', { name: new RegExp(`^${version.replace('.', '\\.')}`) })

describe('PackagePage', () => {
  it('renders the versions table with caption, headers and per-feed state', async () => {
    renderPage(AWS)
    const table = await screen.findByRole('table', { name: 'Versions of hashicorp/aws' })
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual([
      'Version',
      'Published upstream',
      'State per feed',
      'Scan',
      'Last pulled',
      'Actions',
    ])
    const r = row('5.80.0')
    expect(within(r).getByText('dev').closest('li')).toHaveTextContent('dev: approved, expires 2026-12-15')
    expect(within(r).getByText('pass')).toBeInTheDocument()
    expect(within(r).getByText('59 days ago')).toBeInTheDocument()
    expect(within(r).getAllByText('—')).toHaveLength(1) // last pulled is not available
    expect(within(row('5.82.0')).getByText('critical', { exact: false })).toBeInTheDocument()
    expect(within(row('5.60.0')).getByText('Not scanned')).toBeInTheDocument()
  })

  it('lists aliases with their current digest', async () => {
    renderPage(AWS)
    const t = await screen.findByRole('table', { name: /Aliases of hashicorp\/aws/ })
    expect(within(t).getByRole('rowheader', { name: 'latest' })).toBeInTheDocument()
    expect(within(t).getByText(/^sha256:b2b2/)).toBeInTheDocument()
  })

  it('labels npm aliases as dist-tags', async () => {
    renderPage('/packages/npm/lodash')
    expect(await screen.findByRole('heading', { name: 'Dist-tags' })).toBeInTheDocument()
  })

  it('shows Revoke only where the caller approves every active feed', async () => {
    renderPage(AWS)
    await screen.findByRole('table', { name: 'Versions of hashicorp/aws' })
    expect(screen.getByRole('button', { name: 'Revoke version 5.80.0' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Revoke version 5.81.0' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Revoke version 5.79.0' })).not.toBeInTheDocument() // infra feed
    expect(screen.queryByRole('button', { name: 'Revoke version 5.70.0' })).not.toBeInTheDocument() // already revoked
  })

  it('shows Revoke to incident revokers in any feed', async () => {
    renderPage(AWS, { ...mockMe, approver_feeds: [], revoker: true })
    await screen.findByRole('table', { name: 'Versions of hashicorp/aws' })
    expect(screen.getByRole('button', { name: 'Revoke version 5.79.0' })).toBeInTheDocument() // infra feed
    expect(screen.getByRole('button', { name: 'Revoke version 5.81.0' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Revoke version 5.70.0' })).not.toBeInTheDocument() // already revoked
  })

  it('hides Revoke for non-approvers and offers requests for requestable versions', async () => {
    renderPage(AWS, { ...mockMe, approver_feeds: [] })
    await screen.findByRole('table', { name: 'Versions of hashicorp/aws' })
    expect(screen.queryByRole('button', { name: /^Revoke/ })).not.toBeInTheDocument()
    const link = screen.getByRole('link', { name: 'Request version 5.60.0' })
    expect(link).toHaveAttribute('href', '/requests/new?format=terraform&package=hashicorp%2Faws&version=5.60.0')
    expect(screen.queryByRole('link', { name: 'Request version 5.80.0' })).not.toBeInTheDocument()
  })

  it('requires a reason, sends the CSRF header and shows the success state', async () => {
    let csrf: string | null = null
    let body: unknown
    server.use(
      http.post('*/api/v1/versions/:id/revoke', async ({ request }) => {
        csrf = request.headers.get('X-Yardlock-CSRF')
        body = await request.json()
        return HttpResponse.json({ ...JSON.parse('{"id":12,"format":"terraform","package":"hashicorp/aws","version":"5.81.0"}'), state: 'revoked', feeds: [] })
      }),
    )
    const user = userEvent.setup()
    renderPage(AWS)
    const opener = await screen.findByRole('button', { name: 'Revoke version 5.81.0' })
    await user.click(opener)

    const dialog = screen.getByRole('dialog', { name: 'Revoke 5.81.0' })
    expect(screen.getByLabelText('Reason (required)')).toHaveFocus()
    await user.click(within(dialog).getByRole('button', { name: 'Revoke version' }))
    expect(within(dialog).getByRole('alert')).toHaveTextContent('A reason is required.')
    expect(csrf).toBeNull()

    await user.type(screen.getByLabelText('Reason (required)'), 'CVE-2026-1234')
    await user.click(within(dialog).getByRole('button', { name: 'Revoke version' }))

    expect(await screen.findByText('Version 5.81.0 revoked.')).toHaveFocus()
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(csrf).toBe('1')
    expect(body).toEqual({ reason: 'CVE-2026-1234' })
    expect(screen.queryByRole('button', { name: 'Revoke version 5.81.0' })).not.toBeInTheDocument()
  })

  it('traps focus, closes on Escape and returns focus to the opener', async () => {
    const user = userEvent.setup()
    renderPage(AWS)
    const opener = await screen.findByRole('button', { name: 'Revoke version 5.80.0' })
    await user.click(opener)
    const dialog = screen.getByRole('dialog')
    await user.tab()
    expect(within(dialog).getByRole('button', { name: 'Cancel' })).toHaveFocus()
    await user.tab()
    expect(within(dialog).getByRole('button', { name: 'Revoke version' })).toHaveFocus()
    await user.tab()
    expect(screen.getByLabelText('Reason (required)')).toHaveFocus() // wrapped, not escaped
    await user.keyboard('{Escape}')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(opener).toHaveFocus()
  })

  it('surfaces a server error inside the dialog', async () => {
    server.use(
      http.post('*/api/v1/versions/:id/revoke', () =>
        HttpResponse.json({ code: 'invalid_transition', message: 'version is revoked' }, { status: 409 }),
      ),
    )
    const user = userEvent.setup()
    renderPage(AWS)
    await user.click(await screen.findByRole('button', { name: 'Revoke version 5.80.0' }))
    await user.type(screen.getByLabelText('Reason (required)'), 'x')
    await user.click(screen.getByRole('button', { name: 'Revoke version' }))
    expect(await screen.findByText('version is revoked')).toBeInTheDocument()
    expect(screen.getByRole('dialog')).toBeInTheDocument()
  })

  it('shows an error for an unknown package', async () => {
    renderPage('/packages/npm/nope')
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load versions.')
  })
})
