import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, vi } from 'vitest'
import type { Me } from '../api/client'
import { MeContext } from '../api/me'
import { mockMe, mockScanRuns, mockUsers, MOCK_NOW } from '../mocks/data'
import { SESSION_KEY } from '../mocks/key'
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
const RUBY = '/packages/oci/docker.io%2Flibrary%2Fruby'

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.setSystemTime(new Date(MOCK_NOW))
})
afterEach(() => {
  vi.useRealTimers()
  sessionStorage.clear()
})

const row = (version: string) => screen.getByRole('row', { name: new RegExp(`^${version.replace('.', '\\.')}`) })

describe('PackagePage', () => {
  it('renders the versions table with caption, headers and per-feed state', async () => {
    renderPage(AWS)
    const table = await screen.findByRole('table', { name: 'Versions of hashicorp/aws' })
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual([
      'Version',
      'Published',
      'Feeds',
      'Scan',
      'Actions',
    ])
    const r = row('5.80.0')
    expect(r).toHaveTextContent('dev: approved')
    expect(r).toHaveTextContent('prod: approved')
    expect(r).toHaveTextContent('infra: not approved')
    expect(r).toHaveTextContent('approval expires 2026-12-15')
    expect(within(r).getByText('pass')).toBeInTheDocument()
    expect(within(r).getByText('59 days ago')).toBeInTheDocument()
    expect(within(row('5.82.0')).getByText('critical', { exact: false })).toBeInTheDocument()
    expect(within(row('5.60.0')).getByText('Not scanned')).toBeInTheDocument()
  })

  it('does not show an expired version as approved in the feeds it was approved in', async () => {
    sessionStorage.setItem(SESSION_KEY, 'alice')
    renderPage('/packages/npm/%40types%2Fnode')
    await screen.findByRole('table', { name: 'Versions of @types/node' })
    const r = row('22.9.0')
    expect(r).toHaveTextContent('dev: approval not in force')
    expect(r).not.toHaveTextContent('dev: approved')
    expect(r).not.toHaveTextContent('approval expires')
    expect(within(r).getByRole('button', { name: 'Request for dev' })).toBeInTheDocument()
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

  it('leads OCI versions with the tag, keeps the digest secondary and shows platforms and the date source', async () => {
    renderPage(RUBY)
    const versions = await screen.findByRole('table', { name: /Versions of/ })
    const r = within(versions).getByRole('row', { name: /^3\.4-slim/ })
    expect(within(r).getByRole('rowheader')).toHaveTextContent(/^3\.4-slimsha256:5d5d/)
    expect(within(r).getByText('linux/arm64/v8')).toBeInTheDocument()
    expect(within(r).getByText(/image created/)).toBeInTheDocument()
    expect(within(r).getByText('unverified')).toBeInTheDocument()
    expect(within(r).getByRole('button', { name: 'Copy digest' })).toBeInTheDocument()
    const untagged = screen.getByRole('row', { name: /^sha256:6e6e6e6e6e6e/ })
    expect(within(untagged).getByText('platform sha256:7a7a7a7a7a7a')).toBeInTheDocument() // fetched before platforms had os/arch
  })

  it('pages the rest of a run’s findings', async () => {
    const run = mockScanRuns[72][0]
    server.use(
      http.get('*/api/v1/versions/72/scans', () =>
        HttpResponse.json({ items: [{ ...run, findings: run.findings.slice(0, 3), findings_next_cursor: '3' }] }),
      ),
    )
    const user = userEvent.setup()
    renderPage(RUBY)
    await user.click(await screen.findByRole('button', { name: 'Scan details for 3.4-slim: fail' }))
    const drawer = await screen.findByRole('dialog', { name: /3\.4-slim/ })
    const table = await within(drawer).findByRole('table', { name: /trivy findings/ })
    expect(within(table).getAllByRole('row')).toHaveLength(4)
    expect(within(drawer).getByText('Showing 3 of 7')).toBeInTheDocument()
    await user.click(within(drawer).getByRole('button', { name: 'Load more findings' }))
    await vi.waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(8))
    expect(within(drawer).queryByRole('button', { name: 'Load more findings' })).not.toBeInTheDocument()
  })

  it('opens the scan drawer with findings sorted by severity, signature and scanner errors', async () => {
    const user = userEvent.setup()
    renderPage(RUBY)
    await user.click(await screen.findByRole('button', { name: 'Scan details for 3.4-slim: fail' }))
    const drawer = await screen.findByRole('dialog', { name: 'Scans of docker.io/library/ruby 3.4-slim' })
    const table = await within(drawer).findByRole('table', { name: /trivy findings/ })
    const first = () => within(table).getAllByRole('row')[1]
    expect(first()).toHaveTextContent('CVE-2026-2100')
    expect(first()).toHaveTextContent('3.0.16-1')
    await user.click(within(table).getByRole('button', { name: /Severity/ }))
    expect(first()).toHaveTextContent('low')
    expect(within(drawer).getByText('Signed, verified')).toBeInTheDocument()
    expect(within(drawer).getByText(/database download timed out/)).toBeInTheDocument()
  })

  it('promotes from the row; a policy miss becomes a review request and says so', async () => {
    sessionStorage.setItem(SESSION_KEY, 'alice')
    const user = userEvent.setup()
    renderPage(RUBY)
    const versions = await screen.findByRole('table', { name: /Versions of/ })
    const r = within(versions).getByRole('row', { name: /^3\.4-slim/ })
    await user.click(within(r).getByRole('button', { name: 'Promote to prod' }))
    const dialog = screen.getByRole('dialog', { name: 'Promote to prod: docker.io/library/ruby 3.4-slim' })
    await user.click(within(dialog).getByRole('button', { name: 'Promote to prod' }))
    expect(within(dialog).getByRole('alert')).toHaveTextContent('A reason is required.')
    await user.type(within(dialog).getByLabelText('Reason (required)'), 'Ruby 3.4 rollout')
    await user.click(within(dialog).getByRole('button', { name: 'Promote to prod' }))
    expect(await screen.findByText(/did not pass the prod policy, so it was sent for review as request #\d+\./)).toHaveFocus()
  })

  it('requests a version into the next feed from the row', async () => {
    sessionStorage.setItem(SESSION_KEY, 'bob')
    const user = userEvent.setup()
    renderPage(AWS, mockUsers.bob)
    const r = await screen.findByRole('row', { name: /^5\.60\.0/ })
    await user.click(within(r).getByRole('button', { name: 'Request for dev' }))
    await user.type(screen.getByLabelText('Reason (required)'), 'needed')
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Request for dev' }))
    expect(await screen.findByText(/hashicorp\/aws 5\.60\.0 requested for dev as request #\d+\./)).toBeInTheDocument()
  })

  it('shows which clients pulled the package, by version and feed', async () => {
    server.use(
      http.get('*/api/v1/packages/:format/:name/usage', () =>
        HttpResponse.json({
          format: 'terraform',
          name: 'hashicorp/aws',
          since: '2026-09-09T12:00:00Z',
          clients: 2,
          items: [
            { version_id: 1, version: '5.0.0', feed: 'prod', client: 'gitlab:project/41', client_name: 'platform/infra-live', first_pulled_at: '2026-10-01T08:00:00Z', last_pulled_at: '2026-12-07T09:00:00Z', pulls: 40 },
            { version_id: 1, version: '5.0.0', feed: 'prod', client: null, client_name: null, first_pulled_at: '2026-10-01T08:00:00Z', last_pulled_at: '2026-12-06T09:00:00Z', pulls: 3 },
          ],
        }),
      ),
    )
    renderPage(AWS)
    const table = await screen.findByRole('table', { name: 'Used by' })
    const rows = within(table).getAllByRole('row')
    expect(rows[1]).toHaveTextContent('platform/infra-live')
    expect(rows[1]).toHaveTextContent('gitlab:project/41')
    expect(rows[1]).toHaveTextContent('2026-12-07')
    expect(rows[2]).toHaveTextContent('anonymous')
    expect(screen.getByText('2 clients in the last 90 days')).toBeInTheDocument()
  })
})

