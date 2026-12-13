import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach } from 'vitest'
import { MeContext } from '../api/me'
import { buildRequests, mockUsers, seedVersions } from '../mocks/data'
import { SESSION_KEY } from '../mocks/key'
import { server } from '../test-setup'
import { RequestDetailPage } from './RequestDetailPage'

const renderAs = (user: keyof typeof mockUsers, id: number) => {
  sessionStorage.setItem(SESSION_KEY, user)
  return render(
    <MeContext.Provider value={mockUsers[user]}>
      <MemoryRouter initialEntries={[`/requests/${id}`]}>
        <Routes>
          <Route path="/requests/:id" element={<RequestDetailPage />} />
        </Routes>
      </MemoryRouter>
    </MeContext.Provider>,
  )
}

beforeEach(() => sessionStorage.clear())
afterEach(() => sessionStorage.clear())

describe('RequestDetailPage', () => {
  it('renders items, per-item status and scan evidence with unsigned indicator', async () => {
    renderAs('bob', 101)
    const items = await screen.findByRole('table', { name: 'Items of request 101' })
    expect(within(items).getAllByRole('row')).toHaveLength(3)
    expect(within(items).getAllByText('pending')).toHaveLength(2)
    expect(screen.getByRole('table', { name: 'Findings for hashicorp/aws 5.82.0' })).toBeInTheDocument()
    expect(screen.getByText(/Unsigned/)).toBeInTheDocument()
    // Requester is not an approver: no decide button.
    expect(screen.queryByRole('button', { name: /^Decide/ })).not.toBeInTheDocument()
  })

  it('says when an approved item\'s version was revoked since', async () => {
    renderAs('bob', 92)
    const items = await screen.findByRole('table', { name: 'Items of request 92' })
    const r = within(items).getAllByRole('row')[1]
    expect(r).toHaveTextContent('approved earlier')
    expect(r).toHaveTextContent('version now revoked')
    expect(r.querySelector('.tone-ok')).toBeNull()
    expect(screen.getByTestId('request-status')).toHaveTextContent('revoked')
  })

  it('shows a rejected request as rejected, never green', async () => {
    renderAs('bob', 93)
    await screen.findByRole('heading', { name: 'Request #93' })
    const status = screen.getByTestId('request-status')
    expect(status).toHaveTextContent('rejected')
    expect(status.querySelector('.chip')).toHaveClass('tone-danger')
    expect(screen.getByTestId('request-stage')).toHaveTextContent('decided')
    expect(document.querySelector('.tone-ok')).toBeNull()
    const key = screen.getByText('key ed25519:4796b7e1')
    expect(key).toHaveAttribute('title', expect.stringMatching(/^ed25519:4796b7e1[0-9a-f]{56}$/))
    expect(screen.getByText('Signed, verified')).not.toHaveClass('tone-ok')
  })

  it('shows a mixed request as partly approved', async () => {
    renderAs('bob', 94)
    await screen.findByRole('heading', { name: 'Request #94' })
    const status = screen.getByTestId('request-status')
    expect(status).toHaveTextContent('partly approved: 1 of 3')
    expect(status.querySelector('.chip')).toHaveClass('tone-warn')
  })

  it('shows an approved request in green', async () => {
    renderAs('bob', 91)
    await screen.findByRole('heading', { name: 'Request #91' })
    expect(screen.getByTestId('request-status').querySelector('.chip')).toHaveClass('tone-ok')
  })

  it('offers decide to approvers but never on their own request', async () => {
    const { unmount } = renderAs('alice', 101)
    expect(await screen.findByRole('button', { name: 'Decide hashicorp/aws 5.82.0' })).toBeInTheDocument()
    unmount()
    renderAs('alice', 103)
    await screen.findByRole('heading', { name: 'Request #103' })
    expect(screen.queryByRole('button', { name: /^Decide/ })).not.toBeInTheDocument()
  })

  it('adds a comment to the thread', async () => {
    renderAs('carol', 102)
    const user = userEvent.setup()
    await screen.findByRole('heading', { name: 'Request #102' })
    await user.click(screen.getByRole('button', { name: 'Post comment' }))
    expect(await screen.findByText('A comment cannot be empty.')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Add a comment'), 'Looks fine')
    await user.click(screen.getByRole('button', { name: 'Post comment' }))
    const list = await screen.findByRole('list', { name: 'Activity' })
    const entry = (await within(list).findByText('Looks fine')).closest('li')!
    expect(entry).toHaveTextContent('Carol Ops commented')
  })

  it('shows the human version and opens the scan details of an item', async () => {
    renderAs('alice', 101)
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Scan details for hashicorp/aws 5.82.0' }))
    const drawer = await screen.findByRole('dialog', { name: 'Scans of hashicorp/aws 5.82.0' })
    expect(await within(drawer).findByRole('table', { name: /trivy findings/ })).toHaveTextContent('CVE-2026-1001')
  })

  it('offers promotion where the feed promotes_from and the user approves the target', async () => {
    // Request 90: versions approved in dev and prod already, 12 only in dev (request 91).
    renderAs('alice', 91)
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Promote hashicorp/aws 5.81.0 to prod' }))
    expect(await screen.findByText('hashicorp/aws 5.81.0 promoted to prod.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Promote/ })).not.toBeInTheDocument()
  })

  it('reports a promotion the target feed sends to review', async () => {
    server.use(
      http.post('*/api/v1/versions/:id/promote', () =>
        HttpResponse.json(
          { id: 777, requester: { subject: 'oidc:alice@example.com', kind: 'user' }, reason: 'promotion dev -> prod needs review',
            feeds: ['prod'], items: [], status: 'needs_review', created_at: '2026-12-08T12:00:00Z', updated_at: '2026-12-08T12:00:00Z' },
          { status: 202 },
        ),
      ),
    )
    renderAs('alice', 91)
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Promote hashicorp/aws 5.81.0 to prod' }))
    expect(
      await screen.findByText('hashicorp/aws 5.81.0 needs review before entering prod: sent as request #777.'),
    ).toBeInTheDocument()
  })

  it('shows the break-glass badge, and kind and expiry of seed requests, from typed fields', async () => {
    const first = renderAs('alice', 104)
    const bg = await screen.findByText('Kind')
    expect(bg.nextElementSibling).toHaveTextContent('break-glass')
    expect(screen.getByText('INC-4711 prod outage, patched lodash needed now')).toBeInTheDocument()
    first.unmount()
    renderAs('alice', 105)
    const kind = await screen.findByText('Kind')
    expect(kind.nextElementSibling).toHaveTextContent('seed')
    expect(screen.getByText('Expires').nextElementSibling).toHaveTextContent('2027-06-01')
  })

  it('shows no kind row for a normal request', async () => {
    renderAs('alice', 101)
    await screen.findByText('Request #101')
    expect(screen.queryByText('Kind')).not.toBeInTheDocument()
  })

  it("shows a chain request feed by feed and offers each step only to that feed's approvers", async () => {
    const base = buildRequests(seedVersions()).find((r) => r.id === 101)!
    const [a] = base.items
    const chain = {
      ...base,
      id: 500,
      feeds: ['dev', 'prod'],
      target: 'prod',
      items: [
        { ...a, id: 5001, feed: 'dev', status: 'approved' as const, version: { ...a.version, state: 'approved' as const } },
        { ...a, id: 5002, feed: 'prod', status: 'pending' as const, version: { ...a.version, state: 'approved' as const } },
      ],
      chains: [
        {
          version_id: a.version.id,
          steps: [
            { feed: 'dev', state: 'approved' as const, item_id: 5001, until: null, approver_groups: ['dev-approvers'] },
            { feed: 'prod', state: 'in_review' as const, item_id: 5002, until: null, approver_groups: ['platform-approvers'] },
          ],
        },
      ],
    }
    server.use(http.get('*/api/v1/requests/500', () => HttpResponse.json(chain)))
    const first = renderAs('alice', 500)
    const steps = await screen.findByRole('list', { name: 'Promotion chain per version' })
    expect(steps).toHaveTextContent('dev approved')
    expect(steps).toHaveTextContent('prod in review for platform-approvers')
    expect(screen.getByTestId('request-target')).toHaveTextContent('prod')
    expect(screen.getAllByRole('button', { name: /^Decide/ })).toHaveLength(1)
    first.unmount()
    renderAs('carol', 500)
    await screen.findByRole('list', { name: 'Promotion chain per version' })
    expect(screen.queryByRole('button', { name: /^Decide/ })).not.toBeInTheDocument()
  })
})
