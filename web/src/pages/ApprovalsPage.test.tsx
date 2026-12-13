import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, vi } from 'vitest'
import type { Me } from '../api/client'
import { MeContext } from '../api/me'
import { decideBehindBack } from '../mocks/handlers'
import { SESSION_KEY } from '../mocks/key'
import { mockUsers } from '../mocks/data'
import { server } from '../test-setup'
import { ApprovalsPage } from './ApprovalsPage'

const renderAs = (user: keyof typeof mockUsers) => {
  sessionStorage.setItem(SESSION_KEY, user)
  const me: Me = mockUsers[user]
  return render(
    <MeContext.Provider value={me}>
      <MemoryRouter>
        <ApprovalsPage />
      </MemoryRouter>
    </MeContext.Provider>,
  )
}

afterEach(() => sessionStorage.clear())
beforeEach(() => sessionStorage.clear())

describe('ApprovalsPage', () => {
  it('lists the queue from /approvals/queue with outcome, scan and kind, and never fetches request lists', async () => {
    const lists = vi.fn()
    server.use(http.get('*/api/v1/requests', () => (lists(), HttpResponse.json({ items: [] }))))
    renderAs('alice')
    const table = await screen.findByRole('table', { name: /awaiting a decision/ })
    expect(within(table).getByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' })).toBeInTheDocument()
    const row = within(table).getByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' }).closest('tr')!
    expect(row).toHaveTextContent('needs review')
    expect(row).toHaveTextContent('fail')
    expect(row).toHaveTextContent('3 findings, max critical')
    expect(within(table).queryByText(/Your request/)).not.toBeInTheDocument()
    expect(lists).not.toHaveBeenCalled()
  })

  it('marks break-glass and seed requests in the queue', async () => {
    renderAs('alice')
    const table = await screen.findByRole('table', { name: /awaiting a decision/ })
    const breakGlass = within(table).getByRole('button', { name: /^Review .* in request 104$/ }).closest('tr')!
    expect(within(breakGlass).getByText('break-glass')).toBeInTheDocument()
    const seed = within(table).getByRole('button', { name: /^Review .* in request 105$/ }).closest('tr')!
    expect(within(seed).getByText('seed')).toBeInTheDocument()
    expect(seed).toHaveTextContent('expires 2027-06-01')
  })

  it('shows requests only to their approvers and never to their requester', async () => {
    renderAs('carol') // approves dev only: sees the dev seed request, not the prod ones, and not her own break-glass request
    const table = await screen.findByRole('table', { name: /awaiting a decision/ })
    expect(within(table).getAllByRole('button', { name: /^Review / })).toHaveLength(1)
    expect(within(table).getByRole('button', { name: /in request 105$/ })).toBeInTheDocument()
    expect(within(table).queryByRole('button', { name: /in request 101$/ })).not.toBeInTheDocument()
    expect(within(table).queryByRole('button', { name: /in request 104$/ })).not.toBeInTheDocument()
  })

  it('has no queue entry for a requester who also approves the feed', async () => {
    sessionStorage.setItem(SESSION_KEY, 'alice')
    // Alice files her own request through the API; the server leaves it out of her queue.
    const res = await fetch('/api/v1/requests', {
      method: 'POST',
      headers: { 'X-Yardlock-CSRF': '1', 'content-type': 'application/json' },
      body: JSON.stringify({ items: [{ format: 'terraform', package: 'hashicorp/aws', version: '5.60.0' }], feeds: ['dev'], reason: 'x' }),
    })
    expect(res.status).toBe(201)
    renderAs('alice')
    await screen.findByRole('table', { name: /awaiting a decision/ })
    expect(screen.queryByRole('button', { name: /Review hashicorp\/aws 5\.60\.0/ })).not.toBeInTheDocument()
  })

  it('lists promotable versions from /approvals/promotable with time in source and verdict, then promotes', async () => {
    renderAs('alice')
    const user = userEvent.setup()
    const table = await screen.findByRole('table', { name: /can be promoted/ })
    const row = within(table).getByRole('button', { name: 'Promote hashicorp/aws 5.81.0 to prod' }).closest('tr')!
    expect(row).toHaveTextContent('dev')
    expect(row).toHaveTextContent(/\d+ days/)
    expect(row).toHaveTextContent('warn')
    expect(row).toHaveTextContent('2 findings, max low')
    // Already in prod, so not offered.
    expect(within(table).queryByRole('button', { name: 'Promote hashicorp/aws 5.80.0 to prod' })).not.toBeInTheDocument()
    await user.click(within(row).getByRole('button', { name: /^Promote/ }))
    expect(await screen.findByText('hashicorp/aws 5.81.0 promoted to prod.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Promote hashicorp/aws 5.81.0 to prod' })).not.toBeInTheDocument()
  })

  it('shows an error when the queue cannot be loaded', async () => {
    server.use(http.get('*/api/v1/approvals/queue', () => HttpResponse.json({ code: 'internal', message: 'x' }, { status: 500 })))
    renderAs('alice')
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load the approval queue.')
  })

  it('approves from the dialog with evidence, rule ids and a required reason', async () => {
    renderAs('alice')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' }))
    const dialog = await screen.findByRole('dialog', { name: 'Decide hashicorp/aws 5.82.0' })
    expect(await within(dialog).findByText('scan-warn-needs-review')).toBeInTheDocument()
    expect(within(dialog).getByText('CVE-2026-1001').closest('a')).toHaveAttribute('href', 'https://example.com/CVE-2026-1001')
    expect(within(dialog).getByText(/Signed/)).toBeInTheDocument()
    expect(within(dialog).getByText('critical', { selector: 'strong' })).toBeInTheDocument()

    await user.click(within(dialog).getByRole('button', { name: 'Approve' }))
    expect(await within(dialog).findByText('A reason is required.')).toBeInTheDocument()

    await user.type(within(dialog).getByLabelText('Reason (required)'), 'accepted risk')
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }))
    expect(await screen.findByText('hashicorp/aws 5.82.0 approved.')).toBeInTheDocument()
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' })).not.toBeInTheDocument()
  })

  it('refreshes and explains on 409 when someone else decided first', async () => {
    renderAs('alice')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' }))
    const dialog = await screen.findByRole('dialog')
    await within(dialog).findByLabelText('Reason (required)')
    decideBehindBack(1010)
    await user.type(within(dialog).getByLabelText('Reason (required)'), 'ok')
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }))
    expect(await screen.findByText(/already decided by someone else/)).toBeInTheDocument()
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' })).not.toBeInTheDocument()
  })

  it('moves through the queue with j/k and opens the decision with a/r', async () => {
    renderAs('alice')
    const user = userEvent.setup()
    const table = await screen.findByRole('table', { name: /awaiting a decision/ })
    const reviews = within(table).getAllByRole('button', { name: /^Review / })
    await user.keyboard('j')
    expect(reviews[1]).toHaveFocus()
    await user.keyboard('k')
    expect(reviews[0]).toHaveFocus()
    await user.keyboard('r')
    const dialog = await screen.findByRole('dialog', { name: 'Decide hashicorp/aws 5.82.0' })
    expect(within(dialog).getByRole('button', { name: 'Reject' })).toHaveClass('btn-danger')
    const reason = await within(dialog).findByLabelText('Reason (required)')
    await user.keyboard('j') // typing in the dialog never moves the queue
    expect(reason).toHaveValue('j')
    await user.clear(reason)
    await user.type(reason, 'no{Control>}{Enter}{/Control}')
    expect(await screen.findByText('hashicorp/aws 5.82.0 rejected.')).toBeInTheDocument()
  })

  it('shows a server error inside the dialog', async () => {
    server.use(http.post('*/api/v1/requests/:id/decision', () => HttpResponse.json({ code: 'forbidden', message: 'not an approver of feed prod' }, { status: 403 })))
    renderAs('alice')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(await within(dialog).findByLabelText('Reason (required)'), 'ok')
    await user.click(within(dialog).getByRole('button', { name: 'Reject' }))
    expect(await within(dialog).findByText('not an approver of feed prod')).toBeInTheDocument()
  })

  it('asks for an explicit override when no scan reported on the version', async () => {
    const bodies: Record<string, unknown>[] = []
    server.use(
      http.post('*/api/v1/requests/:id/decision', async ({ request }) => {
        const body = (await request.clone().json()) as Record<string, unknown>
        bodies.push(body)
        if (!body.override_scans) return HttpResponse.json({ code: 'scans_missing', message: 'no check has reported' }, { status: 409 })
      }),
    )
    renderAs('alice')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(await within(dialog).findByLabelText('Reason (required)'), 'checked by hand')
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }))
    const override = await within(dialog).findByRole('checkbox', { name: 'Approve without scan results' })
    await user.click(override)
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }))
    expect(await screen.findByText('hashicorp/aws 5.82.0 approved.')).toBeInTheDocument()
    expect(bodies.map((b) => b.override_scans)).toEqual([undefined, true])
  })
})
