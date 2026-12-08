import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach } from 'vitest'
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
  it('lists pending items in feeds the user approves and shows no approve control for own requests', async () => {
    // Bob requests prod (request 101); Alice approves prod. Carol approves dev only, so sees nothing for prod.
    renderAs('alice')
    const table = await screen.findByRole('table', { name: /awaiting a decision/ })
    expect(within(table).getByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' })).toBeInTheDocument()
    expect(within(table).queryByText(/Your request/)).not.toBeInTheDocument()
  })

  it('shows requests of other feeds only to their approvers', async () => {
    renderAs('carol')
    expect(await screen.findByText('Nothing is waiting for your decision.')).toBeInTheDocument()
  })

  it('has no approve action for a requester who also approves the feed', async () => {
    sessionStorage.setItem(SESSION_KEY, 'alice')
    // Alice files her own request through the API and sees it without a review button.
    const res = await fetch('/api/v1/requests', {
      method: 'POST',
      headers: { 'X-Yardlock-CSRF': '1', 'content-type': 'application/json' },
      body: JSON.stringify({ items: [{ format: 'terraform', package: 'hashicorp/aws', version: '5.60.0' }], feeds: ['dev'], reason: 'x' }),
    })
    expect(res.status).toBe(201)
    renderAs('alice')
    const own = await screen.findByText('Your request: someone else must decide')
    expect(own).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Review hashicorp\/aws 5\.60\.0/ })).not.toBeInTheDocument()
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
})
