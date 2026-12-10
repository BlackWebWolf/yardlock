import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { MeContext } from '../api/me'
import { SESSION_KEY } from '../mocks/key'
import { eveMe, resetMockUsers } from '../mocks/users'
import { server } from '../test-setup'
import { UsersPage } from './UsersPage'

const renderPage = () =>
  render(
    <MeContext.Provider value={eveMe}>
      <UsersPage />
    </MeContext.Provider>,
  )

describe('UsersPage', () => {
  beforeEach(() => {
    resetMockUsers()
    sessionStorage.setItem(SESSION_KEY, 'eve')
  })
  afterEach(() => sessionStorage.clear())

  it('lists users with effective groups and shows each group source', async () => {
    renderPage()
    const table = await screen.findByRole('table', { name: 'Users' })
    expect(within(table).getAllByRole('row')).toHaveLength(5)
    expect(within(table).getByText('not signed in yet')).toBeInTheDocument()
    await userEvent.click(within(table).getByRole('button', { name: 'Show bob@example.com (google)' }))
    const groups = await screen.findByRole('region', { name: 'Groups' })
    const items = within(groups).getAllByRole('listitem')
    expect(items[0]).toHaveTextContent(/dev-approvers\s*assigned/)
    expect(items[1]).toHaveTextContent(/infra-approvers\s*static/)
    expect(within(items[1]).queryByRole('button')).toBeNull()
    expect(await screen.findByText(/Joined the platform team/)).toBeInTheDocument()
  })

  it('assigns with a required reason and records it in the trail', async () => {
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: 'Show bob@example.com (google)' }))
    await userEvent.selectOptions(screen.getByLabelText('Add group'), 'revokers')
    await userEvent.click(screen.getByRole('button', { name: 'Assign' }))
    const dialog = screen.getByRole('dialog', { name: 'Assign revokers' })
    const submit = within(dialog).getByRole('button', { name: 'Assign group' })
    expect(submit).toBeDisabled()
    await userEvent.type(within(dialog).getByLabelText('Reason (required)'), 'Incident rota')
    await userEvent.click(submit)
    expect(await screen.findByText(/Assigned revokers to bob@example.com/)).toBeInTheDocument()
    expect(await screen.findByText(/Incident rota/)).toBeInTheDocument()
  })

  it('removes an assigned group', async () => {
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: 'Show bob@example.com (google)' }))
    await userEvent.click(screen.getByRole('button', { name: 'Remove dev-approvers' }))
    const dialog = screen.getByRole('dialog', { name: 'Remove dev-approvers' })
    expect(dialog).toHaveTextContent('lose it immediately')
    await userEvent.type(within(dialog).getByLabelText('Reason (required)'), 'Left the team')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Remove group' }))
    expect(await screen.findByText(/Removed dev-approvers from bob@example.com/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Remove dev-approvers' })).toBeNull()
  })

  it('does not offer changes to your own groups and explains the server refusal', async () => {
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: 'Show eve@example.com (default)' }))
    expect(screen.getByRole('note')).toHaveTextContent('Another administrator')
    expect(screen.queryByLabelText('Add group')).toBeNull()

    await userEvent.click(screen.getByRole('button', { name: 'Pre-assign by email' }))
    const dialog = screen.getByRole('dialog', { name: 'Pre-assign a group' })
    await userEvent.selectOptions(within(dialog).getByLabelText('Sign-in provider'), 'default')
    await userEvent.type(within(dialog).getByLabelText('Email'), 'eve@example.com')
    await userEvent.selectOptions(within(dialog).getByLabelText('Group'), 'revokers')
    await userEvent.type(within(dialog).getByLabelText('Reason (required)'), 'x')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Assign group' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('You cannot change your own groups')
  })

  it('pre-assigns an email that has not signed in yet', async () => {
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: 'Pre-assign by email' }))
    const dialog = screen.getByRole('dialog', { name: 'Pre-assign a group' })
    await userEvent.selectOptions(within(dialog).getByLabelText('Sign-in provider'), 'google')
    await userEvent.type(within(dialog).getByLabelText('Email'), 'new@example.com')
    await userEvent.selectOptions(within(dialog).getByLabelText('Group'), 'dev-approvers')
    await userEvent.type(within(dialog).getByLabelText('Reason (required)'), 'Starts Monday')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Assign group' }))
    expect(await screen.findByRole('button', { name: 'Show new@example.com (google)' })).toBeInTheDocument()
  })

  it('lists who is waiting for access and grants a group with a reason', async () => {
    renderPage()
    const waiting = await screen.findByRole('table', { name: /Waiting for access/ })
    const rows = within(waiting).getAllByRole('row')
    expect(rows).toHaveLength(3)
    expect(rows[1]).toHaveTextContent(/Nina Newcomer\s*newcomer@gmail\.com/)
    expect(rows[1]).toHaveTextContent('2026-12-08 09:40 UTC')
    expect(rows[1]).toHaveTextContent('3')
    await userEvent.click(within(waiting).getByRole('button', { name: 'Grant access to newcomer@gmail.com' }))
    const dialog = screen.getByRole('dialog', { name: 'Grant access to newcomer@gmail.com' })
    expect(dialog).toHaveTextContent('idp:google:108234')
    const submit = within(dialog).getByRole('button', { name: 'Grant access' })
    await userEvent.selectOptions(within(dialog).getByLabelText('Group'), 'dev-approvers')
    expect(submit).toBeDisabled()
    await userEvent.type(within(dialog).getByLabelText('Reason (required)'), 'New maintainer')
    await userEvent.click(submit)
    expect(await screen.findByText(/Granted dev-approvers to newcomer@gmail.com/)).toBeInTheDocument()
    expect(await screen.findByRole('button', { name: 'Show newcomer@gmail.com (google)' })).toBeInTheDocument()
    expect(within(screen.getByRole('table', { name: /Waiting for access/ })).getAllByRole('row')).toHaveLength(2)
    await userEvent.click(screen.getByRole('button', { name: 'Show newcomer@gmail.com (google)' }))
    expect(await screen.findByText(/New maintainer/)).toBeInTheDocument()
  })

  it('dismisses a request; the list disappears when empty', async () => {
    server.use(
      http.get('*/api/v1/admin/users/access-requests', () =>
        HttpResponse.json({
          requests: [{ provider: 'google', subject: 'idp:google:9', email: 'x@gmail.com', first_attempt_at: '2026-12-08T09:00:00Z', last_attempt_at: '2026-12-08T09:00:00Z', attempts: 1 }],
        }),
      { once: true }),
      http.post('*/api/v1/admin/users/access-requests/dismiss', () => new HttpResponse(null, { status: 204 })),
      http.get('*/api/v1/admin/users/access-requests', () => HttpResponse.json({ requests: [] })),
    )
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: 'Dismiss x@gmail.com' }))
    const dialog = screen.getByRole('dialog', { name: 'Dismiss x@gmail.com' })
    await userEvent.click(within(dialog).getByRole('button', { name: 'Dismiss request' }))
    expect(await screen.findByText('Dismissed the request from x@gmail.com.')).toBeInTheDocument()
    expect(screen.queryByRole('table', { name: /Waiting for access/ })).toBeNull()
  })

  it('shows the API error when listing fails', async () => {
    server.use(http.get('*/api/v1/admin/users', () => HttpResponse.json({ code: 'forbidden', message: 'admins only', request_id: 'r1' }, { status: 403 })))
    renderPage()
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load users.')
  })
})
