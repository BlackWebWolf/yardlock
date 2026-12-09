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

  it('shows the API error when listing fails', async () => {
    server.use(http.get('*/api/v1/admin/users', () => HttpResponse.json({ code: 'forbidden', message: 'admins only', request_id: 'r1' }, { status: 403 })))
    renderPage()
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load users.')
  })
})
