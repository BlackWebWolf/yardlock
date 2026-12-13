import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { MeContext } from '../api/me'
import type { GroupSet } from '../api/users'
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

async function openGroupsOf(name: string) {
  await userEvent.click(await screen.findByRole('button', { name }))
  await userEvent.click(screen.getByRole('button', { name: 'Change groups' }))
  return screen.getByRole('dialog', { name: /^Change groups of / })
}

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
    expect(await screen.findByText(/Joined the platform team/)).toBeInTheDocument()
  })

  it('shows every assignable group with what it grants, current memberships checked and config groups locked', async () => {
    renderPage()
    const dialog = await openGroupsOf('Show bob@example.com (google)')
    const boxes = within(dialog).getAllByRole('checkbox')
    expect(boxes.map((b) => b.getAttribute('id'))).toEqual([
      'grp-admins', 'grp-ai-tooling', 'grp-auditors', 'grp-dev-approvers', 'grp-developers', 'grp-infra-approvers', 'grp-platform-approvers', 'grp-revokers',
    ])
    const dev = within(dialog).getByRole('checkbox', { name: 'dev-approvers' })
    expect(dev).toBeChecked()
    expect(dev).toBeEnabled()
    expect(dev).toHaveAccessibleDescription('approve requests into sandbox')
    const infra = within(dialog).getByRole('checkbox', { name: 'infra-approvers' })
    expect(infra).toBeChecked()
    expect(infra).toBeDisabled()
    expect(infra.closest('li')).toHaveTextContent('from static')
    expect(within(dialog).getByRole('checkbox', { name: 'revokers' })).not.toBeChecked()
    expect(within(dialog).getByRole('button', { name: 'Save groups' })).toBeDisabled()
  })

  it('adds and removes several groups in one change with one reason', async () => {
    const bodies: GroupSet[] = []
    server.events.on('request:start', async ({ request }) => {
      if (request.url.endsWith('/admin/users/groups/set')) bodies.push((await request.clone().json()) as GroupSet)
    })
    renderPage()
    const dialog = await openGroupsOf('Show bob@example.com (google)')
    await userEvent.click(within(dialog).getByRole('checkbox', { name: 'revokers' }))
    await userEvent.click(within(dialog).getByRole('checkbox', { name: 'ai-tooling' }))
    await userEvent.click(within(dialog).getByRole('checkbox', { name: 'dev-approvers' }))
    expect(dialog).toHaveTextContent('Adds ai-tooling, revokers. Removes dev-approvers.')
    const save = within(dialog).getByRole('button', { name: 'Save groups' })
    expect(save).toBeDisabled()
    await userEvent.type(within(dialog).getByLabelText('Reason (required)'), 'Incident rota')
    await userEvent.click(save)
    expect(await screen.findByText(/Groups of bob@example.com: added ai-tooling, revokers; removed dev-approvers/)).toBeInTheDocument()
    server.events.removeAllListeners()
    expect(bodies).toEqual([{ provider: 'google', email: 'bob@example.com', subject: 'idp:google:1001', groups: ['ai-tooling', 'revokers'], reason: 'Incident rota' }])
    const trail = await screen.findByRole('list', { name: 'Audit trail' })
    expect(await within(trail).findAllByText(/Incident rota/)).toHaveLength(3)
  })

  it('marks the admin group and asks for confirmation before granting it', async () => {
    renderPage()
    const dialog = await openGroupsOf('Show bob@example.com (google)')
    const admins = within(dialog).getByRole('checkbox', { name: 'admins' })
    expect(admins.closest('li')).toHaveClass('admin')
    expect(admins.closest('li')).toHaveTextContent('admin')
    await userEvent.click(admins)
    await userEvent.type(within(dialog).getByLabelText('Reason (required)'), 'Second admin')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save groups' }))
    expect(within(dialog).getByRole('alert')).toHaveTextContent('bob@example.com will be able to grant any group, including admin.')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Back' }))
    expect(within(dialog).queryByRole('alert')).toBeNull()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save groups' }))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Grant admin' }))
    expect(await screen.findByText(/Groups of bob@example.com: added admins/)).toBeInTheDocument()
    expect(await screen.findByText('Granted admin')).toBeInTheDocument()
  })

  it('explains the last-admin refusal', async () => {
    server.use(http.post('*/api/v1/admin/users/groups/set', () => HttpResponse.json({ code: 'last_admin', message: 'x', request_id: 'r' }, { status: 409 })))
    renderPage()
    const dialog = await openGroupsOf('Show bob@example.com (google)')
    await userEvent.click(within(dialog).getByRole('checkbox', { name: 'dev-approvers' }))
    await userEvent.type(within(dialog).getByLabelText('Reason (required)'), 'x')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save groups' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('last administrator who can sign in')
  })

  it('does not offer changes to your own groups and explains the server refusal', async () => {
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: 'Show eve@example.com (default)' }))
    expect(screen.getByRole('note')).toHaveTextContent('Another administrator')
    expect(screen.queryByRole('button', { name: 'Change groups' })).toBeNull()

    await userEvent.click(screen.getByRole('button', { name: 'Pre-assign by email' }))
    const dialog = screen.getByRole('dialog', { name: 'Pre-assign groups' })
    await userEvent.selectOptions(within(dialog).getByLabelText('Sign-in provider'), 'default')
    await userEvent.type(within(dialog).getByLabelText('Email'), 'eve@example.com')
    await userEvent.click(within(dialog).getByRole('checkbox', { name: 'revokers' }))
    await userEvent.type(within(dialog).getByLabelText('Reason (required)'), 'x')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save groups' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('You cannot change your own groups')
  })

  it('pre-assigns several groups to an email that has not signed in yet', async () => {
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: 'Pre-assign by email' }))
    const dialog = screen.getByRole('dialog', { name: 'Pre-assign groups' })
    await userEvent.selectOptions(within(dialog).getByLabelText('Sign-in provider'), 'google')
    await userEvent.type(within(dialog).getByLabelText('Email'), 'new@example.com')
    await userEvent.click(within(dialog).getByRole('checkbox', { name: 'developers' }))
    await userEvent.click(within(dialog).getByRole('checkbox', { name: 'dev-approvers' }))
    await userEvent.type(within(dialog).getByLabelText('Reason (required)'), 'Starts Monday')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save groups' }))
    expect(await screen.findByRole('button', { name: 'Show new@example.com (google)' })).toBeInTheDocument()
    expect(screen.getByText(/Groups of new@example.com: added dev-approvers, developers/)).toBeInTheDocument()
  })

  it('lists who is waiting for access and grants at least one group with a reason', async () => {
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
    expect(within(dialog).getAllByRole('checkbox').filter((b) => (b as HTMLInputElement).checked)).toHaveLength(0)
    const submit = within(dialog).getByRole('button', { name: 'Grant access' })
    await userEvent.type(within(dialog).getByLabelText('Reason (required)'), 'New maintainer')
    expect(submit).toBeDisabled()
    await userEvent.click(within(dialog).getByRole('checkbox', { name: 'developers' }))
    await userEvent.click(within(dialog).getByRole('checkbox', { name: 'dev-approvers' }))
    await userEvent.click(submit)
    expect(await screen.findByText('Granted dev-approvers, developers to newcomer@gmail.com. They get in at their next sign-in.')).toBeInTheDocument()
    expect(await screen.findByRole('button', { name: 'Show newcomer@gmail.com (google)' })).toBeInTheDocument()
    expect(within(screen.getByRole('table', { name: /Waiting for access/ })).getAllByRole('row')).toHaveLength(2)
    expect(await screen.findAllByText(/New maintainer/)).toHaveLength(2)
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

  it("lists a user's live API tokens and revokes one with a reason", async () => {
    let body: unknown
    server.events.on('request:start', async ({ request }) => {
      if (request.url.endsWith('/admin/tokens/revoke')) body = await request.clone().json()
    })
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: 'Show bob@example.com (google)' }))
    const t = await screen.findByRole('table', { name: 'API tokens' })
    expect(within(t).getAllByRole('row')).toHaveLength(2)
    await userEvent.click(within(t).getByRole('button', { name: 'Revoke bob ci' }))
    const dialog = screen.getByRole('dialog', { name: 'Revoke “bob ci”' })
    expect(dialog).toHaveTextContent('(bob@example.com)')
    await userEvent.type(within(dialog).getByLabelText('Reason (optional)'), 'Laptop stolen')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Revoke token' }))
    expect(await screen.findByText('Revoked “bob ci” of bob@example.com.')).toBeInTheDocument()
    expect(await screen.findByText('No active personal API tokens.')).toBeInTheDocument()
    expect(body).toEqual({ id: 3, reason: 'Laptop stolen' })
    server.events.removeAllListeners()
  })

  it('shows the API error when listing fails', async () => {
    server.use(http.get('*/api/v1/admin/users', () => HttpResponse.json({ code: 'forbidden', message: 'admins only', request_id: 'r1' }, { status: 403 })))
    renderPage()
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load users.')
  })
})
