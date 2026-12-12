import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach } from 'vitest'
import { SESSION_KEY } from '../mocks/key'
import { AuditPage } from './AuditPage'

const renderAs = (user: string) => {
  sessionStorage.setItem(SESSION_KEY, user)
  return render(
    <MemoryRouter>
      <AuditPage />
    </MemoryRouter>,
  )
}

afterEach(() => sessionStorage.clear())

describe('AuditPage', () => {
  it('lists events newest first and filters by type with keyboard-operable tabs', async () => {
    renderAs('sec')
    const user = userEvent.setup()
    const table = await screen.findByRole('table', { name: 'Audit events' })
    expect(within(table).getAllByRole('row')[1]).toHaveTextContent('request.break_glass')
    expect(within(table).getByRole('link', { name: 'Request #104' })).toHaveAttribute('href', '/requests/104')

    screen.getByRole('tab', { name: 'All events' }).focus()
    await user.keyboard('{ArrowRight}')
    expect(screen.getByRole('tab', { name: 'Break-glass' })).toHaveAttribute('aria-selected', 'true')
    const filtered = await screen.findByRole('table', { name: 'Audit events' })
    await within(filtered).findByText('request.break_glass')
    expect(within(filtered).getAllByRole('row')).toHaveLength(2)
  })

  it('shows the server refusal with its request id', async () => {
    renderAs('bob')
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Could not load audit events.')
    expect(alert).toHaveTextContent('audit events are restricted to auditor groups')
    expect(alert).toHaveTextContent('Request ID mock-403-forbidden')
  })

  it('shows revocations under Revocations (decision.revoke)', async () => {
    renderAs('sec')
    const user = userEvent.setup()
    await screen.findByRole('table', { name: 'Audit events' })
    await user.click(screen.getByRole('tab', { name: 'Revocations' }))
    const table = await screen.findByRole('table', { name: 'Audit events' })
    await within(table).findByText('decision.revoke')
    expect(within(table).getAllByRole('row')).toHaveLength(2)
    expect(within(table).getByText('Advisory GHSA-xxxx')).toBeInTheDocument()
  })

  it('exports the current tab and period as CSV, with the end day included', async () => {
    renderAs('sec')
    const user = userEvent.setup()
    await screen.findByRole('table', { name: 'Audit events' })
    expect(screen.getByRole('link', { name: 'Export all events as CSV' })).toHaveAttribute('href', '/api/v1/audit/events?format=csv')
    await user.click(screen.getByRole('tab', { name: 'Revocations' }))
    await user.type(screen.getByLabelText('From (UTC)'), '2026-09-01')
    await user.type(screen.getByLabelText('To (UTC, inclusive)'), '2026-09-30')
    expect(screen.getByRole('link', { name: 'Export revocations as CSV' })).toHaveAttribute(
      'href',
      '/api/v1/audit/events?format=csv&type=decision.revoke&from=2026-09-01T00%3A00%3A00Z&to=2026-10-01T00%3A00%3A00Z',
    )
    await user.clear(screen.getByLabelText('From (UTC)'))
    await user.type(screen.getByLabelText('From (UTC)'), '2026-10-05')
    expect(screen.getByRole('alert')).toHaveTextContent('From must not be after To.')
    expect(screen.queryByRole('link', { name: /as CSV/ })).not.toBeInTheDocument()
  })
})

