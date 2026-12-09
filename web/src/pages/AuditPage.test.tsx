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
})
