import { render, screen, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, vi } from 'vitest'
import { MOCK_NOW } from '../mocks/data'
import { server } from '../test-setup'
import { DashboardsPage } from './DashboardsPage'

const renderPage = () =>
  render(
    <MemoryRouter>
      <DashboardsPage />
    </MemoryRouter>,
  )

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.setSystemTime(new Date(MOCK_NOW))
})
afterEach(() => vi.useRealTimers())

describe('DashboardsPage', () => {
  it('lists pending requests', async () => {
    renderPage()
    const t = await screen.findByRole('table', { name: /open, scanning or awaiting review/ })
    expect(within(t).getAllByRole('row')).toHaveLength(4) // header + 3
    expect(within(t).getByRole('rowheader', { name: '#101' })).toBeInTheDocument()
  })

  it('lists failed and errored scans of pending requests', async () => {
    renderPage()
    const t = await screen.findByRole('table', { name: /fail or error verdict/ })
    expect(within(t).getByText('1 critical, 2 high findings')).toBeInTheDocument()
    expect(within(t).getByText('scanner timed out')).toBeInTheDocument()
    expect(within(t).queryByText('no findings')).not.toBeInTheDocument()
  })

  it('lists approvals expiring within 14 days, soonest first', async () => {
    renderPage()
    const t = await screen.findByRole('table', { name: /expires within 14 days/ })
    const rows = within(t).getAllByRole('row').slice(1)
    expect(rows).toHaveLength(2) // 5.80.0 (7d) and 5.79.0 (12d); 2027 expiries excluded
    expect(rows[0]).toHaveTextContent('5.80.0')
    expect(rows[0]).toHaveTextContent('2026-12-15')
    expect(rows[0]).toHaveTextContent('6') // 6 full days from 12:00 to midnight 12-15
    expect(rows[1]).toHaveTextContent('5.79.0')
  })

  it('shows an explicit not-available state for most-blocked packages', async () => {
    renderPage()
    expect(await screen.findByTestId('blocked-unavailable')).toHaveTextContent('Not available yet')
  })

  it('degrades one panel on error without hiding the others', async () => {
    server.use(http.get('*/api/v1/requests', () => HttpResponse.json({ code: 'internal', message: 'x' }, { status: 500 })))
    renderPage()
    expect(await screen.findAllByRole('alert')).toHaveLength(3)
    expect(screen.getByTestId('blocked-unavailable')).toBeInTheDocument()
  })

  it('shows empty states', async () => {
    server.use(http.get('*/api/v1/requests', () => HttpResponse.json({ items: [] })))
    renderPage()
    expect(await screen.findAllByText('Nothing to show.')).toHaveLength(3)
  })
})
