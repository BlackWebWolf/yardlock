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

const empty = () => HttpResponse.json({ items: [] })
const broken = () => HttpResponse.json({ code: 'internal', message: 'x' }, { status: 500 })

describe('DashboardsPage', () => {
  it('lists pending requests with their kind', async () => {
    renderPage()
    const t = await screen.findByRole('table', { name: /open, scanning or awaiting review/ })
    expect(within(t).getAllByRole('row')).toHaveLength(6) // header + 5
    expect(within(t).getByRole('rowheader', { name: '#101' })).toBeInTheDocument()
    expect(within(t).getByRole('rowheader', { name: '#104 break-glass' })).toBeInTheDocument()
    expect(within(t).getByRole('rowheader', { name: '#105 seed' })).toBeInTheDocument()
  })

  it('lists failed and errored scans from /stats/scans, newest first', async () => {
    let query = ''
    server.use(
      http.get('*/api/v1/stats/scans', ({ request }) => {
        query = new URL(request.url).search
        return HttpResponse.json({
          items: [
            { version_id: 13, format: 'terraform', package: 'hashicorp/aws', version: '5.82.0', scanner: 'trivy', status: 'fail', summary: '1 critical, 2 high findings', findings: 3, max_severity: 'critical', finished_at: '2026-12-07T08:00:00Z' },
            { version_id: 32, format: 'npm', package: 'lodash', version: '4.17.22', scanner: 'trivy', status: 'error', summary: 'scanner timed out', findings: 0, max_severity: 'unknown', finished_at: '2026-12-06T08:00:00Z' },
          ],
        })
      }),
    )
    renderPage()
    const t = await screen.findByRole('table', { name: /fail or error verdict/ })
    expect(within(t).getByText('1 critical, 2 high findings')).toBeInTheDocument()
    expect(within(t).getByText('scanner timed out')).toBeInTheDocument()
    expect(within(t).queryByText('no findings')).not.toBeInTheDocument()
    expect(query).toContain('status=fail')
    expect(query).toContain('status=error')
    expect(query).toContain('since=2026-11-08T12%3A00%3A00.000Z') // 30 days before the pinned clock
  })

  it('shows every failed scan the server reports, not only those on pending requests', async () => {
    renderPage()
    const t = await screen.findByRole('table', { name: /fail or error verdict/ })
    expect(await within(t).findByText('advisory GHSA-xxxx')).toBeInTheDocument()
    expect(within(t).getByText('scanner timed out')).toBeInTheDocument()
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

  it('lists the most-blocked packages from /stats/blocked', async () => {
    renderPage()
    const t = await screen.findByRole('table', { name: /refused most often/ })
    const rows = within(t).getAllByRole('row').slice(1)
    expect(rows).toHaveLength(3)
    expect(rows[0]).toHaveTextContent('lodash')
    expect(rows[0]).toHaveTextContent('41')
    expect(within(rows[2]).getAllByRole('cell')[0]).toHaveTextContent('—') // metadata requests carry no version
  })

  it('does not fetch request details for the dashboards', async () => {
    const detail = vi.fn()
    server.use(http.get('*/api/v1/requests/:id', () => (detail(), HttpResponse.json({}, { status: 500 }))))
    renderPage()
    await screen.findByRole('table', { name: /fail or error verdict/ })
    await screen.findByRole('table', { name: /refused most often/ })
    expect(detail).not.toHaveBeenCalled()
  })

  it('degrades panels on error without hiding the others', async () => {
    server.use(http.get('*/api/v1/requests', broken), http.get('*/api/v1/stats/scans', broken))
    renderPage()
    expect(await screen.findAllByRole('alert')).toHaveLength(2)
    expect(await screen.findByRole('table', { name: /refused most often/ })).toBeInTheDocument()
    expect(await screen.findByRole('table', { name: /expires within 14 days/ })).toBeInTheDocument()
  })

  it('shows empty states', async () => {
    server.use(
      http.get('*/api/v1/requests', empty),
      http.get('*/api/v1/stats/scans', empty),
      http.get('*/api/v1/stats/expiring', empty),
      http.get('*/api/v1/stats/blocked', empty),
    )
    renderPage()
    expect(await screen.findAllByText('Nothing to show.')).toHaveLength(4)
  })
})
