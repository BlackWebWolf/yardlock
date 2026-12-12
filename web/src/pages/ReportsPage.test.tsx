import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { MemoryRouter } from 'react-router-dom'
import { afterEach } from 'vitest'
import { SESSION_KEY } from '../mocks/key'
import { server } from '../test-setup'
import { ReportsPage } from './ReportsPage'

const renderAs = (user: string) => {
  sessionStorage.setItem(SESSION_KEY, user)
  return render(
    <MemoryRouter>
      <ReportsPage />
    </MemoryRouter>,
  )
}

afterEach(() => sessionStorage.clear())

describe('ReportsPage', () => {
  it('offers the SBOM and changes CSV of the chosen feed, prod first', async () => {
    renderAs('alice')
    const user = userEvent.setup()
    const sbom = await screen.findByRole('link', { name: 'Download SBOM for prod' })
    expect(sbom).toHaveAttribute('href', '/api/v1/feeds/prod/sbom')
    expect(screen.getByRole('link', { name: 'CSV' })).toHaveAttribute('href', '/api/v1/feeds/prod/changes?since=30d&format=csv')

    await user.selectOptions(screen.getByLabelText('Feed'), 'dev')
    expect(screen.getByRole('link', { name: 'Download SBOM for dev' })).toHaveAttribute('href', '/api/v1/feeds/dev/sbom')
    await user.selectOptions(screen.getByLabelText('Period'), '90')
    expect(screen.getByRole('link', { name: 'CSV' })).toHaveAttribute('href', '/api/v1/feeds/dev/changes?since=90d&format=csv')
  })

  it('lists changes with who decided, linking packages and requests', async () => {
    server.use(
      http.get('*/api/v1/feeds/:feed/changes', () =>
        HttpResponse.json({
          feed: 'prod',
          since: '2026-11-08T12:00:00Z',
          until: '2026-12-08T12:00:00Z',
          items: [
            { at: '2026-12-01T10:00:00Z', change: 'approved', version_id: 1, format: 'npm', package: 'lodash', version: '4.17.21', digest: null, actor: 'system:policy', actor_name: 'policy', reason: '', request_id: 7, source_feed: null },
            { at: '2026-12-02T10:00:00Z', change: 'promoted', version_id: 2, format: 'npm', package: 'lodash', version: '4.17.20', digest: null, actor: 'oidc:carol', actor_name: 'Carol', reason: 'soaked', request_id: null, source_feed: 'staging' },
            { at: '2026-12-03T10:00:00Z', change: 'revoked', version_id: 2, format: 'npm', package: 'lodash', version: '4.17.20', digest: null, actor: 'oidc:carol', actor_name: 'Carol', reason: 'CVE-2021-23337', request_id: null, source_feed: null },
          ],
        }),
      ),
    )
    renderAs('alice')
    const table = await screen.findByRole('table', { name: 'Changes' })
    const rows = within(table).getAllByRole('row')
    expect(rows).toHaveLength(4)
    expect(rows[1]).toHaveTextContent('approved')
    expect(rows[1]).toHaveTextContent('policy')
    expect(within(rows[1]).getByRole('link', { name: 'Request #7' })).toHaveAttribute('href', '/requests/7')
    expect(within(rows[1]).getByRole('link', { name: 'lodash' })).toHaveAttribute('href', '/packages/npm/lodash')
    expect(rows[2]).toHaveTextContent('from staging')
    expect(rows[3]).toHaveTextContent('CVE-2021-23337')
    expect(screen.getByText('1 approved · 1 promoted · 1 revoked')).toBeInTheDocument()
  })

  it('says when nothing changed', async () => {
    server.use(http.get('*/api/v1/feeds/:feed/changes', () => HttpResponse.json({ feed: 'prod', since: 'x', until: 'y', items: [] })))
    renderAs('alice')
    expect(await screen.findByText('No changes.')).toBeInTheDocument()
  })
})
