import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach } from 'vitest'
import { SESSION_KEY } from '../mocks/key'
import { server } from '../test-setup'
import { RequestsPage } from './RequestsPage'

beforeEach(() => sessionStorage.setItem(SESSION_KEY, 'alice'))
afterEach(() => sessionStorage.clear())

const renderPage = () =>
  render(
    <MemoryRouter>
      <RequestsPage />
    </MemoryRouter>,
  )

describe('RequestsPage', () => {
  it('filters by feed on the server', async () => {
    const queries: string[] = []
    server.use(
      http.get('*/api/v1/requests', ({ request }) => {
        queries.push(new URL(request.url).search)
        return HttpResponse.json({ items: [] })
      }),
    )
    renderPage()
    const user = userEvent.setup()
    await screen.findByText('No requests match.')
    await user.selectOptions(await screen.findByLabelText('Feed'), 'prod')
    await screen.findByText('No requests match.')
    expect(queries.at(-1)).toContain('feed=prod')
    expect(queries[0]).not.toContain('feed=')
  })

  it('lists only requests of the chosen feed and marks the kind and expiry', async () => {
    renderPage()
    const user = userEvent.setup()
    await user.selectOptions(await screen.findByLabelText('Feed'), 'dev')
    const seed = await screen.findByRole('row', { name: /#105/ })
    expect(within(seed).getByText('seed')).toBeInTheDocument()
    expect(seed).toHaveTextContent('expires 2027-06-01')
    expect(screen.queryByRole('link', { name: '#101' })).not.toBeInTheDocument() // prod only
    await user.selectOptions(screen.getByLabelText('Feed'), 'prod')
    const bg = await screen.findByRole('row', { name: /#104/ })
    expect(within(bg).getByText('break-glass')).toBeInTheDocument()
  })

  it('reports a load failure', async () => {
    server.use(http.get('*/api/v1/requests', () => HttpResponse.json({ code: 'internal', message: 'x' }, { status: 500 })))
    renderPage()
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load requests.')
  })
})
