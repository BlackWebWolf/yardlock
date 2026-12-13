import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, vi } from 'vitest'
import { SESSION_KEY } from '../mocks/key'
import { server } from '../test-setup'
import { RequestFormPage } from './RequestFormPage'

const renderForm = (path = '/requests/new') =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/requests/new" element={<RequestFormPage />} />
        <Route path="/requests/:id" element={<p>created</p>} />
        <Route path="/requests" element={<p>list</p>} />
      </Routes>
    </MemoryRouter>,
  )

beforeEach(() => sessionStorage.setItem(SESSION_KEY, 'bob'))
afterEach(() => sessionStorage.clear())

const created = (id: number) =>
  HttpResponse.json(
    { id, requester: { subject: 'x', kind: 'user' }, feeds: ['dev'], status: 'open', items: [], created_at: '2026-12-08T12:00:00Z' },
    { status: 201 },
  )

const lock = JSON.stringify({
  lockfileVersion: 3,
  packages: {
    '': { name: 'app' },
    'node_modules/lodash': { version: '4.17.22', integrity: 'sha512-a' },
    'node_modules/@types/node': { version: '22.10.0' },
  },
})

const upload = async (user: ReturnType<typeof userEvent.setup>, name = 'package-lock.json', content = lock) => {
  await user.click(screen.getByRole('radio', { name: 'Lock file' }))
  await user.upload(screen.getByLabelText(/Lock file or manifest/), new File([content], name, { type: 'application/json' }))
}

const fileAndSubmit = async (user: ReturnType<typeof userEvent.setup>) => {
  await user.click(await screen.findByRole('checkbox', { name: 'dev' }))
  await user.type(screen.getByLabelText('Justification (required)'), 'needed')
  await user.click(screen.getByRole('button', { name: 'Submit request' }))
}

const items = (n: number, from = 0) => Array.from({ length: n }, (_, i) => ({ format: 'npm', package: `p${from + i}`, version: '1.0.0' }))

describe('lock file upload', () => {
  it('previews what the server parsed, with warnings, then submits it', async () => {
    const bodies: unknown[] = []
    server.use(
      http.post('*/api/v1/requests', async ({ request }) => {
        bodies.push(await request.json())
        return created(7)
      }),
    )
    renderForm()
    const user = userEvent.setup()
    await upload(user)
    expect(await screen.findByText('2 items found in package-lock.json.')).toBeInTheDocument()
    const table = screen.getByRole('table', { name: 'Items to request' })
    expect(within(table).getByRole('rowheader', { name: 'lodash' })).toBeInTheDocument()
    expect(within(table).getByRole('rowheader', { name: '@types/node' })).toBeInTheDocument()
    expect(screen.getByRole('list', { name: 'Parser warnings' })).toHaveTextContent('@types/node: no integrity hash recorded')

    await fileAndSubmit(user)
    expect(await screen.findByText('created')).toBeInTheDocument()
    expect(bodies).toEqual([
      {
        items: [
          { format: 'npm', package: 'lodash', version: '4.17.22' },
          { format: 'npm', package: '@types/node', version: '22.10.0' },
        ],
        feeds: ['dev'],
        reason: 'needed',
      },
    ])
  })

  it('shows the server error for an unsupported file and requires parsed items', async () => {
    renderForm()
    const user = userEvent.setup()
    await upload(user, 'notes.txt', 'hello')
    expect(await screen.findByRole('alert')).toHaveTextContent('unsupported file name')
    await fileAndSubmit(user)
    expect(await screen.findByRole('alert')).toHaveTextContent('Upload a lock file that lists at least one item.')
  })

  it('splits more than 500 items into several requests and says so', async () => {
    const sizes: number[] = []
    server.use(
      http.post('*/api/v1/requests/parse', () => HttpResponse.json({ filename: 'package-lock.json', items: items(1203), warnings: [] })),
      http.post('*/api/v1/requests', async ({ request }) => {
        sizes.push(((await request.json()) as { items: unknown[] }).items.length)
        return created(70 + sizes.length)
      }),
    )
    renderForm()
    const user = userEvent.setup()
    await upload(user)
    expect(await screen.findByText('1203 items found in package-lock.json.')).toBeInTheDocument()
    expect(screen.getByText(/submitted as 3 requests/)).toBeInTheDocument()
    expect(screen.getByText('…and 1003 more.')).toBeInTheDocument()
    await fileAndSubmit(user)
    expect(await screen.findByText('list')).toBeInTheDocument()
    expect(sizes).toEqual([500, 500, 203])
  })

  it('keeps only unfiled items when a later chunk fails, so a retry cannot duplicate', async () => {
    let calls = 0
    server.use(
      http.post('*/api/v1/requests/parse', () => HttpResponse.json({ filename: 'package-lock.json', items: items(600), warnings: [] })),
      http.post('*/api/v1/requests', () => {
        calls++
        return calls === 1 ? created(71) : HttpResponse.json({ code: 'not_found', message: 'version p500@1.0.0 not found' }, { status: 404 })
      }),
    )
    renderForm()
    const user = userEvent.setup()
    await upload(user)
    await screen.findByText('600 items found in package-lock.json.')
    await fileAndSubmit(user)
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('version p500@1.0.0 not found')
    expect(alert).toHaveTextContent('1 of 2 requests were created (#71). The remaining 100 items are still listed')
    expect(await screen.findByText('100 items found in package-lock.json.')).toBeInTheDocument()
  })

  it('rejects files over 5 MiB before uploading', async () => {
    const parse = vi.fn()
    server.use(http.post('*/api/v1/requests/parse', () => (parse(), HttpResponse.json({}))))
    renderForm()
    const user = userEvent.setup()
    await upload(user, 'package-lock.json', 'x'.repeat((5 << 20) + 1))
    expect(await screen.findByRole('alert')).toHaveTextContent('larger than 5 MiB')
    expect(parse).not.toHaveBeenCalled()
  })
})

describe('break-glass', () => {
  it('warns, sends kind and still requires a justification', async () => {
    let body: Record<string, unknown> = {}
    server.use(
      http.post('*/api/v1/requests', async ({ request }) => {
        body = (await request.json()) as Record<string, unknown>
        return created(8)
      }),
    )
    renderForm('/requests/new?format=npm&package=lodash&version=4.17.22')
    const user = userEvent.setup()
    expect(screen.queryByRole('note')).not.toBeInTheDocument()
    await user.click(screen.getByRole('checkbox', { name: 'Break-glass request' }))
    expect(screen.getByRole('note')).toHaveTextContent(/emergencies.*justification is required.*audit log/s)
    await user.click(await screen.findByRole('checkbox', { name: /^prod/ }))
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Justification is required.')
    await user.type(screen.getByLabelText('Justification (required)'), 'INC-9 outage')
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    expect(await screen.findByText('created')).toBeInTheDocument()
    expect(body).toMatchObject({ kind: 'break_glass', reason: 'INC-9 outage', feeds: ['prod'] })
  })
})
