import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach } from 'vitest'
import { SESSION_KEY } from '../mocks/key'
import { server } from '../test-setup'
import { RequestFormPage } from './RequestFormPage'

const renderForm = (path = '/requests/new') =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/requests/new" element={<RequestFormPage />} />
        <Route path="/requests/:id" element={<p>created</p>} />
      </Routes>
    </MemoryRouter>,
  )

beforeEach(() => sessionStorage.setItem(SESSION_KEY, 'bob'))
afterEach(() => sessionStorage.clear())

describe('RequestFormPage', () => {
  it('prefills package and version from the query string', async () => {
    renderForm('/requests/new?format=npm&package=lodash&version=4.17.22')
    expect(screen.getByLabelText('Format')).toHaveValue('npm')
    expect(screen.getByLabelText('Package')).toHaveValue('lodash')
    expect(screen.getByLabelText('Version(s)')).toHaveValue('4.17.22')
    expect(await screen.findByRole('checkbox', { name: 'dev' })).toBeInTheDocument()
  })

  it('prefills from the link printed by blocked clients', async () => {
    renderForm('/requests/new?feed=dev&format=oci&package=docker.io%2Flibrary%2Fruby&version=4.1.0-preview2-slim-trixie')
    expect(screen.getByLabelText('Format')).toHaveValue('oci')
    expect(screen.getByLabelText('Package')).toHaveValue('docker.io/library/ruby')
    expect(screen.getByLabelText('Version(s)')).toHaveValue('4.1.0-preview2-slim-trixie')
    expect(await screen.findByRole('checkbox', { name: 'dev' })).toBeChecked()
    // Everything but the justification came from the link and the server says it can be requested.
    expect(await screen.findByText('Not known to Yardlock yet')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByLabelText('Justification (required)')).toHaveFocus())
  })

  it('explains what goes in Package and Version for each format', async () => {
    renderForm('/requests/new?format=oci')
    const user = userEvent.setup()
    expect(screen.getByLabelText('Package')).toHaveAttribute('placeholder', 'docker.io/library/ruby')
    expect(screen.getByLabelText('Package')).toHaveAccessibleDescription(/Full registry path.*library\//)
    expect(screen.getByLabelText('Version(s)')).toHaveAccessibleDescription(/tag.*sha256: digest/)
    await user.selectOptions(screen.getByLabelText('Format'), 'npm')
    expect(screen.getByLabelText('Package')).toHaveAccessibleDescription(/@scope\/pkg/)
    expect(screen.getByLabelText('Justification (required)')).not.toHaveFocus()
    await screen.findByRole('checkbox', { name: 'dev' })
  })

  it('requires package, version, feed and justification', async () => {
    renderForm()
    const user = userEvent.setup()
    await screen.findByRole('checkbox', { name: 'dev' })
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveFocus()
    for (const m of ['Package is required.', 'At least one version is required.', 'Choose at least one target feed.', 'Justification is required.'])
      expect(alert).toHaveTextContent(m)
  })

  it('submits one item per version and navigates to the request', async () => {
    let body: unknown
    server.use(
      http.post('*/api/v1/requests', async ({ request }) => {
        body = await request.json()
        return HttpResponse.json({ id: 7, requester: { subject: 'x', kind: 'user' }, feeds: ['dev'], status: 'open', items: [], created_at: '2026-12-08T12:00:00Z' }, { status: 201 })
      }),
    )
    renderForm('/requests/new?format=npm&package=lodash')
    const user = userEvent.setup()
    await user.type(screen.getByLabelText('Version(s)'), '4.17.21, 4.17.22')
    await user.click(await screen.findByRole('checkbox', { name: 'dev' }))
    await user.type(screen.getByLabelText('Justification (required)'), 'needed')
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    expect(await screen.findByText('created')).toBeInTheDocument()
    expect(body).toEqual({
      items: [
        { format: 'npm', package: 'lodash', version: '4.17.21' },
        { format: 'npm', package: 'lodash', version: '4.17.22' },
      ],
      feeds: ['dev'],
      reason: 'needed',
    })
  })

  it('parses batch lines and reports bad ones', async () => {
    renderForm()
    const user = userEvent.setup()
    await user.click(screen.getByRole('radio', { name: 'Batch list' }))
    await user.type(screen.getByLabelText(/Items, one per line/), 'npm lodash 4.17.21{Enter}bogus a b{Enter}oops')
    await user.click(await screen.findByRole('checkbox', { name: 'dev' }))
    await user.type(screen.getByLabelText('Justification (required)'), 'needed')
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Line 2: unknown format "bogus"')
    expect(alert).toHaveTextContent('Line 3: expected "format package version"')
  })

  it('shows the server error', async () => {
    renderForm('/requests/new?format=npm&package=nope&version=1.0.0')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('checkbox', { name: 'dev' }))
    await user.type(screen.getByLabelText('Justification (required)'), 'needed')
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('version nope@1.0.0 not found')
  })

  it('shows why a revoked version was refused, per item, when it was revoked after the preflight', async () => {
    const message = (v: string) =>
      `docker.io/library/node ${v} was revoked on 2026-11-02 14:03 UTC by oidc:sec: Advisory GHSA-xxxx. Revoked versions cannot be requested again.`
    server.use(
      http.get('*/api/v1/packages/:format/:name/versions/resolve', ({ request }) =>
        HttpResponse.json({
          format: 'oci',
          package: 'docker.io/library/node',
          version: new URL(request.url).searchParams.get('version')!,
          known: false,
          resolved: null,
          revocation: null,
          feeds: [],
          can_request: true,
        }),
      ),
      http.post('*/api/v1/requests', () =>
        HttpResponse.json(
          {
            code: 'version_revoked',
            message: 'ignored when refused_items are present',
            refused_items: [
              { index: 0, format: 'oci', package: 'docker.io/library/node', version: '14', message: message('14') },
              { index: 2, format: 'oci', package: 'docker.io/library/node', version: '12', message: message('12') },
            ],
          },
          { status: 409 },
        ),
      ),
    )
    renderForm('/requests/new?format=oci&package=docker.io%2Flibrary%2Fnode&version=14')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('checkbox', { name: 'dev' }))
    await user.type(screen.getByLabelText('Justification (required)'), 'needed')
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(message('14'))
    expect(alert).toHaveTextContent(message('12'))
    expect(alert).not.toHaveTextContent('ignored')
    expect(screen.getByRole('button', { name: 'Submit request' })).toBeEnabled()
  })
})
