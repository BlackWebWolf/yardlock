import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { delay, http, HttpResponse } from 'msw'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach } from 'vitest'
import type { VersionPreflight } from '../api/client'
import { SESSION_KEY } from '../mocks/key'
import { server } from '../test-setup'
import { RequestFormPage } from './RequestFormPage'

const renderForm = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/requests/new" element={<RequestFormPage />} />
        <Route path="/requests/:id" element={<p>request page</p>} />
      </Routes>
    </MemoryRouter>,
  )

beforeEach(() => sessionStorage.setItem(SESSION_KEY, 'bob'))
afterEach(() => sessionStorage.clear())

const DIGEST = `sha256:${'ab'.repeat(32)}`
const NODE = '/requests/new?feed=dev&format=oci&package=docker.io%2Flibrary%2Fnode&version=14'
const resolved = (state: NonNullable<VersionPreflight['resolved']>['state']) => ({
  id: 81,
  version: DIGEST,
  digest: DIGEST,
  display_version: '14',
  state,
  expires_at: null,
})

/** Answers every preflight with base plus the given per-feed state, and records the queries. */
function answer(base: Partial<VersionPreflight>, feedState?: VersionPreflight['feeds'][number]['state'], requestId?: number) {
  const seen: URL[] = []
  server.use(
    http.get('*/api/v1/packages/:format/:name/versions/resolve', ({ request, params }) => {
      const url = new URL(request.url)
      seen.push(url)
      const feeds = url.searchParams.getAll('feed')
      return HttpResponse.json({
        format: params.format as VersionPreflight['format'],
        package: decodeURIComponent(String(params.name)),
        version: url.searchParams.get('version')!,
        known: true,
        resolved: resolved('discovered'),
        revocation: null,
        can_request: true,
        feeds: feedState ? feeds.map((feed) => ({ feed, state: feedState, request_id: requestId ?? null })) : [],
        ...base,
      } satisfies VersionPreflight)
    }),
  )
  return seen
}

const card = async () => {
  const c = await screen.findByTestId('preflight')
  await waitFor(() => expect(c).not.toHaveAttribute('data-outcome', 'loading'))
  return screen.getByTestId('preflight')
}

describe('request form preflight', () => {
  it('revoked: error card with who, when and why, submit disabled with the reason', async () => {
    const seen = answer(
      {
        resolved: resolved('revoked'),
        revocation: { revoked_at: '2026-12-09T10:00:00Z', revoked_by: 'oidc:dana', reason: 'out of date' },
        can_request: false,
      },
      'revoked',
    )
    renderForm(NODE)
    const c = await card()
    expect(c).toHaveClass('tone-danger')
    expect(c).toHaveTextContent('Revoked: cannot be requested')
    expect(c).toHaveTextContent('Revoked on 2026-12-09 10:00 UTC by oidc:dana: out of date.')
    expect(c).toHaveTextContent('cannot be requested')
    expect(c).not.toHaveTextContent(/submit/i)
    const submit = screen.getByRole('button', { name: 'Submit request' })
    expect(submit).toBeDisabled()
    expect(submit).toHaveAccessibleDescription('docker.io/library/node 14 is revoked and cannot be requested. Remove it from Version(s) to submit.')
    expect(screen.getByLabelText('Justification (required)')).not.toHaveFocus()
    expect(seen.at(-1)?.searchParams.get('version')).toBe('14')
    expect(seen.at(-1)?.searchParams.getAll('feed')).toEqual(['dev'])
  })

  it('approved: success card with the pull command, no request needed', async () => {
    answer({ resolved: { ...resolved('approved'), expires_at: '2027-01-01T00:00:00Z' } }, 'approved')
    renderForm(NODE)
    const c = await card()
    expect(c).toHaveClass('tone-ok')
    expect(c).toHaveTextContent('Already approved: no request needed')
    const cmd = within(c).getByRole('list', { name: 'How to use it' })
    expect(cmd).toHaveTextContent(`docker pull ${window.location.host}/dev/library/node@${DIGEST}`)
    expect(screen.getByLabelText('Justification (required)')).not.toHaveFocus()
  })

  it('pending: links the open request', async () => {
    answer({}, 'pending', 101)
    renderForm(NODE)
    const c = await card()
    expect(c).toHaveClass('tone-neutral')
    expect(within(c).getByRole('link', { name: 'request #101' })).toHaveAttribute('href', '/requests/101')
  })

  it.each([
    ['rejected', 'Rejected before: can be requested again', /request it again with a new justification/],
    ['expired', 'Approval expired: can be requested again', /Request it again to renew it/],
  ] as const)('%s: warning that explains the re-request', async (state, title, body) => {
    answer({ resolved: resolved(state) }, state)
    renderForm(NODE)
    const c = await card()
    expect(c).toHaveClass('tone-warn')
    expect(c).toHaveTextContent(title)
    expect(c).toHaveTextContent(body)
    expect(screen.getByRole('button', { name: 'Submit request' })).toBeEnabled()
  })

  it('unknown: neutral, says it will be fetched and scanned', async () => {
    answer({ known: false, resolved: null }, 'unknown')
    renderForm(NODE)
    const c = await card()
    expect(c).not.toHaveClass('tone-ok')
    expect(c).not.toHaveClass('tone-warn')
    expect(c).not.toHaveClass('tone-danger')
    expect(c).toHaveTextContent('Not known to Yardlock yet')
    expect(c).toHaveTextContent('fetches it from upstream and scans it')
    await waitFor(() => expect(screen.getByLabelText('Justification (required)')).toHaveFocus())
  })

  it('requestable: neutral, not approved in the feed yet', async () => {
    answer({}, 'requestable')
    renderForm(NODE)
    const c = await card()
    expect(c).toHaveAttribute('data-outcome', 'neutral')
    expect(c).toHaveTextContent('Not approved in dev yet.')
  })

  it('is never positive before the server answers', async () => {
    server.use(
      http.get('*/api/v1/packages/:format/:name/versions/resolve', async () => {
        await delay('infinite')
        return HttpResponse.json({})
      }),
    )
    renderForm(NODE)
    const c = await screen.findByTestId('preflight')
    expect(c).toHaveTextContent('Checking what a request would do…')
    expect(c).not.toHaveClass('tone-ok')
    expect(screen.queryByText(/no request needed/)).not.toBeInTheDocument()
    expect(screen.getByLabelText('Justification (required)')).not.toHaveFocus()
  })

  it('asks once typing settles, one card per version, and re-asks when feeds change', async () => {
    const seen = answer({}, 'requestable')
    renderForm('/requests/new?format=npm&package=lodash')
    const user = userEvent.setup()
    await user.type(screen.getByLabelText('Version(s)'), '4.17.21 4.17.22')
    await waitFor(() => expect(screen.getAllByTestId('preflight')).toHaveLength(2))
    await waitFor(() => expect(seen).toHaveLength(2))
    expect(seen.map((u) => u.searchParams.get('version'))).toEqual(['4.17.21', '4.17.22'])
    await user.click(await screen.findByRole('checkbox', { name: 'prod' }))
    await waitFor(() => expect(seen).toHaveLength(4))
    expect(seen.at(-1)?.searchParams.getAll('feed')).toEqual(['prod'])
  })
})
