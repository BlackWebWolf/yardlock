import { http, HttpResponse } from 'msw'
import type { Schemas } from '../api/client'
import { buildRequests, mockMe, mockPackages, seedVersions, versionsOf } from './data'
import { SESSION_KEY } from './key'

export const mockUser = mockMe

let versions = seedVersions()
export const resetMockData = () => {
  versions = seedVersions()
}

const err = (status: number, code: Schemas['Error']['code'], message: string) =>
  HttpResponse.json({ code, message } satisfies Schemas['Error'], { status })

const loggedIn = () => globalThis.sessionStorage?.getItem(SESSION_KEY) === '1'

export const handlers = [
  http.get('*/api/v1/me', () => (loggedIn() ? HttpResponse.json(mockMe) : err(401, 'unauthenticated', 'no session'))),
  http.post('*/auth/logout', () => {
    globalThis.sessionStorage?.removeItem(SESSION_KEY)
    return new HttpResponse(null, { status: 204 })
  }),
  http.get('*/api/v1/packages', ({ request }) => {
    const url = new URL(request.url)
    const q = (url.searchParams.get('q') ?? '').toLowerCase()
    const format = url.searchParams.get('format')
    const items = mockPackages.filter((p) => (!format || p.format === format) && p.name.toLowerCase().includes(q))
    return HttpResponse.json({ items })
  }),
  http.get('*/api/v1/packages/:format/:name/versions', ({ params }) => {
    const name = decodeURIComponent(String(params.name))
    const p = mockPackages.find((x) => x.format === params.format && x.name === name)
    return p ? HttpResponse.json({ items: versionsOf(versions, p) }) : err(404, 'not_found', 'package not found')
  }),
  http.post('*/api/v1/versions/:id/revoke', async ({ request, params }) => {
    if (!request.headers.get('X-Yardlock-CSRF')) return err(403, 'forbidden', 'missing X-Yardlock-CSRF header')
    const body = (await request.json()) as { reason?: string }
    if (!body.reason?.trim()) return err(400, 'invalid', 'reason is required and at most 4000 characters')
    const v = versions.find((x) => x.id === Number(params.id))
    if (!v) return err(404, 'not_found', 'version not found')
    if (v.state !== 'approved')
      return err(409, 'invalid_transition', `version is ${v.state}, only approved versions can be revoked`)
    v.state = 'revoked'
    v.state_changed_at = '2026-12-08T12:00:00Z'
    v.feeds = (v.feeds ?? []).map((f) => ({ ...f, active: false, revoked_at: v.state_changed_at }))
    return HttpResponse.json(v)
  }),
  http.get('*/api/v1/requests', ({ request }) => {
    // Like the server: repeated and comma-separated forms both work.
    const raw = new URL(request.url).searchParams.getAll('status')
    const status = raw.length ? raw.flatMap((s) => s.split(',')) : null
    const items = buildRequests(versions)
      .filter((r) => !status || status.includes(r.status))
      .map((r) => ({ ...r, scans: undefined, decisions: undefined, comments: undefined }))
    return HttpResponse.json({ items })
  }),
  http.get('*/api/v1/requests/:id', ({ params }) => {
    const r = buildRequests(versions).find((x) => x.id === Number(params.id))
    return r ? HttpResponse.json(r) : err(404, 'not_found', 'request not found')
  }),
]
