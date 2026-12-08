import { http, HttpResponse } from 'msw'
import type { Principal, Schemas } from '../api/client'
import { mockPackages, mockVersions } from './data'

import { SESSION_KEY } from './key'

export const mockUser: Principal = { subject: 'oidc:alice@example.com', display: 'Alice Example', kind: 'user' }

const err = (status: number, code: Schemas['Error']['code'], message: string) =>
  HttpResponse.json({ code, message } satisfies Schemas['Error'], { status })

const loggedIn = () => globalThis.sessionStorage?.getItem(SESSION_KEY) === '1'

export const handlers = [
  http.get('*/api/v1/me', () => (loggedIn() ? HttpResponse.json(mockUser) : err(401, 'unauthenticated', 'no session'))),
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
    return p ? HttpResponse.json({ items: mockVersions(p) }) : err(404, 'not_found', 'package not found')
  }),
]
