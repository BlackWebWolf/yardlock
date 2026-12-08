import { http, HttpResponse } from 'msw'
import type { Me, RequestDetail, Schemas, VersionRow } from '../api/client'
import { buildRequests, mockFeeds, mockMe, mockPackages, mockUsers, scanVerdict, seedVersions, versionsOf } from './data'
import { SESSION_KEY } from './key'

export const mockUser = mockMe

const STATE_KEY = 'yardlock_mock_state'
type State = { versions: VersionRow[]; requests: RequestDetail[]; seq: number }

const seed = (): State => {
  const versions = seedVersions()
  return { versions, requests: buildRequests(versions), seq: 1000 }
}

// Persisted in sessionStorage so the mock world survives the reload that e2e uses to switch users.
let state: State = (() => {
  try {
    const raw = globalThis.sessionStorage?.getItem(STATE_KEY)
    if (raw) return JSON.parse(raw) as State
  } catch {
    /* fall through to the seed */
  }
  return seed()
})()
const save = () => globalThis.sessionStorage?.setItem(STATE_KEY, JSON.stringify(state))

export const resetMockData = () => {
  globalThis.sessionStorage?.removeItem(STATE_KEY)
  state = seed()
}

/** Test hook: simulate someone else deciding an item first. */
export const decideBehindBack = (itemId: number) => {
  for (const r of state.requests) for (const it of r.items) if (it.id === itemId) it.status = 'approved'
  save()
}

/** The mock session value is "1" (Alice) or a key of mockUsers. */
const sessionUser = (): Me | null => {
  const v = globalThis.sessionStorage?.getItem(SESSION_KEY)
  return v ? (mockUsers[v] ?? mockMe) : null
}

const principal = (me: Me) => ({ subject: me.subject, display: me.display, kind: 'user' as const })
const now = () => new Date().toISOString()

const err = (status: number, code: Schemas['Error']['code'], message: string) =>
  HttpResponse.json({ code, message } satisfies Schemas['Error'], { status })

/** Item versions are served live so approvals show up on request pages. */
const fresh = (r: RequestDetail): RequestDetail => ({
  ...r,
  items: r.items.map((i) => ({ ...i, version: state.versions.find((v) => v.id === i.version.id) ?? i.version })),
})
const summary = (r: RequestDetail) => ({ ...fresh(r), scans: undefined, decisions: undefined, comments: undefined })

/** Resolves the session and CSRF header the way the server does for unsafe methods. */
function guard(request: Request): { me: Me } | { res: Response } {
  const me = sessionUser()
  if (!me) return { res: err(401, 'unauthenticated', 'no session') }
  if (!request.headers.get('X-Yardlock-CSRF')) return { res: err(403, 'forbidden', 'missing X-Yardlock-CSRF header') }
  return { me }
}

export const handlers = [
  http.get('*/api/v1/me', () => {
    const me = sessionUser()
    return me ? HttpResponse.json(me) : err(401, 'unauthenticated', 'no session')
  }),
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
    return p ? HttpResponse.json({ items: versionsOf(state.versions, p) }) : err(404, 'not_found', 'package not found')
  }),
  http.post('*/api/v1/versions/:id/revoke', async ({ request, params }) => {
    if (!request.headers.get('X-Yardlock-CSRF')) return err(403, 'forbidden', 'missing X-Yardlock-CSRF header')
    const body = (await request.json()) as { reason?: string }
    if (!body.reason?.trim()) return err(400, 'invalid', 'reason is required and at most 4000 characters')
    const v = state.versions.find((x) => x.id === Number(params.id))
    if (!v) return err(404, 'not_found', 'version not found')
    if (v.state !== 'approved')
      return err(409, 'invalid_transition', `version is ${v.state}, only approved versions can be revoked`)
    v.state = 'revoked'
    v.state_changed_at = '2026-12-08T12:00:00Z'
    v.feeds = (v.feeds ?? []).map((f) => ({ ...f, active: false, revoked_at: v.state_changed_at }))
    save()
    return HttpResponse.json(v)
  }),
  http.get('*/api/v1/feeds', () => HttpResponse.json({ items: mockFeeds })),
  http.get('*/api/v1/requests', ({ request }) => {
    // Like the server: repeated and comma-separated forms both work.
    const url = new URL(request.url)
    const raw = url.searchParams.getAll('status')
    const status = raw.length ? raw.flatMap((s) => s.split(',')) : null
    const requester = url.searchParams.get('requester')
    const me = sessionUser()
    const items = state.requests
      .filter((r) => !status || status.includes(r.status))
      .filter((r) => !requester || r.requester.subject === (requester === 'me' ? me?.subject : requester))
      .map(summary)
    return HttpResponse.json({ items })
  }),
  http.get('*/api/v1/requests/:id', ({ params }) => {
    const r = state.requests.find((x) => x.id === Number(params.id))
    return r ? HttpResponse.json(fresh(r)) : err(404, 'not_found', 'request not found')
  }),
  http.post('*/api/v1/requests', async ({ request }) => {
    const g = guard(request)
    if ('res' in g) return g.res
    const b = (await request.json()) as {
      items?: { format: string; package: string; version: string }[]
      feeds?: string[]
      reason?: string
    }
    if (!b.items?.length) return err(400, 'invalid', 'items must hold 1 to 500 entries')
    if (!b.feeds?.length) return err(400, 'invalid', 'feeds must not be empty')
    const items: RequestDetail['items'] = []
    for (const it of b.items) {
      const v = state.versions.find((x) => x.format === it.format && x.package === it.package && x.version === it.version)
      if (!v) return err(404, 'not_found', `version ${it.package}@${it.version} not found`)
      items.push({
        id: ++state.seq,
        status: 'pending',
        version: v,
        outcome: { kind: 'needs_review', rule_ids: ['manual-review'], reasons: ['no auto-approve rule matched'] },
      })
    }
    const passScan = { scanner: 'trivy', status: 'pass' as const, findings: 0, max_severity: 'unknown', finished_at: now() }
    const detail: RequestDetail = {
      id: ++state.seq,
      requester: principal(g.me),
      reason: b.reason,
      feeds: [...b.feeds].sort(),
      status: 'needs_review',
      items,
      created_at: now(),
      scans: items.map((i) => scanVerdict(i.version.id, (i.version as VersionRow).scan ?? passScan)),
      decisions: [],
      comments: [],
    }
    state.requests.push(detail)
    save()
    return HttpResponse.json(summary(detail), { status: 201 })
  }),
  http.post('*/api/v1/requests/:id/decision', async ({ request, params }) => {
    const g = guard(request)
    if ('res' in g) return g.res
    const { me } = g
    const r = state.requests.find((x) => x.id === Number(params.id))
    if (!r) return err(404, 'not_found', 'request not found')
    const b = (await request.json()) as {
      kind: 'approve' | 'reject'
      reason?: string
      item_ids?: number[]
      expires_at?: string | null
    }
    if (!b.reason?.trim()) return err(400, 'invalid', 'kind must be approve or reject and reason is required')
    if (r.requester.subject === me.subject) return err(403, 'self_approval', 'requesters cannot decide their own request')
    const missing = r.feeds.find((f) => !me.approver_feeds.includes(f))
    if (missing) return err(403, 'forbidden', `not an approver of feed ${missing}`)
    const targets = r.items.filter((i) => !b.item_ids || b.item_ids.includes(i.id))
    if (targets.length === 0 || targets.some((i) => i.status !== 'pending'))
      return err(409, 'conflict', 'item was already decided')
    const at = now()
    for (const it of targets) {
      it.status = b.kind === 'approve' ? 'approved' : 'rejected'
      const v = state.versions.find((x) => x.id === it.version.id)
      if (v) {
        v.state = b.kind === 'approve' ? 'approved' : 'rejected'
        v.state_changed_at = at
        if (b.kind === 'approve') {
          v.expires_at = b.expires_at ?? new Date(Date.parse(at) + 30 * 86_400_000).toISOString()
          v.feeds = [
            ...(v.feeds ?? []).filter((f) => !r.feeds.includes(f.feed)),
            ...r.feeds.map((feed) => ({ feed, approved_at: at, promoted_from: null, revoked_at: null, active: true })),
          ]
        }
      }
      r.decisions = [
        ...(r.decisions ?? []),
        {
          id: ++state.seq,
          request_item_id: it.id,
          version_id: it.version.id,
          kind: b.kind,
          decider: principal(me),
          feeds: r.feeds,
          reason: b.reason,
          expires_at: b.expires_at ?? null,
          decided_at: at,
        },
      ]
    }
    if (r.items.every((i) => i.status !== 'pending')) r.status = 'decided'
    save()
    return HttpResponse.json(fresh(r))
  }),
  http.post('*/api/v1/requests/:id/comments', async ({ request, params }) => {
    const g = guard(request)
    if ('res' in g) return g.res
    const r = state.requests.find((x) => x.id === Number(params.id))
    if (!r) return err(404, 'not_found', 'request not found')
    const b = (await request.json()) as { body?: string }
    if (!b.body?.trim()) return err(400, 'invalid', 'body is required')
    const c = { id: ++state.seq, author: principal(g.me), body: b.body, created_at: now() }
    r.comments = [...(r.comments ?? []), c]
    save()
    return HttpResponse.json(c, { status: 201 })
  }),
  http.post('*/api/v1/versions/:id/promote', async ({ request, params }) => {
    const g = guard(request)
    if ('res' in g) return g.res
    const b = (await request.json()) as { feed?: string; reason?: string }
    const target = mockFeeds.find((f) => f.name === b.feed)
    if (!target?.promotes_from) return err(400, 'invalid', `feed ${b.feed} has no promotes_from`)
    if (!g.me.approver_feeds.includes(target.name)) return err(403, 'forbidden', `not an approver of feed ${target.name}`)
    const v = state.versions.find((x) => x.id === Number(params.id))
    if (!v) return err(404, 'not_found', 'version not found')
    const source = target.promotes_from
    if (!(v.feeds ?? []).some((f) => f.feed === source && f.active))
      return err(409, 'not_approved', `version holds no active approval in ${source}`)
    const at = now()
    v.feeds = [
      ...(v.feeds ?? []).filter((f) => f.feed !== target.name),
      { feed: target.name, approved_at: at, promoted_from: source, revoked_at: null, active: true },
    ]
    save()
    return HttpResponse.json({
      id: ++state.seq,
      version_id: v.id,
      kind: 'promotion',
      decider: principal(g.me),
      feeds: [target.name],
      source_feed: source,
      reason: b.reason ?? '',
      decided_at: at,
    })
  }),
]
