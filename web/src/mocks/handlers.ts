import { http, HttpResponse } from 'msw'
import type { Me, ParseResult, QueueItem, RequestDetail, ScanRun, Schemas, VersionActions, VersionPreflight, VersionRow } from '../api/client'
import {
  buildRequests,
  mockAudit,
  mockBlocked,
  mockFeeds,
  mockMe,
  mockPackages,
  mockRevocations,
  mockScanRuns,
  type Revocation,
  type StoredRequest,
  mockUsers,
  scanVerdict,
  seedVersions,
  versionsOf,
} from './data'
import { summariseOutcome } from '../lib/requests'
import { SESSION_KEY } from './key'
import { resetMockTokens, tokenHandlers } from './tokens'
import { userHandlers } from './users'

const mockSessions = [
  { created_at: '2026-12-08T09:00:00Z', last_seen_at: '2026-12-08T11:55:00Z', expires_at: '2026-12-08T21:00:00Z', user_agent: 'Firefox on macOS', current: true },
  { created_at: '2026-12-08T06:00:00Z', last_seen_at: '2026-12-08T11:10:00Z', expires_at: '2026-12-08T18:00:00Z', user_agent: 'Chrome on Linux', current: false },
]

export const mockUser = mockMe

const STATE_KEY = 'yardlock_mock_state'
type State = { versions: VersionRow[]; requests: StoredRequest[]; seq: number; revocations: Record<number, Revocation> }

const seed = (): State => {
  const versions = seedVersions()
  return { versions, requests: buildRequests(versions), seq: 1000, revocations: { ...mockRevocations } }
}

// Persisted in sessionStorage so the mock world survives the reload that e2e uses to switch users.
let state: State = (() => {
  try {
    const raw = globalThis.sessionStorage?.getItem(STATE_KEY)
    if (raw) {
      const saved = JSON.parse(raw) as Partial<State>
      return { ...seed(), ...saved }
    }
  } catch {
    /* fall through to the seed */
  }
  return seed()
})()
const save = () => globalThis.sessionStorage?.setItem(STATE_KEY, JSON.stringify(state))

export const resetMockData = () => {
  globalThis.sessionStorage?.removeItem(STATE_KEY)
  state = seed()
  resetMockTokens()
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
  HttpResponse.json({ code, message, request_id: `mock-${status}-${code}` } satisfies Schemas['Error'], { status })

/** What the caller may do next with a version: promote along a chain they approve, or request into the next feed. */
function actionsFor(v: VersionRow, me: Me | null): VersionActions {
  const active = new Set((v.feeds ?? []).filter((f) => f.active && v.state === 'approved').map((f) => f.feed))
  const promote_to: string[] = []
  const request_for: string[] = []
  if (!me || v.state === 'revoked') return { promote_to, request_for }
  for (const f of mockFeeds) {
    if (active.has(f.name)) continue
    const fromActive = !!f.promotes_from && active.has(f.promotes_from)
    if (fromActive && me.approver_feeds.includes(f.name)) promote_to.push(f.name)
    else if (fromActive || (!f.promotes_from && ['discovered', 'rejected', 'expired'].includes(v.state) && f.name !== 'infra')) request_for.push(f.name)
  }
  return { promote_to, request_for }
}

function scanRunsFor(v: VersionRow): ScanRun[] {
  if (mockScanRuns[v.id]) return mockScanRuns[v.id]
  if (!v.scan) return []
  const verdict = scanVerdict(v.id, v.scan)
  const findings = (verdict.findings ?? []).map((f) => ({
    id: f.id,
    severity: f.severity,
    title: f.title ?? f.id,
    package: v.package,
    installed_version: v.version,
    ...(f.fixed_in ? { fixed_version: f.fixed_in } : {}),
    ...(f.url ? { url: f.url } : {}),
  }))
  const count = (s: string) => findings.filter((f) => f.severity === s).length
  return [
    {
      id: v.id * 100 + 1,
      version_id: v.id,
      scanner: v.scan.scanner,
      status: v.scan.status,
      summary: v.scan.summary,
      digest: v.digest ?? null,
      started_at: verdict.started_at,
      finished_at: v.scan.finished_at,
      key_id: verdict.signature ? 'scanner-2026' : null,
      signature_valid: !!verdict.signature,
      max_severity: v.scan.max_severity,
      severity_counts: { critical: count('critical'), high: count('high'), medium: count('medium'), low: count('low'), info: count('info'), unknown: count('unknown') },
      findings_total: findings.length,
      findings,
      error: v.scan.status === 'error' ? (v.scan.summary ?? 'scanner error') : null,
    },
  ]
}

/** Findings cursors are plain offsets in the mock. */
function pageFindings(run: ScanRun, offset: number, limit: number) {
  const items = run.findings.slice(offset, offset + limit)
  const next = offset + limit < run.findings.length ? String(offset + limit) : undefined
  return { items, next }
}

/** Item versions are served live so approvals show up on request pages. */
const fresh = (r: StoredRequest): RequestDetail => {
  const items = r.items.map((i) => ({ ...i, version: state.versions.find((v) => v.id === i.version.id) ?? i.version }))
  return { ...r, items, outcome_summary: summariseOutcome(r.status, items) }
}
const summary = (r: StoredRequest) => ({ ...fresh(r), scans: undefined, decisions: undefined, comments: undefined })

/** Like the server: the exact version or digest, else an OCI tag. */
const findVersion = (format: string, pkg: string, version: string) =>
  state.versions.find((x) => x.format === format && x.package === pkg && x.version === version) ??
  (format === 'oci' ? state.versions.find((x) => x.format === format && x.package === pkg && (x.tags ?? x.aliases ?? []).includes(version)) : undefined)

const revokedMessage = (v: VersionRow, asked: string) => {
  const rv = state.revocations[v.id]
  const name = asked === v.version ? v.version : `${asked} (${v.version})`
  const at = (rv?.revoked_at ?? v.state_changed_at).replace('T', ' ').slice(0, 16) + ' UTC'
  return `${v.package} ${name} was revoked on ${at}${rv?.revoked_by ? ` by ${rv.revoked_by}` : ''}${rv?.reason ? `: ${rv.reason}` : ''}. Revoked versions cannot be requested again.`
}

function preflight(format: string, pkg: string, version: string, feeds: string[]): VersionPreflight {
  const out: VersionPreflight = { format: format as VersionPreflight['format'], package: pkg, version, known: false, resolved: null, revocation: null, feeds: [], can_request: true }
  const v = findVersion(format, pkg, version)
  const each = (fn: (feed: string) => { state: VersionPreflight['feeds'][number]['state']; request_id?: number }) =>
    feeds.map((feed) => ({ feed, request_id: null, ...fn(feed) }))
  if (!v) return { ...out, feeds: each(() => ({ state: 'unknown' })) }
  const resolved = {
    id: v.id,
    version: v.version,
    digest: v.digest ?? null,
    display_version: v.display_version ?? v.version,
    state: v.state,
    expires_at: v.expires_at ?? null,
  }
  if (v.state === 'revoked') {
    const rv = state.revocations[v.id] ?? { revoked_at: v.state_changed_at, revoked_by: null, reason: '' }
    return { ...out, known: true, resolved, revocation: rv, can_request: false, feeds: each(() => ({ state: 'revoked' })) }
  }
  const lapsed = v.state === 'expired' || (v.state === 'approved' && !!v.expires_at && Date.parse(v.expires_at) <= Date.now())
  const open = state.requests
    .filter((r) => !['decided', 'cancelled'].includes(r.status) && r.items.some((i) => i.version.id === v.id && i.status === 'pending'))
    .sort((a, b) => b.id - a.id)
  return {
    ...out,
    known: true,
    resolved,
    feeds: each((feed) => {
      if (v.state === 'approved' && !lapsed && (v.feeds ?? []).some((f) => f.feed === feed && f.active)) return { state: 'approved' }
      const req = open.find((r) => r.feeds.includes(feed))
      if (req) return { state: 'pending', request_id: req.id }
      if (v.state === 'rejected') return { state: 'rejected' }
      if (lapsed) return { state: 'expired' }
      return { state: 'requestable' }
    }),
  }
}

/** Resolves the session and CSRF header the way the server does for unsafe methods. */
function guard(request: Request): { me: Me } | { res: Response } {
  const me = sessionUser()
  if (!me) return { res: err(401, 'unauthenticated', 'no session') }
  if (!request.headers.get('X-Yardlock-CSRF')) return { res: err(403, 'forbidden', 'missing X-Yardlock-CSRF header') }
  return { me }
}

export const handlers = [
  ...userHandlers,
  ...tokenHandlers(() => sessionUser()),
  http.get('*/api/v1/me', () => {
    const me = sessionUser()
    return me ? HttpResponse.json(me) : err(401, 'unauthenticated', 'no session')
  }),
  http.get('*/api/v1/me/sessions', () => {
    if (!sessionUser()) return err(401, 'unauthenticated', 'no session')
    return HttpResponse.json({ sessions: mockSessions })
  }),
  http.post('*/api/v1/me/sessions/revoke-all', ({ request }) => {
    const g = guard(request)
    if ('res' in g) return g.res
    globalThis.sessionStorage?.removeItem(SESSION_KEY)
    return new HttpResponse(null, { status: 204 })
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
    if (!p) return err(404, 'not_found', 'package not found')
    const me = sessionUser()
    return HttpResponse.json({ items: versionsOf(state.versions, p).map((v) => ({ ...v, actions: actionsFor(v, me) })) })
  }),
  http.get('*/api/v1/packages/:format/:name/usage', ({ params }) => {
    if (!sessionUser()) return err(401, 'unauthenticated', 'no session')
    const name = decodeURIComponent(String(params.name))
    const p = mockPackages.find((x) => x.format === params.format && x.name === name)
    if (!p) return err(404, 'not_found', 'package not found')
    const items = mockUsage(versionsOf(state.versions, p))
    const clients = new Set(items.map((u) => u.client)).size
    return HttpResponse.json({ format: p.format, name: p.name, since: '2026-09-09T12:00:00Z', clients, items })
  }),
  http.get('*/api/v1/feeds/:feed/changes', ({ params }) => {
    if (!sessionUser()) return err(401, 'unauthenticated', 'no session')
    const feed = String(params.feed)
    if (!mockFeeds.some((f) => f.name === feed)) return err(404, 'not_found', 'feed not found')
    return HttpResponse.json({ feed, since: '2026-11-08T12:00:00Z', until: '2026-12-08T12:00:00Z', items: mockChanges(feed, state.versions) })
  }),
  http.get('*/api/v1/packages/:format/:name/versions/resolve', ({ request, params }) => {
    if (!sessionUser()) return err(401, 'unauthenticated', 'no session')
    const q = new URL(request.url).searchParams
    const version = q.get('version')
    if (!version) return err(400, 'invalid', 'version is required')
    const feeds = [...new Set(q.getAll('feed').flatMap((f) => f.split(',')))]
    const unknown = feeds.find((f) => !mockFeeds.some((x) => x.name === f))
    if (unknown) return err(400, 'invalid', `unknown feed ${unknown}`)
    return HttpResponse.json(preflight(String(params.format), decodeURIComponent(String(params.name)), version, feeds))
  }),
  http.get('*/api/v1/versions/:id/scans', ({ request, params }) => {
    const v = state.versions.find((x) => x.id === Number(params.id))
    if (!v) return err(404, 'not_found', 'version not found')
    const limit = Number(new URL(request.url).searchParams.get('findings_limit') ?? 20)
    const items = scanRunsFor(v).map((run) => {
      const { items: findings, next } = pageFindings(run, 0, limit)
      return { ...run, findings, ...(next ? { findings_next_cursor: next } : {}) }
    })
    return HttpResponse.json({ items })
  }),
  http.get('*/api/v1/versions/:id/scans/:scan/findings', ({ request, params }) => {
    const v = state.versions.find((x) => x.id === Number(params.id))
    const run = v && scanRunsFor(v).find((r) => r.id === Number(params.scan))
    if (!run) return err(404, 'not_found', 'scan run not found')
    const q = new URL(request.url).searchParams
    const { items, next } = pageFindings(run, Number(q.get('cursor') ?? 0), Number(q.get('limit') ?? 100))
    return HttpResponse.json({ items, ...(next ? { next_cursor: next } : {}) })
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
    state.revocations = { ...state.revocations, [v.id]: { revoked_at: v.state_changed_at, revoked_by: sessionUser()?.subject ?? null, reason: body.reason } }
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
    const feed = url.searchParams.get('feed')
    if (feed && !mockFeeds.some((f) => f.name === feed)) return err(404, 'not_found', 'feed not found')
    const me = sessionUser()
    const items = state.requests
      .filter((r) => !status || status.includes(r.status))
      .filter((r) => !feed || r.feeds.includes(feed))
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
      kind?: Schemas['RequestKind']
    }
    if (!b.items?.length || b.items.length > 500) return err(400, 'invalid', 'items must hold 1 to 500 entries')
    if (b.kind === 'break_glass' && !b.reason?.trim()) return err(400, 'invalid', 'break_glass requests need a reason')
    if (!b.feeds?.length) return err(400, 'invalid', 'feeds must not be empty')
    const items: StoredRequest['items'] = []
    const refused: NonNullable<Schemas['Error']['refused_items']> = []
    for (const [index, it] of b.items.entries()) {
      const v = findVersion(it.format, it.package, it.version)
      if (!v) return err(404, 'not_found', `version ${it.package}@${it.version} not found`)
      if (v.state === 'revoked') {
        refused.push({ index, format: v.format, package: it.package, version: it.version, message: revokedMessage(v, it.version) })
        continue
      }
      items.push({
        id: ++state.seq,
        status: 'pending',
        version: v,
        outcome: { kind: 'needs_review', rule_ids: ['manual-review'], reasons: ['no auto-approve rule matched'] },
      })
    }
    if (refused.length)
      return HttpResponse.json(
        { code: 'version_revoked', message: refused.map((r) => r.message).join(' '), request_id: 'mock-409', refused_items: refused } satisfies Schemas['Error'],
        { status: 409 },
      )
    const passScan = { scanner: 'trivy', status: 'pass' as const, findings: 0, max_severity: 'unknown' as const, finished_at: now() }
    const detail: StoredRequest = {
      id: ++state.seq,
      requester: principal(g.me),
      reason: b.reason,
      feeds: [...b.feeds].sort(),
      status: 'needs_review',
      kind: b.kind ?? 'normal',
      expires_at: null,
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
    const published = v.upstream_published_at ? Date.parse(v.upstream_published_at) : 0
    if (target.min_release_age_seconds && Date.now() - published < target.min_release_age_seconds * 1000) {
      const detail: StoredRequest = {
        id: ++state.seq,
        requester: principal(g.me),
        reason: b.reason || `promotion ${source} -> ${target.name} needs review`,
        feeds: [target.name],
        status: 'needs_review',
        kind: 'normal',
        expires_at: null,
        items: [{ id: ++state.seq, status: 'pending', version: v, outcome: { kind: 'needs_review', rule_ids: ['min-release-age'], reasons: [`younger than ${target.name} minimum release age`] } }],
        created_at: at,
        scans: v.scan ? [scanVerdict(v.id, v.scan)] : [],
        decisions: [],
        comments: [],
      }
      state.requests.push(detail)
      save()
      return HttpResponse.json(summary(detail), { status: 202 })
    }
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
  http.post('*/api/v1/requests/parse', async ({ request }) => {
    const g = guard(request)
    if ('res' in g) return g.res
    const name = new URL(request.url).searchParams.get('filename')
    if (!name) return err(400, 'invalid', 'filename is required')
    const bytes = await request.arrayBuffer()
    if (bytes.byteLength > 5 << 20) return err(413, 'invalid', 'lock file is larger than 5 MiB')
    return parseMock(name, new TextDecoder().decode(bytes))
  }),
  http.get('*/api/v1/approvals/queue', () => {
    const me = sessionUser()
    if (!me) return err(401, 'unauthenticated', 'no session')
    const items: QueueItem[] = state.requests
      .filter((r) => r.status === 'needs_review' && r.requester.subject !== me.subject && r.feeds.every((f) => me.approver_feeds.includes(f)))
      .flatMap((r) => {
        const fr = fresh(r)
        return fr.items
          .filter((i) => i.status === 'pending')
          .map((item) => ({
            request_id: r.id,
            requester: r.requester,
            kind: r.kind ?? 'normal',
            reason: r.reason,
            feeds: r.feeds,
            expires_at: r.expires_at ?? null,
            created_at: r.created_at,
            item,
          }))
      })
    return HttpResponse.json({ items })
  }),
  http.get('*/api/v1/approvals/promotable', ({ request }) => {
    const me = sessionUser()
    if (!me) return err(401, 'unauthenticated', 'no session')
    const name = new URL(request.url).searchParams.get('feed')
    const target = mockFeeds.find((f) => f.name === name)
    if (!target) return err(404, 'not_found', `feed ${name} not found`)
    if (!me.approver_feeds.includes(target.name)) return err(403, 'forbidden', `not an approver of feed ${target.name}`)
    if (!target.promotes_from) return err(400, 'invalid', `feed ${target.name} has no promotes_from`)
    const source = target.promotes_from
    const items = state.versions.flatMap((version) => {
      const src = (version.feeds ?? []).find((f) => f.feed === source && f.active)
      const there = (version.feeds ?? []).some((f) => f.feed === target.name && f.active)
      return version.state === 'approved' && src && !there
        ? [{ version, source_feed: source, in_source_since: src.approved_at }]
        : []
    })
    return HttpResponse.json({ items })
  }),
  http.get('*/api/v1/stats/expiring', ({ request }) => {
    const days = Number.parseInt(new URL(request.url).searchParams.get('within') ?? '14', 10)
    const horizon = Date.now() + days * 86_400_000
    const items = state.versions
      .filter((v) => v.state === 'approved' && v.expires_at && Date.parse(v.expires_at) < horizon)
      .sort((a, b) => (a.expires_at ?? '').localeCompare(b.expires_at ?? ''))
    return HttpResponse.json({ items })
  }),
  http.get('*/api/v1/stats/scans', ({ request }) => {
    const q = new URL(request.url).searchParams
    const statuses = q.getAll('status').flatMap((s) => s.split(','))
    const since = q.get('since')
    const items = state.versions
      .filter((v) => v.scan && (!statuses.length || statuses.includes(v.scan.status)) && (!since || v.scan.finished_at >= since))
      .map((v) => ({ ...v.scan!, version_id: v.id, format: v.format, package: v.package, version: v.version }))
      .sort((a, b) => b.finished_at.localeCompare(a.finished_at) || b.version_id - a.version_id)
    return HttpResponse.json({ items })
  }),
  http.get('*/api/v1/stats/blocked', () => HttpResponse.json({ items: mockBlocked })),
  http.get('*/api/v1/audit/events', ({ request }) => {
    const me = sessionUser()
    if (!me) return err(401, 'unauthenticated', 'no session')
    if (!me.revoker && !me.groups.includes('platform-approvers')) return err(403, 'forbidden', 'audit events are restricted to auditor groups')
    const type = new URL(request.url).searchParams.get('type')
    return HttpResponse.json({ items: mockAudit.filter((e) => !type || e.action === type) })
  }),
]

/** A tiny stand-in for the server parser: package-lock.json only, which is all the UI tests need. */
function parseMock(filename: string, text: string): Response {
  const base = filename.split(/[\\/]/).pop() ?? ''
  if (base !== 'package-lock.json') return err(400, 'invalid', `lockfile: unsupported file name "${filename}"`)
  let lock: { packages?: Record<string, { version?: string; integrity?: string }> }
  try {
    lock = JSON.parse(text)
  } catch {
    return err(400, 'invalid', `${filename}: invalid JSON`)
  }
  const seen = new Set<string>()
  const result: ParseResult = { filename: base, items: [], warnings: [] }
  for (const [path, p] of Object.entries(lock.packages ?? {})) {
    const pkg = path.split('node_modules/').pop()
    if (!path || !pkg || !p.version) continue
    if (!p.integrity) result.warnings.push({ source: pkg, message: 'no integrity hash recorded' })
    if (seen.has(`${pkg}@${p.version}`)) continue
    seen.add(`${pkg}@${p.version}`)
    result.items.push({ format: 'npm', package: pkg, version: p.version })
  }
  return HttpResponse.json(result)
}

const MOCK_CLIENTS = [
  { client: 'gitlab:project/41', client_name: 'platform/infra-live' },
  { client: 'gitlab:project/57', client_name: 'payments/api' },
  { client: 'token:alice', client_name: 'Alice' },
]

/** Usage rows for the approved versions of a package: a few CI projects per version, newest first. */
function mockUsage(versions: VersionRow[]): Schemas['UsageRow'][] {
  const rows: Schemas['UsageRow'][] = []
  versions
    .filter((v) => v.state === 'approved' || v.state === 'revoked')
    .forEach((v, i) => {
      const feed = (v.feeds ?? [])[0]?.feed ?? 'prod'
      MOCK_CLIENTS.slice(0, 1 + (i % MOCK_CLIENTS.length)).forEach((c, j) => {
        const last = new Date(Date.UTC(2026, 11, 8 - i - j, 9)).toISOString()
        rows.push({ version_id: v.id, version: v.version, feed, ...c, first_pulled_at: '2026-10-01T08:00:00Z', last_pulled_at: last, pulls: 40 - 7 * j - i })
      })
    })
  return rows.sort((a, b) => b.last_pulled_at.localeCompare(a.last_pulled_at))
}

/** Approvals (and revocations) in a feed, from the versions' feed approvals. */
function mockChanges(feed: string, versions: VersionRow[]): Schemas['FeedChange'][] {
  const out: Schemas['FeedChange'][] = []
  for (const v of versions) {
    const fa = (v.feeds ?? []).find((f) => f.feed === feed)
    if (!fa) continue
    const base = { version_id: v.id, format: v.format, package: v.package, version: v.version, digest: v.digest ?? null, request_id: null, source_feed: null }
    out.push({ ...base, at: fa.approved_at, change: 'approved', actor: 'system:policy', actor_name: 'policy', reason: '' })
    if (v.state === 'revoked') {
      const r = mockRevocations[v.id]
      out.push({ ...base, at: r?.revoked_at ?? fa.approved_at, change: 'revoked', actor: r?.revoked_by ?? null, actor_name: r?.revoked_by ?? null, reason: r?.reason ?? '' })
    }
  }
  return out.sort((a, b) => a.at.localeCompare(b.at))
}
