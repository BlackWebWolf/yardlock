import { http, HttpResponse } from 'msw'
import type { Me, Schemas } from '../api/client'
import type { AccessRequest, AdminUser, AuthProvider, GroupInfo, UserEvent } from '../api/users'
import { SESSION_KEY } from './key'

export const eveMe: Me = {
  subject: 'oidc:eve@example.com',
  display: 'eve@example.com',
  kind: 'user',
  groups: ['admins', 'auditors'],
  approver_feeds: [],
  revoker: false,
  admin: true,
}

export const mockProviders: AuthProvider[] = [
  { id: 'default', name: 'Acme SSO', kind: 'oidc' },
  { id: 'google', name: 'Google', kind: 'google' },
]

export const GROUPS: GroupInfo[] = [
  { name: 'admins', grants: ['manage users and groups, including admin'], admin: true },
  { name: 'ai-tooling', grants: ['approve requests into ai-tools'], admin: false },
  { name: 'auditors', grants: ['read the audit log'], admin: false },
  { name: 'dev-approvers', grants: ['approve requests into sandbox'], admin: false },
  { name: 'developers', grants: ['sign in and request packages'], admin: false },
  { name: 'infra-approvers', grants: ['approve requests into staging'], admin: false },
  { name: 'platform-approvers', grants: ['approve requests into prod'], admin: false },
  { name: 'revokers', grants: ['revoke versions in any feed'], admin: false },
]
const known = (g: string) => GROUPS.some((x) => x.name === g)
const auditAction = (g: string, added: boolean): UserEvent['action'] =>
  g === 'admins' ? (added ? 'admin.granted' : 'admin.revoked') : added ? 'user.group_assign' : 'user.group_remove'
const STATE_KEY = 'yardlock_mock_users'

type State = { users: AdminUser[]; events: (UserEvent & { provider: string; email: string; subject?: string })[]; seq: number; requests: AccessRequest[] }

/** The email the mock callback "just signed in" without access (login_error=no_groups). */
export const MOCK_PENDING_EMAIL = 'newcomer@gmail.com'

const seed = (): State => ({
  seq: 3,
  requests: [
    {
      provider: 'google', subject: 'idp:google:108234', email: 'newcomer@gmail.com', display: 'Nina Newcomer',
      first_attempt_at: '2026-12-08T09:40:00Z', last_attempt_at: '2026-12-08T11:20:00Z', attempts: 3,
    },
    {
      provider: 'google', subject: 'idp:google:771002', email: 'contractor.kim@gmail.com',
      first_attempt_at: '2026-12-07T16:05:00Z', last_attempt_at: '2026-12-07T16:05:00Z', attempts: 1,
    },
  ],
  users: [
    {
      provider: 'default', email: 'alice@example.com', subject: 'oidc:alice@example.com', display: 'Alice Example', email_verified: true,
      pending: false, last_seen_at: '2026-12-08T11:55:00Z', groups: [{ name: 'platform-approvers', sources: ['idp'] }],
    },
    {
      provider: 'google', email: 'bob@example.com', subject: 'idp:google:1001', display: 'Bob Builder', email_verified: true, pending: false,
      last_seen_at: '2026-12-08T10:12:00Z',
      groups: [
        { name: 'dev-approvers', sources: ['assigned'], assigned_by: 'oidc:eve@example.com', assigned_at: '2026-12-01T09:00:00Z', reason: 'Joined the platform team' },
        { name: 'infra-approvers', sources: ['static'] },
      ],
    },
    {
      provider: 'google', email: 'dana@example.com', email_verified: false, pending: true,
      groups: [{ name: 'ai-tooling', sources: ['assigned'], assigned_by: 'oidc:eve@example.com', assigned_at: '2026-12-08T08:30:00Z', reason: 'Plugin reviews from Monday' }],
    },
    {
      provider: 'default', email: 'eve@example.com', subject: 'oidc:eve@example.com', display: 'Eve Admin', email_verified: true, pending: false,
      last_seen_at: '2026-12-08T11:58:00Z', groups: [{ name: 'admins', sources: ['idp'] }, { name: 'auditors', sources: ['idp'] }],
    },
  ],
  events: [
    { seq: 1, at: '2026-12-01T09:00:00Z', actor: 'oidc:eve@example.com', action: 'user.group_assign', provider: 'google', email: 'bob@example.com', data: { group: 'dev-approvers', reason: 'Joined the platform team' } },
    { seq: 2, at: '2026-12-08T08:30:00Z', actor: 'oidc:eve@example.com', action: 'user.group_assign', provider: 'google', email: 'dana@example.com', data: { group: 'ai-tooling', reason: 'Plugin reviews from Monday' } },
  ],
})

let state: State = (() => {
  try {
    const raw = globalThis.sessionStorage?.getItem(STATE_KEY)
    if (raw) return JSON.parse(raw) as State
  } catch {
    /* seed */
  }
  return seed()
})()
const save = () => globalThis.sessionStorage?.setItem(STATE_KEY, JSON.stringify(state))
export const resetMockUsers = () => {
  globalThis.sessionStorage?.removeItem(STATE_KEY)
  state = seed()
}

const err = (status: number, code: Schemas['Error']['code'], message: string) =>
  HttpResponse.json({ code, message, request_id: `mock-${status}-${code}` } satisfies Schemas['Error'], { status })

/** Only eve is an admin in the mock world. */
const admin = () => globalThis.sessionStorage?.getItem(SESSION_KEY) === 'eve'

export const userHandlers = [
  http.get('*/auth/providers', () => HttpResponse.json({ providers: mockProviders })),
  http.get('*/auth/pending', () => HttpResponse.json({ email: MOCK_PENDING_EMAIL })),
  http.get('*/api/v1/admin/users/access-requests', () => {
    if (!admin()) return err(403, 'forbidden', 'admins only')
    return HttpResponse.json({ requests: state.requests })
  }),
  http.post('*/api/v1/admin/users/access-requests/:action', async ({ request, params }) => {
    if (!admin()) return err(403, 'forbidden', 'admins only')
    const b = (await request.json()) as Schemas['AccessGrant']
    const r = state.requests.find((x) => x.provider === b.provider && x.subject === b.subject)
    if (!r) return err(404, 'not_found', 'no open access request for this user')
    const at = new Date().toISOString()
    const email = r.email ?? ''
    if (params.action === 'dismiss') {
      state.requests = state.requests.filter((x) => x !== r)
      state.events.push({ seq: ++state.seq, at, actor: eveMe.subject, action: 'user.access_dismiss', provider: r.provider, email, subject: r.subject, data: { reason: b.reason ?? '' } })
      save()
      return new HttpResponse(null, { status: 204 })
    }
    if (!b.reason?.trim()) return err(400, 'invalid', 'a reason is required')
    if (!b.groups?.length) return err(400, 'invalid', 'at least one group is required')
    if (b.groups.some((g) => !known(g))) return err(400, 'group_not_assignable', 'unknown group')
    state.requests = state.requests.filter((x) => x !== r)
    const u: AdminUser = { provider: r.provider, subject: r.subject, email, display: r.display, email_verified: !!r.email, pending: true, groups: [] }
    state.users.push(u)
    const added = [...b.groups].sort()
    for (const g of added) {
      u.groups.push({ name: g, sources: ['assigned'], assigned_by: eveMe.subject, assigned_at: at, reason: b.reason })
      state.events.push({ seq: ++state.seq, at, actor: eveMe.subject, action: auditAction(g, true), provider: r.provider, email, subject: r.subject, data: { group: g, reason: b.reason, access_request: true } })
    }
    save()
    return HttpResponse.json({ user: u, added, removed: [] })
  }),
  http.get('*/api/v1/admin/users', ({ request }) => {
    if (!admin()) return err(403, 'forbidden', 'admins only')
    const q = (new URL(request.url).searchParams.get('q') ?? '').toLowerCase()
    const users = state.users.filter((u) => !q || `${u.email} ${u.display ?? ''}`.toLowerCase().includes(q))
    return HttpResponse.json({ users, groups: GROUPS, providers: mockProviders })
  }),
  http.get('*/api/v1/admin/users/events', ({ request }) => {
    if (!admin()) return err(403, 'forbidden', 'admins only')
    const p = new URL(request.url).searchParams
    const events = state.events
      .filter((e) => e.provider === p.get('provider') && ((!!e.email && e.email === p.get('email')) || (!!e.subject && e.subject === p.get('subject'))))
      .reverse()
    return HttpResponse.json({ events: events.map((e) => ({ seq: e.seq, at: e.at, actor: e.actor, action: e.action, data: e.data })) })
  }),
  http.post('*/api/v1/admin/users/groups/set', async ({ request }) => {
    if (!admin()) return err(403, 'forbidden', 'admins only')
    const b = (await request.json()) as Schemas['GroupSet']
    const email = b.email.toLowerCase()
    if (!b.reason?.trim()) return err(400, 'invalid', 'a reason is required')
    if (email === 'eve@example.com') return err(409, 'self_assignment', 'admins cannot change their own groups')
    let u = state.users.find((x) => x.provider === b.provider && x.email === email)
    const held = new Set(u?.groups.filter((g) => g.sources.includes('assigned')).map((g) => g.name) ?? [])
    const added = b.groups.filter((g) => !held.has(g)).sort()
    const removed = [...held].filter((g) => !b.groups.includes(g)).sort()
    if (added.some((g) => !known(g))) return err(400, 'group_not_assignable', 'unknown group')
    if (u && removed.includes('admins') && !state.users.some((x) => x !== u && x.groups.some((g) => g.name === 'admins'))) {
      return err(409, 'last_admin', 'this is the last admin who can sign in')
    }
    if (!u) {
      u = { provider: b.provider, email, email_verified: false, pending: true, groups: [] }
      state.users.push(u)
    }
    const at = new Date().toISOString()
    for (const name of added) {
      const g = u.groups.find((x) => x.name === name)
      if (g) Object.assign(g, { sources: [...new Set([...g.sources, 'assigned' as const])], assigned_by: eveMe.subject, assigned_at: at, reason: b.reason })
      else u.groups.push({ name, sources: ['assigned'], assigned_by: eveMe.subject, assigned_at: at, reason: b.reason })
    }
    for (const name of removed) {
      const g = u.groups.find((x) => x.name === name)
      if (!g) continue
      g.sources = g.sources.filter((s) => s !== 'assigned')
      delete g.assigned_by
      delete g.assigned_at
      delete g.reason
      if (g.sources.length === 0) u.groups = u.groups.filter((x) => x !== g)
    }
    u.groups.sort((a, c) => a.name.localeCompare(c.name))
    for (const [names, add] of [[added, true], [removed, false]] as const) {
      for (const g of names) {
        state.events.push({ seq: ++state.seq, at, actor: eveMe.subject, action: auditAction(g, add), provider: b.provider, email, data: { group: g, reason: b.reason } })
      }
    }
    save()
    return HttpResponse.json({ user: u, added, removed })
  }),
]
