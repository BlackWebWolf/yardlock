import { http, HttpResponse } from 'msw'
import type { Me, Schemas } from '../api/client'
import type { AdminUser, AuthProvider, UserEvent } from '../api/users'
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

const ASSIGNABLE = ['ai-tooling', 'dev-approvers', 'infra-approvers', 'platform-approvers', 'revokers']
const STATE_KEY = 'yardlock_mock_users'

type State = { users: AdminUser[]; events: (UserEvent & { provider: string; email: string })[]; seq: number }

const seed = (): State => ({
  seq: 3,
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
  http.get('*/api/v1/admin/users', ({ request }) => {
    if (!admin()) return err(403, 'forbidden', 'admins only')
    const q = (new URL(request.url).searchParams.get('q') ?? '').toLowerCase()
    const users = state.users.filter((u) => !q || `${u.email} ${u.display ?? ''}`.toLowerCase().includes(q))
    return HttpResponse.json({ users, assignable_groups: ASSIGNABLE, admin_groups: ['admins'], providers: mockProviders })
  }),
  http.get('*/api/v1/admin/users/events', ({ request }) => {
    if (!admin()) return err(403, 'forbidden', 'admins only')
    const p = new URL(request.url).searchParams
    const events = state.events.filter((e) => e.provider === p.get('provider') && e.email === p.get('email')).reverse()
    return HttpResponse.json({ events: events.map((e) => ({ seq: e.seq, at: e.at, actor: e.actor, action: e.action, data: e.data })) })
  }),
  http.post('*/api/v1/admin/users/groups/:action', async ({ request, params }) => {
    if (!admin()) return err(403, 'forbidden', 'admins only')
    const b = (await request.json()) as Schemas['GroupChange']
    const email = b.email.toLowerCase()
    if (!b.reason?.trim()) return err(400, 'invalid', 'a reason is required')
    if (email === 'eve@example.com') return err(409, 'self_assignment', 'admins cannot change their own groups')
    if (b.group === 'admins') return err(403, 'group_not_assignable', 'admin groups come from configuration or the IdP only')
    let u = state.users.find((x) => x.provider === b.provider && x.email === email)
    if (!u) {
      u = { provider: b.provider, email, email_verified: false, pending: true, groups: [] }
      state.users.push(u)
    }
    const g = u.groups.find((x) => x.name === b.group)
    if (params.action === 'assign') {
      if (!ASSIGNABLE.includes(b.group)) return err(400, 'invalid', 'unknown group')
      const at = new Date().toISOString()
      if (g) Object.assign(g, { sources: [...new Set([...g.sources, 'assigned' as const])], assigned_by: eveMe.subject, assigned_at: at, reason: b.reason })
      else u.groups.push({ name: b.group, sources: ['assigned'], assigned_by: eveMe.subject, assigned_at: at, reason: b.reason })
    } else {
      if (!g?.sources.includes('assigned')) return err(404, 'not_found', 'not assigned here')
      g.sources = g.sources.filter((s) => s !== 'assigned')
      delete g.assigned_by
      delete g.assigned_at
      delete g.reason
      if (g.sources.length === 0) u.groups = u.groups.filter((x) => x !== g)
    }
    u.groups.sort((a, c) => a.name.localeCompare(c.name))
    state.events.push({
      seq: ++state.seq, at: new Date().toISOString(), actor: eveMe.subject, action: params.action === 'assign' ? 'user.group_assign' : 'user.group_remove',
      provider: b.provider, email, data: { group: b.group, reason: b.reason },
    })
    save()
    return HttpResponse.json({ user: u })
  }),
]
