import { http, HttpResponse } from 'msw'
import type { Me, Schemas } from '../api/client'
import type { APIToken } from '../api/tokens'

const STATE_KEY = 'yardlock_mock_tokens'
type State = { tokens: APIToken[]; seq: number }

const seed = (): State => ({
  seq: 3,
  tokens: [
    {
      id: 1, name: 'laptop npm', prefix: 'ylk_3fK9qa', subject: 'oidc:alice@example.com', display: 'Alice Example',
      created_at: '2026-11-02T09:00:00Z', expires_at: '2027-01-31T09:00:00Z', last_used_at: '2026-12-08T11:40:00Z', current: false,
    },
    {
      id: 2, name: 'old terraform', prefix: 'ylk_Zx81Lm', subject: 'oidc:alice@example.com', display: 'Alice Example',
      created_at: '2026-08-01T09:00:00Z', expires_at: '2026-11-01T09:00:00Z', current: false,
    },
    {
      id: 3, name: 'bob ci', prefix: 'ylk_b0bCI1', subject: 'idp:google:1001', display: 'bob@example.com',
      created_at: '2026-12-01T08:00:00Z', expires_at: '2027-03-01T08:00:00Z', current: false,
    },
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
export const resetMockTokens = () => {
  globalThis.sessionStorage?.removeItem(STATE_KEY)
  state = seed()
}

const err = (status: number, code: Schemas['Error']['code'], message: string) =>
  HttpResponse.json({ code, message, request_id: `mock-${status}-${code}` } satisfies Schemas['Error'], { status })

const B62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
const secret = () => 'ylk_' + Array.from(crypto.getRandomValues(new Uint8Array(43)), (b) => B62[b % 62]).join('')
const live = (t: APIToken) => !t.revoked_at && Date.parse(t.expires_at) > Date.now()

/** Token routes of the mock world; `who` resolves the signed-in user like the session handlers do. */
export const tokenHandlers = (who: () => Me | null) => [
  http.get('*/api/v1/me/tokens', () => {
    const me = who()
    if (!me) return err(401, 'unauthenticated', 'no session')
    return HttpResponse.json({ tokens: state.tokens.filter((t) => t.subject === me.subject && !t.revoked_at).reverse() })
  }),
  http.post('*/api/v1/me/tokens', async ({ request }) => {
    const me = who()
    if (!me) return err(401, 'unauthenticated', 'no session')
    if (!request.headers.get('X-Yardlock-CSRF')) return err(403, 'forbidden', 'missing X-Yardlock-CSRF header')
    const b = (await request.json()) as { name: string; expires_in_days?: number }
    if (!b.name?.trim()) return err(400, 'invalid', 'name must be 1 to 100 printable characters')
    const days = b.expires_in_days ?? 90
    if (days < 1 || days > 365) return err(400, 'invalid', 'expires_in_days must be between 1 and 365')
    if (state.tokens.filter((t) => t.subject === me.subject && live(t)).length >= 20) return err(409, 'too_many_tokens', 'too many tokens')
    const s = secret()
    const now = new Date()
    const token: APIToken = {
      id: ++state.seq, name: b.name.trim(), prefix: s.slice(0, 10), subject: me.subject, display: me.display,
      created_at: now.toISOString(), expires_at: new Date(now.getTime() + days * 86_400_000).toISOString(), current: false,
    }
    state.tokens.push(token)
    save()
    return HttpResponse.json({ token, secret: s }, { status: 201 })
  }),
  http.post('*/api/v1/me/tokens/revoke', async ({ request }) => {
    const me = who()
    if (!me) return err(401, 'unauthenticated', 'no session')
    const { id } = (await request.json()) as { id: number }
    const t = state.tokens.find((x) => x.id === id && x.subject === me.subject && !x.revoked_at)
    if (!t) return err(404, 'not_found', 'no such active token')
    t.revoked_at = new Date().toISOString()
    save()
    return HttpResponse.json({ token: t })
  }),
  http.get('*/api/v1/admin/tokens', ({ request }) => {
    if (!who()?.admin) return err(403, 'forbidden', 'admins only')
    const subject = new URL(request.url).searchParams.get('subject')
    return HttpResponse.json({ tokens: state.tokens.filter((t) => live(t) && (!subject || t.subject === subject)).reverse() })
  }),
  http.post('*/api/v1/admin/tokens/revoke', async ({ request }) => {
    if (!who()?.admin) return err(403, 'forbidden', 'admins only')
    const { id } = (await request.json()) as { id: number }
    const t = state.tokens.find((x) => x.id === id && !x.revoked_at)
    if (!t) return err(404, 'not_found', 'no such active token')
    t.revoked_at = new Date().toISOString()
    save()
    return HttpResponse.json({ token: t })
  }),
]
