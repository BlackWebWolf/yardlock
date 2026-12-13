import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { ApiError } from '../api/client'
import { useMe } from '../api/me'
import {
  dismissAccess,
  grantAccess,
  listAccessRequests,
  listUserEvents,
  listUsers,
  setGroups,
  type AccessRequest,
  type AdminUser,
  type AdminUserList,
  type GroupInfo,
  type GroupSetResult,
  type UserEvent,
} from '../api/users'
import { adminRevokeToken, listUserTokens, type APIToken } from '../api/tokens'
import { Modal } from '../components/Modal'
import { Card } from '../components/ui/Card'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { Icon } from '../components/ui/Icon'
import { PageHeader } from '../components/ui/PageHeader'
import { Skeleton } from '../components/ui/Skeleton'
import { Chip } from '../components/ui/StatusChip'
import { Toast } from '../components/ui/Toast'
import { RevokeTokenDialog, TokenTable } from './TokensPage'

const fmtTime = (iso?: string) => (iso ? new Date(iso).toISOString().slice(0, 16).replace('T', ' ') + ' UTC' : 'never')
const key = (u: { provider: string; email: string; subject?: string }) => `${u.provider}|${u.email}|${u.subject ?? ''}`
const SOURCE_LABEL: Record<string, string> = { idp: 'IdP', static: 'static', assigned: 'assigned' }
const EVENT_LABEL: Record<UserEvent['action'], string> = {
  'user.group_assign': 'Assigned',
  'user.group_remove': 'Removed',
  'admin.granted': 'Granted admin',
  'admin.revoked': 'Revoked admin',
  'user.access_dismiss': 'Dismissed the access request',
}

const ERRORS: Record<string, string> = {
  ambiguous_email: 'Several accounts have signed in with this email. Open the user in the list and change their groups there.',
  self_assignment: 'You cannot change your own groups. Ask another administrator.',
  group_not_assignable: 'One of the groups is no longer used by the configuration. Reload the page and try again.',
  last_admin: 'This is the last administrator who can sign in. Grant admin to someone else first.',
}
const errorText = (e: unknown) => (e instanceof ApiError ? (ERRORS[e.code] ?? e.message) : 'The change failed.')
const list = (gs: string[]) => gs.join(', ')

function Sources({ sources }: { sources: string[] }) {
  return (
    <>
      {sources.map((s) => (
        <span key={s} className={`source-chip ${s}`}>
          {SOURCE_LABEL[s] ?? s}
        </span>
      ))}
    </>
  )
}

/** What the groups dialog changes: an existing user, an email pre-assignment, or an access request. */
type Target =
  | { kind: 'user'; user: AdminUser }
  | { kind: 'preassign'; provider: string }
  | { kind: 'grant'; request: AccessRequest }
type Decision = { action: 'grant' | 'dismiss'; request: AccessRequest }
const requestName = (r: AccessRequest) => r.email || r.display || r.subject

export function UsersPage() {
  const me = useMe()
  const [q, setQ] = useState('')
  const [data, setData] = useState<AdminUserList | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [selected, setSelected] = useState<string | null>(null)
  const [target, setTarget] = useState<Target | null>(null)
  const [toast, setToast] = useState<string | null>(null)
  const [requests, setRequests] = useState<AccessRequest[] | null>(null)
  const [dismiss, setDismiss] = useState<AccessRequest | null>(null)

  const loadRequests = useCallback((signal?: AbortSignal) => {
    listAccessRequests(signal).then(setRequests, () => !signal?.aborted && setRequests([]))
  }, [])

  useEffect(() => {
    const ctl = new AbortController()
    loadRequests(ctl.signal)
    return () => ctl.abort()
  }, [loadRequests])

  const load = useCallback((query: string, signal?: AbortSignal) => {
    listUsers(query, signal).then(
      (d) => {
        setData(d)
        setError(null)
      },
      (e) => !signal?.aborted && setError(e),
    )
  }, [])

  useEffect(() => {
    const ctl = new AbortController()
    const t = setTimeout(() => load(q, ctl.signal), 200)
    return () => {
      clearTimeout(t)
      ctl.abort()
    }
  }, [q, load])

  const user = data?.users.find((u) => key(u) === selected) ?? null
  const self = (u: AdminUser) => !!me && (u.subject === me.subject || u.email === me.display?.toLowerCase())
  const open = (t: Target) => {
    setToast(null)
    setTarget(t)
  }

  function changed(t: Target, res: GroupSetResult) {
    setTarget(null)
    const who = t.kind === 'grant' ? requestName(t.request) : res.user.email
    if (t.kind === 'grant') {
      setToast(`Granted ${list(res.added)} to ${who}. They get in at their next sign-in.`)
      loadRequests()
    } else {
      const parts = [res.added.length ? `added ${list(res.added)}` : '', res.removed.length ? `removed ${list(res.removed)} (their sessions lost it at once)` : '']
      setToast(`Groups of ${who}: ${parts.filter(Boolean).join('; ') || 'no change'}.`)
    }
    setSelected(key(res.user))
    load(q)
  }

  return (
    <section className="stack-lg">
      <PageHeader
        title="Users & groups"
        lede="Everyone who signed in, the groups they hold and where each group comes from. Change groups with a reason; every change is audited."
        actions={
          data && (
            <button type="button" className="btn" onClick={() => open({ kind: 'preassign', provider: data.providers[0]?.id ?? '' })}>
              <Icon name="plus" />
              Pre-assign by email
            </button>
          )
        }
      />
      <div className="toolbar">
        <label className="search-field">
          <Icon name="search" />
          <span className="sr-only">Search users</span>
          <input type="search" placeholder="Search by email or name" value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
      </div>
      {error ? <ErrorState message="Could not load users." error={error} /> : null}
      {requests && requests.length > 0 && data && (
        <WaitingForAccess
          requests={requests}
          providers={data.providers}
          onDecide={(action, request) => (action === 'grant' ? open({ kind: 'grant', request }) : setDismiss(request))}
        />
      )}
      <div className="users-layout">
        <section className="card users-list" aria-labelledby="users-h">
          <div className="card-header">
            <h2 id="users-h">Users</h2>
          </div>
          {!data && !error && <Skeleton rows={4} />}
          {data && data.users.length === 0 && (
            <EmptyState icon="users" title="No users match" compact>
              People appear here after their first sign-in. Use “Pre-assign by email” to grant access beforehand.
            </EmptyState>
          )}
          {data && data.users.length > 0 && (
            <div className="table-wrap">
              <table aria-labelledby="users-h">
                <thead>
                  <tr>
                    <th scope="col">User</th>
                    <th scope="col">Provider</th>
                    <th scope="col">Groups</th>
                    <th scope="col">Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {data.users.map((u) => (
                    <tr key={key(u)} aria-selected={key(u) === selected}>
                      <th scope="row">
                        <button type="button" className="row-button" onClick={() => setSelected(key(u))} aria-label={`Show ${u.email} (${u.provider})`}>
                          {u.display || u.email}
                        </button>
                        {u.display && <div className="muted small">{u.email}</div>}
                        {u.pending && <Chip>not signed in yet</Chip>}
                      </th>
                      <td>{data.providers.find((p) => p.id === u.provider)?.name ?? u.provider}</td>
                      <td>
                        <div className="chips">{u.groups.length ? u.groups.map((g) => <span key={g.name} className="tag">{g.name}</span>) : <span className="muted">none</span>}</div>
                      </td>
                      <td>{fmtTime(u.last_seen_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
        {user ? (
          <UserDetail user={user} isSelf={self(user)} onEdit={() => open({ kind: 'user', user })} />
        ) : (
          data && (
            <Card>
              <EmptyState icon="user" title="Select a user" compact>
                Pick someone on the left to see their groups, change them and read the audit trail.
              </EmptyState>
            </Card>
          )
        )}
      </div>
      {target && data && (
        <GroupsDialog target={target} providers={data.providers} catalog={data.groups} onClose={() => setTarget(null)} onDone={(res) => changed(target, res)} />
      )}
      {dismiss && (
        <DismissDialog
          request={dismiss}
          onClose={() => setDismiss(null)}
          onDone={() => {
            setDismiss(null)
            setToast(`Dismissed the request from ${requestName(dismiss)}.`)
            loadRequests()
          }}
        />
      )}
      <Toast message={toast} onDismiss={() => setToast(null)} />
    </section>
  )
}

function UserDetail({ user, isSelf, onEdit }: { user: AdminUser; isSelf: boolean; onEdit: () => void }) {
  const [events, setEvents] = useState<UserEvent[] | null>(null)

  useEffect(() => {
    const ctl = new AbortController()
    setEvents(null)
    listUserEvents(user, ctl.signal).then(setEvents, () => !ctl.signal.aborted && setEvents([]))
    return () => ctl.abort()
  }, [user])

  return (
    <div className="stack">
      <Card title={user.display || user.email} titleId="user-h">
        <div className="card-body stack">
          <dl className="meta">
            <dt>Email</dt>
            <dd>
              {user.email} {user.email_verified ? <Chip icon="check">verified</Chip> : !user.pending && <Chip tone="warn">not verified</Chip>}
            </dd>
            {user.subject && (
              <>
                <dt>Subject</dt>
                <dd className="mono small">{user.subject}</dd>
              </>
            )}
          </dl>
          {isSelf && (
            <p className="callout tone-info" role="note">
              This is you. Another administrator has to change your groups.
            </p>
          )}
          <section aria-labelledby="groups-h">
            <h3 id="groups-h">Groups</h3>
            {user.groups.length === 0 && <p className="muted">No groups: this user can only read.</p>}
            <ul className="plain">
              {user.groups.map((g) => (
                <li key={g.name} className="group-row">
                  <span className="tag">{g.name}</span>
                  <Sources sources={g.sources} />
                  {g.assigned_by && (
                    <span className="muted small">
                      by {g.assigned_by}, {fmtTime(g.assigned_at)}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          </section>
          {!isSelf && (
            <div className="row">
              <button type="button" className="btn" onClick={onEdit}>
                <Icon name="users" />
                Change groups
              </button>
            </div>
          )}
        </div>
      </Card>
      {user.subject && <UserTokens subject={user.subject} owner={user.email} />}
      <Card title="Audit trail" titleId="trail-h">
        <div className="card-body">
          {!events && <Skeleton rows={2} />}
          {events?.length === 0 && <p className="muted">No group changes recorded for this user.</p>}
          {events && events.length > 0 && (
            <ol className="plain user-trail" aria-labelledby="trail-h">
              {events.map((e) => (
                <li key={e.seq}>
                  <span>
                    <strong>{EVENT_LABEL[e.action]}</strong> {String(e.data.group ?? '')} by {e.actor}
                  </span>
                  <span className="muted small">
                    {fmtTime(e.at)}
                    {e.data.reason ? ` · “${String(e.data.reason)}”` : ''}
                  </span>
                </li>
              ))}
            </ol>
          )}
        </div>
      </Card>
    </div>
  )
}

function UserTokens({ subject, owner }: { subject: string; owner: string }) {
  const [tokens, setTokens] = useState<APIToken[] | null>(null)
  const [revoke, setRevoke] = useState<APIToken | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const load = useCallback(
    (signal?: AbortSignal) => listUserTokens(subject, signal).then(setTokens, () => !signal?.aborted && setTokens([])),
    [subject],
  )

  useEffect(() => {
    const ctl = new AbortController()
    setTokens(null)
    setNotice(null)
    void load(ctl.signal)
    return () => ctl.abort()
  }, [load])

  return (
    <Card title="API tokens" titleId="user-tokens-h">
      {!tokens && <Skeleton rows={1} />}
      {tokens?.length === 0 && (
        <div className="card-body">
          <p className="muted">No active personal API tokens.</p>
        </div>
      )}
      {tokens && tokens.length > 0 && <TokenTable tokens={tokens} labelledBy="user-tokens-h" onRevoke={setRevoke} />}
      {notice && (
        <div className="card-body">
          <p role="status">{notice}</p>
        </div>
      )}
      {revoke && (
        <RevokeTokenDialog
          token={revoke}
          owner={owner}
          withReason
          revoke={(reason) => adminRevokeToken(revoke.id, reason)}
          onClose={() => setRevoke(null)}
          onDone={() => {
            setRevoke(null)
            setNotice(`Revoked “${revoke.name}” of ${owner}.`)
            void load()
          }}
        />
      )}
    </Card>
  )
}

type Row = { name: string; grants: string[]; admin: boolean; lockedBy: string[] }

/** Every assignable group plus any group the user holds (a stale assignment can still be removed). */
function rows(catalog: GroupInfo[], user: AdminUser | null): Row[] {
  const out = new Map<string, Row>(catalog.map((g) => [g.name, { name: g.name, grants: g.grants, admin: g.admin, lockedBy: [] }]))
  for (const g of user?.groups ?? []) {
    const r = out.get(g.name) ?? { name: g.name, grants: [], admin: false, lockedBy: [] }
    r.lockedBy = g.sources.filter((s) => s !== 'assigned')
    out.set(g.name, r)
  }
  return [...out.values()].sort((a, b) => a.name.localeCompare(b.name))
}

function GroupsDialog({
  target,
  providers,
  catalog,
  onClose,
  onDone,
}: {
  target: Target
  providers: AdminUserList['providers']
  catalog: GroupInfo[]
  onClose: () => void
  onDone: (res: GroupSetResult) => void
}) {
  const user = target.kind === 'user' ? target.user : null
  const assigned = new Set(user?.groups.filter((g) => g.sources.includes('assigned')).map((g) => g.name) ?? [])
  const [provider, setProvider] = useState(target.kind === 'preassign' ? target.provider : '')
  const [email, setEmail] = useState('')
  const [checked, setChecked] = useState<Set<string>>(() => new Set(assigned))
  const [reason, setReason] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const confirmRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (confirm) confirmRef.current?.scrollIntoView?.({ block: 'nearest' })
  }, [confirm])

  const all = rows(catalog, user)
  const added = all.filter((r) => checked.has(r.name) && !assigned.has(r.name) && r.lockedBy.length === 0).map((r) => r.name)
  const removed = [...assigned].filter((g) => !checked.has(g))
  const grantsAdmin = all.some((r) => r.admin && added.includes(r.name))
  const name = target.kind === 'grant' ? requestName(target.request) : target.kind === 'user' ? target.user.email : email.trim() || 'this user'
  const title = target.kind === 'grant' ? `Grant access to ${name}` : target.kind === 'user' ? `Change groups of ${name}` : 'Pre-assign groups'
  const nothing = added.length === 0 && removed.length === 0
  const ready = !busy && !!reason.trim() && !nothing && (target.kind !== 'preassign' || !!email.trim())

  function toggle(g: string) {
    setChecked((cur) => {
      const next = new Set(cur)
      if (next.has(g)) next.delete(g)
      else next.add(g)
      return next
    })
    setConfirm(false)
  }

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (!ready) return
    if (grantsAdmin && !confirm) {
      setConfirm(true)
      return
    }
    setBusy(true)
    setError(null)
    try {
      const desired = [...checked].filter((g) => assigned.has(g) || added.includes(g)).sort()
      if (target.kind === 'grant') {
        onDone(await grantAccess({ provider: target.request.provider, subject: target.request.subject, groups: desired, reason: reason.trim() }))
      } else if (target.kind === 'user') {
        const u = target.user
        onDone(await setGroups({ provider: u.provider, email: u.email, ...(u.subject ? { subject: u.subject } : {}), groups: desired, reason: reason.trim() }))
      } else {
        onDone(await setGroups({ provider, email: email.trim(), groups: desired, reason: reason.trim() }))
      }
    } catch (err) {
      setError(errorText(err))
      setBusy(false)
      setConfirm(false)
    }
  }

  return (
    <Modal title={title} onClose={onClose}>
      <form className="stack groups-form" onSubmit={(e) => void submit(e)}>
        {target.kind === 'grant' && (
          <p className="hint">
            Groups are bound to this account (<span className="mono">{target.request.subject}</span>), not to its email: a later email change keeps them. Pick at least
            one.
          </p>
        )}
        {target.kind === 'user' && (
          <p className="hint">Added groups apply at their next request after the group re-check (within 5 minutes); removed groups leave their open sessions at once.</p>
        )}
        {target.kind === 'preassign' && (
          <>
            <label className="field">
              <span>Sign-in provider</span>
              <select value={provider} onChange={(e) => setProvider(e.target.value)}>
                {providers.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Email</span>
              <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="off" />
            </label>
            <p className="hint">Applies when this email signs in through that provider, with a verified address.</p>
          </>
        )}
        <fieldset>
          <legend>Groups</legend>
          <ul className="plain group-checklist">
            {all.map((r) => {
              const locked = r.lockedBy.length > 0
              const id = `grp-${r.name}`
              return (
                <li key={r.name} className={`group-option${r.admin ? ' admin' : ''}${locked ? ' locked' : ''}`}>
                  <input
                    id={id}
                    type="checkbox"
                    checked={locked || checked.has(r.name)}
                    disabled={locked}
                    onChange={() => toggle(r.name)}
                    aria-describedby={`${id}-d`}
                  />
                  <span className="group-option-text">
                    <span className="group-option-name">
                      <label htmlFor={id}>{r.name}</label>
                      {r.admin && (
                        <Chip tone="warn" icon="shieldAlert">
                          admin
                        </Chip>
                      )}
                      {locked && <span className="muted small">from {r.lockedBy.map((s) => SOURCE_LABEL[s] ?? s).join(' and ')}</span>}
                    </span>
                    <span id={`${id}-d`} className="hint">
                      {r.grants.length ? r.grants.join('; ') : 'no longer used by the configuration'}
                    </span>
                  </span>
                </li>
              )
            })}
          </ul>
        </fieldset>
        {!nothing && (
          <p className="hint" aria-live="polite">
            {added.length > 0 && `Adds ${list(added)}. `}
            {removed.length > 0 && `Removes ${list(removed)}.`}
          </p>
        )}
        <label className="field">
          <span>Reason (required)</span>
          <textarea required maxLength={512} value={reason} onChange={(e) => setReason(e.target.value)} rows={3} />
        </label>
        {confirm && (
          <div ref={confirmRef} className="callout tone-warn" role="alert">
            <Icon name="shieldAlert" />
            <div className="callout-body">
              <strong>
                {name} will be able to grant any group, including admin.
              </strong>
              <span>They can also remove other administrators. Submit again to confirm.</span>
            </div>
          </div>
        )}
        {error && (
          <p role="alert" className="field-error">
            {error}
          </p>
        )}
        <div className="form-footer">
          <span className="spacer" />
          <button type="button" className="btn" onClick={confirm ? () => setConfirm(false) : onClose}>
            {confirm ? 'Back' : 'Cancel'}
          </button>
          <button type="submit" className={confirm ? 'btn btn-danger' : 'btn btn-primary'} disabled={!ready}>
            {confirm ? 'Grant admin' : target.kind === 'grant' ? 'Grant access' : 'Save groups'}
          </button>
        </div>
      </form>
    </Modal>
  )
}

function WaitingForAccess({
  requests,
  providers,
  onDecide,
}: {
  requests: AccessRequest[]
  providers: AdminUserList['providers']
  onDecide: (action: Decision['action'], r: AccessRequest) => void
}) {
  return (
    <section className="card waiting-access" aria-labelledby="waiting-h">
      <div className="card-header">
        <h2 id="waiting-h">
          Waiting for access <span className="count-badge">{requests.length}</span>
        </h2>
        <p className="muted small">Signed in without any group, so they got no session. Nobody is notified; grant groups or dismiss.</p>
      </div>
      <div className="table-wrap">
        <table aria-labelledby="waiting-h">
          <thead>
            <tr>
              <th scope="col">Account</th>
              <th scope="col">Provider</th>
              <th scope="col">First attempt</th>
              <th scope="col">Last attempt</th>
              <th scope="col">Attempts</th>
              <th scope="col">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {requests.map((r) => (
              <tr key={`${r.provider}|${r.subject}`}>
                <th scope="row">
                  {r.display && r.email ? r.display : requestName(r)}
                  {r.display && r.email && <div className="muted small">{r.email}</div>}
                  {!r.email && <div className="muted small">no verified email</div>}
                </th>
                <td>{providers.find((p) => p.id === r.provider)?.name ?? r.provider}</td>
                <td>{fmtTime(r.first_attempt_at)}</td>
                <td>{fmtTime(r.last_attempt_at)}</td>
                <td>{r.attempts}</td>
                <td>
                  <div className="row-actions">
                    <button type="button" className="btn btn-sm btn-primary" onClick={() => onDecide('grant', r)} aria-label={`Grant access to ${requestName(r)}`}>
                      <Icon name="plus" />
                      Grant access
                    </button>
                    <button type="button" className="btn btn-sm btn-ghost" onClick={() => onDecide('dismiss', r)} aria-label={`Dismiss ${requestName(r)}`}>
                      <Icon name="x" />
                      Dismiss
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

function DismissDialog({ request, onClose, onDone }: { request: AccessRequest; onClose: () => void; onDone: () => void }) {
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const name = requestName(request)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await dismissAccess(request.provider, request.subject, reason.trim())
      onDone()
    } catch (err) {
      setError(errorText(err))
      setBusy(false)
    }
  }

  return (
    <Modal title={`Dismiss ${name}`} onClose={onClose}>
      <form className="stack" onSubmit={(e) => void submit(e)}>
        <p>The request leaves this list. Later attempts from this account are counted but stay hidden; you can still pre-assign it groups by email.</p>
        <label className="field">
          <span>Reason (optional)</span>
          <textarea maxLength={512} value={reason} onChange={(e) => setReason(e.target.value)} rows={3} />
        </label>
        {error && (
          <p role="alert" className="field-error">
            {error}
          </p>
        )}
        <div className="form-footer">
          <span className="spacer" />
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-danger" disabled={busy}>
            Dismiss request
          </button>
        </div>
      </form>
    </Modal>
  )
}
