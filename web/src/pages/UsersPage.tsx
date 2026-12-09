import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { ApiError } from '../api/client'
import { useMe } from '../api/me'
import { changeGroup, listUserEvents, listUsers, type AdminUser, type AdminUserList, type UserEvent } from '../api/users'
import { Modal } from '../components/Modal'
import { Card } from '../components/ui/Card'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { Icon } from '../components/ui/Icon'
import { PageHeader } from '../components/ui/PageHeader'
import { Skeleton } from '../components/ui/Skeleton'
import { Chip } from '../components/ui/StatusChip'
import { Toast } from '../components/ui/Toast'

const fmtTime = (iso?: string) => (iso ? new Date(iso).toISOString().slice(0, 16).replace('T', ' ') + ' UTC' : 'never')
const key = (u: { provider: string; email: string; subject?: string }) => `${u.provider}|${u.email}|${u.subject ?? ''}`
const SOURCE_LABEL: Record<string, string> = { idp: 'IdP', static: 'static', assigned: 'assigned' }

const ERRORS: Record<string, string> = {
  self_assignment: 'You cannot change your own groups. Ask another administrator.',
  group_not_assignable: 'Admin groups come from configuration or the identity provider and cannot be assigned here.',
}
const errorText = (e: unknown) => (e instanceof ApiError ? (ERRORS[e.code] ?? e.message) : 'The change failed.')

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

type Pending = { action: 'assign' | 'remove'; provider: string; email: string; group: string }

export function UsersPage() {
  const me = useMe()
  const [q, setQ] = useState('')
  const [data, setData] = useState<AdminUserList | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [selected, setSelected] = useState<string | null>(null)
  const [pending, setPending] = useState<Pending | null>(null)
  const [toast, setToast] = useState<string | null>(null)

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

  function done(u: AdminUser, p: Pending) {
    setPending(null)
    setToast(p.action === 'assign' ? `Assigned ${p.group} to ${u.email}.` : `Removed ${p.group} from ${u.email}; their sessions lost it at once.`)
    setSelected(key(u))
    load(q)
  }

  return (
    <section className="stack-lg">
      <PageHeader
        title="Users & groups"
        lede="Everyone who signed in, the groups they hold and where each group comes from. Assign or remove groups with a reason; every change is audited."
        actions={
          data && (
            <button type="button" className="btn" onClick={() => setPending({ action: 'assign', provider: data.providers[0]?.id ?? '', email: '', group: '' })}>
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
                        {u.pending && <Chip tone="info">not signed in yet</Chip>}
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
          <UserDetail
            user={user}
            isSelf={self(user)}
            assignable={data?.assignable_groups ?? []}
            onChange={(action, group) => setPending({ action, provider: user.provider, email: user.email, group })}
          />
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
      {pending && data && (
        <ChangeDialog
          pending={pending}
          providers={data.providers}
          assignable={data.assignable_groups}
          onClose={() => setPending(null)}
          onDone={(u) => done(u, pending)}
        />
      )}
      <Toast message={toast} onDismiss={() => setToast(null)} />
    </section>
  )
}

function UserDetail({
  user,
  isSelf,
  assignable,
  onChange,
}: {
  user: AdminUser
  isSelf: boolean
  assignable: string[]
  onChange: (action: 'assign' | 'remove', group: string) => void
}) {
  const [events, setEvents] = useState<UserEvent[] | null>(null)
  const [group, setGroup] = useState('')
  const held = new Set(user.groups.filter((g) => g.sources.includes('assigned')).map((g) => g.name))
  const options = assignable.filter((g) => !held.has(g))

  useEffect(() => {
    const ctl = new AbortController()
    setEvents(null)
    listUserEvents(user.provider, user.email, ctl.signal).then(setEvents, () => !ctl.signal.aborted && setEvents([]))
    return () => ctl.abort()
  }, [user])

  return (
    <div className="stack">
      <Card title={user.display || user.email} titleId="user-h">
        <div className="card-body stack">
          <dl className="meta">
            <dt>Email</dt>
            <dd>
              {user.email} {user.email_verified ? <Chip tone="ok">verified</Chip> : !user.pending && <Chip tone="warn">not verified: assignments do not apply</Chip>}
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
                  <span className="spacer" />
                  {g.sources.includes('assigned') && !isSelf && (
                    <button type="button" className="btn btn-ghost btn-sm" onClick={() => onChange('remove', g.name)} aria-label={`Remove ${g.name}`}>
                      <Icon name="x" />
                      Remove
                    </button>
                  )}
                </li>
              ))}
            </ul>
          </section>
          {!isSelf && (
            <form
              className="row assign-row"
              onSubmit={(e) => {
                e.preventDefault()
                if (group) onChange('assign', group)
              }}
            >
              <label className="field spacer">
                <span>Add group</span>
                <select value={group} onChange={(e) => setGroup(e.target.value)}>
                  <option value="">Choose a group…</option>
                  {options.map((g) => (
                    <option key={g}>{g}</option>
                  ))}
                </select>
              </label>
              <button type="submit" className="btn" disabled={!group}>
                <Icon name="plus" />
                Assign
              </button>
            </form>
          )}
        </div>
      </Card>
      <Card title="Audit trail" titleId="trail-h">
        <div className="card-body">
          {!events && <Skeleton rows={2} />}
          {events?.length === 0 && <p className="muted">No group changes recorded for this user.</p>}
          {events && events.length > 0 && (
            <ol className="plain user-trail" aria-labelledby="trail-h">
              {events.map((e) => (
                <li key={e.seq}>
                  <span>
                    <strong>{e.action === 'user.group_assign' ? 'Assigned' : 'Removed'}</strong> {String(e.data.group ?? '')} by {e.actor}
                  </span>
                  <span className="muted small">
                    {fmtTime(e.at)} · “{String(e.data.reason ?? '')}”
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

function ChangeDialog({
  pending,
  providers,
  assignable,
  onClose,
  onDone,
}: {
  pending: Pending
  providers: AdminUserList['providers']
  assignable: string[]
  onClose: () => void
  onDone: (u: AdminUser) => void
}) {
  const [provider, setProvider] = useState(pending.provider)
  const [email, setEmail] = useState(pending.email)
  const [group, setGroup] = useState(pending.group)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const preassign = pending.email === ''
  const title = pending.action === 'remove' ? `Remove ${pending.group}` : preassign ? 'Pre-assign a group' : `Assign ${pending.group}`

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      onDone(await changeGroup(pending.action, { provider, email: email.trim(), group, reason: reason.trim() }))
    } catch (err) {
      setError(errorText(err))
      setBusy(false)
    }
  }

  return (
    <Modal title={title} onClose={onClose}>
      <form className="stack" onSubmit={(e) => void submit(e)}>
        {preassign ? (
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
            <label className="field">
              <span>Group</span>
              <select required value={group} onChange={(e) => setGroup(e.target.value)}>
                <option value="">Choose a group…</option>
                {assignable.map((g) => (
                  <option key={g}>{g}</option>
                ))}
              </select>
            </label>
            <p className="hint">Applies when this email signs in through that provider, with a verified address.</p>
          </>
        ) : (
          <p>
            {pending.action === 'remove' ? 'Remove' : 'Assign'} <strong>{pending.group}</strong> {pending.action === 'remove' ? 'from' : 'to'} {pending.email}.{' '}
            {pending.action === 'remove' ? 'Their open sessions lose it immediately.' : 'Applies at their next request after the group re-check (within 5 minutes).'}
          </p>
        )}
        <label className="field">
          <span>Reason (required)</span>
          <textarea required maxLength={512} value={reason} onChange={(e) => setReason(e.target.value)} rows={3} />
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
          <button type="submit" className={pending.action === 'remove' ? 'btn btn-danger' : 'btn btn-primary'} disabled={busy || !reason.trim()}>
            {pending.action === 'remove' ? 'Remove group' : 'Assign group'}
          </button>
        </div>
      </form>
    </Modal>
  )
}
