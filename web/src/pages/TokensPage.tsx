import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { ApiError } from '../api/client'
import { createMyToken, listMyTokens, revokeMyToken, type APIToken } from '../api/tokens'
import { Modal } from '../components/Modal'
import { CopyButton } from '../components/VersionBits'
import { Card } from '../components/ui/Card'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { Icon } from '../components/ui/Icon'
import { PageHeader } from '../components/ui/PageHeader'
import { Skeleton } from '../components/ui/Skeleton'
import { Chip } from '../components/ui/StatusChip'
import { Toast } from '../components/ui/Toast'

export const fmtTime = (iso?: string) => (iso ? new Date(iso).toISOString().slice(0, 16).replace('T', ' ') + ' UTC' : 'never')
export const expired = (t: APIToken) => Date.parse(t.expires_at) <= Date.now()
const LIFETIMES = [7, 30, 90, 180, 365]
const ERRORS: Record<string, string> = {
  too_many_tokens: 'You have the maximum number of active tokens. Revoke one you no longer use first.',
}
const errorText = (e: unknown, fallback: string) => (e instanceof ApiError ? (ERRORS[e.code] ?? e.message) : fallback)

export function TokensPage() {
  const [tokens, setTokens] = useState<APIToken[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [created, setCreated] = useState<{ token: APIToken; secret: string } | null>(null)
  const [revoke, setRevoke] = useState<APIToken | null>(null)
  const [toast, setToast] = useState<string | null>(null)

  const load = useCallback((signal?: AbortSignal) => {
    listMyTokens(signal).then(
      (ts) => {
        setTokens(ts)
        setError(null)
      },
      () => !signal?.aborted && setError('Could not load your tokens.'),
    )
  }, [])

  useEffect(() => {
    const ctl = new AbortController()
    load(ctl.signal)
    return () => ctl.abort()
  }, [load])

  return (
    <section className="stack-lg">
      <PageHeader
        title="API tokens"
        lede="Personal tokens for npm, Terraform, Go, Helm, Docker and the yardlock CLI. A token acts as you, with the groups you hold at the moment it is used."
      />
      <CreateToken
        onCreated={(c) => {
          setToast(null)
          setCreated(c)
          load()
        }}
      />
      <section aria-labelledby="tokens-h" className="card">
        <div className="card-header">
          <h2 id="tokens-h">Your tokens</h2>
        </div>
        {error && (
          <div className="card-body">
            <ErrorState message={error} />
          </div>
        )}
        {!tokens && !error && <Skeleton rows={2} />}
        {tokens && tokens.length === 0 && (
          <EmptyState icon="key" title="No tokens yet" compact>
            Create one above to use Yardlock from your terminal or a package manager.
          </EmptyState>
        )}
        {tokens && tokens.length > 0 && (
          <TokenTable tokens={tokens} labelledBy="tokens-h" onRevoke={(t) => setRevoke(t)} />
        )}
      </section>
      {created && <CreatedDialog created={created} onClose={() => setCreated(null)} />}
      {revoke && (
        <RevokeTokenDialog
          token={revoke}
          onClose={() => setRevoke(null)}
          revoke={() => revokeMyToken(revoke.id)}
          onDone={() => {
            setRevoke(null)
            setToast(`Revoked “${revoke.name}”. Clients using it stop working at once.`)
            load()
          }}
        />
      )}
      <Toast message={toast} onDismiss={() => setToast(null)} />
    </section>
  )
}

function CreateToken({ onCreated }: { onCreated: (c: { token: APIToken; secret: string }) => void }) {
  const [name, setName] = useState('')
  const [days, setDays] = useState(90)
  const [touched, setTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const missing = name.trim() === ''

  async function submit(e: FormEvent) {
    e.preventDefault()
    setTouched(true)
    if (missing) return
    setBusy(true)
    setError(null)
    try {
      onCreated(await createMyToken(name.trim(), days))
      setName('')
      setTouched(false)
    } catch (err) {
      setError(errorText(err, 'Could not create the token.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title="Create a token" titleId="create-token-h">
      <form className="card-body stack" onSubmit={(e) => void submit(e)} noValidate aria-labelledby="create-token-h">
        <div className="toolbar">
          <div className="field">
            <label htmlFor="token-name">Name</label>
            <input
              id="token-name"
              value={name}
              maxLength={100}
              placeholder="e.g. laptop npm"
              aria-invalid={touched && missing}
              aria-describedby={touched && missing ? 'token-name-err' : undefined}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="token-days">Expires after</label>
            <select id="token-days" value={days} onChange={(e) => setDays(Number(e.target.value))}>
              {LIFETIMES.map((d) => (
                <option key={d} value={d}>
                  {d} days
                </option>
              ))}
            </select>
          </div>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            <Icon name="key" />
            Create token
          </button>
        </div>
        {touched && missing && (
          <p id="token-name-err" role="alert" className="field-error">
            Give the token a name, so you know later where it is used.
          </p>
        )}
        {error && <ErrorState message={error} />}
        <p className="hint">The token carries your current groups: if you lose a group, your tokens lose it too. Revoke a token you no longer use.</p>
      </form>
    </Card>
  )
}

export function TokenTable({ tokens, labelledBy, onRevoke }: { tokens: APIToken[]; labelledBy: string; onRevoke: (t: APIToken) => void }) {
  return (
    <div className="table-wrap">
      <table aria-labelledby={labelledBy}>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Token</th>
            <th scope="col">Created</th>
            <th scope="col">Expires</th>
            <th scope="col">Last used</th>
            <th scope="col">
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {tokens.map((t) => (
            <tr key={t.id}>
              <th scope="row">
                {t.name}
                {t.current && (
                  <>
                    {' '}
                    <Chip tone="accent">(this token)</Chip>
                  </>
                )}
              </th>
              <td className="mono small">{t.prefix}…</td>
              <td>{fmtTime(t.created_at)}</td>
              <td>
                {fmtTime(t.expires_at)}
                {expired(t) && (
                  <>
                    {' '}
                    <Chip tone="warn">expired</Chip>
                  </>
                )}
              </td>
              <td>{fmtTime(t.last_used_at)}</td>
              <td>
                <button type="button" className="btn btn-ghost btn-sm" aria-label={`Revoke ${t.name}`} onClick={() => onRevoke(t)}>
                  <Icon name="ban" />
                  Revoke
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function CreatedDialog({ created, onClose }: { created: { token: APIToken; secret: string }; onClose: () => void }) {
  const exportLine = `export YARDLOCK_TOKEN=${created.secret}`
  return (
    <Modal title={`Token “${created.token.name}” created`} onClose={onClose} wide>
      <div className="stack">
        <div className="callout tone-warn" role="note">
          <Icon name="alert" />
          <p>Copy the token now. Yardlock keeps only a hash of it and cannot show it again.</p>
        </div>
        <div className="field">
          <label htmlFor="token-secret">Token</label>
          <span className="digest-row">
            <input id="token-secret" className="mono" readOnly value={created.secret} onFocus={(e) => e.currentTarget.select()} />
            <CopyButton value={created.secret} label="Copy token" />
          </span>
        </div>
        <div className="field">
          <span>In your shell</span>
          <span className="digest-row">
            <code className="snippet">{exportLine}</code>
            <CopyButton value={exportLine} label="Copy export line" />
          </span>
        </div>
        <p>
          Then let the CLI write the client configuration, which reads <code>$YARDLOCK_TOKEN</code> and never stores the token:{' '}
          <code>yardlock setup &lt;npm|go|terraform|helm|docker&gt; --feed &lt;feed&gt;</code>.
        </p>
        <p className="hint">
          Expires {fmtTime(created.token.expires_at)}. It shows up below as <span className="mono">{created.token.prefix}…</span>.
        </p>
        <div className="actions">
          <button type="button" className="btn btn-primary" onClick={onClose}>
            Done
          </button>
        </div>
      </div>
    </Modal>
  )
}

export function RevokeTokenDialog({
  token,
  owner,
  withReason,
  revoke,
  onClose,
  onDone,
}: {
  token: APIToken
  owner?: string
  withReason?: boolean
  revoke: (reason: string) => Promise<unknown>
  onClose: () => void
  onDone: () => void
}) {
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await revoke(reason.trim())
      onDone()
    } catch (err) {
      setError(errorText(err, 'Could not revoke the token.'))
      setBusy(false)
    }
  }

  return (
    <Modal title={`Revoke “${token.name}”`} onClose={onClose}>
      <form className="stack" onSubmit={(e) => void submit(e)}>
        <p>
          Every client using <span className="mono">{token.prefix}…</span>
          {owner ? ` (${owner})` : ''} stops working at once. This cannot be undone.
        </p>
        {withReason && (
          <label className="field">
            <span>Reason (optional)</span>
            <textarea maxLength={512} value={reason} onChange={(e) => setReason(e.target.value)} rows={3} />
          </label>
        )}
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
            Revoke token
          </button>
        </div>
      </form>
    </Modal>
  )
}
