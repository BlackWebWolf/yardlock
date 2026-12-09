import { useEffect, useState } from 'react'
import { listMySessions, revokeMySessions, type SessionInfo } from '../api/client'
import { useMe } from '../api/me'
import { Card } from '../components/ui/Card'
import { ErrorState } from '../components/ui/ErrorState'
import { Icon } from '../components/ui/Icon'
import { PageHeader } from '../components/ui/PageHeader'
import { Skeleton } from '../components/ui/Skeleton'
import { Chip } from '../components/ui/StatusChip'

const fmtTime = (iso: string) => new Date(iso).toISOString().slice(0, 16).replace('T', ' ') + ' UTC'

export function AccountPage() {
  const me = useMe()
  const [sessions, setSessions] = useState<SessionInfo[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    const ctl = new AbortController()
    listMySessions(ctl.signal).then(setSessions, () => !ctl.signal.aborted && setError('Could not load your sessions.'))
    return () => ctl.abort()
  }, [])

  async function logOutEverywhere() {
    setBusy(true)
    setError(null)
    try {
      await revokeMySessions()
      window.location.assign('/')
    } catch {
      setError('Could not end your sessions.')
      setBusy(false)
    }
  }

  return (
    <section className="stack-lg">
      <PageHeader title="Account" lede="Who Yardlock thinks you are, what you may approve, and where you are signed in." />
      {me && (
        <Card title="Profile">
          <div className="card-body">
            <dl className="meta">
              <dt>Signed in as</dt>
              <dd>{me.display ?? me.subject}</dd>
              <dt>Subject</dt>
              <dd className="mono small">{me.subject}</dd>
              <dt>Groups</dt>
              <dd>{me.groups.length ? me.groups.join(', ') : 'none'}</dd>
              <dt>Approves</dt>
              <dd className="chips">
                {me.approver_feeds.length ? me.approver_feeds.map((f) => <span key={f} className="tag feed-tag mine">{f}</span>) : <span className="muted">no feeds</span>}
                {me.revoker && (
                  <Chip tone="danger" icon="ban">
                    incident revoker
                  </Chip>
                )}
              </dd>
            </dl>
          </div>
        </Card>
      )}
      <section aria-labelledby="sessions-h" className="card">
        <div className="card-header">
          <h2 id="sessions-h">Active sessions</h2>
        </div>
        {error && (
          <div className="card-body">
            <ErrorState message={error} />
          </div>
        )}
        {!sessions && !error && <Skeleton rows={2} />}
        {sessions && (
          <div className="table-wrap">
            <table aria-labelledby="sessions-h">
              <thead>
                <tr>
                  <th scope="col">Device</th>
                  <th scope="col">Signed in</th>
                  <th scope="col">Last active</th>
                  <th scope="col">Ends</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => (
                  <tr key={s.created_at + s.user_agent}>
                    <th scope="row">
                      {s.user_agent || 'Unknown device'}
                      {s.current && (
                        <>
                          {' '}
                          <Chip tone="accent">(this session)</Chip>
                        </>
                      )}
                    </th>
                    <td>{fmtTime(s.created_at)}</td>
                    <td>{fmtTime(s.last_seen_at)}</td>
                    <td>{fmtTime(s.expires_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="form-footer">
          <p className="hint spacer">Ends every session of your account, including this one. API tokens and pipelines are not affected.</p>
          <button type="button" className="btn btn-danger" onClick={() => void logOutEverywhere()} disabled={busy}>
            <Icon name="logout" />
            Log out everywhere
          </button>
        </div>
      </section>
    </section>
  )
}
