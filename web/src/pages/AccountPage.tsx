import { useEffect, useState } from 'react'
import { listMySessions, revokeMySessions, type SessionInfo } from '../api/client'
import { useMe } from '../api/me'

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
    <section>
      <h1>Account</h1>
      {me && (
        <dl>
          <dt>Signed in as</dt>
          <dd>{me.display ?? me.subject}</dd>
          <dt>Groups</dt>
          <dd>{me.groups.length ? me.groups.join(', ') : 'none'}</dd>
        </dl>
      )}
      <h2 id="sessions-h">Active sessions</h2>
      {error && <p role="alert">{error}</p>}
      {!sessions && !error && <p>Loading…</p>}
      {sessions && (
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
                  {s.current && <strong> (this session)</strong>}
                </th>
                <td>{fmtTime(s.created_at)}</td>
                <td>{fmtTime(s.last_seen_at)}</td>
                <td>{fmtTime(s.expires_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p>
        <button type="button" onClick={() => void logOutEverywhere()} disabled={busy}>
          Log out everywhere
        </button>
      </p>
      <p>Ends every session of your account, including this one. API tokens and pipelines are not affected.</p>
    </section>
  )
}
