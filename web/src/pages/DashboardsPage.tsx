import { useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { blockedStats, expiringStats, failedScans, listRequests, type Version } from '../api/client'
import { KindBadge } from '../components/KindBadge'
import { packagePath } from '../components/PackageSearch'
import { daysUntil, fmtDate } from '../lib/time'

const EXPIRY_WINDOW_DAYS = 14
const STATS_WINDOW_DAYS = 30

type Load<T> = { state: 'loading' } | { state: 'error' } | { state: 'ok'; data: T }

function useLoad<T>(fn: (signal: AbortSignal) => Promise<T>): Load<T> {
  const [s, setS] = useState<Load<T>>({ state: 'loading' })
  useEffect(() => {
    const ctl = new AbortController()
    fn(ctl.signal).then(
      (data) => setS({ state: 'ok', data }),
      () => !ctl.signal.aborted && setS({ state: 'error' }),
    )
    return () => ctl.abort()
    // eslint-disable-next-line react-hooks/exhaustive-deps -- loaders are module-level and stable
  }, [])
  return s
}

function Panel<T>({
  id,
  title,
  load,
  empty,
  children,
}: {
  id: string
  title: string
  load: Load<T>
  empty: (d: T) => boolean
  children: (d: T) => ReactNode
}) {
  return (
    <section aria-labelledby={id} className="panel">
      <h2 id={id}>{title}</h2>
      {load.state === 'loading' && <p>Loading…</p>}
      {load.state === 'error' && <p role="alert">Could not load this panel.</p>}
      {load.state === 'ok' && (empty(load.data) ? <p>Nothing to show.</p> : children(load.data))}
    </section>
  )
}

const pkgLink = (v: Pick<Version, 'format' | 'package'>) => (
  <Link to={packagePath({ format: v.format, name: v.package })}>{v.package}</Link>
)

const loadPending = (signal: AbortSignal) => listRequests(['open', 'scanning', 'needs_review'], signal)

const loadFailedScans = (signal: AbortSignal) => failedScans(STATS_WINDOW_DAYS, signal)
const loadExpiring = (signal: AbortSignal) => expiringStats(EXPIRY_WINDOW_DAYS, signal)
const loadBlocked = (signal: AbortSignal) => blockedStats(STATS_WINDOW_DAYS, signal)

export function DashboardsPage() {
  const pending = useLoad(loadPending)
  const failed = useLoad(loadFailedScans)
  const expiring = useLoad(loadExpiring)
  const blocked = useLoad(loadBlocked)
  const [now] = useState(() => Date.now())

  return (
    <section>
      <h1>Dashboards</h1>

      <Panel id="p-pending" title="Pending requests" load={pending} empty={(d) => d.length === 0}>
        {(rows) => (
          <table>
            <caption className="sr-only">Requests that are open, scanning or awaiting review</caption>
            <thead>
              <tr>
                <th scope="col">Request</th>
                <th scope="col">Requester</th>
                <th scope="col">Status</th>
                <th scope="col">Feeds</th>
                <th scope="col">Items</th>
                <th scope="col">Created</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <th scope="row">
                    #{r.id} <KindBadge kind={r.kind} />
                  </th>
                  <td>{r.requester.display ?? r.requester.subject}</td>
                  <td>{r.status.replace('_', ' ')}</td>
                  <td>{r.feeds.join(', ')}</td>
                  <td>{r.items.length}</td>
                  <td>{fmtDate(r.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <Panel id="p-failed" title="Failed or errored scans" load={failed} empty={(d) => d.length === 0}>
        {(rows) => (
          <table>
            <caption className="sr-only">Scans with a fail or error verdict in the last {STATS_WINDOW_DAYS} days</caption>
            <thead>
              <tr>
                <th scope="col">Package</th>
                <th scope="col">Version</th>
                <th scope="col">Scanner</th>
                <th scope="col">Verdict</th>
                <th scope="col">Summary</th>
                <th scope="col">Finished</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => (
                <tr key={`${s.version_id}-${s.scanner}-${s.finished_at}`}>
                  <th scope="row">{pkgLink(s)}</th>
                  <td>{s.version}</td>
                  <td>{s.scanner}</td>
                  <td>
                    <span className={`badge verdict-${s.status}`}>{s.status}</span>
                  </td>
                  <td>{s.summary ?? '—'}</td>
                  <td>{fmtDate(s.finished_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <Panel
        id="p-expiring"
        title={`Approvals expiring in ${EXPIRY_WINDOW_DAYS} days`}
        load={expiring}
        empty={(d) => d.length === 0}
      >
        {(rows) => (
          <table>
            <caption className="sr-only">Approved versions whose approval expires within {EXPIRY_WINDOW_DAYS} days</caption>
            <thead>
              <tr>
                <th scope="col">Package</th>
                <th scope="col">Version</th>
                <th scope="col">Expires</th>
                <th scope="col">Days left</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((v) => (
                <tr key={v.id}>
                  <th scope="row">{pkgLink(v)}</th>
                  <td>{v.version}</td>
                  <td>{fmtDate(v.expires_at)}</td>
                  <td>{v.expires_at ? daysUntil(now, v.expires_at) : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <Panel id="p-blocked" title="Most-blocked packages" load={blocked} empty={(d) => d.length === 0}>
        {(rows) => (
          <table>
            <caption className="sr-only">Versions refused most often in the last {STATS_WINDOW_DAYS} days</caption>
            <thead>
              <tr>
                <th scope="col">Package</th>
                <th scope="col">Version</th>
                <th scope="col">Feed</th>
                <th scope="col">Blocked</th>
                <th scope="col">Callers</th>
                <th scope="col">Last</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((b) => (
                <tr key={`${b.feed}-${b.format}-${b.package}-${b.version}`}>
                  <th scope="row">{pkgLink(b)}</th>
                  <td>{b.version || '—'}</td>
                  <td>{b.feed}</td>
                  <td>{b.count}</td>
                  <td>{b.principals}</td>
                  <td>{fmtDate(b.last_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </section>
  )
}
