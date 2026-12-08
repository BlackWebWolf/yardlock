import { useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { getRequest, listRequests, type Request, type RequestDetail, type Version } from '../api/client'
import { packagePath } from '../components/PackageSearch'
import { daysUntil, fmtDate } from '../lib/time'

const EXPIRY_WINDOW_DAYS = 14
const SCAN_DETAIL_LIMIT = 25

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

async function loadFailedScans(signal: AbortSignal) {
  const pending = (await loadPending(signal)).slice(0, SCAN_DETAIL_LIMIT)
  const details: RequestDetail[] = await Promise.all(pending.map((r) => getRequest(r.id, signal)))
  return details.flatMap((d) =>
    (d.scans ?? [])
      .filter((s) => s.status === 'fail' || s.status === 'error')
      .map((s) => ({ request: d, scan: s, version: d.items.find((i) => i.version.id === s.version_id)?.version })),
  )
}

async function loadExpiring(signal: AbortSignal) {
  const decided = await listRequests(['decided'], signal)
  const now = Date.now()
  const seen = new Map<number, Version>()
  for (const r of decided as Request[]) {
    for (const it of r.items) {
      const v = it.version
      if (it.status !== 'approved' || v.state !== 'approved' || !v.expires_at) continue
      const d = daysUntil(now, v.expires_at)
      if (d >= 0 && d <= EXPIRY_WINDOW_DAYS) seen.set(v.id, v)
    }
  }
  return [...seen.values()].sort((a, b) => (a.expires_at ?? '').localeCompare(b.expires_at ?? ''))
}

export function DashboardsPage() {
  const pending = useLoad(loadPending)
  const failed = useLoad(loadFailedScans)
  const expiring = useLoad(loadExpiring)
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
                  <th scope="row">#{r.id}</th>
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
          <>
            <table>
              <caption className="sr-only">Scans with a fail or error verdict on pending requests</caption>
              <thead>
                <tr>
                  <th scope="col">Package</th>
                  <th scope="col">Version</th>
                  <th scope="col">Scanner</th>
                  <th scope="col">Verdict</th>
                  <th scope="col">Summary</th>
                  <th scope="col">Request</th>
                </tr>
              </thead>
              <tbody>
                {rows.map(({ request, scan, version }) => (
                  <tr key={`${request.id}-${scan.version_id}-${scan.scanner}`}>
                    <th scope="row">{version ? pkgLink(version) : '—'}</th>
                    <td>{version?.version ?? `#${scan.version_id}`}</td>
                    <td>{scan.scanner}</td>
                    <td>
                      <span className={`badge verdict-${scan.status}`}>{scan.status}</span>
                    </td>
                    <td>{scan.summary ?? '—'}</td>
                    <td>#{request.id}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="muted">Covers pending requests only (first {SCAN_DETAIL_LIMIT}).</p>
          </>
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

      <section aria-labelledby="p-blocked" className="panel">
        <h2 id="p-blocked">Most-blocked packages</h2>
        <p role="status" data-testid="blocked-unavailable">
          Not available yet. No API endpoint provides block counts per package.
        </p>
      </section>
    </section>
  )
}
