import { useEffect, useState } from 'react'
import { packageUsage, type Format, type UsageRow } from '../api/client'
import { fmtDate } from '../lib/time'
import { Card } from './ui/Card'
import { EmptyState } from './ui/EmptyState'
import { ErrorState } from './ui/ErrorState'
import { Skeleton } from './ui/Skeleton'

export const USAGE_WINDOW_DAYS = 90

type Load = { state: 'loading' } | { state: 'error'; error: unknown } | { state: 'ok'; items: UsageRow[]; clients: number }

/** "Used by": which clients (CI projects, token owners) pulled which version of the package, and from which feed. */
export function PackageUsage({ format, name, versionLabel }: { format: Format; name: string; versionLabel?: (r: UsageRow) => string }) {
  const [load, setLoad] = useState<Load>({ state: 'loading' })

  useEffect(() => {
    const ctl = new AbortController()
    setLoad({ state: 'loading' })
    packageUsage(format, name, USAGE_WINDOW_DAYS, ctl.signal).then(
      (r) => setLoad({ state: 'ok', items: r.items, clients: r.clients }),
      (error) => !ctl.signal.aborted && setLoad({ state: 'error', error }),
    )
    return () => ctl.abort()
  }, [format, name])

  const hint =
    load.state === 'ok' && load.items.length > 0
      ? `${load.clients} ${load.clients === 1 ? 'client' : 'clients'} in the last ${USAGE_WINDOW_DAYS} days`
      : `Pulls in the last ${USAGE_WINDOW_DAYS} days`

  return (
    <Card title="Used by" titleId="usage-title" aside={<span className="hint">{hint}</span>}>
      {load.state === 'loading' && <Skeleton rows={3} label="Loading usage…" />}
      {load.state === 'error' && (
        <div className="card-body">
          <ErrorState message="Could not load usage." error={load.error} />
        </div>
      )}
      {load.state === 'ok' && load.items.length === 0 && (
        <EmptyState icon="globe" title="No pulls recorded." compact>
          Every install through a feed is recorded with the CI project or token that made it. Nothing pulled this package in the last {USAGE_WINDOW_DAYS} days.
        </EmptyState>
      )}
      {load.state === 'ok' && load.items.length > 0 && (
        <div className="table-wrap">
          <table aria-labelledby="usage-title">
            <thead>
              <tr>
                <th scope="col">Client</th>
                <th scope="col">Version</th>
                <th scope="col">Feed</th>
                <th scope="col" className="num">
                  Pulls
                </th>
                <th scope="col">First</th>
                <th scope="col">Last</th>
              </tr>
            </thead>
            <tbody>
              {load.items.map((r) => (
                <tr key={`${r.version_id}-${r.feed}-${r.client ?? ''}`}>
                  <th scope="row">
                    {r.client_name ?? <span className="muted">anonymous</span>}
                    {r.client && r.client_name !== r.client && <span className="cell-sub mono">{r.client}</span>}
                  </th>
                  <td className="mono">{versionLabel ? versionLabel(r) : r.version}</td>
                  <td>
                    <span className="tag">{r.feed}</span>
                  </td>
                  <td className="num">{r.pulls}</td>
                  <td className="nowrap">{fmtDate(r.first_pulled_at)}</td>
                  <td className="nowrap">{fmtDate(r.last_pulled_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}
