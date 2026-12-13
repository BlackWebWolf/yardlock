import { useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { blockedStats, expiringStats, failedScans, listRequests, type Version } from '../api/client'
import { FeedTags, KindBadge } from '../components/KindBadge'
import { packagePath } from '../components/PackageSearch'
import { RequestOutcome } from '../components/RequestOutcome'
import { BarChart, DailyColumns } from '../components/ui/Charts'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { Icon, type IconName } from '../components/ui/Icon'
import { PageHeader } from '../components/ui/PageHeader'
import { Skeleton } from '../components/ui/Skeleton'
import { StatusChip } from '../components/ui/StatusChip'
import { humanVersion } from '../components/VersionBits'
import { daysUntil, fmtDate } from '../lib/time'

const EXPIRY_WINDOW_DAYS = 14
const STATS_WINDOW_DAYS = 30
const DAY = 86_400_000

type Load<T> = { state: 'loading' } | { state: 'error'; error: unknown } | { state: 'ok'; data: T }

function useLoad<T>(fn: (signal: AbortSignal) => Promise<T>): Load<T> {
  const [s, setS] = useState<Load<T>>({ state: 'loading' })
  useEffect(() => {
    const ctl = new AbortController()
    fn(ctl.signal).then(
      (data) => setS({ state: 'ok', data }),
      (error) => !ctl.signal.aborted && setS({ state: 'error', error }),
    )
    return () => ctl.abort()
    // eslint-disable-next-line react-hooks/exhaustive-deps -- loaders are module-level and stable
  }, [])
  return s
}

function Panel<T>({
  id,
  title,
  hint,
  load,
  empty,
  emptyHint,
  chart,
  wide,
  children,
}: {
  id: string
  title: string
  hint?: string
  load: Load<T>
  empty: (d: T) => boolean
  emptyHint: string
  chart?: (d: T) => ReactNode
  wide?: boolean
  children: (d: T) => ReactNode
}) {
  return (
    <section aria-labelledby={id} className={wide ? 'card panel panel-wide' : 'card panel'}>
      <div className="card-header">
        <h2 id={id}>{title}</h2>
        {hint && <span className="hint">{hint}</span>}
      </div>
      {load.state === 'loading' && <Skeleton rows={4} />}
      {load.state === 'error' && (
        <div className="card-body">
          <ErrorState message="Could not load this panel." error={load.error} />
        </div>
      )}
      {load.state === 'ok' &&
        (empty(load.data) ? (
          <EmptyState icon="checkCircle" title="Nothing to show." compact>
            {emptyHint}
          </EmptyState>
        ) : (
          <>
            {chart && <div className="chart-wrap">{chart(load.data)}</div>}
            <div className="table-wrap">{children(load.data)}</div>
          </>
        ))}
    </section>
  )
}

function Kpi({ icon, label, load, value, sub }: { icon: IconName; label: string; load: Load<unknown>; value: () => number; sub: string }) {
  return (
    <li className="card kpi">
      <span className="kpi-label">
        <Icon name={icon} />
        {label}
      </span>
      <span className="kpi-value">{load.state === 'ok' ? value() : load.state === 'error' ? '!' : '…'}</span>
      <span className="kpi-sub">{sub}</span>
    </li>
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
  const ok = <T,>(l: Load<T>) => (l.state === 'ok' ? l.data : [])

  return (
    <section>
      <PageHeader title="Dashboards" lede={`What needs attention across all feeds. Scan and block counts cover the last ${STATS_WINDOW_DAYS} days.`} />

      <ul className="kpis plain" aria-label="Summary">
        <Kpi icon="clock" label="Pending requests" load={pending} value={() => (ok(pending) as unknown[]).length} sub="open, scanning or awaiting review" />
        <Kpi icon="xCircle" label="Failed scans" load={failed} value={() => (ok(failed) as unknown[]).length} sub={`fail or error, ${STATS_WINDOW_DAYS} days`} />
        <Kpi icon="hourglass" label="Expiring soon" load={expiring} value={() => (ok(expiring) as unknown[]).length} sub={`approvals ending within ${EXPIRY_WINDOW_DAYS} days`} />
        <Kpi
          icon="ban"
          label="Blocked pulls"
          load={blocked}
          value={() => (blocked.state === 'ok' ? blocked.data.reduce((n, b) => n + b.count, 0) : 0)}
          sub={`refused fetches, ${STATS_WINDOW_DAYS} days`}
        />
      </ul>

      <div className="panels">
        <Panel
          id="p-blocked"
          title="Most-blocked packages"
          hint="What clients ask for most that is not approved"
          load={blocked}
          empty={(d) => d.length === 0}
          emptyHint="No client was refused a version recently."
          chart={(rows) => (
            <BarChart
              summary={`Refused fetches per package: ${rows.map((b) => `${b.package} ${b.count}`).join(', ')}`}
              bars={rows.slice(0, 8).map((b) => ({ key: `${b.feed}-${b.format}-${b.package}-${b.version}`, label: `${b.package} → ${b.feed}`, value: b.count }))}
            />
          )}
        >
          {(rows) => (
            <table>
              <caption className="sr-only">Versions refused most often in the last {STATS_WINDOW_DAYS} days</caption>
              <thead>
                <tr>
                  <th scope="col">Package</th>
                  <th scope="col">Version</th>
                  <th scope="col">Feed</th>
                  <th scope="col" className="num">
                    Blocked
                  </th>
                  <th scope="col" className="num">
                    Callers
                  </th>
                  <th scope="col">Last</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((b) => (
                  <tr key={`${b.feed}-${b.format}-${b.package}-${b.version}`}>
                    <th scope="row">{pkgLink(b)}</th>
                    <td className="mono">{b.version || '—'}</td>
                    <td>
                      <span className="tag feed-tag">{b.feed}</span>
                    </td>
                    <td className="num">{b.count}</td>
                    <td className="num">{b.principals}</td>
                    <td className="nowrap">{fmtDate(b.last_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>

        <Panel
          id="p-expiring"
          title={`Approvals expiring in ${EXPIRY_WINDOW_DAYS} days`}
          hint="Renew or replace before clients start failing"
          load={expiring}
          empty={(d) => d.length === 0}
          emptyHint={`No approval ends in the next ${EXPIRY_WINDOW_DAYS} days.`}
          chart={(rows) => (
            <BarChart
              max={EXPIRY_WINDOW_DAYS}
              summary={`Days left per approval: ${rows.map((v) => `${v.package} ${humanVersion(v)} ${v.expires_at ? daysUntil(now, v.expires_at) : '?'}`).join(', ')}`}
              bars={rows.map((v) => {
                const left = v.expires_at ? Math.max(0, daysUntil(now, v.expires_at)) : 0
                return { key: String(v.id), label: `${v.package} ${humanVersion(v)}`, value: left, valueLabel: `${left} d`, warn: left <= 7 }
              })}
            />
          )}
        >
          {(rows) => (
            <table>
              <caption className="sr-only">Approved versions whose approval expires within {EXPIRY_WINDOW_DAYS} days</caption>
              <thead>
                <tr>
                  <th scope="col">Package</th>
                  <th scope="col">Version</th>
                  <th scope="col">Expires</th>
                  <th scope="col" className="num">
                    Days left
                  </th>
                </tr>
              </thead>
              <tbody>
                {rows.map((v) => (
                  <tr key={v.id}>
                    <th scope="row">{pkgLink(v)}</th>
                    <td>{humanVersion(v)}</td>
                    <td className="nowrap">{fmtDate(v.expires_at)}</td>
                    <td className="num">{v.expires_at ? daysUntil(now, v.expires_at) : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>

        <Panel
          id="p-failed"
          title="Failed or errored scans"
          hint="A failing scan blocks auto-approval; an error means the scanner itself broke"
          wide
          load={failed}
          empty={(d) => d.length === 0}
          emptyHint={`Every scan in the last ${STATS_WINDOW_DAYS} days passed or warned.`}
          chart={(rows) => {
            const counts = Array.from({ length: STATS_WINDOW_DAYS }, () => 0)
            for (const s of rows) {
              const ago = Math.floor((now - new Date(s.finished_at).getTime()) / DAY)
              if (ago >= 0 && ago < STATS_WINDOW_DAYS) counts[STATS_WINDOW_DAYS - 1 - ago]++
            }
            return <DailyColumns days={STATS_WINDOW_DAYS} counts={counts} summary={`${rows.length} failed or errored scans over ${STATS_WINDOW_DAYS} days, by day`} />
          }}
        >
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
                    <td className="mono">{humanVersion(s)}</td>
                    <td>{s.scanner}</td>
                    <td>
                      <StatusChip status={s.status} />
                    </td>
                    <td>{s.summary ?? '—'}</td>
                    <td className="nowrap">{fmtDate(s.finished_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>

        <Panel
          id="p-pending"
          title="Pending requests"
          wide
          load={pending}
          empty={(d) => d.length === 0}
          emptyHint="No request is waiting on a scan or an approver."
        >
          {(rows) => (
            <table>
              <caption className="sr-only">Requests that are open, scanning or awaiting review</caption>
              <thead>
                <tr>
                  <th scope="col">Request</th>
                  <th scope="col">Requester</th>
                  <th scope="col">Outcome</th>
                  <th scope="col">Feeds</th>
                  <th scope="col" className="num">
                    Items
                  </th>
                  <th scope="col">Created</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.id}>
                    <th scope="row">
                      <Link to={`/requests/${r.id}`}>#{r.id}</Link> <KindBadge kind={r.kind} />
                    </th>
                    <td>{r.requester.display ?? r.requester.subject}</td>
                    <td>
                      <RequestOutcome r={r} />
                    </td>
                    <td>
                      <FeedTags feeds={r.feeds} />
                    </td>
                    <td className="num">{r.items.length}</td>
                    <td className="nowrap">{fmtDate(r.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      </div>
    </section>
  )
}
