import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { changesCSVURL, feedChanges, listFeeds, sbomURL, type Feed, type FeedChange } from '../api/client'
import { packagePath } from '../components/PackageSearch'
import { Card } from '../components/ui/Card'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { Icon } from '../components/ui/Icon'
import { PageHeader } from '../components/ui/PageHeader'
import { Skeleton } from '../components/ui/Skeleton'
import { StatusChip } from '../components/ui/StatusChip'
import { fmtDate } from '../lib/time'

const WINDOWS = [7, 30, 90, 365]

type Changes = { state: 'loading' } | { state: 'error'; error: unknown } | { state: 'ok'; items: FeedChange[] }

/** Compliance exports per feed: the CycloneDX SBOM of what it allows, and what changed in it over a period. */
export function ReportsPage() {
  const [feeds, setFeeds] = useState<Feed[] | null>(null)
  const [feedsError, setFeedsError] = useState<unknown>(null)
  const [feed, setFeed] = useState('')
  const [days, setDays] = useState(30)
  const [changes, setChanges] = useState<Changes>({ state: 'loading' })

  useEffect(() => {
    const ctl = new AbortController()
    listFeeds(ctl.signal).then(
      (fs) => {
        setFeeds(fs)
        setFeed((cur) => cur || (fs.find((f) => f.name === 'prod') ?? fs[0])?.name || '')
      },
      (e) => !ctl.signal.aborted && setFeedsError(e ?? true),
    )
    return () => ctl.abort()
  }, [])

  useEffect(() => {
    if (!feed) return
    const ctl = new AbortController()
    setChanges({ state: 'loading' })
    feedChanges(feed, days, ctl.signal).then(
      (r) => setChanges({ state: 'ok', items: r.items }),
      (error) => !ctl.signal.aborted && setChanges({ state: 'error', error }),
    )
    return () => ctl.abort()
  }, [feed, days])

  const counts = changes.state === 'ok' ? countBy(changes.items) : null

  return (
    <section>
      <PageHeader
        title="Reports"
        lede="Evidence for audits and incident response: what each feed allows, as an SBOM, and what changed in it over a period."
      />
      {feedsError !== null && <ErrorState message="Could not load feeds." error={feedsError} />}
      {feeds && (
        <div className="stack-lg">
          <div className="toolbar">
            <div className="field">
              <label htmlFor="rp-feed">Feed</label>
              <select id="rp-feed" value={feed} onChange={(e) => setFeed(e.target.value)}>
                {feeds.map((f) => (
                  <option key={f.name} value={f.name}>
                    {f.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <Card title="Software bill of materials" titleId="sbom-title">
            <div className="card-body stack">
              <p>
                Every version that may be used from <strong>{feed}</strong> now, as CycloneDX 1.6 JSON: package URL, pinned digest, and who or what approved it,
                with the request, policy reasons, expiry and last pull as <code>yardlock:*</code> properties.
              </p>
              <p>
                <a className="btn btn-primary" href={sbomURL(feed)} download>
                  <Icon name="download" />
                  Download SBOM for {feed}
                </a>
              </p>
              <p className="hint">
                From a pipeline: <code>yardlock sbom --feed {feed} &gt; {feed}.cdx.json</code>
              </p>
            </div>
          </Card>

          <Card
            title="Changes"
            titleId="changes-title"
            aside={
              <div className="toolbar" style={{ marginBottom: 0 }}>
                <div className="field">
                  <label htmlFor="rp-window">Period</label>
                  <select id="rp-window" value={days} onChange={(e) => setDays(Number(e.target.value))}>
                    {WINDOWS.map((d) => (
                      <option key={d} value={d}>
                        Last {d} days
                      </option>
                    ))}
                  </select>
                </div>
                <a className="btn" href={changesCSVURL(feed, days)} download>
                  <Icon name="download" />
                  CSV
                </a>
              </div>
            }
          >
            {changes.state === 'loading' && <Skeleton rows={5} label="Loading changes…" />}
            {changes.state === 'error' && (
              <div className="card-body">
                <ErrorState message="Could not load changes." error={changes.error} />
              </div>
            )}
            {changes.state === 'ok' && changes.items.length === 0 && (
              <EmptyState icon="checkCircle" title="No changes." compact>
                Nothing was approved, promoted, rejected, revoked or expired in {feed} in the last {days} days.
              </EmptyState>
            )}
            {changes.state === 'ok' && changes.items.length > 0 && (
              <>
                <p className="card-body hint" aria-live="polite">
                  {counts}
                </p>
                <div className="table-wrap">
                  <table aria-labelledby="changes-title">
                    <thead>
                      <tr>
                        <th scope="col">Date</th>
                        <th scope="col">Change</th>
                        <th scope="col">Package</th>
                        <th scope="col">Version</th>
                        <th scope="col">By</th>
                        <th scope="col">Reason</th>
                      </tr>
                    </thead>
                    <tbody>
                      {changes.items.map((c, i) => (
                        <tr key={`${c.version_id}-${c.change}-${i}`}>
                          <td className="nowrap">{fmtDate(c.at)}</td>
                          <td>
                            <StatusChip status={c.change} />
                          </td>
                          <th scope="row">
                            <Link to={packagePath({ format: c.format, name: c.package })}>{c.package}</Link>
                            <span className="cell-sub">{c.format}</span>
                          </th>
                          <td className="mono">{c.version}</td>
                          <td>{c.actor_name ?? <span className="muted">—</span>}</td>
                          <td>
                            {c.source_feed && <span className="cell-sub">from {c.source_feed}</span>}
                            {c.reason || (!c.source_feed && <span className="muted">—</span>)}
                            {c.request_id && (
                              <span className="cell-sub">
                                <Link to={`/requests/${c.request_id}`}>Request #{c.request_id}</Link>
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </Card>
        </div>
      )}
      {!feeds && feedsError === null && (
        <div className="card">
          <Skeleton rows={4} label="Loading feeds…" />
        </div>
      )}
    </section>
  )
}

function countBy(items: FeedChange[]): string {
  const n: Record<string, number> = {}
  for (const c of items) n[c.change] = (n[c.change] ?? 0) + 1
  return ['approved', 'promoted', 'rejected', 'revoked', 'expired']
    .filter((k) => n[k])
    .map((k) => `${n[k]} ${k}`)
    .join(' · ')
}
