import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { listFeeds, queryRequests, type Feed, type Request, type RequestStatus } from '../api/client'
import { useMe } from '../api/me'
import { ExpiryNote, FeedTags, KindBadge } from '../components/KindBadge'
import { RequestOutcome } from '../components/RequestOutcome'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { Icon } from '../components/ui/Icon'
import { PageHeader } from '../components/ui/PageHeader'
import { Skeleton } from '../components/ui/Skeleton'
import { humanize } from '../components/ui/StatusChip'
import { fmtDate } from '../lib/time'

const STATUSES: RequestStatus[] = ['open', 'scanning', 'needs_review', 'decided', 'cancelled']

export function RequestsPage() {
  const me = useMe()
  const [status, setStatus] = useState<RequestStatus | ''>('')
  const [mine, setMine] = useState(false)
  const [feed, setFeed] = useState('')
  const [feeds, setFeeds] = useState<Feed[]>([])
  const [rows, setRows] = useState<Request[] | null>(null)
  const [failed, setFailed] = useState<unknown>(null)

  useEffect(() => {
    listFeeds().then(setFeeds, () => undefined)
  }, [])

  useEffect(() => {
    const ctl = new AbortController()
    queryRequests({ status: status ? [status] : undefined, mine, feed: feed || undefined }, ctl.signal).then(
      (r) => {
        setFailed(null)
        setRows(r)
      },
      (e) => !ctl.signal.aborted && setFailed(e ?? true),
    )
    return () => ctl.abort()
  }, [status, mine, feed])

  const filtered = status !== '' || mine || feed !== ''

  return (
    <section>
      <PageHeader
        title="Requests"
        lede="Every ask to approve a version, with its scan and decision state."
        actions={
          <Link to="/requests/new" className="btn btn-primary">
            <Icon name="plus" />
            New request
          </Link>
        }
      />
      <form role="search" aria-label="Filter requests" className="toolbar" onSubmit={(e) => e.preventDefault()}>
        <div className="field">
          <label htmlFor="f-status">Stage</label>
          <select id="f-status" value={status} onChange={(e) => setStatus(e.target.value as RequestStatus | '')}>
            <option value="">Any</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {humanize(s)}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-feed">Feed</label>
          <select id="f-feed" value={feed} onChange={(e) => setFeed(e.target.value)}>
            <option value="">Any</option>
            {feeds.map((f) => (
              <option key={f.name}>{f.name}</option>
            ))}
          </select>
        </div>
        <label className="check">
          <input type="checkbox" checked={mine} onChange={(e) => setMine(e.target.checked)} /> Mine only
        </label>
      </form>
      {failed !== null && <ErrorState message="Could not load requests." error={failed} />}
      {failed === null && !rows && (
        <div className="card">
          <Skeleton rows={6} />
        </div>
      )}
      {failed === null && rows && rows.length === 0 && (
        <div className="card">
          <EmptyState
            title="No requests match."
            action={
              <Link to="/requests/new" className="btn">
                <Icon name="plus" />
                New request
              </Link>
            }
          >
            {filtered ? 'Try a different stage or feed, or clear “Mine only”.' : 'Requests appear here once someone asks for a version.'}
          </EmptyState>
        </div>
      )}
      {failed === null && rows && rows.length > 0 && (
        <div className="table-wrap">
          <table>
            <caption className="sr-only">Requests</caption>
            <thead>
              <tr>
                <th scope="col">Request</th>
                <th scope="col">Requester</th>
                <th scope="col">Feeds</th>
                <th scope="col" className="num">
                  Items
                </th>
                <th scope="col">Outcome</th>
                <th scope="col">Created</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <th scope="row">
                    <span className="row">
                      <Link to={`/requests/${r.id}`}>#{r.id}</Link> <KindBadge kind={r.kind} />
                    </span>
                  </th>
                  <td>
                    {r.requester.display ?? r.requester.subject}
                    {me && r.requester.subject === me.subject && <span className="cell-sub">you</span>}
                  </td>
                  <td>
                    <FeedTags feeds={r.feeds} mine={me?.approver_feeds} />
                  </td>
                  <td className="num">{r.items.length}</td>
                  <td>
                    <RequestOutcome r={r} />
                    <ExpiryNote expiresAt={r.expires_at} />
                  </td>
                  <td className="nowrap">{fmtDate(r.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
