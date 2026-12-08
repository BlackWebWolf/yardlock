import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { listFeeds, queryRequests, type Feed, type Request, type RequestStatus } from '../api/client'
import { ExpiryNote, KindBadge } from '../components/KindBadge'
import { fmtDate } from '../lib/time'

const STATUSES: RequestStatus[] = ['open', 'scanning', 'needs_review', 'decided', 'cancelled']

export function RequestsPage() {
  const [status, setStatus] = useState<RequestStatus | ''>('')
  const [mine, setMine] = useState(false)
  const [feed, setFeed] = useState('')
  const [feeds, setFeeds] = useState<Feed[]>([])
  const [rows, setRows] = useState<Request[] | null>(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    listFeeds().then(setFeeds, () => undefined)
  }, [])

  useEffect(() => {
    const ctl = new AbortController()
    queryRequests({ status: status ? [status] : undefined, mine, feed: feed || undefined }, ctl.signal).then(
      (r) => {
        setFailed(false)
        setRows(r)
      },
      () => !ctl.signal.aborted && setFailed(true),
    )
    return () => ctl.abort()
  }, [status, mine, feed])

  const shown = rows

  return (
    <section>
      <h1>Requests</h1>
      <p>
        <Link to="/requests/new">New request</Link>
      </p>
      <form role="search" aria-label="Filter requests" onSubmit={(e) => e.preventDefault()}>
        <label htmlFor="f-status">Status</label>
        <select id="f-status" value={status} onChange={(e) => setStatus(e.target.value as RequestStatus | '')}>
          <option value="">Any</option>
          {STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <label htmlFor="f-feed">Feed</label>
        <select id="f-feed" value={feed} onChange={(e) => setFeed(e.target.value)}>
          <option value="">Any</option>
          {feeds.map((f) => (
            <option key={f.name}>{f.name}</option>
          ))}
        </select>
        <label>
          <input type="checkbox" checked={mine} onChange={(e) => setMine(e.target.checked)} /> Mine only
        </label>
      </form>
      {failed && <p role="alert">Could not load requests.</p>}
      {!failed && !shown && <p>Loading…</p>}
      {shown && shown.length === 0 && <p>No requests match.</p>}
      {shown && shown.length > 0 && (
        <table>
          <caption className="sr-only">Requests</caption>
          <thead>
            <tr>
              <th scope="col">Request</th>
              <th scope="col">Requester</th>
              <th scope="col">Feeds</th>
              <th scope="col">Items</th>
              <th scope="col">Status</th>
              <th scope="col">Created</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((r) => (
              <tr key={r.id}>
                <th scope="row">
                  <Link to={`/requests/${r.id}`}>#{r.id}</Link> <KindBadge kind={r.kind} />
                </th>
                <td>{r.requester.display ?? r.requester.subject}</td>
                <td>{r.feeds.join(', ')}</td>
                <td>{r.items.length}</td>
                <td>
                  <span className="badge">{r.status}</span>
                  <ExpiryNote expiresAt={r.expires_at} />
                </td>
                <td>{fmtDate(r.created_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}
