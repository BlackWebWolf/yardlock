import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { ApiError, listFeeds, promoteVersion, queryRequests, type Feed, type Request } from '../api/client'
import { useMe } from '../api/me'
import { DecisionDialog } from '../components/DecisionDialog'
import { canDecide, isOwn, promotionTargets } from '../lib/requests'
import { fmtDate } from '../lib/time'

type Load = { pending: Request[]; decided: Request[]; feeds: Feed[] }

export function ApprovalsPage() {
  const me = useMe()
  const [data, setData] = useState<Load | null>(null)
  const [failed, setFailed] = useState(false)
  const [deciding, setDeciding] = useState<{ request: number; item: number } | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const noticeRef = useRef<HTMLParagraphElement>(null)

  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      const [pending, decided, feeds] = await Promise.all([
        queryRequests({ status: ['needs_review'] }, signal),
        queryRequests({ status: ['decided'] }, signal),
        listFeeds(signal),
      ])
      setFailed(false)
      setData({ pending, decided, feeds })
    } catch {
      if (!signal?.aborted) setFailed(true)
    }
  }, [])

  useEffect(() => {
    const ctl = new AbortController()
    void load(ctl.signal)
    return () => ctl.abort()
  }, [load])

  useEffect(() => {
    if (notice) noticeRef.current?.focus()
  }, [notice])

  if (failed) return <p role="alert">Could not load the approval queue.</p>
  if (!data) return <p>Loading…</p>

  const mine = me?.approver_feeds ?? []
  // Only requests whose feeds the user approves; the server rejects partial scopes.
  const queue = data.pending
    .filter((r) => r.feeds.every((f) => mine.includes(f)))
    .flatMap((r) => r.items.filter((i) => i.status === 'pending').map((item) => ({ r, item })))
  const promotable = data.decided.flatMap((r) =>
    r.items
      .filter((i) => i.status === 'approved')
      .flatMap((item) => promotionTargets(item.version, data.feeds, me).map((feed) => ({ r, item, feed }))),
  )

  const finish = (message: string) => {
    setDeciding(null)
    setNotice(message)
    void load()
  }

  const promote = async (versionId: number, feed: string, label: string) => {
    try {
      await promoteVersion(versionId, feed)
      finish(`${label} promoted to ${feed}.`)
    } catch (err) {
      finish(err instanceof ApiError ? `Promotion failed: ${err.message}` : 'Promotion failed.')
    }
  }

  return (
    <section>
      <h1>Approvals</h1>
      <p ref={noticeRef} role="status" tabIndex={-1}>
        {notice}
      </p>
      {mine.length === 0 && <p>You are not an approver of any feed.</p>}

      <h2>Awaiting decision</h2>
      {queue.length === 0 ? (
        <p>Nothing is waiting for your decision.</p>
      ) : (
        <table>
          <caption className="sr-only">Items awaiting a decision in feeds you approve</caption>
          <thead>
            <tr>
              <th scope="col">Package</th>
              <th scope="col">Version</th>
              <th scope="col">Feeds</th>
              <th scope="col">Requested by</th>
              <th scope="col">Request</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {queue.map(({ r, item }) => {
              const label = `${item.version.package} ${item.version.version}`
              return (
                <tr key={item.id}>
                  <th scope="row">{item.version.package}</th>
                  <td>{item.version.version}</td>
                  <td>{r.feeds.join(', ')}</td>
                  <td>{r.requester.display ?? r.requester.subject}</td>
                  <td>
                    <Link to={`/requests/${r.id}`}>#{r.id}</Link> <span className="muted">{fmtDate(r.created_at)}</span>
                  </td>
                  <td>
                    {canDecide(r, me) ? (
                      <button
                        type="button"
                        aria-label={`Review ${label} in request ${r.id}`}
                        onClick={() => setDeciding({ request: r.id, item: item.id })}
                      >
                        Review
                      </button>
                    ) : isOwn(r, me) ? (
                      <span className="muted">Your request: someone else must decide</span>
                    ) : null}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}

      <h2>Ready to promote</h2>
      {promotable.length === 0 ? (
        <p>No approved versions can be promoted by you.</p>
      ) : (
        <table>
          <caption className="sr-only">Approved versions that can be promoted into a feed you approve</caption>
          <thead>
            <tr>
              <th scope="col">Package</th>
              <th scope="col">Version</th>
              <th scope="col">From</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {promotable.map(({ r, item, feed }) => {
              const label = `${item.version.package} ${item.version.version}`
              return (
                <tr key={`${item.id}-${feed.name}`}>
                  <th scope="row">{item.version.package}</th>
                  <td>{item.version.version}</td>
                  <td>
                    {feed.promotes_from} (request <Link to={`/requests/${r.id}`}>#{r.id}</Link>)
                  </td>
                  <td>
                    <button
                      type="button"
                      aria-label={`Promote ${label} to ${feed.name}`}
                      onClick={() => void promote(item.version.id, feed.name, label)}
                    >
                      Promote to {feed.name}
                    </button>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}

      {deciding && (
        <DecisionDialog
          requestId={deciding.request}
          itemId={deciding.item}
          onClose={() => setDeciding(null)}
          onDecided={finish}
          onConflict={finish}
        />
      )}
    </section>
  )
}
