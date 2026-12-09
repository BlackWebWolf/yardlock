import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  ApiError,
  approvalQueue,
  listFeeds,
  promotableVersions,
  promoteNotice,
  promoteVersion,
  type PromotableVersion,
  type QueueItem,
} from '../api/client'
import { useMe } from '../api/me'
import { DecisionDialog } from '../components/DecisionDialog'
import { ExpiryNote, KindBadge, ScanBadge } from '../components/KindBadge'
import { fmtDate } from '../lib/time'

type Load = { queue: QueueItem[]; promotable: { feed: string; source: string; rows: PromotableVersion[] }[] }

const daysSince = (iso: string) => Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 86_400_000))

export function ApprovalsPage() {
  const me = useMe()
  const [data, setData] = useState<Load | null>(null)
  const [failed, setFailed] = useState(false)
  const [deciding, setDeciding] = useState<{ request: number; item: number } | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const noticeRef = useRef<HTMLParagraphElement>(null)
  const approverFeeds = me?.approver_feeds

  const load = useCallback(
    async (signal?: AbortSignal) => {
      try {
        const [queue, feeds] = await Promise.all([approvalQueue(signal), listFeeds(signal)])
        // One call per feed the user may promote into; the server lists what is not there yet.
        const targets = feeds.filter((f) => f.promotes_from && (approverFeeds ?? []).includes(f.name))
        const promotable = await Promise.all(
          targets.map(async (f) => ({
            feed: f.name,
            source: f.promotes_from ?? '',
            rows: await promotableVersions(f.name, signal),
          })),
        )
        setFailed(false)
        setData({ queue, promotable })
      } catch {
        if (!signal?.aborted) setFailed(true)
      }
    },
    [approverFeeds],
  )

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
  const promotable = data.promotable.flatMap(({ feed, source, rows }) => rows.map((row) => ({ feed, source, row })))

  const finish = (message: string) => {
    setDeciding(null)
    setNotice(message)
    void load()
  }

  const promote = async (versionId: number, feed: string, label: string) => {
    try {
      finish(promoteNotice(label, feed, await promoteVersion(versionId, feed)))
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
      {data.queue.length === 0 ? (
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
              <th scope="col">Policy outcome</th>
              <th scope="col">Scan</th>
              <th scope="col">Request</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {data.queue.map((q) => {
              const v = q.item.version
              const label = `${v.package} ${v.version}`
              return (
                <tr key={q.item.id}>
                  <th scope="row">{v.package}</th>
                  <td>{v.version}</td>
                  <td>{q.feeds.join(', ')}</td>
                  <td>
                    {q.requester.display ?? q.requester.subject} <KindBadge kind={q.kind} />
                    <ExpiryNote expiresAt={q.expires_at} />
                  </td>
                  <td>{q.item.outcome ? q.item.outcome.kind.replace('_', ' ') : '—'}</td>
                  <td>
                    <ScanBadge scan={v.scan} />
                  </td>
                  <td>
                    <Link to={`/requests/${q.request_id}`}>#{q.request_id}</Link>{' '}
                    <span className="muted">{fmtDate(q.created_at)}</span>
                  </td>
                  <td>
                    <button
                      type="button"
                      aria-label={`Review ${label} in request ${q.request_id}`}
                      onClick={() => setDeciding({ request: q.request_id, item: q.item.id })}
                    >
                      Review
                    </button>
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
              <th scope="col">Time in source</th>
              <th scope="col">Latest scan</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {promotable.map(({ feed, source, row }) => {
              const v = row.version
              const label = `${v.package} ${v.version}`
              const days = daysSince(row.in_source_since)
              return (
                <tr key={`${v.id}-${feed}`}>
                  <th scope="row">{v.package}</th>
                  <td>{v.version}</td>
                  <td>{source}</td>
                  <td>{days === 0 ? 'today' : `${days} day${days === 1 ? '' : 's'}`}</td>
                  <td>
                    <ScanBadge scan={v.scan} />
                  </td>
                  <td>
                    <button
                      type="button"
                      aria-label={`Promote ${label} to ${feed}`}
                      onClick={() => void promote(v.id, feed, label)}
                    >
                      Promote to {feed}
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
