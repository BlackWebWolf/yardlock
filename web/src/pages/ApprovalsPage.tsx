import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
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
import { DecisionDialog, type Intent } from '../components/DecisionDialog'
import { ExpiryNote, FeedTags, KindBadge, ScanBadge } from '../components/KindBadge'
import { QUEUE_CHANGED } from '../components/Layout'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { Icon } from '../components/ui/Icon'
import { KeyHint } from '../components/ui/KeyHint'
import { PageHeader } from '../components/ui/PageHeader'
import { Skeleton } from '../components/ui/Skeleton'
import { StatusChip } from '../components/ui/StatusChip'
import { Toast } from '../components/ui/Toast'
import { humanVersion } from '../components/VersionBits'
import { useHotkeys } from '../lib/hotkeys'
import { ageLabel, fmtDate } from '../lib/time'

type Load = { queue: QueueItem[]; promotable: { feed: string; source: string; rows: PromotableVersion[] }[] }

const daysSince = (iso: string) => Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 86_400_000))

export function ApprovalsPage() {
  const me = useMe()
  const navigate = useNavigate()
  const [data, setData] = useState<Load | null>(null)
  const [failed, setFailed] = useState<unknown>(null)
  const [deciding, setDeciding] = useState<{ request: number; item: number; intent?: Intent } | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [selected, setSelected] = useState(0)
  const [now] = useState(() => Date.now())
  const noticeRef = useRef<HTMLParagraphElement>(null)
  const tableRef = useRef<HTMLTableElement>(null)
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
        setFailed(null)
        setData({ queue, promotable })
      } catch (e) {
        if (!signal?.aborted) setFailed(e ?? true)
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

  const queue = data?.queue ?? []
  const sel = Math.min(selected, Math.max(queue.length - 1, 0))
  const current = queue[sel]

  const focusRow = (i: number) => {
    const next = Math.max(0, Math.min(queue.length - 1, i))
    setSelected(next)
    tableRef.current?.querySelectorAll<HTMLButtonElement>('button[data-review]')[next]?.focus()
  }

  useHotkeys(
    {
      j: () => focusRow(sel + 1),
      k: () => focusRow(sel - 1),
      a: () => current && setDeciding({ request: current.request_id, item: current.item.id, intent: 'approve' }),
      r: () => current && setDeciding({ request: current.request_id, item: current.item.id, intent: 'reject' }),
      o: () => current && navigate(`/requests/${current.request_id}`),
    },
    queue.length > 0 && !deciding,
  )

  if (failed !== null) return <ErrorState message="Could not load the approval queue." error={failed} />

  const mine = me?.approver_feeds ?? []
  const header = (
    <PageHeader
      title="Approvals"
      lede={
        mine.length > 0 ? (
          <>
            You approve <FeedTags feeds={mine} mine={mine} />. Decide with the evidence at hand; every decision needs a reason.
          </>
        ) : undefined
      }
    />
  )
  if (!data)
    return (
      <section>
        {header}
        <div className="card">
          <Skeleton rows={5} label="Loading the approval queue…" />
        </div>
      </section>
    )

  const promotable = data.promotable.flatMap(({ feed, source, rows }) => rows.map((row) => ({ feed, source, row })))

  const finish = (message: string) => {
    setDeciding(null)
    setNotice(message)
    window.dispatchEvent(new Event(QUEUE_CHANGED))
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
    <section className="stack-lg">
      {header}
      <Toast ref={noticeRef} message={notice} onDismiss={() => setNotice(null)} />
      {mine.length === 0 && (
        <div className="callout tone-info">
          <Icon name="info" />
          <p>You are not an approver of any feed. Items appear here once you join a feed&apos;s approver group.</p>
        </div>
      )}

      <section aria-labelledby="queue-h">
        <div className="section-title">
          <h2 id="queue-h">Awaiting decision</h2>
          <span className="count">{data.queue.length}</span>
          <span className="spacer" />
          {data.queue.length > 0 && (
            <p className="key-hints" aria-label="Queue shortcuts">
              <span>
                <KeyHint keys={['j', 'k']} /> move
              </span>
              <span>
                <KeyHint keys="a" /> approve
              </span>
              <span>
                <KeyHint keys="r" /> reject
              </span>
              <span>
                <KeyHint keys="?" /> all shortcuts
              </span>
            </p>
          )}
        </div>
        {data.queue.length === 0 ? (
          <div className="card">
            <EmptyState icon="checkCircle" title="Nothing is waiting for your decision.">
              New requests for {mine.length ? 'your feeds' : 'feeds you approve'} show up here as soon as their scans finish.
            </EmptyState>
          </div>
        ) : (
          <div className="table-wrap">
            <table ref={tableRef}>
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
                  <th scope="col">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {data.queue.map((q, i) => {
                  const v = q.item.version
                  const label = `${v.package} ${v.version}`
                  const rules = q.item.outcome?.rule_ids ?? []
                  return (
                    <tr key={q.item.id} data-selected={i === sel} onFocus={() => setSelected(i)}>
                      <th scope="row">
                        {v.package}
                        <span className="cell-sub">
                          <span className="tag">{v.format}</span>
                        </span>
                      </th>
                      <td>
                        <span className="mono">{humanVersion(v)}</span>
                        {v.upstream_published_at && <span className="cell-sub">released {ageLabel(v.upstream_published_at, now)}</span>}
                      </td>
                      <td>
                        <FeedTags feeds={q.feeds} mine={mine} />
                      </td>
                      <td>
                        <span className="row">
                          {q.requester.display ?? q.requester.subject} <KindBadge kind={q.kind} />
                        </span>
                        <ExpiryNote expiresAt={q.expires_at} />
                      </td>
                      <td>
                        {q.item.outcome ? <StatusChip status={q.item.outcome.kind} /> : '—'}
                        {rules.length > 0 && <span className="cell-sub mono">{rules.join(', ')}</span>}
                      </td>
                      <td>
                        <ScanBadge scan={v.scan} />
                      </td>
                      <td className="nowrap">
                        <Link to={`/requests/${q.request_id}`}>#{q.request_id}</Link>
                        <span className="cell-sub">{fmtDate(q.created_at)}</span>
                      </td>
                      <td className="actions-cell">
                        <button
                          type="button"
                          data-review
                          className={i === sel ? 'btn btn-primary btn-sm' : 'btn btn-sm'}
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
          </div>
        )}
      </section>

      <section aria-labelledby="promote-h">
        <div className="section-title">
          <h2 id="promote-h">Ready to promote</h2>
          <span className="count">{promotable.length}</span>
        </div>
        {promotable.length === 0 ? (
          <div className="card">
            <EmptyState icon="promote" title="No approved versions can be promoted by you." compact>
              Versions approved in a source feed (for example staging) appear here when you approve the next feed in the chain.
            </EmptyState>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <caption className="sr-only">Approved versions that can be promoted into a feed you approve</caption>
              <thead>
                <tr>
                  <th scope="col">Package</th>
                  <th scope="col">Version</th>
                  <th scope="col">From</th>
                  <th scope="col">Time in source</th>
                  <th scope="col">Latest scan</th>
                  <th scope="col">
                    <span className="sr-only">Actions</span>
                  </th>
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
                      <td className="mono">{humanVersion(v)}</td>
                      <td>
                        <span className="tag feed-tag">{source}</span>
                      </td>
                      <td>{days === 0 ? 'today' : `${days} day${days === 1 ? '' : 's'}`}</td>
                      <td>
                        <ScanBadge scan={v.scan} />
                      </td>
                      <td className="actions-cell">
                        <button
                          type="button"
                          className="btn btn-sm"
                          aria-label={`Promote ${label} to ${feed}`}
                          onClick={() => void promote(v.id, feed, label)}
                        >
                          <Icon name="promote" />
                          Promote to {feed}
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {deciding && (
        <DecisionDialog
          requestId={deciding.request}
          itemId={deciding.item}
          intent={deciding.intent}
          onClose={() => setDeciding(null)}
          onDecided={finish}
          onConflict={finish}
        />
      )}
    </section>
  )
}
