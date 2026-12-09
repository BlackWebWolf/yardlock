import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import {
  addComment,
  ApiError,
  getRequest,
  listFeeds,
  promoteNotice,
  promoteVersion,
  type Feed,
  type RequestDetail,
} from '../api/client'
import { useMe } from '../api/me'
import { DecisionDialog } from '../components/DecisionDialog'
import { KindBadge } from '../components/KindBadge'
import { ScanEvidence } from '../components/ScanEvidence'
import { canDecide, isOwn, promotionTargets } from '../lib/requests'
import { fmtDate } from '../lib/time'

export function RequestDetailPage() {
  const id = Number(useParams().id)
  const me = useMe()
  const [req, setReq] = useState<RequestDetail | null>(null)
  const [feeds, setFeeds] = useState<Feed[]>([])
  const [failed, setFailed] = useState(false)
  const [deciding, setDeciding] = useState<number | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [comment, setComment] = useState('')
  const [commentError, setCommentError] = useState<string | null>(null)
  const noticeRef = useRef<HTMLParagraphElement>(null)

  const load = useCallback(
    (signal?: AbortSignal) =>
      getRequest(id, signal).then(
        (r) => {
          setFailed(false)
          setReq(r)
        },
        () => !signal?.aborted && setFailed(true),
      ),
    [id],
  )

  useEffect(() => {
    const ctl = new AbortController()
    void load(ctl.signal)
    listFeeds(ctl.signal).then(setFeeds, () => undefined)
    return () => ctl.abort()
  }, [load])

  useEffect(() => {
    if (notice) noticeRef.current?.focus()
  }, [notice])

  if (!Number.isInteger(id)) return <p role="alert">Unknown request.</p>
  if (failed) return <p role="alert">Could not load the request.</p>
  if (!req) return <p>Loading…</p>

  const decidable = canDecide(req, me)

  const post = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!comment.trim()) {
      setCommentError('A comment cannot be empty.')
      return
    }
    try {
      await addComment(id, comment.trim())
      setComment('')
      setCommentError(null)
      await load()
    } catch (err) {
      setCommentError(err instanceof ApiError ? err.message : 'Could not add the comment.')
    }
  }

  const promote = async (versionId: number, feed: string, label: string) => {
    try {
      setNotice(promoteNotice(label, feed, await promoteVersion(versionId, feed)))
      await load()
    } catch (err) {
      setNotice(err instanceof ApiError ? `Promotion failed: ${err.message}` : 'Promotion failed.')
    }
  }

  return (
    <section>
      <p>
        <Link to="/requests">Back to requests</Link>
      </p>
      <h1>Request #{req.id}</h1>
      <p ref={noticeRef} role="status" tabIndex={-1}>
        {notice}
      </p>
      <dl>
        <dt>Status</dt>
        <dd data-testid="request-status">{req.status}</dd>
        <dt>Requester</dt>
        <dd>
          {req.requester.display ?? req.requester.subject}
          {isOwn(req, me) && ' (you)'}
        </dd>
        <dt>Feeds</dt>
        <dd>{req.feeds.join(', ')}</dd>
        <dt>Created</dt>
        <dd>{fmtDate(req.created_at)}</dd>
        {req.kind && req.kind !== 'normal' && (
          <>
            <dt>Kind</dt>
            <dd>
              <KindBadge kind={req.kind} />
            </dd>
          </>
        )}
        {req.expires_at && (
          <>
            <dt>Expires</dt>
            <dd>{fmtDate(req.expires_at)}</dd>
          </>
        )}
        <dt>Justification</dt>
        <dd>{req.reason || '—'}</dd>
      </dl>

      <h2>Items</h2>
      <table>
        <caption className="sr-only">Items of request {req.id}</caption>
        <thead>
          <tr>
            <th scope="col">Package</th>
            <th scope="col">Version</th>
            <th scope="col">Status</th>
            <th scope="col">Policy outcome</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          {req.items.map((it) => {
            const v = it.version
            const label = `${v.package} ${v.version}`
            const targets = promotionTargets(v, feeds, me)
            return (
              <tr key={it.id}>
                <th scope="row">
                  <Link to={`/packages/${v.format}/${encodeURIComponent(v.package)}`}>{v.package}</Link>{' '}
                  <span className="badge">{v.format}</span>
                </th>
                <td>{v.version}</td>
                <td>
                  <span className="badge">{it.status}</span>
                </td>
                <td>
                  {it.outcome ? `${it.outcome.kind}${it.outcome.rule_ids?.length ? ` (${it.outcome.rule_ids.join(', ')})` : ''}` : '—'}
                </td>
                <td>
                  {it.status === 'pending' && decidable && (
                    <button type="button" aria-label={`Decide ${label}`} onClick={() => setDeciding(it.id)}>
                      Decide
                    </button>
                  )}{' '}
                  {targets.map((f) => (
                    <button
                      key={f.name}
                      type="button"
                      aria-label={`Promote ${label} to ${f.name}`}
                      onClick={() => void promote(v.id, f.name, label)}
                    >
                      Promote to {f.name}
                    </button>
                  ))}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>

      <h2>Scan evidence</h2>
      {req.items.map((it) => {
        const label = `${it.version.package} ${it.version.version}`
        return (
          <div key={it.id}>
            <h3>{label}</h3>
            <ScanEvidence scan={req.scans?.find((s) => s.version_id === it.version.id)} label={label} />
          </div>
        )
      })}

      {(req.decisions ?? []).length > 0 && (
        <>
          <h2>Decisions</h2>
          <ul>
            {req.decisions?.map((d) => (
              <li key={d.id}>
                {d.kind} by {d.decider.display ?? d.decider.subject} on {fmtDate(d.decided_at)}
                {d.reason ? `: ${d.reason}` : ''}
              </li>
            ))}
          </ul>
        </>
      )}

      <h2>Comments</h2>
      {(req.comments ?? []).length === 0 ? (
        <p>No comments yet.</p>
      ) : (
        <ul aria-label="Comments" className="plain">
          {req.comments?.map((c) => (
            <li key={c.id}>
              <strong>{c.author.display ?? c.author.subject}</strong> <span className="muted">{fmtDate(c.created_at)}</span>
              <p>{c.body}</p>
            </li>
          ))}
        </ul>
      )}
      <form onSubmit={(e) => void post(e)} noValidate>
        <label htmlFor="comment-body">Add a comment</label>
        <textarea
          id="comment-body"
          rows={3}
          value={comment}
          aria-invalid={commentError !== null}
          aria-describedby={commentError ? 'comment-err' : undefined}
          onChange={(e) => setComment(e.target.value)}
        />
        {commentError && (
          <p id="comment-err" role="alert" className="error">
            {commentError}
          </p>
        )}
        <div className="actions">
          <button type="submit">Post comment</button>
        </div>
      </form>

      {deciding !== null && (
        <DecisionDialog
          requestId={req.id}
          itemId={deciding}
          onClose={() => setDeciding(null)}
          onDecided={(m) => {
            setDeciding(null)
            setNotice(m)
            void load()
          }}
          onConflict={(m) => {
            setDeciding(null)
            setNotice(m)
            void load()
          }}
        />
      )}
    </section>
  )
}
