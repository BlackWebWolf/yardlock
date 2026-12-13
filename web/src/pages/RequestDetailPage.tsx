import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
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
import { FeedTags, KindBadge } from '../components/KindBadge'
import { QUEUE_CHANGED } from '../components/Layout'
import { RequestOutcome } from '../components/RequestOutcome'
import { ScanEvidence } from '../components/ScanEvidence'
import { ScanDrawer } from '../components/ScanDrawer'
import { humanVersion, shortDigest } from '../components/VersionBits'
import { Card } from '../components/ui/Card'
import { ErrorState } from '../components/ui/ErrorState'
import { Icon, type IconName } from '../components/ui/Icon'
import { PageHeader } from '../components/ui/PageHeader'
import { Skeleton } from '../components/ui/Skeleton'
import { humanize, StatusChip, statusIcon, statusTone, type Tone } from '../components/ui/StatusChip'
import { Toast } from '../components/ui/Toast'
import { canDecide, isOwn, promotionTargets } from '../lib/requests'
import { ChainSteps } from '../components/ChainSteps'
import { fmtDate } from '../lib/time'

type TlEvent = { at: string; key: string; icon: IconName; tone?: Tone; body: ReactNode }

const DECIDED: Record<string, string> = { approve: 'approved', reject: 'rejected', revoke: 'revoked', promotion: 'promoted' }

function timeline(req: RequestDetail): TlEvent[] {
  const label = (vid: number) => {
    const v = req.items.find((i) => i.version.id === vid)?.version
    return v ? `${v.package} ${v.version}` : `version ${vid}`
  }
  const who = (p: { display?: string; subject: string }) => <strong>{p.display ?? p.subject}</strong>
  const events: TlEvent[] = [
    { at: req.created_at, key: 'created', icon: 'plus', body: <>{who(req.requester)} opened the request</> },
  ]
  for (const s of req.scans ?? []) {
    if (!s.finished_at) continue
    events.push({
      at: s.finished_at,
      key: `scan-${s.version_id}-${s.scanner}`,
      icon: statusIcon(s.status),
      tone: statusTone(s.status),
      body: (
        <>
          {s.scanner} scan of {label(s.version_id)} finished: {s.status}
        </>
      ),
    })
  }
  for (const d of req.decisions ?? []) {
    events.push({
      at: d.decided_at,
      key: `decision-${d.id}`,
      icon: statusIcon(d.kind),
      tone: statusTone(d.kind),
      body: (
        <>
          {who(d.decider)} {DECIDED[d.kind] ?? d.kind} {label(d.version_id)}
          {d.feeds?.length ? <> in {d.feeds.join(', ')}</> : null}
          {d.reason && <p className="quote">{d.reason}</p>}
        </>
      ),
    })
  }
  for (const c of req.comments ?? []) {
    events.push({
      at: c.created_at,
      key: `comment-${c.id}`,
      icon: 'message',
      body: (
        <>
          {who(c.author)} commented
          <p className="comment-box">{c.body}</p>
        </>
      ),
    })
  }
  return events.sort((a, b) => a.at.localeCompare(b.at))
}

export function RequestDetailPage() {
  const id = Number(useParams().id)
  const me = useMe()
  const [req, setReq] = useState<RequestDetail | null>(null)
  const [feeds, setFeeds] = useState<Feed[]>([])
  const [failed, setFailed] = useState<unknown>(null)
  const [deciding, setDeciding] = useState<number | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [comment, setComment] = useState('')
  const [commentError, setCommentError] = useState<string | null>(null)
  const [scanOf, setScanOf] = useState<{ id: number; label: string } | null>(null)
  const noticeRef = useRef<HTMLParagraphElement>(null)

  const load = useCallback(
    (signal?: AbortSignal) =>
      getRequest(id, signal).then(
        (r) => {
          setFailed(null)
          setReq(r)
        },
        (e) => !signal?.aborted && setFailed(e ?? true),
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

  if (!Number.isInteger(id)) return <ErrorState message="Unknown request." />
  if (failed !== null) return <ErrorState message="Could not load the request." error={failed} />
  if (!req)
    return (
      <div className="card">
        <Skeleton rows={6} label="Loading the request…" />
      </div>
    )

  // A chain request has one item per version and feed; version-level actions sit on its latest item.
  const latest = new Map(req.items.map((it) => [it.version.id, it.id]))
  const versions = req.items.filter((it) => latest.get(it.version.id) === it.id)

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

  const decided = (m: string) => {
    setDeciding(null)
    setNotice(m)
    window.dispatchEvent(new Event(QUEUE_CHANGED))
    void load()
  }

  return (
    <section>
      <PageHeader
        crumbs={[{ to: '/requests', label: 'Requests' }]}
        title={`Request #${req.id}`}
        meta={
          <>
            <RequestOutcome r={req} />
            <KindBadge kind={req.kind} />
            <span className="muted small">
              by {req.requester.display ?? req.requester.subject}
              {isOwn(req, me) && ' (you)'} · {fmtDate(req.created_at)}
            </span>
          </>
        }
      />
      <Toast ref={noticeRef} message={notice} onDismiss={() => setNotice(null)} />
      {req.kind === 'break_glass' && (
        <div className="callout tone-warn mb-5">
          <Icon name="zap" />
          <p>
            <strong>Break-glass request.</strong> Raised during an incident; it is flagged in the audit log and still needs
            another approver.
          </p>
        </div>
      )}

      <div className="detail-grid">
        <div className="stack-lg">
          <Card title="Items" aside={<span className="count muted">{req.items.length}</span>}>
            <div className="table-wrap">
              <table>
                <caption className="sr-only">Items of request {req.id}</caption>
                <thead>
                  <tr>
                    <th scope="col">Package</th>
                    <th scope="col">Version</th>
                    {req.target && <th scope="col">Feed</th>}
                    <th scope="col">Status</th>
                    <th scope="col">Policy outcome</th>
                    <th scope="col">
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {req.items.map((it) => {
                    const v = it.version
                    const label = `${v.package} ${v.version}`
                    const targets = latest.get(v.id) === it.id ? promotionTargets(v, feeds, me) : []
                    return (
                      <tr key={it.id}>
                        <th scope="row">
                          <Link to={`/packages/${v.format}/${encodeURIComponent(v.package)}`}>{v.package}</Link>{' '}
                          <span className="tag">{v.format}</span>
                        </th>
                        <td>
                          <span className="version-main">{humanVersion(v)}</span>
                          {v.digest && <span className="cell-sub mono" title={v.digest}>{shortDigest(v.digest)}</span>}
                        </td>
                        {req.target && <td>{it.feed ? <span className="tag">{it.feed}</span> : <span className="dash">—</span>}</td>}
                        <td>
                          {it.status === 'approved' && v.state !== 'approved' ? (
                            <>
                              <StatusChip status={v.state} label={`version now ${humanize(v.state)}`} />
                              <span className="cell-sub">approved earlier</span>
                            </>
                          ) : (
                            <StatusChip status={it.status} />
                          )}
                        </td>
                        <td>
                          {it.outcome ? (
                            <>
                              <StatusChip status={it.outcome.kind} />
                              {it.outcome.rule_ids?.length ? <span className="cell-sub mono">{it.outcome.rule_ids.join(', ')}</span> : null}
                            </>
                          ) : (
                            <span className="dash">—</span>
                          )}
                        </td>
                        <td className="actions-cell">
                          <button type="button" className="btn btn-ghost btn-sm" aria-label={`Scan details for ${label}`} onClick={() => setScanOf({ id: v.id, label: `${v.package} ${humanVersion(v)}` })}>
                            Scan details
                          </button>
                          {it.status === 'pending' && canDecide(req, me, it) && (
                            <button type="button" className="btn btn-primary btn-sm" aria-label={`Decide ${label}`} onClick={() => setDeciding(it.id)}>
                              Decide
                            </button>
                          )}
                          {targets.map((f) => (
                            <button
                              key={f.name}
                              type="button"
                              className="btn btn-sm"
                              aria-label={`Promote ${label} to ${f.name}`}
                              onClick={() => void promote(v.id, f.name, label)}
                            >
                              <Icon name="promote" />
                              Promote to {f.name}
                            </button>
                          ))}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </Card>

          {req.chains?.length ? (
            <Card title={`Promotion chain to ${req.target ?? 'target'}`}>
              <ul className="chain-list card-pad" aria-label="Promotion chain per version">
                {req.chains.map((c) => {
                  const v = req.items.find((it) => it.version.id === c.version_id)?.version
                  return (
                    <li key={c.version_id}>
                      <span className="version-main">{v ? `${v.package} ${humanVersion(v)}` : `version ${c.version_id}`}</span>
                      <ChainSteps steps={c.steps} />
                    </li>
                  )
                })}
              </ul>
            </Card>
          ) : null}

          <section aria-labelledby="evidence-h" className="stack">
            <h2 id="evidence-h">Scan evidence</h2>
            {versions.map((it) => {
              const label = `${it.version.package} ${it.version.version}`
              return (
                <div key={it.id} className="card card-pad stack">
                  <h3>{label}</h3>
                  <ScanEvidence scan={req.scans?.find((s) => s.version_id === it.version.id)} label={label} />
                </div>
              )
            })}
          </section>

          <section aria-labelledby="activity-h" className="stack">
            <h2 id="activity-h">Activity</h2>
            <ol aria-label="Activity" className="timeline">
              {timeline(req).map((e) => (
                <li key={e.key}>
                  <span className={e.tone ? `tl-dot tone-${e.tone}` : 'tl-dot'}>
                    <Icon name={e.icon} size={14} />
                  </span>
                  <div className="tl-body">
                    <div>
                      {e.body} <span className="tl-when">· {fmtDate(e.at)}</span>
                    </div>
                  </div>
                </li>
              ))}
            </ol>
            <form onSubmit={(e) => void post(e)} noValidate className="card card-pad stack">
              <div className="field">
                <label htmlFor="comment-body">Add a comment</label>
                <textarea
                  id="comment-body"
                  rows={3}
                  value={comment}
                  placeholder="Ask a question or add context for the approver"
                  aria-invalid={commentError !== null}
                  aria-describedby={commentError ? 'comment-err' : undefined}
                  onChange={(e) => setComment(e.target.value)}
                />
                {commentError && (
                  <p id="comment-err" role="alert" className="field-error">
                    {commentError}
                  </p>
                )}
              </div>
              <div className="actions">
                <button type="submit" className="btn">
                  <Icon name="message" />
                  Post comment
                </button>
              </div>
            </form>
          </section>
        </div>

        <aside className="detail-side card card-pad" aria-label="Request details">
          <dl className="meta">
            <dt>Outcome</dt>
            <dd data-testid="request-status">
              <RequestOutcome r={req} />
            </dd>
            <dt>Stage</dt>
            <dd data-testid="request-stage">{humanize(req.status)}</dd>
            <dt>Requester</dt>
            <dd>
              {req.requester.display ?? req.requester.subject}
              {isOwn(req, me) && ' (you)'}
            </dd>
            <dt>{req.target ? 'Chain' : 'Feeds'}</dt>
            <dd>
              <FeedTags feeds={req.feeds} mine={me?.approver_feeds} />
            </dd>
            {req.target && (
              <>
                <dt>Target</dt>
                <dd data-testid="request-target">{req.target}</dd>
              </>
            )}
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
        </aside>
      </div>

      {scanOf && <ScanDrawer versionId={scanOf.id} label={scanOf.label} onClose={() => setScanOf(null)} />}
      {deciding !== null && (
        <DecisionDialog requestId={req.id} itemId={deciding} onClose={() => setDeciding(null)} onDecided={decided} onConflict={decided} />
      )}
    </section>
  )
}
