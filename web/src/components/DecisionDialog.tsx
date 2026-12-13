import { RULE_HINTS, ScanStatus } from './ScanCoverage'
import { useEffect, useState } from 'react'
import { ApiError, decideRequest, getRequest, type RequestDetail } from '../api/client'
import { ageLabel, fmtDate } from '../lib/time'
import { FeedTags, KindBadge } from './KindBadge'
import { Modal } from './Modal'
import { ScanEvidence } from './ScanEvidence'
import { ErrorState } from './ui/ErrorState'
import { Icon } from './ui/Icon'
import { KeyHint } from './ui/KeyHint'
import { Skeleton } from './ui/Skeleton'
import { Chip } from './ui/StatusChip'

export type Intent = 'approve' | 'reject'

type Props = {
  requestId: number
  itemId: number
  /** Opened with a/r from the queue: that action is the primary button and Ctrl+Enter submits it. */
  intent?: Intent
  onClose: () => void
  /** Called after a successful decision. */
  onDecided: (message: string) => void
  /** Called on 409: someone else decided first; the caller refreshes. */
  onConflict: (message: string) => void
}

const DAY = 86_400_000
const PRESETS = [
  { label: '30 days', days: 30 },
  { label: '90 days', days: 90 },
  { label: '1 year', days: 365 },
]
const isoDay = (ms: number) => new Date(ms).toISOString().slice(0, 10)

export function DecisionDialog({ requestId, itemId, intent, onClose, onDecided, onConflict }: Props) {
  const [req, setReq] = useState<RequestDetail | null>(null)
  const [loadError, setLoadError] = useState<unknown>(null)
  const [reason, setReason] = useState('')
  const [expiry, setExpiry] = useState('')
  const [scansRefused, setScansRefused] = useState(false)
  const [overrideScans, setOverrideScans] = useState(false)
  const [touched, setTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<{ message: string; cause?: unknown } | null>(null)
  const [now] = useState(() => Date.now())

  useEffect(() => {
    const ctl = new AbortController()
    getRequest(requestId, ctl.signal).then(setReq, (e) => !ctl.signal.aborted && setLoadError(e ?? true))
    return () => ctl.abort()
  }, [requestId])

  const item = req?.items.find((i) => i.id === itemId)
  const label = item ? `${item.version.package} ${item.version.version}` : 'item'
  const missing = reason.trim() === ''

  useEffect(() => {
    if (item) document.getElementById('decision-reason')?.focus()
  }, [item])

  const submit = async (kind: Intent) => {
    setTouched(true)
    if (missing || !item) return
    setBusy(true)
    setError(null)
    try {
      await decideRequest(requestId, {
        kind,
        item_ids: [itemId],
        reason: reason.trim(),
        ...(kind === 'approve' && expiry ? { expires_at: `${expiry}T00:00:00Z` } : {}),
        ...(kind === 'approve' && overrideScans ? { override_scans: true } : {}),
      })
      onDecided(`${label} ${kind === 'approve' ? 'approved' : 'rejected'}.`)
    } catch (e) {
      if (e instanceof ApiError && e.code === 'scans_missing') {
        setScansRefused(true)
        setError({ message: 'No check has reported on this version. Tick the override to approve it without scan results.' })
        setBusy(false)
        return
      }
      if (e instanceof ApiError && e.status === 409) {
        onConflict(`${label} was already decided by someone else; the queue has been refreshed.`)
        return
      }
      setError({ message: e instanceof ApiError ? e.message : 'Decision failed.', cause: e })
      setBusy(false)
    }
  }

  const published = item?.version.upstream_published_at
  const fresh = published ? now - new Date(published).getTime() < 7 * DAY : false
  const rules = item?.outcome?.rule_ids ?? []
  const reasons = item?.outcome?.reasons ?? []
  const scansMissing = scansRefused || rules.includes('pipeline.scan-timeout')

  return (
    <Modal title={`Decide ${label}`} onClose={onClose} wide badge={req ? <KindBadge kind={req.kind} /> : undefined}>
      {loadError !== null && <ErrorState message="Could not load the request." error={loadError} />}
      {!req && loadError === null && <Skeleton rows={5} />}
      {req && item && (
        <form
          noValidate
          className="stack"
          onSubmit={(e) => {
            e.preventDefault()
          }}
        >
          <p className="muted">
            Request #{req.id} by {req.requester.display ?? req.requester.subject} {item.feed ? 'for the' : 'for feeds'} <FeedTags feeds={item.feed ? [item.feed] : req.feeds} />{' '}
            {item.feed && req.target && item.feed !== req.target && <>step (target {req.target}){' '}</>}
            <span className="nowrap">opened {fmtDate(req.created_at)}</span>
          </p>
          {req.kind === 'break_glass' && (
            <div className="callout tone-warn">
              <Icon name="zap" />
              <p>Emergency request. Check the stated justification before approving: {req.reason || 'none given'}</p>
            </div>
          )}
          {req.kind !== 'break_glass' && req.reason && (
            <div>
              <p className="label">Justification</p>
              <p className="quote">{req.reason}</p>
            </div>
          )}

          <section aria-labelledby="policy-h" className="stack">
            <h3 id="policy-h">Policy</h3>
            <dl className="facts">
              <div>
                <dt>Outcome</dt>
                <dd>{item.outcome ? <ScanStatus status={item.outcome.kind} of={item.outcome} /> : <span className="muted">not evaluated yet</span>}</dd>
              </div>
              <div>
                <dt>Rule ids</dt>
                <dd className="rules">
                  {rules.length > 0 ? rules.map((r) => (
                        <span key={r}>
                          <code>{r}</code>
                          {RULE_HINTS[r] && <span className="cell-sub">{RULE_HINTS[r]}</span>}
                        </span>
                      )) : <span className="muted">No rule ids reported.</span>}
                </dd>
              </div>
              <div>
                <dt>Release age</dt>
                <dd>
                  {published ? (
                    <span className="row">
                      {ageLabel(published, now)}
                      {fresh && (
                        <Chip tone="warn" icon="clock">
                          new release
                        </Chip>
                      )}
                    </span>
                  ) : (
                    <span className="muted">unknown</span>
                  )}
                </dd>
              </div>
            </dl>
            {reasons.length > 0 && <p className="muted small">{reasons.join('; ')}</p>}
          </section>

          <section aria-labelledby="scan-h" className="stack">
            <h3 id="scan-h">Scan evidence</h3>
            <ScanEvidence scan={req.scans?.find((s) => s.version_id === item.version.id)} label={label} />
          </section>

          <div className="field">
            <label htmlFor="decision-reason">Reason (required)</label>
            <textarea
              id="decision-reason"
              rows={3}
              value={reason}
              required
              aria-invalid={touched && missing}
              aria-describedby={touched && missing ? 'decision-reason-err' : 'decision-reason-help'}
              onChange={(e) => setReason(e.target.value)}
              onKeyDown={(e) => {
                if (intent && e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
                  e.preventDefault()
                  void submit(intent)
                }
              }}
            />
            {touched && missing ? (
              <p id="decision-reason-err" role="alert" className="field-error">
                A reason is required.
              </p>
            ) : (
              <p id="decision-reason-help" className="hint">
                Recorded in the audit log and shown to the requester.
              </p>
            )}
          </div>

          <div className="field">
            <label htmlFor="decision-expiry">Expiry override (optional, approve only)</label>
            <div className="expiry-row">
              <input id="decision-expiry" type="date" value={expiry} aria-describedby="decision-expiry-help" onChange={(e) => setExpiry(e.target.value)} />
              <div className="preset-row" role="group" aria-label="Expiry presets">
                <button type="button" className="btn btn-sm" aria-pressed={expiry === ''} onClick={() => setExpiry('')}>
                  Feed default
                </button>
                {PRESETS.map((p) => {
                  const day = isoDay(now + p.days * DAY)
                  return (
                    <button key={p.label} type="button" className="btn btn-sm" aria-pressed={expiry === day} onClick={() => setExpiry(day)}>
                      {p.label}
                    </button>
                  )
                })}
              </div>
            </div>
            <p id="decision-expiry-help" className="hint">
              Default: the earliest default TTL of the target feeds.
            </p>
          </div>

          {scansMissing && (
            <div className="field">
              <label className="row">
                <input type="checkbox" checked={overrideScans} aria-describedby="decision-override-help" onChange={(e) => setOverrideScans(e.target.checked)} />
                Approve without scan results
              </label>
              <p id="decision-override-help" className="hint">
                No check has reported on this version since it was requested. The override is recorded in the audit log.
              </p>
            </div>
          )}

          {error && <ErrorState message={error.message} error={error.cause} />}
          <div className="actions">
            {intent && (
              <span className="hint spacer">
                <KeyHint keys={['Ctrl', 'Enter']} /> to {intent}
              </span>
            )}
            <button type="button" className="btn btn-ghost" onClick={onClose}>
              Cancel
            </button>
            <button type="button" className={intent === 'reject' ? 'btn btn-danger' : 'btn'} disabled={busy} onClick={() => void submit('reject')}>
              <Icon name="xCircle" />
              Reject
            </button>
            <button type="button" className={intent === 'reject' ? 'btn' : 'btn btn-primary'} disabled={busy} onClick={() => void submit('approve')}>
              <Icon name="check" />
              Approve
            </button>
          </div>
        </form>
      )}
      {(loadError !== null || (req && !item)) && (
        <div className="actions">
          <button type="button" className="btn" onClick={onClose}>
            Close
          </button>
        </div>
      )}
    </Modal>
  )
}
