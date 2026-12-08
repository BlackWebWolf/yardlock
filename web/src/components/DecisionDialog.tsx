import { useEffect, useState } from 'react'
import { ApiError, decideRequest, getRequest, type RequestDetail } from '../api/client'
import { KindBadge } from './KindBadge'
import { Modal } from './Modal'
import { ScanEvidence } from './ScanEvidence'

type Props = {
  requestId: number
  itemId: number
  onClose: () => void
  /** Called after a successful decision. */
  onDecided: (message: string) => void
  /** Called on 409: someone else decided first; the caller refreshes. */
  onConflict: (message: string) => void
}

export function DecisionDialog({ requestId, itemId, onClose, onDecided, onConflict }: Props) {
  const [req, setReq] = useState<RequestDetail | null>(null)
  const [loadFailed, setLoadFailed] = useState(false)
  const [reason, setReason] = useState('')
  const [expiry, setExpiry] = useState('')
  const [touched, setTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const ctl = new AbortController()
    getRequest(requestId, ctl.signal).then(setReq, () => !ctl.signal.aborted && setLoadFailed(true))
    return () => ctl.abort()
  }, [requestId])

  const item = req?.items.find((i) => i.id === itemId)
  const label = item ? `${item.version.package} ${item.version.version}` : 'item'
  const missing = reason.trim() === ''

  useEffect(() => {
    if (item) document.getElementById('decision-reason')?.focus()
  }, [item])

  const submit = async (kind: 'approve' | 'reject') => {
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
      })
      onDecided(`${label} ${kind === 'approve' ? 'approved' : 'rejected'}.`)
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        onConflict(`${label} was already decided by someone else; the queue has been refreshed.`)
        return
      }
      setError(e instanceof ApiError ? e.message : 'Decision failed.')
      setBusy(false)
    }
  }

  return (
    <Modal title={`Decide ${label}`} onClose={onClose}>
      {loadFailed && (
        <p role="alert" className="error">
          Could not load the request.
        </p>
      )}
      {!req && !loadFailed && <p role="status">Loading…</p>}
      {req && item && (
        <form
          noValidate
          onSubmit={(e) => {
            e.preventDefault()
          }}
        >
          <p>
            Request #{req.id} by {req.requester.display ?? req.requester.subject} for feeds{' '}
            <strong>{req.feeds.join(', ')}</strong> <KindBadge kind={req.kind} />
          </p>
          {req.kind === 'break_glass' && (
            <p className="warning">Emergency request. Check the stated justification before approving: {req.reason || 'none given'}</p>
          )}
          <h3>Policy outcome</h3>
          {item.outcome ? (
            <p>
              <span className="badge">{item.outcome.kind}</span>{' '}
              {(item.outcome.rule_ids ?? []).length > 0 ? (
                <>
                  Rules: <code>{item.outcome.rule_ids?.join(', ')}</code>
                </>
              ) : (
                'No rule ids reported.'
              )}
              {(item.outcome.reasons ?? []).length > 0 && <span className="muted"> {item.outcome.reasons?.join('; ')}</span>}
            </p>
          ) : (
            <p className="muted">No policy outcome recorded yet.</p>
          )}
          <h3>Scan evidence</h3>
          <ScanEvidence scan={req.scans?.find((s) => s.version_id === item.version.id)} label={label} />

          <label htmlFor="decision-reason">Reason (required)</label>
          <textarea
            id="decision-reason"
            rows={3}
            value={reason}
            required
            aria-invalid={touched && missing}
            aria-describedby={touched && missing ? 'decision-reason-err' : undefined}
            onChange={(e) => setReason(e.target.value)}
          />
          {touched && missing && (
            <p id="decision-reason-err" role="alert" className="error">
              A reason is required.
            </p>
          )}
          <label htmlFor="decision-expiry">Expiry override (optional, approve only)</label>
          <input id="decision-expiry" type="date" value={expiry} onChange={(e) => setExpiry(e.target.value)} />
          <p className="muted">Default: the earliest default TTL of the target feeds.</p>
          {error && (
            <p role="alert" className="error">
              {error}
            </p>
          )}
          <div className="actions">
            <button type="button" onClick={onClose}>
              Cancel
            </button>
            <button type="button" disabled={busy} onClick={() => void submit('reject')}>
              Reject
            </button>
            <button type="button" disabled={busy} onClick={() => void submit('approve')}>
              Approve
            </button>
          </div>
        </form>
      )}
      {(loadFailed || (req && !item)) && (
        <div className="actions">
          <button type="button" onClick={onClose}>
            Close
          </button>
        </div>
      )}
    </Modal>
  )
}
