import { useState } from 'react'
import { ApiError, createRequest, promoteVersion, type VersionRow } from '../api/client'
import { Modal } from './Modal'
import { ErrorState } from './ui/ErrorState'
import { Icon } from './ui/Icon'
import { humanVersion } from './VersionBits'

export type VersionAction = { kind: 'promote' | 'request'; feed: string; version: VersionRow }
export type ActionResult = { message: string; requestId?: number }

/** Promote along a chain, or request into a feed; both need a reason. A 202 promotion turns into a review request. */
export function VersionActionDialog({ action, onClose, onDone }: { action: VersionAction; onClose: () => void; onDone: (r: ActionResult) => void }) {
  const { kind, feed, version: v } = action
  const [reason, setReason] = useState('')
  const [touched, setTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<{ message: string; cause: unknown } | null>(null)
  const missing = reason.trim() === ''
  const label = `${v.package} ${humanVersion(v)}`
  const verb = kind === 'promote' ? `Promote to ${feed}` : `Request for ${feed}`

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setTouched(true)
    if (missing) return
    setBusy(true)
    setError(null)
    try {
      if (kind === 'promote') {
        const r = await promoteVersion(v.id, feed, reason.trim())
        onDone(
          r.pending
            ? { message: `${label} did not pass the ${feed} policy, so it was sent for review as request #${r.request.id}.`, requestId: r.request.id }
            : { message: `${label} promoted to ${feed}.` },
        )
      } else {
        const r = await createRequest([{ format: v.format, package: v.package, version: v.version }], [feed], reason.trim())
        onDone({ message: `${label} requested for ${feed} as request #${r.id}.`, requestId: r.id })
      }
    } catch (err) {
      setError({ message: err instanceof ApiError ? err.message : `${verb} failed.`, cause: err })
      setBusy(false)
    }
  }

  return (
    <Modal title={`${verb}: ${label}`} onClose={onClose}>
      <form onSubmit={(e) => void submit(e)} noValidate className="stack">
        <div className="field">
          <label htmlFor="action-reason">Reason (required)</label>
          <textarea
            id="action-reason"
            rows={3}
            value={reason}
            required
            aria-invalid={touched && missing}
            aria-describedby={touched && missing ? 'action-reason-err' : 'action-help'}
            onChange={(e) => setReason(e.target.value)}
          />
          {touched && missing && (
            <p id="action-reason-err" role="alert" className="field-error">
              A reason is required.
            </p>
          )}
        </div>
        <div className="callout tone-info" id="action-help">
          <Icon name="info" />
          <p>
            {kind === 'promote'
              ? `If ${feed}'s policy (for example its minimum release age) does not pass yet, this becomes a review request instead of a promotion.`
              : `An approver of ${feed} reviews the request together with the scan results.`}
          </p>
        </div>
        {error && <ErrorState message={error.message} error={error.cause} />}
        <div className="actions">
          <button type="button" className="btn btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            <Icon name={kind === 'promote' ? 'promote' : 'plus'} />
            {verb}
          </button>
        </div>
      </form>
    </Modal>
  )
}
