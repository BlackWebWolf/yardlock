import { useState } from 'react'
import { ApiError, revokeVersion, type Version } from '../api/client'
import { Modal } from './Modal'
import { ErrorState } from './ui/ErrorState'
import { Icon } from './ui/Icon'

export function RevokeDialog({
  version,
  onClose,
  onRevoked,
}: {
  version: Version
  onClose: () => void
  onRevoked: (v: Version) => void
}) {
  const [reason, setReason] = useState('')
  const [touched, setTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<{ message: string; cause: unknown } | null>(null)
  const missing = reason.trim() === ''

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setTouched(true)
    if (missing) return
    setBusy(true)
    setError(null)
    try {
      onRevoked(await revokeVersion(version.id, reason.trim()))
    } catch (err) {
      setError({ message: err instanceof ApiError ? err.message : 'Revoke failed.', cause: err })
      setBusy(false)
    }
  }

  return (
    <Modal title={`Revoke ${version.version}`} onClose={onClose}>
      <form onSubmit={(e) => void submit(e)} noValidate className="stack">
        <div className="field">
          <label htmlFor="revoke-reason">Reason (required)</label>
          <textarea
            id="revoke-reason"
            rows={4}
            value={reason}
            required
            placeholder="Advisory or incident id, e.g. GHSA-… or INC-…"
            aria-invalid={touched && missing}
            aria-describedby={touched && missing ? 'revoke-reason-err' : 'revoke-help'}
            onChange={(e) => setReason(e.target.value)}
          />
          {touched && missing && (
            <p id="revoke-reason-err" role="alert" className="field-error">
              A reason is required.
            </p>
          )}
        </div>
        <div className="callout tone-danger" id="revoke-help">
          <Icon name="ban" />
          <p>
            Revoking removes <strong>{version.package}</strong> <code>{version.version}</code> from every feed. Clients stop
            receiving it immediately. This cannot be undone.
          </p>
        </div>
        {error && <ErrorState message={error.message} error={error.cause} />}
        <div className="actions">
          <button type="button" className="btn btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-danger" disabled={busy}>
            Revoke version
          </button>
        </div>
      </form>
    </Modal>
  )
}
