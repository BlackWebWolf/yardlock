import { useState } from 'react'
import { ApiError, revokeVersion, type Version } from '../api/client'
import { Modal } from './Modal'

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
  const [error, setError] = useState<string | null>(null)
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
      setError(err instanceof ApiError ? err.message : 'Revoke failed.')
      setBusy(false)
    }
  }

  return (
    <Modal title={`Revoke ${version.version}`} onClose={onClose}>
      <form onSubmit={(e) => void submit(e)} noValidate>
        <p>Revoking removes this version from every feed. This cannot be undone.</p>
        <label htmlFor="revoke-reason">Reason (required)</label>
        <textarea
          id="revoke-reason"
          rows={4}
          value={reason}
          required
          aria-invalid={touched && missing}
          aria-describedby={touched && missing ? 'revoke-reason-err' : undefined}
          onChange={(e) => setReason(e.target.value)}
        />
        {touched && missing && (
          <p id="revoke-reason-err" role="alert" className="error">
            A reason is required.
          </p>
        )}
        {error && (
          <p role="alert" className="error">
            {error}
          </p>
        )}
        <div className="actions">
          <button type="button" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" disabled={busy}>
            Revoke version
          </button>
        </div>
      </form>
    </Modal>
  )
}
