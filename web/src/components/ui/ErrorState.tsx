import { ApiError } from '../../api/client'
import { Icon } from './Icon'

/** Inline error carrying the API request id, so a report can be matched to the server log. */
export function ErrorState({ message, error }: { message: string; error?: unknown }) {
  const api = error instanceof ApiError ? error : undefined
  const detail = api?.message && api.message !== message ? api.message : undefined
  return (
    <div role="alert" className="callout tone-danger error-state">
      <Icon name="octagon" />
      <div className="callout-body">
        <p>{message}</p>
        {detail && <p className="muted small">{detail}</p>}
        {api?.requestId && (
          <p className="request-id">
            Request ID <code>{api.requestId}</code>
          </p>
        )}
      </div>
    </div>
  )
}
