import type { Ref } from 'react'
import { Icon } from './Icon'

/** Live region for action results; focusable so the result is read out after a dialog closes. */
export function Toast({ message, onDismiss, ref }: { message: string | null; onDismiss: () => void; ref?: Ref<HTMLParagraphElement> }) {
  return (
    <div className="toast-region">
      <div className="toast" hidden={!message}>
        <Icon name="info" />
        <p ref={ref} role="status" tabIndex={-1}>
          {message}
        </p>
        <button type="button" className="btn btn-ghost btn-sm btn-icon" aria-label="Dismiss notification" onClick={onDismiss}>
          <Icon name="x" />
        </button>
      </div>
    </div>
  )
}
