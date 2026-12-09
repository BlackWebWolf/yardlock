import { useEffect, useId, useRef, type ReactNode } from 'react'

const FOCUSABLE =
  'a[href],button:not([disabled]),textarea:not([disabled]),input:not([disabled]),select:not([disabled]),[tabindex]:not([tabindex="-1"])'

/** Modal dialog: focuses the first control, traps Tab, closes on Escape, restores focus to the opener. */
export function Modal({
  title,
  onClose,
  children,
  wide,
  drawer,
  badge,
}: {
  title: string
  onClose: () => void
  children: ReactNode
  wide?: boolean
  drawer?: boolean
  badge?: ReactNode
}) {
  const ref = useRef<HTMLDivElement>(null)
  const titleId = useId()

  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null
    const first = ref.current?.querySelector<HTMLElement>(FOCUSABLE)
    ;(first ?? ref.current)?.focus()
    return () => opener?.focus()
  }, [])

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.stopPropagation()
      onClose()
      return
    }
    if (e.key !== 'Tab') return
    const items = Array.from(ref.current?.querySelectorAll<HTMLElement>(FOCUSABLE) ?? [])
    if (items.length === 0) return
    const first = items[0]
    const last = items[items.length - 1]
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault()
      last.focus()
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault()
      first.focus()
    }
  }

  return (
    <div className={drawer ? 'modal-backdrop drawer-backdrop' : 'modal-backdrop'}>
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions -- key handling implements the focus trap */}
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={drawer ? 'modal drawer' : wide ? 'modal wide' : 'modal'}
        tabIndex={-1}
        onKeyDown={onKeyDown}
      >
        <div className="modal-head">
          <h2 id={titleId}>{title}</h2>
          {badge}
        </div>
        <div className="modal-body">{children}</div>
      </div>
    </div>
  )
}
