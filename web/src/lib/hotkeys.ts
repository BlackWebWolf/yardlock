import { useEffect, useRef } from 'react'

/** True when a key press belongs to a text field, a dialog or carries a modifier, so single-key shortcuts must not fire. */
export function ignoreHotkey(e: KeyboardEvent): boolean {
  if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return true
  const t = e.target as HTMLElement | null
  if (t?.closest('input, textarea, select, [contenteditable="true"], [role="dialog"]')) return true
  return document.querySelector('[role="dialog"]') !== null
}

/** Single-key shortcuts on document; a handler returning false leaves the key to other listeners. */
export function useHotkeys(map: Record<string, (e: KeyboardEvent) => unknown>, enabled = true) {
  const ref = useRef(map)
  ref.current = map
  useEffect(() => {
    if (!enabled) return
    const onKey = (e: KeyboardEvent) => {
      if (ignoreHotkey(e)) return
      const fn = ref.current[e.key]
      if (!fn) return
      if (fn(e) !== false) e.preventDefault()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [enabled])
}
