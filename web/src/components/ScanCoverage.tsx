import type { ScanCoverage } from '../api/client'
import { Chip, StatusChip } from './ui/StatusChip'

const INTEGRITY = 'integrity'

export const RULE_HINTS: Record<string, string> = {
  'scan.required-missing': 'a required scanner did not run',
}

/** Reads F11 coverage fields when the server sends them; older responses have none and render as before. */
export function coverageOf(x: unknown): { ran: string[]; missing: string[]; integrityOnly: boolean } | null {
  const c = (x ?? {}) as ScanCoverage
  if (!Array.isArray(c.scanners_ran)) return null
  const ran = c.scanners_ran
  const missing = (c.scanners_required ?? []).filter((s) => !ran.includes(s))
  return { ran, missing, integrityOnly: ran.length > 0 && ran.every((s) => s === INTEGRITY) }
}

export function scanStatusLabel(status: string, of?: unknown): string {
  return coverageOf(of)?.integrityOnly && status === 'pass' ? 'integrity only, no vulnerability scan' : status
}

/** A verdict chip that never shows a plain green pass when only the integrity check ran. */
export function ScanStatus({ status, of }: { status: string; of?: unknown }) {
  const cov = coverageOf(of)
  return (
    <span className="chips">
      {cov?.integrityOnly && status === 'pass' ? (
        <Chip tone="warn" icon="alert">
          integrity only — no vulnerability scan
        </Chip>
      ) : (
        <StatusChip status={status} />
      )}
      {cov && cov.missing.length > 0 && (
        <Chip tone="warn" icon="alert">
          missing {cov.missing.join(', ')}
        </Chip>
      )}
    </span>
  )
}
