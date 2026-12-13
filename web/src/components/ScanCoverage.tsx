import type { ScanCoverage } from '../api/client'
import { Chip, StatusChip } from './ui/StatusChip'

const INTEGRITY = 'integrity'

export const RULE_HINTS: Record<string, string> = {
  'scan.required-missing': 'a required scanner did not run',
  'pipeline.scan-timeout': 'no scan finished; approving needs an explicit override',
  'invariant:human-rejected': 'a person rejected this version last; policy will not auto-approve it',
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
  const cov = coverageOf(of)
  if (status !== 'pass' || !cov) return status
  if (cov.integrityOnly) return 'integrity only, no vulnerability scan'
  return cov.missing.length ? 'pass, incomplete' : status
}

/** A verdict chip that is green only for a pass by every required scanner. */
export function ScanStatus({ status, of }: { status: string; of?: unknown }) {
  const cov = coverageOf(of)
  return (
    <span className="chips">
      {cov?.integrityOnly && status === 'pass' ? (
        <Chip tone="warn" icon="alert">
          integrity only — no vulnerability scan
        </Chip>
      ) : cov?.missing.length && status === 'pass' ? (
        <Chip tone="warn" icon="alert">
          pass, incomplete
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
