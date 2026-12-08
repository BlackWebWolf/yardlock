import type { RequestKind, ScanSummary } from '../api/client'
import { fmtDate } from '../lib/time'

/** Marks seed and break-glass requests; normal requests (and servers that omit the kind) show nothing. */
export function KindBadge({ kind }: { kind?: RequestKind | null }) {
  if (kind === 'break_glass') return <span className="badge kind-break-glass">break-glass</span>
  if (kind === 'seed') return <span className="badge kind-seed">seed</span>
  return null
}

export function ExpiryNote({ expiresAt }: { expiresAt?: string | null }) {
  return expiresAt ? <span className="muted"> expires {fmtDate(expiresAt)}</span> : null
}

export function ScanBadge({ scan }: { scan?: ScanSummary | null }) {
  if (!scan) return <span className="muted">not scanned</span>
  return (
    <span title={scan.summary}>
      <span className={`badge verdict-${scan.status}`}>{scan.status}</span>{' '}
      <span className="muted">
        {scan.findings} finding{scan.findings === 1 ? '' : 's'}, max {scan.max_severity}
      </span>
    </span>
  )
}
