import { ScanStatus } from './ScanCoverage'
import type { RequestKind, ScanSummary } from '../api/client'
import { fmtDate } from '../lib/time'
import { Chip } from './ui/StatusChip'

/** Marks seed, break-glass and renewal requests; normal requests (and servers that omit the kind) show nothing. */
export function KindBadge({ kind }: { kind?: RequestKind | null }) {
  if (kind === 'break_glass')
    return (
      <Chip tone="warn" icon="zap" title="Emergency request: check the justification">
        break-glass
      </Chip>
    )
  if (kind === 'seed')
    return (
      <Chip icon="sprout" title="Imported by the seed importer">
        seed
      </Chip>
    )
  if (kind === 'renewal')
    return (
      <Chip icon="clock" title="Approvals about to expire: approving extends them">
        renewal
      </Chip>
    )
  return null
}

export function ExpiryNote({ expiresAt }: { expiresAt?: string | null }) {
  return expiresAt ? <span className="cell-sub"> expires {fmtDate(expiresAt)}</span> : null
}

export function ScanBadge({ scan }: { scan?: ScanSummary | null }) {
  if (!scan) return <span className="muted">not scanned</span>
  return (
    <span title={scan.summary}>
      <ScanStatus status={scan.status} of={scan} />{' '}
      <span className="cell-sub">
        {scan.findings} finding{scan.findings === 1 ? '' : 's'}, max {scan.max_severity}
      </span>
    </span>
  )
}

export function FeedTags({ feeds, mine = [] }: { feeds: string[]; mine?: string[] }) {
  return (
    <span className="chips">
      {feeds.map((f, i) => (
        <span key={f} className={mine.includes(f) ? 'tag feed-tag mine' : 'tag feed-tag'}>
          {f}
          {i < feeds.length - 1 && <span className="sr-only">{', '}</span>}
        </span>
      ))}
    </span>
  )
}
