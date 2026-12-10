import type { Request } from '../api/client'
import { outcomeLabel, outcomeOf, type OutcomeSummary } from '../lib/requests'
import { StatusChip } from './ui/StatusChip'

/** The request's meaning for the requester (never the lifecycle word "decided"). */
export function RequestOutcome({ r }: { r: Pick<Request, 'status' | 'items'> & { outcome_summary?: OutcomeSummary } }) {
  const o = outcomeOf(r)
  return <StatusChip status={o.state} label={outcomeLabel(o)} title={`Lifecycle: ${r.status.replace(/_/g, ' ')}`} />
}
