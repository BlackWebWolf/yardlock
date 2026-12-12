import type { Schemas } from '../api/client'
import { fmtDate } from '../lib/time'
import { Icon } from './ui/Icon'
import { humanize, StatusChip } from './ui/StatusChip'

type Step = Schemas['ChainStep']

function stepLabel(s: Step): string {
  const base = `${s.feed} ${humanize(s.state)}`
  if (s.state === 'held' && s.until) return `${base} until ${fmtDate(s.until)}`
  if (s.state === 'in_review' || s.state === 'waiting') {
    return s.approver_groups.length ? `${base} for ${s.approver_groups.join(', ')}` : base
  }
  return base
}

/** Where one version stands in each feed of its request's chain, e.g. "sandbox approved > staging held until ...". */
export function ChainSteps({ steps }: { steps: Step[] }) {
  return (
    <ol className="chain-steps">
      {steps.map((s, i) => (
        <li key={s.feed} className="chain-step">
          {i > 0 && <Icon name="chevronRight" />}
          <StatusChip status={s.state} label={stepLabel(s)} />
        </li>
      ))}
    </ol>
  )
}
