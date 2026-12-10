import type { ReactNode } from 'react'
import { SEVERITY, TONES, type Tone } from '../../lib/tones'
import { Icon, type IconName } from './Icon'

export type { Tone }

export const humanize = (s: string) => s.replace(/_/g, ' ')

export const statusTone = (s: string): Tone => TONES[s]?.[0] ?? 'neutral'
export const statusIcon = (s: string): IconName => TONES[s]?.[1] ?? 'circle'

/** Status with an icon and a text label, so meaning never depends on colour alone. */
export function StatusChip({ status, label, title }: { status: string; label?: string; title?: string }) {
  return (
    <span className={`chip tone-${statusTone(status)}`} title={title}>
      <Icon name={statusIcon(status)} />
      {label ?? humanize(status)}
    </span>
  )
}

export function Chip({ tone = 'neutral', icon, children, title }: { tone?: Tone; icon?: IconName; children: ReactNode; title?: string }) {
  return (
    <span className={`chip tone-${tone}`} title={title}>
      {icon && <Icon name={icon} />}
      {children}
    </span>
  )
}

export function SeverityChip({ severity }: { severity: keyof typeof SEVERITY }) {
  const [tone, icon] = SEVERITY[severity] ?? SEVERITY.unknown
  return (
    <Chip tone={tone} icon={icon}>
      {severity}
    </Chip>
  )
}
