import type { ReactNode } from 'react'
import { Icon, type IconName } from './Icon'

export type Tone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral' | 'accent'

const STATUS: Record<string, [Tone, IconName]> = {
  approved: ['ok', 'checkCircle'],
  approve: ['ok', 'checkCircle'],
  decided: ['ok', 'checkCircle'],
  pass: ['ok', 'checkCircle'],
  auto_approve: ['ok', 'checkCircle'],
  pending: ['warn', 'clock'],
  needs_review: ['warn', 'clock'],
  requested: ['warn', 'clock'],
  hold: ['warn', 'clock'],
  warn: ['warn', 'alert'],
  open: ['info', 'dot'],
  scanning: ['info', 'loader'],
  quarantined: ['info', 'loader'],
  rejected: ['danger', 'xCircle'],
  reject: ['danger', 'xCircle'],
  fail: ['danger', 'xCircle'],
  error: ['danger', 'octagon'],
  revoked: ['danger', 'ban'],
  expired: ['neutral', 'hourglass'],
  cancelled: ['neutral', 'x'],
  discovered: ['neutral', 'circle'],
}

export const humanize = (s: string) => s.replace(/_/g, ' ')

export const statusTone = (s: string): Tone => STATUS[s]?.[0] ?? 'neutral'
export const statusIcon = (s: string): IconName => STATUS[s]?.[1] ?? 'circle'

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
