const DAY = 86_400_000

export function fmtDate(iso?: string | null): string {
  return iso ? new Date(iso).toISOString().slice(0, 10) : '—'
}

export function daysUntil(nowMs: number, iso: string): number {
  return Math.floor((new Date(iso).getTime() - nowMs) / DAY)
}

/** "3 days ago" style age; callers pass the clock so tests stay deterministic. */
export function ageLabel(iso: string | null | undefined, nowMs: number): string {
  if (!iso) return '—'
  const d = Math.floor((nowMs - new Date(iso).getTime()) / DAY)
  if (d < 1) return 'today'
  if (d === 1) return '1 day ago'
  if (d < 60) return `${d} days ago`
  if (d < 730) return `${Math.floor(d / 30)} months ago`
  return `${Math.floor(d / 365)} years ago`
}
