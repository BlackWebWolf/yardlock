export type Bar = { key: string; label: string; value: number; valueLabel?: string; warn?: boolean }

const W = 560
const ROW = 26
const LABEL_W = 210
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)

/** Horizontal bars with direct labels; the table beside it is the accessible data view. */
export function BarChart({ bars, max, summary }: { bars: Bar[]; max?: number; summary: string }) {
  const top = Math.max(max ?? 0, ...bars.map((b) => b.value), 1)
  const plot = W - LABEL_W - 56
  const h = bars.length * ROW + 4
  return (
    <svg className="chart" viewBox={`0 0 ${W} ${h}`} role="img" aria-label={summary}>
      {bars.map((b, i) => {
        const y = i * ROW + 4
        const w = Math.max(3, (b.value / top) * plot)
        return (
          <g key={b.key} className="mark">
            <title>{`${b.label}: ${b.valueLabel ?? b.value}`}</title>
            <text x={LABEL_W - 10} y={y + 13} textAnchor="end">
              {clip(b.label, 30)}
            </text>
            <rect className="bar-bg" x={LABEL_W} y={y + 3} width={plot} height={14} rx={4} />
            <rect className={b.warn ? 'bar-warn' : 'bar'} x={LABEL_W} y={y + 3} width={w} height={14} rx={4} />
            <text className="value" x={LABEL_W + w + 6} y={y + 14}>
              {b.valueLabel ?? b.value}
            </text>
          </g>
        )
      })}
    </svg>
  )
}

/** Daily counts over a window ending today, as thin columns on a baseline. */
export function DailyColumns({ days, counts, summary, width = 1100 }: { days: number; counts: number[]; summary: string; width?: number }) {
  const W = width
  const h = 84
  const base = h - 18
  const step = W / days
  const top = Math.max(1, ...counts)
  return (
    <svg className="chart" viewBox={`0 0 ${W} ${h}`} role="img" aria-label={summary}>
      <line className="grid" x1={0} x2={W} y1={base + 0.5} y2={base + 0.5} />
      {counts.map((c, i) => {
        const bh = c === 0 ? 0 : Math.max(4, (c / top) * (base - 14))
        return (
          <g key={i} className="mark">
            <title>{`${days - 1 - i === 0 ? 'today' : `${days - 1 - i} days ago`}: ${c}`}</title>
            <rect x={i * step} y={0} width={step} height={base} fill="transparent" />
            {c > 0 && <rect className="bar" x={i * step + step * 0.2} y={base - bh} width={step * 0.6} height={bh} rx={2} />}
            {c > 0 && (
              <text className="value" x={i * step + step / 2} y={base - bh - 4} textAnchor="middle">
                {c}
              </text>
            )}
          </g>
        )
      })}
      <text x={0} y={h - 3}>
        {days} days ago
      </text>
      <text x={W} y={h - 3} textAnchor="end">
        today
      </text>
    </svg>
  )
}
