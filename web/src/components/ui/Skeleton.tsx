const WIDTHS = ['sk-92', 'sk-78', 'sk-85', 'sk-64', 'sk-88', 'sk-72']

/** Placeholder rows while data loads; announced once as the label. */
export function Skeleton({ rows = 4, label = 'Loading…' }: { rows?: number; label?: string }) {
  return (
    <div className="skeleton-rows" role="status">
      <span className="sr-only">{label}</span>
      {Array.from({ length: rows }, (_, i) => (
        <span key={i} className={`skeleton ${WIDTHS[i % WIDTHS.length]}`} aria-hidden="true" />
      ))}
    </div>
  )
}
