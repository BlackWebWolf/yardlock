import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'

export function PageHeader({
  title,
  titleId,
  lede,
  meta,
  actions,
  crumbs,
}: {
  title: ReactNode
  titleId?: string
  lede?: ReactNode
  meta?: ReactNode
  actions?: ReactNode
  crumbs?: { to: string; label: string }[]
}) {
  return (
    <div className="page-header">
      <div className="titles">
        {crumbs && (
          <nav aria-label="Breadcrumb" className="breadcrumb">
            <ol>
              {crumbs.map((c) => (
                <li key={c.to}>
                  <Link to={c.to}>{c.label}</Link>
                </li>
              ))}
            </ol>
          </nav>
        )}
        <h1 id={titleId}>{title}</h1>
        {meta && <div className="row">{meta}</div>}
        {lede && <p className="lede">{lede}</p>}
      </div>
      {actions && <div className="row actions">{actions}</div>}
    </div>
  )
}
