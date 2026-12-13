import type { ReactNode } from 'react'

export function Card({
  title,
  titleId,
  aside,
  children,
  className,
}: {
  title?: ReactNode
  titleId?: string
  aside?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <div className={['card', className].filter(Boolean).join(' ')}>
      {title && (
        <div className="card-header">
          <h2 id={titleId}>{title}</h2>
          {aside}
        </div>
      )}
      {children}
    </div>
  )
}
