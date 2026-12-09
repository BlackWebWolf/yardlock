import { Link } from 'react-router-dom'
import { EmptyState } from '../components/ui/EmptyState'

export function Placeholder({ title }: { title: string }) {
  return (
    <section>
      <h1 className="sr-only">{title}</h1>
      <EmptyState icon="search" title={title} action={<Link className="btn" to="/packages">Search packages</Link>}>
        There is nothing at this address. Check the link, or start from the package search.
      </EmptyState>
    </section>
  )
}
