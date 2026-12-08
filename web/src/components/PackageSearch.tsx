import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { FORMATS, searchPackages, type Format, type Pkg } from '../api/client'

export const packagePath = (p: Pick<Pkg, 'format' | 'name'>) =>
  `/packages/${p.format}/${encodeURIComponent(p.name)}`

type Status = 'loading' | 'error' | 'done'

export function PackageSearch() {
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const fmtParam = params.get('format')
  const format = FORMATS.find((f) => f === fmtParam)

  const [draft, setDraft] = useState(q)
  const [items, setItems] = useState<Pkg[]>([])
  const [status, setStatus] = useState<Status>('loading')

  useEffect(() => {
    const ctl = new AbortController()
    setStatus('loading')
    searchPackages(q, format, ctl.signal).then(
      (r) => {
        setItems(r.items)
        setStatus('done')
      },
      () => {
        if (!ctl.signal.aborted) setStatus('error')
      },
    )
    return () => ctl.abort()
  }, [q, format])

  const update = (next: { q?: string; format?: Format | '' }) => {
    const p = new URLSearchParams()
    const nq = next.q ?? q
    const nf = next.format === undefined ? format : next.format
    if (nq) p.set('q', nq)
    if (nf) p.set('format', nf)
    setParams(p)
  }

  return (
    <section aria-labelledby="search-h">
      <h1 id="search-h">Packages</h1>
      <form
        role="search"
        onSubmit={(e) => {
          e.preventDefault()
          update({ q: draft })
        }}
      >
        <label htmlFor="pkg-q">Search packages</label>
        <input id="pkg-q" type="search" value={draft} onChange={(e) => setDraft(e.target.value)} />
        <label htmlFor="pkg-format">Format</label>
        <select
          id="pkg-format"
          value={format ?? ''}
          onChange={(e) => update({ format: e.target.value as Format | '' })}
        >
          <option value="">All formats</option>
          {FORMATS.map((f) => (
            <option key={f} value={f}>
              {f}
            </option>
          ))}
        </select>
        <button type="submit">Search</button>
      </form>

      <div aria-live="polite">
        {status === 'loading' && <p>Searching…</p>}
        {status === 'error' && <p role="alert">Search failed.</p>}
        {status === 'done' && items.length === 0 && <p>No packages found.</p>}
      </div>
      {status === 'done' && items.length > 0 && (
        <ul aria-label="Search results" className="results">
          {items.map((p) => (
            <li key={p.id}>
              <Link to={packagePath(p)}>{p.name}</Link> <span className="badge">{p.format}</span>{' '}
              <span className="muted">{p.upstream}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
