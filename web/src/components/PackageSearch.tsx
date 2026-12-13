import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { FORMATS, searchPackages, type Format, type Pkg } from '../api/client'
import { EmptyState } from './ui/EmptyState'
import { ErrorState } from './ui/ErrorState'
import { Icon, type IconName } from './ui/Icon'
import { KeyHint } from './ui/KeyHint'
import { PageHeader } from './ui/PageHeader'
import { Skeleton } from './ui/Skeleton'

export const packagePath = (p: Pick<Pkg, 'format' | 'name'>) =>
  `/packages/${p.format}/${encodeURIComponent(p.name)}`

const FORMAT_ICON: Record<Format, IconName> = { terraform: 'layers', npm: 'box', oci: 'package', raw: 'file', go: 'terminal', 'terraform-module': 'layers', helm: 'layers' }

type Status = 'loading' | 'error' | 'done'

export function PackageSearch() {
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const fmtParam = params.get('format')
  const format = FORMATS.find((f) => f === fmtParam)

  const [draft, setDraft] = useState(q)
  const [items, setItems] = useState<Pkg[]>([])
  const [status, setStatus] = useState<Status>('loading')
  const [error, setError] = useState<unknown>(null)

  useEffect(() => {
    const ctl = new AbortController()
    setStatus('loading')
    searchPackages(q, format, ctl.signal).then(
      (r) => {
        setItems(r.items)
        setStatus('done')
      },
      (e) => {
        if (ctl.signal.aborted) return
        setError(e)
        setStatus('error')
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
      <PageHeader
        title="Packages"
        titleId="search-h"
        lede="Everything Yardlock has seen from upstream registries. Open a package to see its versions in each feed."
      />
      <form
        role="search"
        className="toolbar"
        onSubmit={(e) => {
          e.preventDefault()
          update({ q: draft })
        }}
      >
        <div className="field search-field">
          <label htmlFor="pkg-q">Search packages</label>
          <Icon name="search" />
          <input id="pkg-q" type="search" value={draft} placeholder="hashicorp/aws, lodash, docker.io/library/ruby…" onChange={(e) => setDraft(e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="pkg-format">Format</label>
          <select id="pkg-format" value={format ?? ''} onChange={(e) => update({ format: e.target.value as Format | '' })}>
            <option value="">All formats</option>
            {FORMATS.map((f) => (
              <option key={f} value={f}>
                {f}
              </option>
            ))}
          </select>
        </div>
        <button type="submit" className="btn btn-primary">
          Search
        </button>
        <span className="hint">
          <KeyHint keys="/" /> to focus search
        </span>
      </form>

      <div aria-live="polite">
        {status === 'loading' && (
          <div className="card">
            <Skeleton rows={5} label="Searching…" />
          </div>
        )}
        {status === 'error' && <ErrorState message="Search failed." error={error} />}
        {status === 'done' && items.length === 0 && (
          <div className="card">
            <EmptyState
              icon="search"
              title="No packages found."
              action={
                <Link className="btn" to="/requests/new">
                  Request a new package
                </Link>
              }
            >
              Yardlock only lists packages a client has asked for. If you need one that is not here, request it directly.
            </EmptyState>
          </div>
        )}
      </div>
      {status === 'done' && items.length > 0 && (
        <div className="card">
          <ul aria-label="Search results" className="results">
            {items.map((p) => (
              <li key={p.id}>
                <span className="fmt-icon" aria-hidden="true">
                  <Icon name={FORMAT_ICON[p.format] ?? 'package'} />
                </span>
                <span className="grow">
                  <Link to={packagePath(p)}>{p.name}</Link>
                  <span className="muted small">{p.upstream}</span>
                </span>
                <span className="tag">{p.format}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  )
}
