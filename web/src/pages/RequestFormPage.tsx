import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { ApiError, createRequest, FORMATS, listFeeds, type Feed, type Format, type VersionRef } from '../api/client'
import { parseBatch } from '../lib/requests'

/** Splits on commas and whitespace; one request item per version. */
const splitVersions = (s: string) => s.split(/[\s,]+/).filter(Boolean)

export function RequestFormPage() {
  const [params] = useSearchParams()
  const navigate = useNavigate()
  const initialFormat = FORMATS.find((f) => f === params.get('format')) ?? 'terraform'
  const [batch, setBatch] = useState(false)
  const [format, setFormat] = useState<Format>(initialFormat)
  const [pkg, setPkg] = useState(params.get('name') ?? '')
  const [versions, setVersions] = useState(params.get('version') ?? '')
  const [lines, setLines] = useState('')
  const [feeds, setFeeds] = useState<Feed[] | null>(null)
  const [feedsFailed, setFeedsFailed] = useState(false)
  const [chosen, setChosen] = useState<string[]>([])
  const [reason, setReason] = useState('')
  const [errors, setErrors] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const errRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const ctl = new AbortController()
    listFeeds(ctl.signal).then(setFeeds, () => !ctl.signal.aborted && setFeedsFailed(true))
    return () => ctl.abort()
  }, [])

  useEffect(() => {
    if (errors.length) errRef.current?.focus()
  }, [errors])

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    const problems: string[] = []
    let items: VersionRef[] = []
    if (batch) {
      const parsed = parseBatch(lines)
      problems.push(...parsed.errors)
      items = parsed.items
      if (items.length === 0 && parsed.errors.length === 0) problems.push('Add at least one "format package version" line.')
    } else {
      if (!pkg.trim()) problems.push('Package is required.')
      const vs = splitVersions(versions)
      if (vs.length === 0) problems.push('At least one version is required.')
      items = vs.map((version) => ({ format, package: pkg.trim(), version }))
    }
    if (chosen.length === 0) problems.push('Choose at least one target feed.')
    if (!reason.trim()) problems.push('Justification is required.')
    setErrors(problems)
    if (problems.length) return
    setBusy(true)
    try {
      const r = await createRequest(items, chosen, reason.trim())
      navigate(`/requests/${r.id}`)
    } catch (err) {
      setErrors([err instanceof ApiError ? err.message : 'Could not create the request.'])
      setBusy(false)
    }
  }

  const toggle = (name: string) => setChosen((c) => (c.includes(name) ? c.filter((x) => x !== name) : [...c, name]))

  return (
    <section>
      <h1>Request a version</h1>
      <form onSubmit={(e) => void submit(e)} noValidate>
        {errors.length > 0 && (
          <div ref={errRef} role="alert" tabIndex={-1} className="error">
            <p>Fix the following:</p>
            <ul>
              {errors.map((m) => (
                <li key={m}>{m}</li>
              ))}
            </ul>
          </div>
        )}

        <fieldset>
          <legend>Mode</legend>
          <label>
            <input type="radio" name="mode" checked={!batch} onChange={() => setBatch(false)} /> One package
          </label>{' '}
          <label>
            <input type="radio" name="mode" checked={batch} onChange={() => setBatch(true)} /> Batch list
          </label>
        </fieldset>

        {batch ? (
          <div>
            <label htmlFor="rq-lines">Items, one per line: format package version</label>
            <textarea
              id="rq-lines"
              rows={8}
              value={lines}
              onChange={(e) => setLines(e.target.value)}
              aria-describedby="rq-lines-help"
              placeholder="npm lodash 4.17.22"
            />
            <p id="rq-lines-help" className="muted">
              Formats: {FORMATS.join(', ')}. Lines starting with # are ignored. Lock-file upload is not supported by the
              server yet.
            </p>
          </div>
        ) : (
          <div>
            <label htmlFor="rq-format">Format</label>
            <select id="rq-format" value={format} onChange={(e) => setFormat(e.target.value as Format)}>
              {FORMATS.map((f) => (
                <option key={f}>{f}</option>
              ))}
            </select>
            <label htmlFor="rq-package">Package</label>
            <input id="rq-package" value={pkg} onChange={(e) => setPkg(e.target.value)} />
            <label htmlFor="rq-versions">Version(s)</label>
            <input
              id="rq-versions"
              value={versions}
              onChange={(e) => setVersions(e.target.value)}
              aria-describedby="rq-versions-help"
            />
            <p id="rq-versions-help" className="muted">
              Separate several versions with spaces or commas.
            </p>
          </div>
        )}

        <fieldset>
          <legend>Target feeds</legend>
          {feedsFailed && <p role="alert">Could not load feeds.</p>}
          {!feeds && !feedsFailed && <p>Loading…</p>}
          {feeds?.map((f) => (
            <label key={f.name} className="check">
              <input type="checkbox" checked={chosen.includes(f.name)} onChange={() => toggle(f.name)} /> {f.name}
              {f.promotes_from && <span className="muted"> (promotes from {f.promotes_from})</span>}
            </label>
          ))}
        </fieldset>

        <label htmlFor="rq-reason">Justification (required)</label>
        <textarea id="rq-reason" rows={4} value={reason} required onChange={(e) => setReason(e.target.value)} />

        <div className="actions">
          <Link to="/requests">Cancel</Link>
          <button type="submit" disabled={busy}>
            Submit request
          </button>
        </div>
      </form>
    </section>
  )
}
