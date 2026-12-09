import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import {
  ApiError,
  createRequest,
  FORMATS,
  listFeeds,
  parseLockfile,
  type Feed,
  type Format,
  type ParseResult,
  type VersionRef,
} from '../api/client'
import { parseBatch } from '../lib/requests'

/** Splits on commas and whitespace; one request item per version. */
const splitVersions = (s: string) => s.split(/[\s,]+/).filter(Boolean)

/** createRequest accepts at most this many items. */
export const MAX_ITEMS = 500
const MAX_FILE_BYTES = 5 << 20
const PREVIEW_ROWS = 200

type Mode = 'single' | 'batch' | 'file'
const chunk = <T,>(all: T[], n: number): T[][] => Array.from({ length: Math.ceil(all.length / n) }, (_, i) => all.slice(i * n, (i + 1) * n))

export function RequestFormPage() {
  const [params] = useSearchParams()
  const navigate = useNavigate()
  const initialFormat = FORMATS.find((f) => f === params.get('format')) ?? 'terraform'
  const [mode, setMode] = useState<Mode>('single')
  const [parsed, setParsed] = useState<ParseResult | null>(null)
  const [parsing, setParsing] = useState(false)
  const [breakGlass, setBreakGlass] = useState(false)
  const [format, setFormat] = useState<Format>(initialFormat)
  const [pkg, setPkg] = useState(params.get('package') ?? params.get('name') ?? '')
  const [versions, setVersions] = useState(params.get('version') ?? '')
  const [lines, setLines] = useState('')
  const [feeds, setFeeds] = useState<Feed[] | null>(null)
  const [feedsFailed, setFeedsFailed] = useState(false)
  const [chosen, setChosen] = useState<string[]>(() => params.getAll('feed').filter(Boolean))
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
    if (mode === 'file') {
      items = parsed?.items ?? []
      if (items.length === 0) problems.push('Upload a lock file that lists at least one item.')
    } else if (mode === 'batch') {
      const lined = parseBatch(lines)
      problems.push(...lined.errors)
      items = lined.items
      if (items.length === 0 && lined.errors.length === 0) problems.push('Add at least one "format package version" line.')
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
    const kind = breakGlass ? 'break_glass' : undefined
    const groups = chunk(items, MAX_ITEMS)
    const created: number[] = []
    try {
      for (const group of groups) {
        const r = await createRequest(group, chosen, reason.trim(), kind)
        created.push(r.id)
      }
      navigate(created.length === 1 ? `/requests/${created[0]}` : '/requests')
    } catch (err) {
      const message = err instanceof ApiError ? err.message : 'Could not create the request.'
      if (created.length === 0) {
        setErrors([message])
      } else {
        // Keep only what is not filed yet so that submitting again cannot duplicate requests.
        const left = items.slice(created.length * MAX_ITEMS)
        if (mode === 'file') setParsed((p) => (p ? { ...p, items: left } : p))
        setErrors([
          message,
          `${created.length} of ${groups.length} requests were created (${created.map((id) => `#${id}`).join(', ')}). The remaining ${left.length} items are still listed; submit again to file them.`,
        ])
      }
      setBusy(false)
    }
  }

  const upload = async (file: File | undefined) => {
    setParsed(null)
    if (!file) return
    if (file.size > MAX_FILE_BYTES) {
      setErrors(['The file is larger than 5 MiB.'])
      return
    }
    setErrors([])
    setParsing(true)
    try {
      setParsed(await parseLockfile(file))
    } catch (err) {
      setErrors([err instanceof ApiError ? err.message : 'Could not read the file.'])
    } finally {
      setParsing(false)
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
            <input type="radio" name="mode" checked={mode === 'single'} onChange={() => setMode('single')} /> One package
          </label>{' '}
          <label>
            <input type="radio" name="mode" checked={mode === 'batch'} onChange={() => setMode('batch')} /> Batch list
          </label>{' '}
          <label>
            <input type="radio" name="mode" checked={mode === 'file'} onChange={() => setMode('file')} /> Lock file
          </label>
        </fieldset>

        {mode === 'file' ? (
          <div>
            <label htmlFor="rq-file">Lock file or manifest (up to 5 MiB)</label>
            <input
              id="rq-file"
              type="file"
              aria-describedby="rq-file-help"
              onChange={(e) => void upload(e.target.files?.[0])}
            />
            <p id="rq-file-help" className="muted">
              package-lock.json, npm-shrinkwrap.json, .terraform.lock.hcl, yardlock-tools.yaml, Dockerfile or an image YAML.
              The server reads the file and shows what it found; nothing is requested until you submit.
            </p>
            {parsing && <p role="status">Reading the file…</p>}
            {parsed && <ParsePreview result={parsed} />}
          </div>
        ) : mode === 'batch' ? (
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
              Formats: {FORMATS.join(', ')}. Lines starting with # are ignored.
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

        <label className="check">
          <input type="checkbox" checked={breakGlass} onChange={(e) => setBreakGlass(e.target.checked)} /> Break-glass request
        </label>
        {breakGlass && (
          <p role="note" className="warning">
            Break-glass is for emergencies. The justification is required and must name the incident. The request is
            flagged in the audit log and approvers are alerted. Another approver must still approve it.
          </p>
        )}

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

function ParsePreview({ result }: { result: ParseResult }) {
  const n = result.items.length
  const requests = Math.ceil(n / MAX_ITEMS)
  return (
    <div>
      <p role="status">
        {n === 0 ? `No items found in ${result.filename}.` : `${n} item${n === 1 ? '' : 's'} found in ${result.filename}.`}
      </p>
      {requests > 1 && (
        <p className="warning">
          A request holds at most {MAX_ITEMS} items, so these will be submitted as {requests} requests.
        </p>
      )}
      {result.warnings.length > 0 && (
        <div>
          <p>Warnings from the parser:</p>
          <ul aria-label="Parser warnings">
            {result.warnings.map((w, i) => (
              <li key={`${i}-${w.message}`}>
                {w.source ? `${w.source}: ` : ''}
                {w.message}
              </li>
            ))}
          </ul>
        </div>
      )}
      {n > 0 && (
        <table>
          <caption>Items to request</caption>
          <thead>
            <tr>
              <th scope="col">Format</th>
              <th scope="col">Package</th>
              <th scope="col">Version</th>
            </tr>
          </thead>
          <tbody>
            {result.items.slice(0, PREVIEW_ROWS).map((it) => (
              <tr key={`${it.format}\0${it.package}\0${it.version}`}>
                <td>{it.format}</td>
                <th scope="row">{it.package}</th>
                <td>{it.version}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {n > PREVIEW_ROWS && <p className="muted">…and {n - PREVIEW_ROWS} more.</p>}
    </div>
  )
}
