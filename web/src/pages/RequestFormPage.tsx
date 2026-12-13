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
import { PreflightCard, usePreflight } from '../components/RequestPreflight'
import { ErrorState } from '../components/ui/ErrorState'
import { Icon } from '../components/ui/Icon'
import { PageHeader } from '../components/ui/PageHeader'
import { Skeleton } from '../components/ui/Skeleton'
import { parseBatch } from '../lib/requests'

/** Splits on commas and whitespace; one request item per version. */
const splitVersions = (s: string) => s.split(/[\s,]+/).filter(Boolean)

/** createRequest accepts at most this many items. */
export const MAX_ITEMS = 500
const MAX_FILE_BYTES = 5 << 20
const PREVIEW_ROWS = 200

type Mode = 'single' | 'batch' | 'file'
const chunk = <T,>(all: T[], n: number): T[][] => Array.from({ length: Math.ceil(all.length / n) }, (_, i) => all.slice(i * n, (i + 1) * n))

export const FORMAT_HELP: Record<Format, { label: string; pkg: string; pkgHint: string; version: string; versionHint: string }> = {
  terraform: {
    label: 'Terraform provider',
    pkg: 'hashicorp/aws',
    pkgHint: 'Provider source as namespace/type, e.g. hashicorp/aws.',
    version: '5.80.0',
    versionHint: 'Provider version, e.g. 5.80.0.',
  },
  npm: {
    label: 'npm package',
    pkg: 'lodash',
    pkgHint: 'Package name as on the npm registry: lodash, or @scope/pkg for scoped packages.',
    version: '4.17.21',
    versionHint: 'Exact version, e.g. 4.17.21.',
  },
  oci: {
    label: 'OCI / Docker image',
    pkg: 'docker.io/library/ruby',
    pkgHint: 'Full registry path. Docker Hub official images need library/, e.g. docker.io/library/ruby.',
    version: '3.3-slim',
    versionHint: 'An image tag (e.g. 3.3-slim) or a sha256: digest.',
  },
  'terraform-module': {
    label: 'Terraform module',
    pkg: 'terraform-aws-modules/vpc/aws',
    pkgHint: 'Module registry source as namespace/name/system, e.g. terraform-aws-modules/vpc/aws.',
    version: '5.8.1',
    versionHint: 'Module version, e.g. 5.8.1.',
  },
  raw: {
    label: 'Raw file',
    pkg: 'publisher/tool',
    pkgHint: 'The file as publisher/tool, e.g. github.com/tflint/tflint-linux-amd64.',
    version: 'v0.54.0',
    versionHint: 'The release version, e.g. v0.54.0.',
  },
  go: {
    label: 'Go module',
    pkg: 'golang.org/x/text',
    pkgHint: 'Module path as in go.mod, e.g. golang.org/x/text or github.com/BurntSushi/toml.',
    version: 'v0.21.0',
    versionHint: 'Module version with the v prefix: a tag (v0.21.0), v2.0.0+incompatible or a pseudo-version.',
  },
  helm: {
    label: 'Helm chart',
    pkg: 'bitnami/redis',
    pkgHint: 'A configured repository alias and chart, e.g. bitnami/redis, or an OCI chart as registry/path/chart.',
    version: '19.6.4',
    versionHint: 'Exact chart version, e.g. 19.6.4.',
  },
}

const fmtDuration = (s: number) => (s >= 86_400 ? `${Math.round(s / 86_400)} d` : s >= 3600 ? `${Math.round(s / 3600)} h` : `${s} s`)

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
  const [feedsError, setFeedsError] = useState<unknown>(null)
  const [chosen, setChosen] = useState<string[]>(() => params.getAll('feed').filter(Boolean))
  const [target, setTarget] = useState(params.get('target') ?? '')
  const [reason, setReason] = useState('')
  const [errors, setErrors] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const errRef = useRef<HTMLDivElement>(null)
  const reasonRef = useRef<HTMLTextAreaElement>(null)
  const [fromLink] = useState(() => !!pkg && !!versions && params.has('format') && chosen.length > 0)
  const focused = useRef(false)

  const versionList = mode === 'single' ? splitVersions(versions) : []
  const knownChosen = feeds ? chosen.filter((c) => feeds.some((f) => f.name === c)) : feedsError !== null ? [] : null
  const checks = usePreflight(format, pkg.trim(), versionList, mode === 'single' ? knownChosen : null)
  const blocked = checks.flatMap((c, i) => (c.status === 'done' && !c.result.can_request ? [versionList[i]] : []))
  const settled = checks.length > 0 && checks.every((c) => c.status !== 'loading')
  const worthRequesting = checks.some(
    (c) => c.status === 'done' && c.result.can_request && (!c.result.known || c.result.feeds.some((f) => !['approved', 'pending'].includes(f.state))),
  )

  useEffect(() => {
    const ctl = new AbortController()
    listFeeds(ctl.signal).then(setFeeds, (e) => !ctl.signal.aborted && setFeedsError(e ?? true))
    return () => ctl.abort()
  }, [])

  useEffect(() => {
    // Opened from a blocked client's link: once the server says it can be requested, only the justification is left.
    if (!fromLink || focused.current || !settled) return
    focused.current = true
    if (blocked.length === 0 && worthRequesting) reasonRef.current?.focus()
  }, [fromLink, settled, blocked.length, worthRequesting])

  useEffect(() => {
    if (errors.length) errRef.current?.focus()
  }, [errors])

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (blocked.length) return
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
        const r = await createRequest(group, chosen, reason.trim(), kind, target || undefined)
        created.push(r.id)
      }
      navigate(created.length === 1 ? `/requests/${created[0]}` : '/requests')
    } catch (err) {
      // A revoked version refuses the whole request: show each refused item's own message.
      const refused = err instanceof ApiError && err.code === 'version_revoked' ? err.refused : undefined
      const message = err instanceof ApiError ? err.message : 'Could not create the request.'
      const shown = refused?.length ? refused.map((r) => r.message) : [message]
      if (created.length === 0) {
        setErrors(shown)
      } else {
        // Keep only what is not filed yet so that submitting again cannot duplicate requests.
        const left = items.slice(created.length * MAX_ITEMS)
        if (mode === 'file') setParsed((p) => (p ? { ...p, items: left } : p))
        setErrors([
          ...shown,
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
  const help = FORMAT_HELP[format]

  return (
    <section>
      <PageHeader
        title="Request a version"
        crumbs={[{ to: '/requests', label: 'Requests' }]}
        lede="Ask for a package version to be approved into one or more feeds. It is scanned first; an approver then decides."
      />
      {checks.length > 0 && (
        <div className="preflight-stack form-card" aria-live="polite" aria-label="What happens if you submit" role="region">
          {checks.map((c, i) => (
            <PreflightCard key={versionList[i]} pkg={pkg.trim()} version={versionList[i]} check={c} />
          ))}
        </div>
      )}
      <form onSubmit={(e) => void submit(e)} noValidate className="card form-card">
        {errors.length > 0 && (
          <div className="form-section">
            <div ref={errRef} role="alert" tabIndex={-1} className="callout tone-danger">
              <Icon name="octagon" />
              <div className="callout-body">
                <p>Fix the following:</p>
                <ul>
                  {errors.map((m) => (
                    <li key={m}>{m}</li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        )}

        <div className="form-section">
          <fieldset>
            <legend>What do you need?</legend>
            <div className="segmented">
              <label>
                <input type="radio" name="mode" checked={mode === 'single'} onChange={() => setMode('single')} />
                One package
              </label>
              <label>
                <input type="radio" name="mode" checked={mode === 'batch'} onChange={() => setMode('batch')} />
                Batch list
              </label>
              <label>
                <input type="radio" name="mode" checked={mode === 'file'} onChange={() => setMode('file')} />
                Lock file
              </label>
            </div>
          </fieldset>

          {mode === 'file' ? (
            <div className="field">
              <label htmlFor="rq-file">Lock file or manifest (up to 5 MiB)</label>
              <input id="rq-file" type="file" aria-describedby="rq-file-help" onChange={(e) => void upload(e.target.files?.[0])} />
              <p id="rq-file-help" className="hint">
                package-lock.json, npm-shrinkwrap.json, .terraform.lock.hcl, go.sum, go.mod, yardlock-tools.yaml, Dockerfile or an image YAML.
                The server reads the file and shows what it found; nothing is requested until you submit.
              </p>
              {parsing && <Skeleton rows={3} label="Reading the file…" />}
              {parsed && <ParsePreview result={parsed} />}
            </div>
          ) : mode === 'batch' ? (
            <div className="field">
              <label htmlFor="rq-lines">Items, one per line: format package version</label>
              <textarea
                id="rq-lines"
                rows={8}
                className="mono"
                value={lines}
                onChange={(e) => setLines(e.target.value)}
                aria-describedby="rq-lines-help"
                placeholder={'npm lodash 4.17.22\noci docker.io/library/ruby 3.3-slim'}
              />
              <p id="rq-lines-help" className="hint">
                Formats: {FORMATS.join(', ')}. Lines starting with # are ignored.
              </p>
            </div>
          ) : (
            <div className="stack">
              <div className="two-col">
                <div className="field">
                  <label htmlFor="rq-format">Format</label>
                  <select id="rq-format" value={format} onChange={(e) => setFormat(e.target.value as Format)}>
                    {FORMATS.map((f) => (
                      <option key={f} value={f}>
                        {f}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="rq-package">Package</label>
                  <input
                    id="rq-package"
                    className="mono"
                    value={pkg}
                    placeholder={help.pkg}
                    autoComplete="off"
                    spellCheck={false}
                    aria-describedby="rq-package-help"
                    onChange={(e) => setPkg(e.target.value)}
                  />
                  <p id="rq-package-help" className="hint">
                    {help.pkgHint}
                  </p>
                </div>
              </div>
              <div className="field">
                <label htmlFor="rq-versions">Version(s)</label>
                <input
                  id="rq-versions"
                  className="mono"
                  value={versions}
                  placeholder={help.version}
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(e) => setVersions(e.target.value)}
                  aria-describedby="rq-versions-help"
                />
                <p id="rq-versions-help" className="hint">
                  {help.versionHint} Separate several versions with spaces or commas.
                </p>
              </div>
            </div>
          )}
        </div>

        <div className="form-section">
          <fieldset>
            <legend>Target feeds</legend>
            {feedsError !== null && <ErrorState message="Could not load feeds." error={feedsError} />}
            {!feeds && feedsError === null && <Skeleton rows={1} label="Loading feeds…" />}
            {feeds && (
              <div className="options">
                {feeds.map((f) => (
                  <div key={f.name} className="option">
                    <input id={`feed-${f.name}`} type="checkbox" checked={chosen.includes(f.name)} onChange={() => toggle(f.name)} aria-describedby={`feed-${f.name}-help`} />
                    <div>
                      <label htmlFor={`feed-${f.name}`} className="option-title">
                        {f.name}
                      </label>
                      <span id={`feed-${f.name}-help`} className="hint">
                        {f.promotes_from ? `Promotes from ${f.promotes_from}` : 'Direct'}
                        {f.min_release_age_seconds ? ` · min. release age ${fmtDuration(f.min_release_age_seconds)}` : ''}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </fieldset>
          {feeds && (
            <div className="field">
              <label htmlFor="rq-target">Target</label>
              <select id="rq-target" value={target} onChange={(e) => setTarget(e.target.value)} aria-describedby="rq-target-help">
                <option value="">End of the promotion chain</option>
                {feeds.map((f) => (
                  <option key={f.name} value={f.name}>
                    {f.name}
                  </option>
                ))}
              </select>
              <span id="rq-target-help" className="hint">
                The request is decided feed by feed along the chain (for example sandbox, then staging, then prod), each by that
                feed&apos;s policy and approvers, up to the target. Pick an earlier feed only for packages that never go further.
              </span>
            </div>
          )}
        </div>

        <div className="form-section">
          <div className="field">
            <label htmlFor="rq-reason">Justification (required)</label>
            <textarea
              ref={reasonRef}
              id="rq-reason"
              rows={4}
              value={reason}
              required
              aria-describedby="rq-reason-help"
              placeholder="What is it for? Link a ticket if there is one."
              onChange={(e) => setReason(e.target.value)}
            />
            <p id="rq-reason-help" className="hint">
              Approvers see this next to the scan results.
            </p>
          </div>

          <div className="break-glass-box">
            <label className="check">
              <input type="checkbox" checked={breakGlass} onChange={(e) => setBreakGlass(e.target.checked)} />
              <span>Break-glass request</span>
            </label>
            {breakGlass ? (
              <p role="note" className="callout tone-warn note">
                <Icon name="zap" />
                <span>
                  Break-glass is for emergencies. The justification is required and must name the incident. The request is
                  flagged in the audit log and approvers are alerted. Another approver must still approve it.
                </span>
              </p>
            ) : (
              <p className="hint">Only during an incident: flags the request for urgent review.</p>
            )}
          </div>
        </div>

        <div className="form-footer">
          <Link to="/requests" className="btn btn-ghost">
            Cancel
          </Link>
          {blocked.length > 0 && (
            <p id="rq-blocked" className="hint">
              {pkg.trim()} {blocked.join(', ')} {blocked.length === 1 ? 'is' : 'are'} revoked and cannot be requested. Remove{' '}
              {blocked.length === 1 ? 'it' : 'them'} from Version(s) to submit.
            </p>
          )}
          <button
            type="submit"
            className="btn btn-primary btn-lg"
            disabled={busy || blocked.length > 0}
            aria-describedby={blocked.length > 0 ? 'rq-blocked' : undefined}
          >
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
    <div className="stack">
      <p role="status">
        {n === 0 ? `No items found in ${result.filename}.` : `${n} item${n === 1 ? '' : 's'} found in ${result.filename}.`}
      </p>
      {requests > 1 && (
        <p className="callout tone-info">
          A request holds at most {MAX_ITEMS} items, so these will be submitted as {requests} requests.
        </p>
      )}
      {result.warnings.length > 0 && (
        <div className="callout tone-warn">
          <Icon name="alert" />
          <div className="callout-body">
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
        </div>
      )}
      {n > 0 && (
        <div className="table-wrap">
          <table>
            <caption className="visible">Items to request</caption>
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
                  <td className="mono">{it.version}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {n > PREVIEW_ROWS && <p className="muted">…and {n - PREVIEW_ROWS} more.</p>}
    </div>
  )
}
