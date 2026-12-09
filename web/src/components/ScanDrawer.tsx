import { useEffect, useState } from 'react'
import { listScanFindings, listVersionScans, type ScanFindingDetail, type ScanRun } from '../api/client'
import { fmtDate } from '../lib/time'
import { Modal } from './Modal'
import { EmptyState } from './ui/EmptyState'
import { ErrorState } from './ui/ErrorState'
import { Icon } from './ui/Icon'
import { Skeleton } from './ui/Skeleton'
import { Chip, StatusChip } from './ui/StatusChip'

const RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1, unknown: 0 }
const SEV_TONE: Record<string, 'danger' | 'warn' | 'neutral'> = { critical: 'danger', high: 'danger', medium: 'warn' }
const LEVELS = ['critical', 'high', 'medium', 'low', 'info', 'unknown'] as const

function SignatureBadge({ run }: { run: ScanRun }) {
  if (run.signature_valid)
    return (
      <Chip tone="ok" icon="key">
        Signature valid{run.key_id ? ` (${run.key_id})` : ''}
      </Chip>
    )
  if (run.key_id)
    return (
      <Chip tone="danger" icon="xCircle">
        Signature invalid
      </Chip>
    )
  return (
    <Chip tone="danger" icon="octagon">
      Unsigned
    </Chip>
  )
}

function Findings({ findings, caption }: { findings: ScanFindingDetail[]; caption: string }) {
  const [desc, setDesc] = useState(true)
  const sorted = [...findings].sort((a, b) => ((RANK[b.severity] ?? 0) - (RANK[a.severity] ?? 0)) * (desc ? 1 : -1) || a.id.localeCompare(b.id))
  return (
    <div className="table-wrap">
      <table>
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr>
            <th scope="col" aria-sort={desc ? 'descending' : 'ascending'}>
              <button type="button" className="sort" onClick={() => setDesc((d) => !d)}>
                Severity <Icon name={desc ? 'chevronDown' : 'promote'} size={12} />
              </button>
            </th>
            <th scope="col">Id</th>
            <th scope="col">Package</th>
            <th scope="col">Installed</th>
            <th scope="col">Fixed in</th>
            <th scope="col">Title</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((f) => (
            <tr key={f.id}>
              <td>
                <Chip tone={SEV_TONE[f.severity] ?? 'neutral'} icon={SEV_TONE[f.severity] === 'danger' ? 'alert' : 'info'}>
                  {f.severity}
                </Chip>
              </td>
              <th scope="row" className="mono nowrap">
                {f.url ? (
                  <a href={f.url} target="_blank" rel="noreferrer noopener">
                    {f.id}
                    <span className="sr-only"> (opens in a new tab)</span>
                  </a>
                ) : (
                  f.id
                )}
              </th>
              <td className="mono">{f.package ?? '—'}</td>
              <td className="mono">{f.installed_version ?? '—'}</td>
              <td className="mono">{f.fixed_version ?? <span className="muted">no fix yet</span>}</td>
              <td>{f.title ?? '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function RunCard({ versionId, run, label }: { versionId: number; run: ScanRun; label: string }) {
  const [findings, setFindings] = useState(run.findings)
  const [cursor, setCursor] = useState(run.findings_next_cursor)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const counts = run.severity_counts
  const more = async () => {
    if (!cursor) return
    setBusy(true)
    setError(null)
    try {
      const r = await listScanFindings(versionId, run.id, cursor)
      setFindings((f) => [...f, ...r.items])
      setCursor(r.next_cursor)
    } catch (e) {
      setError(e ?? true)
    } finally {
      setBusy(false)
    }
  }
  return (
    <section className="card card-pad stack" aria-label={`${run.scanner} scan`}>
      <div className="row">
        <h3>{run.scanner}</h3>
        <StatusChip status={run.status} />
        <SignatureBadge run={run} />
        <span className="spacer" />
        <span className="muted small">finished {fmtDate(run.finished_at)}</span>
      </div>
      {run.status !== 'error' && (
        <ul className="chips plain" aria-label="Findings by severity">
          {LEVELS.filter((l) => l !== 'info' || counts.info > 0).map((l) => (
            <li key={l} className={counts[l] ? 'tag' : 'tag faint'}>
              {counts[l]} {l}
            </li>
          ))}
        </ul>
      )}
      {run.error && (
        <div className="callout tone-danger">
          <Icon name="octagon" />
          <p className="mono small">{run.error}</p>
        </div>
      )}
      {findings.length > 0 ? (
        <Findings findings={findings} caption={`${run.scanner} findings for ${label}`} />
      ) : (
        !run.error && <p className="muted">No findings.</p>
      )}
      {cursor && (
        <div className="row">
          <span className="muted small">
            Showing {findings.length} of {run.findings_total}
          </span>
          <button type="button" className="btn btn-sm" onClick={more} disabled={busy}>
            {busy ? 'Loading…' : 'Load more findings'}
          </button>
        </div>
      )}
      {error !== null && <ErrorState message="Could not load more findings." error={error} />}
    </section>
  )
}

/** Side drawer with every scan run of one version, newest first. */
export function ScanDrawer({ versionId, label, onClose }: { versionId: number; label: string; onClose: () => void }) {
  const [runs, setRuns] = useState<ScanRun[] | null>(null)
  const [error, setError] = useState<unknown>(null)

  useEffect(() => {
    const ctl = new AbortController()
    listVersionScans(versionId, ctl.signal).then(setRuns, (e) => !ctl.signal.aborted && setError(e ?? true))
    return () => ctl.abort()
  }, [versionId])

  return (
    <Modal title={`Scans of ${label}`} onClose={onClose} drawer>
      {error !== null && <ErrorState message="Could not load the scan results." error={error} />}
      {runs === null && error === null && <Skeleton rows={6} label="Loading scan results…" />}
      {runs?.length === 0 && <EmptyState icon="audit" title="Not scanned yet." compact>Scans run when the version is requested or first fetched.</EmptyState>}
      {runs?.map((run) => <RunCard key={run.id} versionId={versionId} run={run} label={label} />)}
      <div className="actions">
        <button type="button" className="btn" onClick={onClose}>
          Close
        </button>
      </div>
    </Modal>
  )
}
