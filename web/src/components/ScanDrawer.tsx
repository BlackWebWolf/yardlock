import { useEffect, useState } from 'react'
import { listVersionScans, type ScanFindingDetail, type ScanRun } from '../api/client'
import { fmtDate } from '../lib/time'
import { Modal } from './Modal'
import { EmptyState } from './ui/EmptyState'
import { ErrorState } from './ui/ErrorState'
import { Icon } from './ui/Icon'
import { Skeleton } from './ui/Skeleton'
import { Chip, StatusChip } from './ui/StatusChip'

const RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 }
const SEV_TONE: Record<string, 'danger' | 'warn' | 'neutral'> = { critical: 'danger', high: 'danger', medium: 'warn' }
const LEVELS = ['critical', 'high', 'medium', 'low', 'unknown'] as const

function SignatureBadge({ run }: { run: ScanRun }) {
  if (run.signature_valid === true)
    return (
      <Chip tone="ok" icon="key">
        Signature valid{run.key_id ? ` (${run.key_id})` : ''}
      </Chip>
    )
  if (run.signature_valid === false)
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
      {runs?.map((run, i) => (
        <section key={`${run.scanner}-${run.started_at ?? i}`} className="card card-pad stack" aria-label={`${run.scanner} scan`}>
          <div className="row">
            <h3>{run.scanner}</h3>
            <StatusChip status={run.status} />
            <SignatureBadge run={run} />
            <span className="spacer" />
            <span className="muted small">{run.finished_at ? `finished ${fmtDate(run.finished_at)}` : 'running'}</span>
          </div>
          {run.summary && (
            <ul className="chips plain" aria-label="Findings by severity">
              {LEVELS.map((l) => (
                <li key={l} className={run.summary![l] ? 'tag' : 'tag faint'}>
                  {run.summary![l]} {l}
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
          {(run.findings ?? []).length > 0 ? (
            <Findings findings={run.findings ?? []} caption={`${run.scanner} findings for ${label}`} />
          ) : (
            !run.error && <p className="muted">No findings.</p>
          )}
        </section>
      ))}
      <div className="actions">
        <button type="button" className="btn" onClick={onClose}>
          Close
        </button>
      </div>
    </Modal>
  )
}
