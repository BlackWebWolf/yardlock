import type { ScanVerdict } from '../api/client'
import { maxSeverity } from '../lib/requests'
import { fmtDate } from '../lib/time'
import { ScanStatus } from './ScanCoverage'
import { Chip } from './ui/StatusChip'

const SEVERITY_TONE: Record<string, 'danger' | 'warn' | 'neutral'> = { critical: 'danger', high: 'danger', medium: 'warn', low: 'neutral' }

export function Signature({ s }: { s: Pick<ScanVerdict, 'signature' | 'signature_valid' | 'key_id'> }) {
  if (!s.signature)
    return (
      <Chip tone="danger" icon="octagon">
        Unsigned (treated as error)
      </Chip>
    )
  if (s.signature_valid === false)
    return (
      <Chip tone="danger" icon="xCircle">
        Signature invalid
      </Chip>
    )
  return (
    <Chip tone="ok" icon="key">
      Signed{s.key_id ? ` (${s.key_id})` : ''}
    </Chip>
  )
}

export function ScanEvidence({ scan, label }: { scan: ScanVerdict | undefined; label: string }) {
  if (!scan) return <p className="muted">No scan result yet for {label}.</p>
  const findings = scan.findings ?? []
  const max = findings.length ? maxSeverity(findings) : 'none'
  return (
    <section aria-label={`Scan evidence for ${label}`} className="evidence">
      <dl className="facts">
        <div>
          <dt>Verdict</dt>
          <dd>
            <ScanStatus status={scan.status} of={scan} />
          </dd>
        </div>
        <div>
          <dt>Max severity</dt>
          <dd>
            <strong>{max}</strong>
          </dd>
        </div>
        <div>
          <dt>Signature</dt>
          <dd>
            <Signature s={scan} />
          </dd>
        </div>
        <div>
          <dt>Scanner</dt>
          <dd>
            {scan.scanner}
            {scan.finished_at && <span className="cell-sub">finished {fmtDate(scan.finished_at)}</span>}
          </dd>
        </div>
      </dl>
      {scan.summary && <p className="muted">{scan.summary}</p>}
      {findings.length > 0 && (
        <div className="table-wrap">
          <table>
            <caption className="sr-only">Findings for {label}</caption>
            <thead>
              <tr>
                <th scope="col">Id</th>
                <th scope="col">Severity</th>
                <th scope="col">Title</th>
                <th scope="col">Fixed in</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id}>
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
                  <td>
                    <Chip tone={SEVERITY_TONE[f.severity] ?? 'neutral'} icon={SEVERITY_TONE[f.severity] === 'danger' ? 'alert' : 'info'}>
                      {f.severity}
                    </Chip>
                  </td>
                  <td>{f.title ?? '—'}</td>
                  <td className="mono">{f.fixed_in ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
