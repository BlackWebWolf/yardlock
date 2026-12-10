import type { ScanVerdict } from '../api/client'
import { maxSeverity } from '../lib/requests'
import { fmtDate } from '../lib/time'
import { ScanStatus } from './ScanCoverage'
import { Signature } from './Signature'
import { SeverityChip } from './ui/StatusChip'

export function VerdictSignature({ s }: { s: Pick<ScanVerdict, 'signature' | 'signature_valid' | 'key_id'> }) {
  return <Signature signed={!!s.signature} valid={s.signature_valid} keyId={s.key_id} />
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
            <VerdictSignature s={scan} />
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
                    <SeverityChip severity={f.severity} />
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
