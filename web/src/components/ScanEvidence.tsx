import type { ScanVerdict } from '../api/client'
import { maxSeverity } from '../lib/requests'
import { fmtDate } from '../lib/time'

function Signature({ s }: { s: ScanVerdict }) {
  if (!s.signature) return <span className="badge verdict-error">Unsigned (treated as error)</span>
  if (s.signature_valid === false) return <span className="badge verdict-fail">Signature invalid</span>
  return <span className="badge verdict-pass">Signed{s.key_id ? ` (${s.key_id})` : ''}</span>
}

export function ScanEvidence({ scan, label }: { scan: ScanVerdict | undefined; label: string }) {
  if (!scan) return <p className="muted">No scan result yet for {label}.</p>
  const findings = scan.findings ?? []
  return (
    <section aria-label={`Scan evidence for ${label}`} className="evidence">
      <p>
        Verdict <span className={`badge verdict-${scan.status}`}>{scan.status}</span> · {scan.scanner} · max severity{' '}
        <strong>{findings.length ? maxSeverity(findings) : 'none'}</strong> · <Signature s={scan} />
        {scan.finished_at && <span className="muted"> · finished {fmtDate(scan.finished_at)}</span>}
      </p>
      {scan.summary && <p className="muted">{scan.summary}</p>}
      {findings.length > 0 && (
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
                <th scope="row">
                  {f.url ? (
                    <a href={f.url} target="_blank" rel="noreferrer noopener">
                      {f.id}
                      <span className="sr-only"> (opens in a new tab)</span>
                    </a>
                  ) : (
                    f.id
                  )}
                </th>
                <td>{f.severity}</td>
                <td>{f.title ?? '—'}</td>
                <td>{f.fixed_in ?? '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}
