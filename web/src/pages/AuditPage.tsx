import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { auditCSVURL, listAuditEvents, type AuditEvent } from '../api/client'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { Icon } from '../components/ui/Icon'
import { PageHeader } from '../components/ui/PageHeader'
import { Skeleton } from '../components/ui/Skeleton'
import { Chip, type Tone } from '../components/ui/StatusChip'
import { Tabs } from '../components/ui/Tabs'

const FILTERS = [
  { id: 'all', label: 'All events', type: undefined },
  { id: 'break-glass', label: 'Break-glass', type: 'request.break_glass' },
  { id: 'approvals', label: 'Approvals', type: 'decision.approve' },
  { id: 'rejections', label: 'Rejections', type: 'decision.reject' },
  { id: 'promotions', label: 'Promotions', type: 'version.promote' },
  { id: 'revocations', label: 'Revocations', type: 'decision.revoke' },
] as const

const TONE: Record<string, Tone> = {
  'request.break_glass': 'warn',
  'decision.revoke': 'danger',
  'decision.reject': 'danger',
  'version.digest_mismatch': 'danger',
}

const fmtTime = (iso: string) => new Date(iso).toISOString().slice(0, 16).replace('T', ' ')

function Subject({ subject }: { subject?: string }) {
  const m = subject?.match(/^request:(\d+)$/)
  if (m) return <Link to={`/requests/${m[1]}`}>Request #{m[1]}</Link>
  return <span className="mono">{subject ?? '—'}</span>
}

export function AuditPage() {
  const [filter, setFilter] = useState<(typeof FILTERS)[number]['id']>('all')
  const [events, setEvents] = useState<AuditEvent[] | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [from, setFrom] = useState('')
  const [to, setTo] = useState('')
  const type = FILTERS.find((f) => f.id === filter)?.type
  const label = FILTERS.find((f) => f.id === filter)?.label ?? ''
  const badRange = from !== '' && to !== '' && from > to

  useEffect(() => {
    const ctl = new AbortController()
    setEvents(null)
    setError(null)
    listAuditEvents(type, ctl.signal).then(setEvents, (e) => !ctl.signal.aborted && setError(e ?? true))
    return () => ctl.abort()
  }, [type])

  return (
    <section>
      <PageHeader
        title="Audit"
        lede="The append-only, hash-chained record of every request, decision, promotion and revocation. Newest first."
      />
      <div className="toolbar" role="group" aria-label="Export to CSV">
        <div className="field">
          <label htmlFor="audit-from">From (UTC)</label>
          <input id="audit-from" type="date" value={from} max={to || undefined} onChange={(e) => setFrom(e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="audit-to">To (UTC, inclusive)</label>
          <input id="audit-to" type="date" value={to} min={from || undefined} onChange={(e) => setTo(e.target.value)} />
        </div>
        {badRange ? (
          <span className="hint" role="alert">
            From must not be after To.
          </span>
        ) : (
          <a className="btn" href={auditCSVURL(type, from, to)} download>
            <Icon name="download" />
            Export {label.toLowerCase()} as CSV
          </a>
        )}
        <span className="hint">Oldest first, with each event&apos;s hash and the previous hash, for evidence.</span>
      </div>
            <Tabs idBase="audit" label="Event type" items={FILTERS.map(({ id, label }) => ({ id, label }))} value={filter} onChange={(id) => setFilter(id as typeof filter)} />
      <div id="audit-panel" role="tabpanel" aria-labelledby={`audit-tab-${filter}`}>
        {error !== null && <ErrorState message="Could not load audit events." error={error} />}
        {error === null && events === null && (
          <div className="card">
            <Skeleton rows={6} label="Loading audit events…" />
          </div>
        )}
        {events?.length === 0 && (
          <div className="card">
            <EmptyState icon="audit" title="No events of this type." />
          </div>
        )}
        {events && events.length > 0 && (
          <div className="table-wrap">
            <table>
              <caption className="sr-only">Audit events</caption>
              <thead>
                <tr>
                  <th scope="col" className="num">
                    Seq
                  </th>
                  <th scope="col">Time (UTC)</th>
                  <th scope="col">Action</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Subject</th>
                  <th scope="col">Hash</th>
                </tr>
              </thead>
              <tbody>
                {events.map((e) => (
                  <tr key={e.seq}>
                    <th scope="row" className="num mono">
                      {e.seq}
                    </th>
                    <td className="nowrap">{fmtTime(e.at)}</td>
                    <td>
                      <Chip tone={TONE[e.action] ?? 'neutral'}>{e.action}</Chip>
                      {typeof e.data?.reason === 'string' && <span className="cell-sub">{e.data.reason}</span>}
                    </td>
                    <td className="mono small">{e.actor}</td>
                    <td>
                      <Subject subject={e.subject} />
                    </td>
                    <td>
                      <span className="digest" title={e.hash}>
                        {e.hash}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  )
}
