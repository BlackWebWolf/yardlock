import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { listAuditEvents, type AuditEvent } from '../api/client'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { PageHeader } from '../components/ui/PageHeader'
import { Skeleton } from '../components/ui/Skeleton'
import { Chip, type Tone } from '../components/ui/StatusChip'
import { Tabs } from '../components/ui/Tabs'

const FILTERS = [
  { id: 'all', label: 'All events', type: undefined },
  { id: 'break-glass', label: 'Break-glass', type: 'request.break_glass' },
  { id: 'approvals', label: 'Approvals', type: 'feed.approve' },
  { id: 'promotions', label: 'Promotions', type: 'version.promote' },
  { id: 'revocations', label: 'Revocations', type: 'version.revoked' },
] as const

const TONE: Record<string, Tone> = {
  'request.break_glass': 'warn',
  'feed.approve': 'ok',
  'version.promote': 'ok',
  'version.revoked': 'danger',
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
  const type = FILTERS.find((f) => f.id === filter)?.type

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
