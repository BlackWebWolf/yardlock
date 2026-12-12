import { FORMATS, type Feed, type Finding, type Me, type Request, type Schemas, type VersionRef, type VersionRow } from '../api/client'

export const isOwn = (r: Pick<Request, 'requester'>, me: Me | null) => !!me && r.requester.subject === me.subject

/** The feeds a decision on the item approves: its chain step, or every feed of a request filed before chains. */
export const itemFeeds = (r: Pick<Request, 'feeds'>, it?: { feed?: string | null }): string[] => (it?.feed ? [it.feed] : r.feeds)

/** Mirrors the server: decisions need approval rights on every feed decided, and never on one's own request. */
export function canDecide(r: Pick<Request, 'requester' | 'feeds'>, me: Me | null, it?: { feed?: string | null }): boolean {
  const feeds = itemFeeds(r, it)
  return !!me && !isOwn(r, me) && feeds.length > 0 && feeds.every((f) => me.approver_feeds.includes(f))
}

/** Feeds the version could be promoted into: the user approves them, it holds an active approval in the source and none yet. */
export function promotionTargets(v: VersionRow, feeds: Feed[], me: Me | null): Feed[] {
  if (!me || v.state !== 'approved') return []
  const active = new Set((v.feeds ?? []).filter((f) => f.active).map((f) => f.feed))
  return feeds.filter(
    (f) => f.promotes_from && active.has(f.promotes_from) && !active.has(f.name) && me.approver_feeds.includes(f.name),
  )
}

const SEVERITY = ['unknown', 'info', 'low', 'medium', 'high', 'critical']
export function maxSeverity(findings: Pick<Finding, 'severity'>[]): string {
  return findings.reduce((m, f) => (SEVERITY.indexOf(f.severity) > SEVERITY.indexOf(m) ? f.severity : m), 'none')
}

export type ParsedLines = { items: VersionRef[]; errors: string[] }

/** Parses `format package version` lines; blank lines and `#` comments are skipped. */
export function parseBatch(text: string): ParsedLines {
  const items: VersionRef[] = []
  const errors: string[] = []
  text.split('\n').forEach((raw, i) => {
    const line = raw.trim()
    if (!line || line.startsWith('#')) return
    const parts = line.split(/\s+/)
    const format = FORMATS.find((f) => f === parts[0])
    if (parts.length !== 3) errors.push(`Line ${i + 1}: expected "format package version"`)
    else if (!format) errors.push(`Line ${i + 1}: unknown format "${parts[0]}"`)
    else items.push({ format, package: parts[1], version: parts[2] })
  })
  return { items, errors }
}

export type OutcomeSummary = Schemas['OutcomeSummary']
type ItemNow = { status: Schemas['RequestItem']['status']; version: { state: Schemas['VersionState'] } }

/** Mirrors core.SummariseOutcome; used when a server predates `outcome_summary`. */
export function summariseOutcome(status: Request['status'], items: ItemNow[]): OutcomeSummary {
  const s: OutcomeSummary = { state: 'in_review', total: items.length, approved: 0, rejected: 0, pending: 0, revoked: 0, lapsed: 0 }
  let reviewable = status === 'needs_review'
  for (const it of items) {
    if (it.status === 'pending') {
      s.pending++
      if (!['discovered', 'requested', 'quarantined'].includes(it.version.state)) reviewable = true
    } else if (it.status === 'rejected') s.rejected++
    else if (it.version.state === 'approved') s.approved++
    else if (it.version.state === 'revoked') s.revoked++
    else s.lapsed++
  }
  if (status === 'cancelled') s.state = 'cancelled'
  else if (s.pending > 0 || s.total === 0) s.state = reviewable ? 'in_review' : 'scanning'
  else if (s.approved === s.total) s.state = 'approved'
  else if (s.approved > 0) s.state = 'partly_approved'
  else if (s.rejected > 0) s.state = 'rejected'
  else if (s.revoked > 0) s.state = 'revoked'
  else s.state = 'lapsed'
  return s
}

export const outcomeOf = (r: Pick<Request, 'status' | 'items'> & { outcome_summary?: OutcomeSummary }): OutcomeSummary =>
  r.outcome_summary ?? summariseOutcome(r.status, r.items)

export function outcomeLabel(o: OutcomeSummary): string {
  switch (o.state) {
    case 'partly_approved':
      return `partly approved: ${o.approved} of ${o.total}`
    case 'approved':
      return o.total > 1 ? `approved: all ${o.total}` : 'approved'
    case 'in_review':
      return o.total > 1 && o.pending < o.total ? `in review: ${o.pending} of ${o.total} left` : 'in review'
    case 'lapsed':
      return 'approval lapsed'
    default:
      return o.state.replace(/_/g, ' ')
  }
}
