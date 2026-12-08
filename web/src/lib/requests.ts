import { FORMATS, type Feed, type Finding, type Me, type Request, type VersionRef, type VersionRow } from '../api/client'

export const isOwn = (r: Pick<Request, 'requester'>, me: Me | null) => !!me && r.requester.subject === me.subject

/** Mirrors the server: decisions need approval rights on every target feed, and never on one's own request. */
export function canDecide(r: Pick<Request, 'requester' | 'feeds'>, me: Me | null): boolean {
  return !!me && !isOwn(r, me) && r.feeds.length > 0 && r.feeds.every((f) => me.approver_feeds.includes(f))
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
