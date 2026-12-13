import schema from '../api/schema.d.ts?raw'
import { statusTone } from '../components/ui/StatusChip'
import * as tables from './tones'
import { SEVERITY, TONES, type Tone } from './tones'

/** Unions in the generated schema that are not statuses, verdicts or outcomes. */
const NOT_STATUS_NAMES = new Set(['code', 'action', 'Format', 'RequestKind', 'promotion_mode', 'published_at_source', 'sources', 'Severity', 'format', 'severity', 'notify_at', 'revoke_at'])
const NOT_STATUS_VALUES = new Set(['user|pipeline|token|system', 'oidc|google'])

const EXPECTED: Record<string, Tone> = {
  approved: 'ok',
  auto_approve: 'ok',
  approve: 'ok',
  promotion: 'ok',
  promoted: 'ok',
  pass: 'ok',
  rejected: 'danger',
  reject: 'danger',
  revoked: 'danger',
  revoke: 'danger',
  fail: 'danger',
  error: 'danger',
  needs_review: 'warn',
  in_review: 'warn',
  pending: 'warn',
  hold: 'warn',
  warn: 'warn',
  partly_approved: 'warn',
  expired: 'warn',
  lapsed: 'warn',
  open: 'neutral',
  scanning: 'neutral',
  decided: 'neutral',
  cancelled: 'neutral',
  discovered: 'neutral',
  requested: 'neutral',
  quarantined: 'neutral',
  unknown: 'neutral',
  requestable: 'neutral',
  held: 'warn',
  evaluating: 'neutral',
  waiting: 'neutral',
  stopped: 'neutral',
}

function schemaUnions(): { name: string; values: string[] }[] {
  const out: { name: string; values: string[] }[] = []
  const re = /^\s*"?([A-Za-z_]+)"?\??: \(?((?:"[^"]+"|null)(?: \| (?:"[^"]+"|null))+)\)?(?:\[\])?;/gm
  for (const m of schema.matchAll(re)) {
    const values = [...m[2].matchAll(/"([^"]+)"/g)].map((v) => v[1])
    out.push({ name: m[1], values })
  }
  return out
}

describe('status tones', () => {
  const unions = schemaUnions()
  const statusUnions = unions.filter((u) => !NOT_STATUS_NAMES.has(u.name) && !NOT_STATUS_VALUES.has(u.values.join('|')))

  it('finds the enums in the generated types', () => {
    const names = new Set(statusUnions.map((u) => u.name))
    for (const n of ['VersionState', 'RequestStatus', 'RequestOutcome', 'OutcomeKind', 'status', 'state', 'kind']) expect(names).toContain(n)
  })

  it.each(statusUnions.flatMap((u) => u.values.map((v) => [`${u.name}.${v}`, v])))('%s has an explicit tone', (_, value) => {
    expect(TONES, `add "${value}" to a table in lib/tones.ts`).toHaveProperty(value)
    expect(EXPECTED, `decide the tone of "${value}" in this test`).toHaveProperty(value)
    expect(statusTone(value)).toBe(EXPECTED[value])
  })

  it('gives every severity a tone', () => {
    const sev = unions.find((u) => u.name === 'Severity')!.values
    for (const s of sev) expect(SEVERITY).toHaveProperty(s)
    expect(SEVERITY.critical[0]).toBe('danger')
  })

  it('means the same in every table', () => {
    const seen: Record<string, string> = {}
    for (const t of Object.values(tables)) {
      if (typeof t !== 'object' || t === TONES || t === SEVERITY) continue
      for (const [k, look] of Object.entries(t as Record<string, readonly string[]>)) {
        const key = look.join('/')
        if (seen[k]) expect(key, k).toBe(seen[k])
        seen[k] = key
      }
    }
  })

  it('never defaults an unknown word to green', () => {
    expect(statusTone('something_new')).toBe('neutral')
    expect(statusTone('decided')).toBe('neutral')
  })
})
