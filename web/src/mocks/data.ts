import type { AuditEvent, ScanRun, BlockedStat, Feed, Me, Pkg, Request, RequestDetail, ScanSummary, ScanVerdict, VersionRow } from '../api/client'

/** A request as the mock stores it; responses add `outcome_summary` from the live item versions. */
export type StoredRequest = Omit<RequestDetail, 'outcome_summary'>
import { eveMe } from './users'

/** The mock world's "today"; e2e pins the browser clock to this instant. */
export const MOCK_NOW = '2026-12-08T12:00:00Z'

export const mockMe: Me = {
  subject: 'oidc:alice@example.com',
  display: 'Alice Example',
  kind: 'user',
  groups: ['platform-approvers'],
  approver_feeds: ['dev', 'prod'],
  revoker: false,
}

export const bobMe: Me = { subject: 'oidc:bob@example.com', display: 'Bob Builder', kind: 'user', groups: [], approver_feeds: [], revoker: false }
export const carolMe: Me = {
  subject: 'oidc:carol@example.com',
  display: 'Carol Ops',
  kind: 'user',
  groups: ['dev-approvers'],
  approver_feeds: ['dev'],
  revoker: false,
}
export const secMe: Me = {
  subject: 'oidc:sec@example.com',
  display: 'Sec Incident',
  kind: 'user',
  groups: ['security-incident'],
  approver_feeds: [],
  revoker: true,
}
export const mockUsers: Record<string, Me> = { alice: mockMe, bob: bobMe, carol: carolMe, sec: secMe, eve: eveMe }

export const mockFeeds: Feed[] = [
  { id: 1, name: 'dev', min_release_age_seconds: 0, default_approval_ttl_seconds: 2592000, promotes_from: null, promotion_mode: 'manual', approver_groups: ['platform-approvers', 'dev-approvers'] },
  { id: 2, name: 'prod', min_release_age_seconds: 604800, default_approval_ttl_seconds: 31536000, promotes_from: 'dev', promotion_mode: 'manual', approver_groups: ['platform-approvers'] },
  { id: 3, name: 'infra', min_release_age_seconds: 0, default_approval_ttl_seconds: 31536000, promotes_from: null, promotion_mode: 'manual', approver_groups: ['infra-approvers'] },
]

export const mockPackages: Pkg[] = [
  { id: 1, format: 'terraform', name: 'hashicorp/aws', upstream: 'registry.terraform.io' },
  { id: 2, format: 'terraform', name: 'hashicorp/random', upstream: 'registry.terraform.io' },
  { id: 3, format: 'npm', name: 'lodash', upstream: 'registry.npmjs.org' },
  { id: 4, format: 'npm', name: '@types/node', upstream: 'registry.npmjs.org' },
  { id: 5, format: 'oci', name: 'docker.io/alpine/terragrunt', upstream: 'registry-1.docker.io' },
  { id: 6, format: 'raw', name: 'github.com/tflint/tflint-linux-amd64', upstream: 'github.com' },
  { id: 7, format: 'oci', name: 'docker.io/library/ruby', upstream: 'registry-1.docker.io' },
  { id: 8, format: 'oci', name: 'docker.io/library/node', upstream: 'registry-1.docker.io' },
]

/** Who revoked which version, when and why, by version id (the server reads this from the revoke decision). */
export type Revocation = { revoked_at: string; revoked_by: string | null; reason: string }
export const mockRevocations: Record<number, Revocation> = {
  15: { revoked_at: '2026-09-01T09:00:00Z', revoked_by: 'oidc:sec@example.com', reason: 'Advisory GHSA-xxxx' },
  81: { revoked_at: '2026-12-07T15:20:00Z', revoked_by: 'oidc:dana@example.com', reason: 'out of date' },
}

const D = (n: string) => `sha256:${n.repeat(64).slice(0, 64)}`
let childId = 900
const plat = (arch: string, d: string, variant?: string) => ({ os: 'linux', arch, ...(variant ? { variant } : {}), digest: D(d), version_id: ++childId })

/** Detailed scan runs per version id, newest first; versions not listed derive one run from their summary. */
export const mockScanRuns: Record<number, ScanRun[]> = {
  72: [
    {
      id: 7201,
      version_id: 72,
      scanner: 'trivy',
      status: 'fail',
      summary: '1 critical, 3 high findings',
      digest: D('5d'),
      started_at: '2026-12-05T08:00:00Z',
      finished_at: '2026-12-05T08:02:10Z',
      key_id: 'scanner-2026',
      signed_at: '2026-12-05T08:02:11Z',
      signature_valid: true,
      max_severity: 'critical',
      severity_counts: { critical: 1, high: 3, medium: 2, low: 1, info: 0, unknown: 0 },
      findings_total: 7,
      findings: [
        { id: 'CVE-2026-2201', severity: 'high', title: 'Heap overflow in libyaml', package: 'libyaml-0-2', installed_version: '0.2.5-1', fixed_version: '0.2.5-2', url: 'https://example.com/CVE-2026-2201' },
        { id: 'CVE-2026-2100', severity: 'critical', title: 'OpenSSL remote code execution', package: 'libssl3', installed_version: '3.0.15-1', fixed_version: '3.0.16-1', url: 'https://example.com/CVE-2026-2100' },
        { id: 'CVE-2026-2310', severity: 'low', title: 'Information leak in tzdata parser', package: 'tzdata', installed_version: '2025b-1' },
        { id: 'CVE-2026-2202', severity: 'high', title: 'Use after free in zlib inflate', package: 'zlib1g', installed_version: '1:1.3.dfsg-3', fixed_version: '1:1.3.dfsg-4' },
        { id: 'CVE-2026-2290', severity: 'medium', title: 'Regex DoS in uri gem', package: 'uri', installed_version: '1.0.1', fixed_version: '1.0.3', url: 'https://example.com/CVE-2026-2290' },
        { id: 'CVE-2026-2203', severity: 'high', title: 'Integer overflow in libxml2', package: 'libxml2', installed_version: '2.9.14' },
        { id: 'CVE-2026-2291', severity: 'medium', title: 'Header injection in net-http', package: 'net-http', installed_version: '0.4.1', fixed_version: '0.6.0' },
      ],
      error: null,
    },
    {
      id: 7202,
      version_id: 72,
      scanner: 'osv',
      status: 'error',
      summary: 'osv: database download timed out after 300s',
      digest: D('5d'),
      started_at: '2026-12-05T08:00:00Z',
      finished_at: '2026-12-05T08:05:00Z',
      key_id: null,
      signature_valid: false,
      max_severity: 'unknown',
      severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 },
      findings_total: 0,
      findings: [],
      error: 'osv: database download timed out after 300s',
    },
  ],
}
const ap = (feed: string, at: string, active = true, revoked_at: string | null = null) => ({
  feed,
  approved_at: at,
  promoted_from: null,
  revoked_at,
  active,
})
const scan = (status: ScanSummary['status'], findings: number, max: ScanSummary['max_severity'], summary: string): ScanSummary => ({
  scanner: 'trivy',
  status,
  summary,
  findings,
  max_severity: max,
  finished_at: '2026-12-01T08:00:00Z',
})

export function seedVersions(): VersionRow[] {
  const v = (p: Pkg, id: number, rest: Partial<VersionRow> & { version: string }): VersionRow => ({
    id,
    format: p.format,
    package: p.name,
    state: 'discovered',
    state_changed_at: '2026-11-20T10:00:00Z',
    feeds: [],
    aliases: [],
    scan: null,
    ...rest,
  })
  const [aws, random, lodash, node, oci, raw, ruby, nodeImage] = mockPackages
  return [
    v(aws, 11, {
      version: '5.80.0',
      digest: D('a1'),
      upstream_published_at: '2026-10-10T09:00:00Z',
      state: 'approved',
      expires_at: '2026-12-15T00:00:00Z',
      feeds: [ap('dev', '2026-10-20T09:00:00Z'), ap('prod', '2026-10-25T09:00:00Z')],
      scan: scan('pass', 0, 'unknown', 'no findings'),
    }),
    v(aws, 12, {
      version: '5.81.0',
      digest: D('b2'),
      upstream_published_at: '2026-11-05T09:00:00Z',
      state: 'approved',
      expires_at: '2027-03-01T00:00:00Z',
      feeds: [ap('dev', '2026-11-12T09:00:00Z')],
      aliases: ['latest'],
      scan: scan('warn', 2, 'low', '2 low findings'),
    }),
    v(aws, 13, {
      version: '5.82.0',
      digest: D('c3'),
      upstream_published_at: '2026-12-04T09:00:00Z',
      state: 'needs_review',
      scan: scan('fail', 3, 'critical', '1 critical, 2 high findings'),
    }),
    v(aws, 14, {
      version: '5.79.0',
      digest: D('d4'),
      upstream_published_at: '2026-09-28T09:00:00Z',
      state: 'approved',
      expires_at: '2026-12-20T00:00:00Z',
      feeds: [ap('infra', '2026-10-02T09:00:00Z')],
      scan: scan('pass', 0, 'unknown', 'no findings'),
    }),
    v(aws, 15, {
      version: '5.70.0',
      digest: D('e5'),
      upstream_published_at: '2026-07-01T09:00:00Z',
      state: 'revoked',
      feeds: [ap('prod', '2026-07-10T09:00:00Z', false, '2026-09-01T09:00:00Z')],
      scan: scan('fail', 1, 'high', 'advisory GHSA-xxxx'),
    }),
    v(aws, 16, { version: '5.60.0', upstream_published_at: '2026-04-01T09:00:00Z' }),
    v(lodash, 31, {
      version: '4.17.21',
      digest: D('f6'),
      upstream_published_at: '2021-02-20T09:00:00Z',
      state: 'approved',
      expires_at: '2027-06-01T00:00:00Z',
      feeds: [ap('dev', '2026-06-01T09:00:00Z'), ap('prod', '2026-06-02T09:00:00Z')],
      aliases: ['latest'],
      scan: scan('pass', 0, 'unknown', 'no findings'),
    }),
    v(lodash, 32, {
      version: '4.17.22',
      digest: D('07'),
      upstream_published_at: '2026-12-06T09:00:00Z',
      state: 'needs_review',
      scan: scan('error', 0, 'unknown', 'scanner timed out'),
    }),
    v(oci, 51, {
      version: D('18'),
      digest: D('18'),
      upstream_published_at: '2026-11-18T09:00:00Z',
      state: 'approved',
      expires_at: '2027-02-01T00:00:00Z',
      feeds: [ap('dev', '2026-11-20T09:00:00Z'), ap('prod', '2026-11-22T09:00:00Z')],
      aliases: ['1.9', 'latest'],
      tags: ['1.9', 'latest'],
      display_version: '1.9',
      platforms: [plat('amd64', '1a'), plat('arm64', '1b', 'v8')],
      published_at: '2026-11-18T09:00:00Z',
      published_at_source: 'registry',
      scan: scan('pass', 0, 'unknown', 'no findings'),
    }),
    v(oci, 52, {
      version: D('29'),
      digest: D('29'),
      upstream_published_at: '2026-10-02T09:00:00Z',
      aliases: ['1.8'],
      tags: ['1.8'],
      display_version: '1.8',
      platforms: [plat('amd64', '2a')],
      published_at: '2026-10-02T09:00:00Z',
      published_at_source: 'registry',
    }),
    v(ruby, 71, {
      version: D('4c'),
      digest: D('4c'),
      upstream_published_at: '2026-11-25T09:00:00Z',
      state: 'approved',
      expires_at: '2027-05-01T00:00:00Z',
      feeds: [ap('dev', '2026-11-27T09:00:00Z'), ap('prod', '2026-12-02T09:00:00Z')],
      aliases: ['3.3-slim', '3.3'],
      tags: ['3.3-slim', '3.3'],
      display_version: '3.3-slim',
      platforms: [plat('amd64', '5a'), plat('arm64', '5b', 'v8')],
      published_at: '2026-11-25T09:00:00Z',
      published_at_source: 'registry',
      scan: scan('warn', 4, 'medium', '2 medium, 2 low findings'),
    }),
    v(ruby, 72, {
      version: D('5d'),
      digest: D('5d'),
      upstream_published_at: '2026-12-03T09:00:00Z',
      state: 'approved',
      expires_at: '2027-06-01T00:00:00Z',
      feeds: [ap('dev', '2026-12-05T09:00:00Z')],
      aliases: ['3.4-slim'],
      tags: ['3.4-slim'],
      display_version: '3.4-slim',
      platforms: [plat('amd64', '6a'), plat('arm64', '6b', 'v8')],
      published_at: '2026-12-03T09:00:00Z',
      published_at_source: 'image_config',
      scan: scan('fail', 7, 'critical', '1 critical, 3 high findings'),
    }),
    v(ruby, 73, {
      version: D('6e'),
      digest: D('6e'),
      upstream_published_at: '2026-12-07T09:00:00Z',
      display_version: 'sha256:6e6e6e6e6e6e',
      platforms: [{ os: '', arch: '', digest: D('7a'), version_id: 990 }],
      published_at: '2026-12-07T09:00:00Z',
      published_at_source: 'image_config',
    }),
    v(random, 21, {
      version: '3.6.3',
      digest: D('3a'),
      state: 'rejected',
      upstream_published_at: '2026-11-01T09:00:00Z',
      scan: scan('fail', 1, 'critical', '1 critical finding'),
    }),
    v(node, 41, { version: '22.10.0', upstream_published_at: '2026-11-11T09:00:00Z' }),
    v(node, 42, {
      version: '22.9.0',
      digest: D('42'),
      upstream_published_at: '2026-09-01T09:00:00Z',
      state: 'expired',
      state_changed_at: '2026-12-01T00:00:00Z',
      expires_at: '2026-12-01T00:00:00Z',
      // Expiry leaves the feed row unrevoked, like the server: the version state says it is not served.
      feeds: [ap('dev', '2026-09-03T09:00:00Z')],
    }),
    v(nodeImage, 81, {
      version: D('8a'),
      digest: D('8a'),
      upstream_published_at: '2023-04-25T09:00:00Z',
      state: 'revoked',
      state_changed_at: '2026-12-07T15:20:00Z',
      feeds: [ap('dev', '2025-01-10T09:00:00Z', false, '2026-12-07T15:20:00Z')],
      aliases: ['14'],
      tags: ['14'],
      display_version: '14',
      published_at: '2023-04-25T09:00:00Z',
      published_at_source: 'registry',
    }),
    v(raw, 61, { version: 'v0.54.0', upstream_published_at: '2026-08-11T09:00:00Z' }),
  ]
}

export const versionsOf = (all: VersionRow[], p: Pkg) => all.filter((x) => x.format === p.format && x.package === p.name)

const alice = { subject: 'oidc:alice@example.com', display: 'Alice Example', kind: 'user' as const }
const bob = { subject: 'oidc:bob@example.com', display: 'Bob Builder', kind: 'user' as const }
const carol = { subject: 'oidc:carol@example.com', display: 'Carol Ops', kind: 'user' as const }

type Spec = {
  id: number
  requester: Request['requester']
  status: Request['status']
  feeds: string[]
  created_at: string
  versions: number[]
  itemStatus?: 'pending' | 'approved' | 'rejected'
  /** Per-item statuses of a decided request, with decisions and scan evidence. */
  decided?: ('approved' | 'rejected')[]
  kind?: Request['kind']
  expires_at?: string
}

const specs: Spec[] = [
  { id: 101, requester: bob, status: 'needs_review', feeds: ['prod'], created_at: '2026-12-05T10:00:00Z', versions: [13, 32] },
  { id: 104, requester: carol, status: 'needs_review', feeds: ['prod'], created_at: '2026-12-08T09:30:00Z', versions: [61], kind: 'break_glass' },
  { id: 105, requester: bob, status: 'needs_review', feeds: ['dev'], created_at: '2026-12-02T09:00:00Z', versions: [41], kind: 'seed', expires_at: '2027-06-01T00:00:00Z' },
  { id: 102, requester: carol, status: 'scanning', feeds: ['dev'], created_at: '2026-12-07T15:30:00Z', versions: [52] },
  { id: 103, requester: alice, status: 'open', feeds: ['dev', 'prod'], created_at: '2026-12-08T08:15:00Z', versions: [41] },
  { id: 90, requester: bob, status: 'decided', feeds: ['dev', 'prod'], created_at: '2026-10-18T10:00:00Z', versions: [11, 14, 31], itemStatus: 'approved' },
  { id: 91, requester: carol, status: 'decided', feeds: ['dev'], created_at: '2026-11-10T10:00:00Z', versions: [12], itemStatus: 'approved' },
  { id: 92, requester: carol, status: 'decided', feeds: ['dev'], created_at: '2025-01-09T10:00:00Z', versions: [81], itemStatus: 'approved' },
  { id: 93, requester: bob, status: 'decided', feeds: ['prod'], created_at: '2026-11-30T10:00:00Z', versions: [21], decided: ['rejected'] },
  { id: 94, requester: bob, status: 'decided', feeds: ['prod'], created_at: '2026-11-30T11:00:00Z', versions: [31, 21, 16], decided: ['approved', 'rejected', 'rejected'] },
]

const FINDINGS: Record<number, ScanVerdict['findings']> = {
  21: [{ id: 'CVE-2026-2101', severity: 'critical', title: 'Predictable seed in random_password', fixed_in: '3.6.4' }],
  13: [
    { id: 'CVE-2026-1001', severity: 'critical', title: 'Credential leak in provider', url: 'https://example.com/CVE-2026-1001', fixed_in: '5.82.1' },
    { id: 'CVE-2026-1002', severity: 'high', title: 'Plan file path traversal', url: 'https://example.com/CVE-2026-1002' },
    { id: 'CVE-2026-1003', severity: 'high', title: 'Unchecked redirect' },
  ],
}

export function scanVerdict(vid: number, sc: NonNullable<VersionRow['scan']>): ScanVerdict {
  const signed = sc.status !== 'error'
  return {
    version_id: vid,
    scanner: sc.scanner,
    status: sc.status,
    summary: sc.summary,
    findings: FINDINGS[vid] ?? [],
    started_at: '2026-12-01T07:55:00Z',
    finished_at: sc.finished_at,
    signature: signed ? 'c2ln' : null,
    key_id: signed ? 'ed25519:4796b7e1d2c3b4a5968778695a4b3c2d1e0f1a2b3c4d5e6f708192a3b4c5d6e7' : null,
    signature_valid: signed,
  }
}

const REJECT = { kind: 'reject' as const, rule_ids: ['reject-failed-scan'], reasons: ['scan verdict fail'] }
const REVIEW = { kind: 'needs_review' as const, rule_ids: ['scan-warn-needs-review'], reasons: ['scan verdict requires review'] }

export function buildRequests(all: VersionRow[]): StoredRequest[] {
  return specs.map((s) => ({
    id: s.id,
    requester: s.requester,
    feeds: s.feeds,
    status: s.status,
    kind: s.kind ?? 'normal',
    expires_at: s.expires_at ?? null,
    created_at: s.created_at,
    reason: s.kind === 'break_glass' ? 'INC-4711 prod outage, patched lodash needed now' : 'Needed for the next release',
    items: s.versions.map((vid, i) => ({
      id: s.id * 10 + i,
      status: s.decided?.[i] ?? s.itemStatus ?? 'pending',
      version: all.find((x) => x.id === vid)!,
      outcome: s.decided ? (s.decided[i] === 'rejected' ? REJECT : null) : s.itemStatus ? null : REVIEW,
    })),
    scans: s.versions.flatMap((vid) => {
      const sc = all.find((x) => x.id === vid)?.scan
      if (!sc || (s.status === 'decided' && !s.decided)) return []
      return [scanVerdict(vid, sc)]
    }),
    decisions: (s.decided ?? []).map((st, i) => ({
      id: s.id * 100 + i,
      request_item_id: s.id * 10 + i,
      version_id: s.versions[i],
      kind: st === 'approved' ? ('approve' as const) : ('reject' as const),
      decider: alice,
      feeds: s.feeds,
      reason: st === 'approved' ? 'Clean scan' : 'Critical finding, no fix in this version',
      expires_at: null,
      decided_at: '2026-12-05T09:00:00Z',
    })),
    comments: [],
  }))
}

export const mockBlocked: BlockedStat[] = [
  { feed: 'prod', format: 'npm', package: 'lodash', version: '4.17.22', count: 41, principals: 6, first_at: '2026-12-01T09:00:00Z', last_at: '2026-12-08T10:30:00Z' },
  { feed: 'dev', format: 'terraform', package: 'hashicorp/aws', version: '5.82.0', count: 9, principals: 2, first_at: '2026-12-05T09:00:00Z', last_at: '2026-12-07T16:00:00Z' },
  { feed: 'prod', format: 'oci', package: 'docker.io/alpine/terragrunt', version: '', count: 3, principals: 1, first_at: '2026-12-06T09:00:00Z', last_at: '2026-12-06T09:05:00Z' },
]

const h = (n: number) => n.toString(16).padStart(2, '0').repeat(32)
const ev = (seq: number, at: string, actor: string, action: string, subject: string, data: Record<string, unknown> = {}): AuditEvent => ({
  seq,
  at,
  actor,
  action,
  subject,
  data,
  prev_hash: h(seq - 1),
  hash: h(seq),
})

/** Newest first, like the server. */
export const mockAudit: AuditEvent[] = [
  ev(212, '2026-12-08T09:30:00Z', 'oidc:carol@example.com', 'request.break_glass', 'request:104', { feeds: ['prod'], reason: 'INC-4711 prod outage, patched lodash needed now' }),
  ev(211, '2026-12-08T08:15:00Z', 'oidc:alice@example.com', 'request.create', 'request:103', { feeds: ['dev', 'prod'] }),
  ev(210, '2026-12-07T15:30:00Z', 'oidc:carol@example.com', 'request.create', 'request:102', { feeds: ['dev'] }),
  ev(209, '2026-12-05T10:00:00Z', 'oidc:bob@example.com', 'request.create', 'request:101', { feeds: ['prod'] }),
  ev(208, '2026-12-02T09:00:00Z', 'system:seed', 'request.create', 'request:105', { kind: 'seed' }),
  ev(207, '2026-11-12T09:00:00Z', 'oidc:alice@example.com', 'decision.approve', 'version:12', { feeds: ['dev'], request_item: 91, reason: 'Routine bump' }),
  ev(206, '2026-10-25T09:00:00Z', 'oidc:alice@example.com', 'version.promote', 'version:11', { from: 'dev', to: 'prod' }),
  ev(205, '2026-09-01T09:00:00Z', 'oidc:sec@example.com', 'decision.revoke', 'version:15', { feeds: ['prod'], reason: 'Advisory GHSA-xxxx' }),
]
