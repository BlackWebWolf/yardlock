import type { BlockedStat, Feed, Me, Pkg, Request, RequestDetail, ScanSummary, ScanVerdict, VersionRow } from '../api/client'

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
export const mockUsers: Record<string, Me> = { alice: mockMe, bob: bobMe, carol: carolMe, sec: secMe }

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
]

const D = (n: string) => `sha256:${n.repeat(64).slice(0, 64)}`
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
  const [aws, random, lodash, node, oci, raw] = mockPackages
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
      scan: scan('pass', 0, 'unknown', 'no findings'),
    }),
    v(oci, 52, { version: D('29'), digest: D('29'), upstream_published_at: '2026-10-02T09:00:00Z', aliases: ['1.8'] }),
    v(random, 21, { version: '3.6.3', digest: D('3a'), state: 'rejected', upstream_published_at: '2026-11-01T09:00:00Z' }),
    v(node, 41, { version: '22.10.0', upstream_published_at: '2026-11-11T09:00:00Z' }),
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
]

const FINDINGS: Record<number, ScanVerdict['findings']> = {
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
    signature_valid: signed,
  }
}

export function buildRequests(all: VersionRow[]): RequestDetail[] {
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
      status: s.itemStatus ?? 'pending',
      version: all.find((x) => x.id === vid)!,
      outcome: s.itemStatus ? null : { kind: 'needs_review' as const, rule_ids: ['scan-warn-needs-review'], reasons: ['scan verdict requires review'] },
    })),
    scans: s.versions.flatMap((vid) => {
      const sc = all.find((x) => x.id === vid)?.scan
      if (!sc || s.status === 'decided') return []
      return [scanVerdict(vid, sc)]
    }),
    decisions: [],
    comments: [],
  }))
}

export const mockBlocked: BlockedStat[] = [
  { feed: 'prod', format: 'npm', package: 'lodash', version: '4.17.22', count: 41, principals: 6, first_at: '2026-12-01T09:00:00Z', last_at: '2026-12-08T10:30:00Z' },
  { feed: 'dev', format: 'terraform', package: 'hashicorp/aws', version: '5.82.0', count: 9, principals: 2, first_at: '2026-12-05T09:00:00Z', last_at: '2026-12-07T16:00:00Z' },
  { feed: 'prod', format: 'oci', package: 'docker.io/alpine/terragrunt', version: '', count: 3, principals: 1, first_at: '2026-12-06T09:00:00Z', last_at: '2026-12-06T09:05:00Z' },
]
