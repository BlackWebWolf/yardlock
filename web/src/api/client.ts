import createClient from 'openapi-fetch'
import type { components, paths } from './schema'

export type Schemas = components['schemas']
export type Format = Schemas['Format']
export type Pkg = Schemas['Package']
export type Version = Schemas['Version']
export type Principal = Schemas['Principal']
export type Me = Schemas['Me']
export type Feed = Schemas['Feed']
export type FeedApproval = Schemas['FeedApproval']
export type Request = Schemas['Request']
export type RequestDetail = Schemas['RequestDetail']
export type RequestStatus = Schemas['RequestStatus']

export type ScanSummary = Schemas['ScanSummary']

export type Platform = Schemas['Platform']
export type VersionActions = Schemas['VersionActions']
export type VersionRow = Version
export type ScanRun = Schemas['ScanRun']
export type ScanFindingDetail = Schemas['ScanFinding']
export type SeverityCounts = ScanRun['severity_counts']

/**
 * Scanner coverage of a verdict or outcome (F11, not in the schema yet). When present, a pass that ran only
 * `integrity` is not a vulnerability pass.
 */
export type ScanCoverage = { scanners_ran?: string[]; scanners_required?: string[] }
export type RequestKind = Schemas['RequestKind']
export type QueueItem = Schemas['QueueItem']
export type PromotableVersion = Schemas['PromotableVersion']
export type ParseResult = Schemas['ParseResult']
export type ScanRunSummary = Schemas['ScanRunSummary']
export type BlockedStat = Schemas['BlockedStat']
export type VersionPreflight = Schemas['VersionPreflight']
export type FeedPreflightState = VersionPreflight['feeds'][number]['state']

export const FORMATS: readonly Format[] = ['terraform', 'npm', 'oci', 'raw', 'go', 'terraform-module', 'helm']

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public requestId?: string,
    public refused: Schemas['Error']['refused_items'] = undefined,
  ) {
    super(message)
    this.name = 'ApiError'
  }
}

export function makeClient(origin: string = window.location.origin) {
  // Late-bound fetch: openapi-fetch otherwise captures globalThis.fetch at creation, before MSW patches it.
  return createClient<paths>({
    baseUrl: `${origin}/api/v1`,
    credentials: 'same-origin',
    fetch: (req) => globalThis.fetch(req),
  })
}

const client = makeClient()

type Result<T> = { data?: T; error?: unknown; response: Response }

function unwrap<T>({ data, error, response }: Result<T>): T {
  if (error !== undefined || data === undefined) {
    const e = (error ?? {}) as Partial<Schemas['Error']>
    throw new ApiError(response.status, e.code ?? 'internal', e.message ?? response.statusText, e.request_id, e.refused_items)
  }
  return data
}

export async function searchPackages(q: string, format?: Format, signal?: AbortSignal) {
  const query: { q?: string; format?: Format } = {}
  if (q) query.q = q
  if (format) query.format = format
  return unwrap(await client.GET('/packages', { params: { query }, signal }))
}

export async function listPackageVersions(format: Format, name: string, signal?: AbortSignal) {
  return unwrap(
    await client.GET('/packages/{format}/{name}/versions', { params: { path: { format, name } }, signal }),
  )
}

export async function listAllPackageVersions(format: Format, name: string, signal?: AbortSignal) {
  const items: VersionRow[] = []
  let cursor: string | undefined
  do {
    const r = unwrap(
      await client.GET('/packages/{format}/{name}/versions', {
        params: { path: { format, name }, query: { limit: 500, cursor } },
        signal,
      }),
    )
    items.push(...r.items)
    cursor = r.next_cursor
  } while (cursor)
  return items
}

/** What requesting this version into these feeds would run into; reads the catalog only, never upstream. */
export async function resolveVersion(format: Format, name: string, version: string, feeds: string[], signal?: AbortSignal) {
  return unwrap(
    await client.GET('/packages/{format}/{name}/versions/resolve', {
      params: { path: { format, name }, query: { version, ...(feeds.length ? { feed: feeds } : {}) } },
      signal,
    }),
  )
}

export async function revokeVersion(id: number, reason: string) {
  return unwrap(
    await client.POST('/versions/{id}/revoke', {
      params: { path: { id } },
      body: { reason },
      headers: { 'X-Yardlock-CSRF': '1' },
    }),
  )
}

export type ScanVerdict = Schemas['ScanVerdict']
export type Finding = Schemas['Finding']
export type RequestItem = Schemas['RequestItem']
export type Comment = Schemas['Comment']
export type VersionRef = Schemas['VersionRef']
export type DecideRequest = Schemas['DecideRequest']

const CSRF = { 'X-Yardlock-CSRF': '1' }

export async function listRequests(status: RequestStatus[], signal?: AbortSignal) {
  return queryRequests({ status }, signal)
}

export async function queryRequests(
  opts: { status?: RequestStatus[]; mine?: boolean; feed?: string } = {},
  signal?: AbortSignal,
): Promise<Request[]> {
  const query: { status?: RequestStatus[]; requester?: string; feed?: string; limit: number } = { limit: 200 }
  if (opts.status?.length) query.status = opts.status
  if (opts.mine) query.requester = 'me'
  if (opts.feed) query.feed = opts.feed
  return unwrap(await client.GET('/requests', { params: { query }, signal })).items
}

export async function getRequest(id: number, signal?: AbortSignal) {
  return unwrap(await client.GET('/requests/{id}', { params: { path: { id } }, signal }))
}

export async function createRequest(items: VersionRef[], feeds: string[], reason: string, kind?: RequestKind, target?: string) {
  const body = { items, feeds, reason, ...(kind ? { kind } : {}), ...(target ? { target } : {}) }
  return unwrap(await client.POST('/requests', { body, headers: CSRF }))
}

// FileReader rather than Blob.arrayBuffer(): the latter is missing in jsdom.
const readBytes = (file: Blob) =>
  new Promise<ArrayBuffer>((resolve, reject) => {
    const r = new FileReader()
    r.onload = () => resolve(r.result as ArrayBuffer)
    r.onerror = () => reject(r.error)
    r.readAsArrayBuffer(file)
  })

/** Server-side parse of a lock file or manifest; creates nothing. Sends the raw bytes with the file name in the query. */
export async function parseLockfile(file: File, signal?: AbortSignal): Promise<ParseResult> {
  const bytes = await readBytes(file)
  return unwrap(
    await client.POST('/requests/parse', {
      params: { query: { filename: file.name } },
      // The generated body type is the binary placeholder `string`; the serializer passes the bytes through.
      body: bytes as unknown as string,
      bodySerializer: (b) => b,
      headers: { ...CSRF, 'Content-Type': 'application/octet-stream' },
      signal,
    }),
  )
}

export async function approvalQueue(signal?: AbortSignal): Promise<QueueItem[]> {
  const items: QueueItem[] = []
  let cursor: string | undefined
  do {
    const r = unwrap(await client.GET('/approvals/queue', { params: { query: { limit: 500, cursor } }, signal }))
    items.push(...r.items)
    cursor = r.next_cursor
  } while (cursor)
  return items
}

export async function promotableVersions(feed: string, signal?: AbortSignal): Promise<PromotableVersion[]> {
  return unwrap(await client.GET('/approvals/promotable', { params: { query: { feed, limit: 500 } }, signal })).items
}

export async function expiringStats(withinDays: number, signal?: AbortSignal): Promise<Version[]> {
  return unwrap(await client.GET('/stats/expiring', { params: { query: { within: `${withinDays}d`, limit: 100 } }, signal })).items
}

export async function failedScans(sinceDays: number, signal?: AbortSignal): Promise<ScanRunSummary[]> {
  const since = new Date(Date.now() - sinceDays * 86_400_000).toISOString()
  return unwrap(await client.GET('/stats/scans', { params: { query: { status: ['fail', 'error'], since, limit: 50 } }, signal })).items
}

export async function blockedStats(sinceDays: number, signal?: AbortSignal): Promise<BlockedStat[]> {
  const since = new Date(Date.now() - sinceDays * 86_400_000).toISOString()
  return unwrap(await client.GET('/stats/blocked', { params: { query: { since, limit: 20 } }, signal })).items
}

export async function decideRequest(id: number, body: DecideRequest) {
  return unwrap(await client.POST('/requests/{id}/decision', { params: { path: { id } }, body, headers: CSRF }))
}

export async function addComment(id: number, body: string) {
  return unwrap(await client.POST('/requests/{id}/comments', { params: { path: { id } }, body: { body }, headers: CSRF }))
}

/** A promotion the target feed's policy or release-age gate does not approve comes back (202) as a review request. */
export type PromoteResult = { pending: false } | { pending: true; request: RequestDetail }

export async function promoteVersion(id: number, feed: string, reason?: string): Promise<PromoteResult> {
  const res = await client.POST('/versions/{id}/promote', { params: { path: { id } }, body: { feed, reason }, headers: CSRF })
  const data = unwrap(res)
  return res.response.status === 202 ? { pending: true, request: data as RequestDetail } : { pending: false }
}

export function promoteNotice(label: string, feed: string, r: PromoteResult): string {
  return r.pending
    ? `${label} needs review before entering ${feed}: sent as request #${r.request.id}.`
    : `${label} promoted to ${feed}.`
}

export async function listFeeds(signal?: AbortSignal) {
  return unwrap(await client.GET('/feeds', { signal })).items
}

export async function listVersionScans(id: number, signal?: AbortSignal): Promise<ScanRun[]> {
  const items: ScanRun[] = []
  let cursor: string | undefined
  do {
    const r = unwrap(
      await client.GET('/versions/{id}/scans', { params: { path: { id }, query: { findings_limit: 50, limit: 100, cursor } }, signal }),
    )
    items.push(...r.items)
    cursor = r.next_cursor
  } while (cursor)
  return items
}

export async function listScanFindings(id: number, scan: number, cursor: string, signal?: AbortSignal) {
  return unwrap(await client.GET('/versions/{id}/scans/{scan}/findings', { params: { path: { id, scan }, query: { cursor, limit: 100 } }, signal }))
}

export type AuditEvent = Schemas['AuditEvent']

export async function listAuditEvents(type: string | undefined, signal?: AbortSignal): Promise<AuditEvent[]> {
  const r = unwrap(await client.GET('/audit/events', { params: { query: { type, limit: 100 } }, signal }))
  if (typeof r === 'string') throw new ApiError(500, 'internal', 'expected JSON, got CSV')
  return r.items
}

/** Every matching audit event as CSV, oldest first; dates are whole UTC days, `to` inclusive. */
export function auditCSVURL(type: string | undefined, from: string, to: string) {
  const q = new URLSearchParams({ format: 'csv' })
  if (type) q.set('type', type)
  if (from) q.set('from', `${from}T00:00:00Z`)
  if (to) q.set('to', new Date(Date.parse(`${to}T00:00:00Z`) + 86_400_000).toISOString().replace('.000Z', 'Z'))
  return `/api/v1/audit/events?${q}`
}

export type SessionInfo =Schemas['SessionList']['sessions'][number]

export async function listMySessions(signal?: AbortSignal) {
  return unwrap(await client.GET('/me/sessions', { signal })).sessions
}

export async function revokeMySessions() {
  const { error, response } = await client.POST('/me/sessions/revoke-all', { headers: CSRF })
  if (!response.ok) {
    const e = (error ?? {}) as Partial<Schemas['Error']>
    throw new ApiError(response.status, e.code ?? 'internal', e.message ?? response.statusText, e.request_id)
  }
}

export type UsageRow = Schemas['UsageRow']
export type FeedChange = Schemas['FeedChange']

/** Where a package is used: served pulls by version, feed and client since `sinceDays` ago. */
export async function packageUsage(format: Format, name: string, sinceDays: number, signal?: AbortSignal) {
  return unwrap(
    await client.GET('/packages/{format}/{name}/usage', {
      params: { path: { format, name }, query: { since: `${sinceDays}d` } },
      signal,
    }),
  )
}

/** What changed in a feed in the last `sinceDays` days, oldest first. */
export async function feedChanges(feed: string, sinceDays: number, signal?: AbortSignal): Promise<{ items: FeedChange[] }> {
  const r = unwrap(
    await client.GET('/feeds/{feed}/changes', { params: { path: { feed }, query: { since: `${sinceDays}d` } }, signal }),
  )
  if (typeof r === 'string') throw new ApiError(500, 'internal', 'expected JSON, got CSV')
  return r
}

/** Download links; the browser sends the session cookie, so they work as plain anchors. */
export function sbomURL(feed: string) {
  return `/api/v1/feeds/${encodeURIComponent(feed)}/sbom`
}

export function changesCSVURL(feed: string, sinceDays: number) {
  return `/api/v1/feeds/${encodeURIComponent(feed)}/changes?since=${sinceDays}d&format=csv`
}
