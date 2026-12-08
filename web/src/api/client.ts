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

// The server adds `scan` to listPackageVersions items but the spec does not describe it yet (API gap).
export type ScanSummary = {
  scanner: string
  status: 'pass' | 'warn' | 'fail' | 'error'
  summary?: string
  findings: number
  max_severity: string
  finished_at: string
}
export type VersionRow = Version & { scan?: ScanSummary | null }

export const FORMATS: readonly Format[] = ['terraform', 'npm', 'oci', 'raw']

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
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
    throw new ApiError(response.status, e.code ?? 'internal', e.message ?? response.statusText)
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
    items.push(...(r.items as VersionRow[]))
    cursor = r.next_cursor
  } while (cursor)
  return items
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

export async function listRequests(status: RequestStatus[], signal?: AbortSignal) {
  return unwrap(await client.GET('/requests', { params: { query: { status, limit: 200 } }, signal })).items
}

export async function getRequest(id: number, signal?: AbortSignal) {
  return unwrap(await client.GET('/requests/{id}', { params: { path: { id } }, signal }))
}
