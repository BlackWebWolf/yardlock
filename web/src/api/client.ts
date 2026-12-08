import createClient from 'openapi-fetch'
import type { components, paths } from './schema'

export type Schemas = components['schemas']
export type Format = Schemas['Format']
export type Pkg = Schemas['Package']
export type Version = Schemas['Version']
export type Principal = Schemas['Principal']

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
