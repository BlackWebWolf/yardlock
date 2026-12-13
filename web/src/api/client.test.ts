import { http, HttpResponse } from 'msw'
import { server } from '../test-setup'
import { ApiError, listPackageVersions, searchPackages } from './client'

describe('api client', () => {
  it('passes q and format and returns typed items', async () => {
    const r = await searchPackages('lodash', 'npm')
    expect(r.items.map((p) => p.name)).toEqual(['lodash'])
  })

  it('omits empty filters', async () => {
    let seen = ''
    server.use(
      http.get('*/api/v1/packages', ({ request }) => {
        seen = new URL(request.url).search
        return HttpResponse.json({ items: [] })
      }),
    )
    await searchPackages('')
    expect(seen).toBe('')
  })

  it('encodes package names containing slashes', async () => {
    const r = await listPackageVersions('terraform', 'hashicorp/aws')
    expect(r.items[0]?.package).toBe('hashicorp/aws')
  })

  it('maps error bodies to ApiError', async () => {
    const err = await listPackageVersions('npm', 'nope').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect(err).toMatchObject({ status: 404, code: 'not_found' })
  })

  it('falls back to internal on non-JSON errors', async () => {
    server.use(http.get('*/api/v1/packages', () => new HttpResponse('boom', { status: 502 })))
    await expect(searchPackages('x')).rejects.toMatchObject({ status: 502, code: 'internal' })
  })
})
