import { mockFeeds, mockUsers, seedVersions } from '../mocks/data'
import { canDecide, maxSeverity, parseBatch, promotionTargets } from './requests'

describe('parseBatch', () => {
  it('parses lines, skipping blanks and comments', () => {
    expect(parseBatch('# deps\n\nnpm lodash 4.17.21\n  oci   docker.io/a/b   sha256:abc  ')).toEqual({
      items: [
        { format: 'npm', package: 'lodash', version: '4.17.21' },
        { format: 'oci', package: 'docker.io/a/b', version: 'sha256:abc' },
      ],
      errors: [],
    })
  })
  it('reports bad format and wrong field counts with line numbers', () => {
    expect(parseBatch('pip x 1\nnpm y').errors).toEqual(['Line 1: unknown format "pip"', 'Line 2: expected "format package version"'])
  })
})

describe('canDecide', () => {
  const r = { requester: { subject: 'oidc:bob@example.com', kind: 'user' as const }, feeds: ['dev', 'prod'] }
  it('needs approver rights on every feed and not being the requester', () => {
    expect(canDecide(r, mockUsers.alice)).toBe(true)
    expect(canDecide(r, mockUsers.carol)).toBe(false)
    expect(canDecide(r, mockUsers.bob)).toBe(false)
    expect(canDecide({ ...r, requester: { subject: mockUsers.alice.subject, kind: 'user' } }, mockUsers.alice)).toBe(false)
    expect(canDecide(r, null)).toBe(false)
  })
})

describe('maxSeverity', () => {
  it('picks the highest, none when empty', () => {
    expect(maxSeverity([{ severity: 'low' }, { severity: 'critical' }, { severity: 'high' }])).toBe('critical')
    expect(maxSeverity([])).toBe('none')
  })
})

describe('promotionTargets', () => {
  it('requires an active source approval, no target approval and target approver rights', () => {
    const v = seedVersions().find((x) => x.id === 12)! // approved in dev only
    expect(promotionTargets(v, mockFeeds, mockUsers.alice).map((f) => f.name)).toEqual(['prod'])
    expect(promotionTargets(v, mockFeeds, mockUsers.carol)).toEqual([])
    const both = seedVersions().find((x) => x.id === 11)!
    expect(promotionTargets(both, mockFeeds, mockUsers.alice)).toEqual([])
  })
})
