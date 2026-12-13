import { mockFeeds, mockUsers, seedVersions } from '../mocks/data'
import { canDecide, maxSeverity, outcomeLabel, outcomeOf, parseBatch, promotionTargets, summariseOutcome } from './requests'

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

describe('request outcome', () => {
  type It = Parameters<typeof summariseOutcome>[1][number]
  const it_ = (status: It['status'], state: It['version']['state']): It => ({ status, version: { state } })
  const ok = it_('approved', 'approved')
  const rej = it_('rejected', 'rejected')
  const cases: [string, Parameters<typeof summariseOutcome>[0], It[], string, string][] = [
    ['all approved', 'decided', [ok], 'approved', 'approved'],
    ['all of several approved', 'decided', [ok, ok, ok], 'approved', 'approved: all 3'],
    ['only item rejected', 'decided', [rej], 'rejected', 'rejected'],
    ['mixed', 'decided', [ok, rej, rej], 'partly_approved', 'partly approved: 1 of 3'],
    ['pending review', 'needs_review', [ok, it_('pending', 'needs_review')], 'in_review', 'in review: 1 of 2 left'],
    ['scanning', 'scanning', [it_('pending', 'quarantined')], 'scanning', 'scanning'],
    ['revoked since', 'decided', [it_('approved', 'revoked')], 'revoked', 'revoked'],
    ['expired since', 'decided', [it_('approved', 'expired')], 'lapsed', 'approval lapsed'],
    ['cancelled', 'cancelled', [it_('pending', 'needs_review')], 'cancelled', 'cancelled'],
  ]
  it.each(cases)('%s', (_, status, items, state, label) => {
    const o = summariseOutcome(status, items)
    expect(o.state).toBe(state)
    expect(outcomeLabel(o)).toBe(label)
  })

  it('prefers the server summary', () => {
    const server = { state: 'rejected' as const, total: 1, approved: 0, rejected: 1, pending: 0, revoked: 0, lapsed: 0 }
    expect(outcomeOf({ status: 'decided', items: [], outcome_summary: server })).toBe(server)
  })
})
