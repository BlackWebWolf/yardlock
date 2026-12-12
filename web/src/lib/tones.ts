import type { FeedPreflightState, Schemas } from '../api/client'
import type { IconName } from '../components/ui/Icon'

/** ok = good for the requester; danger = rejected/revoked/fail; warn = needs attention; neutral = a fact, not an outcome. */
export type Tone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral' | 'accent'
export type Look = readonly [Tone, IconName]

const OK: Look = ['ok', 'checkCircle']
const REJECTED: Look = ['danger', 'xCircle']
const REVOKED: Look = ['danger', 'ban']
const REVIEW: Look = ['warn', 'clock']
const EXPIRED: Look = ['warn', 'hourglass']

export const VERSION_STATE: Record<Schemas['VersionState'], Look> = {
  discovered: ['neutral', 'circle'],
  requested: ['neutral', 'clock'],
  quarantined: ['neutral', 'loader'],
  needs_review: REVIEW,
  approved: OK,
  rejected: REJECTED,
  expired: EXPIRED,
  revoked: REVOKED,
}

export const REQUEST_STATUS: Record<Schemas['RequestStatus'], Look> = {
  open: ['neutral', 'dot'],
  scanning: ['neutral', 'loader'],
  needs_review: REVIEW,
  decided: ['neutral', 'circle'],
  cancelled: ['neutral', 'x'],
}

export const REQUEST_OUTCOME: Record<Schemas['RequestOutcome'], Look> = {
  scanning: ['neutral', 'loader'],
  in_review: REVIEW,
  approved: OK,
  partly_approved: ['warn', 'alert'],
  rejected: REJECTED,
  revoked: REVOKED,
  lapsed: EXPIRED,
  cancelled: ['neutral', 'x'],
}

export const ITEM_STATUS: Record<Schemas['RequestItem']['status'], Look> = {
  pending: REVIEW,
  approved: OK,
  rejected: REJECTED,
}

export const POLICY_OUTCOME: Record<Schemas['OutcomeKind'], Look> = {
  auto_approve: OK,
  needs_review: REVIEW,
  hold: REVIEW,
  reject: REJECTED,
}

export const SCAN_STATUS: Record<Schemas['ScanVerdict']['status'], Look> = {
  pass: OK,
  warn: ['warn', 'alert'],
  fail: REJECTED,
  error: ['danger', 'octagon'],
}

export const DECISION_KIND: Record<Schemas['Decision']['kind'], Look> = {
  approve: OK,
  promotion: OK,
  reject: REJECTED,
  revoke: REVOKED,
}

export const FEED_CHANGE: Record<Schemas['FeedChange']['change'], Look> = {
  approved: OK,
  promoted: ['ok', 'promote'],
  rejected: REJECTED,
  revoked: REVOKED,
  expired: EXPIRED,
}

export const PREFLIGHT_STATE: Record<FeedPreflightState, Look> = {
  unknown: ['neutral', 'info'],
  requestable: ['neutral', 'info'],
  pending: REVIEW,
  approved: OK,
  rejected: REJECTED,
  expired: EXPIRED,
  revoked: REVOKED,
}

export const CHAIN_STEP: Record<Schemas['ChainStep']['state'], Look> = {
  approved: OK,
  evaluating: ['neutral', 'loader'],
  held: REVIEW,
  in_review: REVIEW,
  rejected: REJECTED,
  waiting: ['neutral', 'circle'],
  stopped: ['neutral', 'x'],
}

export const SEVERITY: Record<Schemas['Severity'], Look> = {
  critical: ['danger', 'alert'],
  high: ['danger', 'alert'],
  medium: ['warn', 'alert'],
  low: ['neutral', 'info'],
  info: ['neutral', 'info'],
  unknown: ['neutral', 'info'],
}

/** Every enum above under one key space; a word means the same in each (enforced by tones.test.ts). */
export const TONES: Record<string, Look> = {
  ...VERSION_STATE,
  ...REQUEST_STATUS,
  ...REQUEST_OUTCOME,
  ...ITEM_STATUS,
  ...POLICY_OUTCOME,
  ...SCAN_STATUS,
  ...DECISION_KIND,
  ...PREFLIGHT_STATE,
  ...FEED_CHANGE,
  ...CHAIN_STEP,
}
