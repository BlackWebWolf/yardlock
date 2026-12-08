# ADR 0007: Feed promotion

Status: accepted

## Context
Teams try a version in sandbox, then staging, then prod. Re-scanning and re-reviewing the same
pinned digest at every step adds delay and no evidence; approving straight into prod skips the
soak. Per-feed approval rows exist already (ADR 0003, ADR 0004).

## Decision
- Each feed has an optional `promotes_from` (feed id). Seed: staging <- sandbox, prod <- staging.
- Promotion = one action that approves an `approved` version into the target feed because it holds
  an active (unrevoked) approval in the target's `promotes_from` feed. No new scan, no new review.
- Each promotion is its own `Decision` with kind `promotion`, `source_feed`, a single target in
  `feeds`, no `request_item_id`, and an audit event (`version.promote`) in the same transaction
  (`Catalog.Promote`).
- Policy per target feed: `promotion_mode` `manual` (a person or pipeline promotes) or `auto`
  (job `feed_promote` promotes once the version has been in the source feed for
  `promotion_min_age` with no new findings since it entered; decider is `system:policy`).
- Promotion does not extend the global expiry (ADR 0004); it cannot bring back an expired or
  revoked version; it only follows one hop (prod is reached from sandbox via staging).
- Direct approval into any feed through a normal request and review remains possible.
- Self-approval rules do not apply to promotion (there is no request), but who may promote into a
  feed is an authorisation decision (T-auth): promoting into prod should need prod-approver rights.

## Consequences
- Prod sees only digests that already soaked in staging, unless someone deliberately requests
  prod directly; both paths are visible in the audit log.
- "No new findings" depends on rescans of approved versions; without them auto promotion only
  checks age.
- Because expiry is global, a sandbox-only approval (30 days) promoted to prod still expires after
  30 days.
