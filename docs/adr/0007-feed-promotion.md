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
- Promotion resets the global expiry to now + the target feed's default expiry (ADR 0004); it cannot bring back an expired or
  revoked version; it only follows one hop (prod is reached from sandbox via staging).
- Direct approval into any feed through a normal request and review remains possible.
- Self-approval rules do not apply to promotion (there is no request), but promoting into a feed
  requires membership of that feed's approver group: promoting into prod needs prod-approver rights,
  the same as a direct prod approval. Auto promotion runs as `system:policy`.

## Consequences
- Prod sees only digests that already soaked in staging, unless someone deliberately requests
  prod directly; both paths are visible in the audit log.
- "No new findings" depends on rescans of approved versions; without them auto promotion only
  checks age.
- A version that keeps getting promoted keeps getting a fresh expiry; one left in sandbox lapses
  after 30 days.

## Addendum (security review 2026-12, decisions 2026-12-09)
- F09: promotion (manual and auto) re-checks the target feed before approving: its release-age gate
  (`min_release_age`; unknown publish time fails it) and its policy over the version's latest verdicts,
  verified per ADR 0006 (unsigned or re-bound = `error`). Only `auto_approve` promotes. Review, hold or
  reject turn the promotion into a pending item of a new request in the target feed, filed by the
  promoter (so a second approver decides); an open one is reused, and auto promotion never re-files one a
  person rejected. Rejecting it leaves the version approved in the source feed.
- F09: the expiry reset is capped: min(now + target default, earliest `expires_at` of the requests that
  approved the version). A request cap is never lifted by promotion.
- F05: a pipeline may promote into a `require_protected_ref` feed (`YARDLOCK_REQUIRE_PROTECTED_REF_FEEDS`,
  default staging and prod) only from a protected ref; the CI context is recorded in `version.promote`.
