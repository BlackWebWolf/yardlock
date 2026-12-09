# ADR 0004: Version state machine

Status: accepted (amended T01b: global expiry)

## Context
Approval logic spread across handlers drifts. The lifecycle in docs/product.md must be enforced in
one place and be auditable.

## Decision
`versions.state` follows `core.AllowedTransition`:
discovered -> requested -> quarantined -> approved | needs_review | rejected;
needs_review -> approved | rejected; approved -> expired | revoked;
rejected | expired -> requested (re-request); revoked is terminal.
`Catalog.Transition` takes the expected `From` state (optimistic check, `ErrConflict` on race) and
writes an audit event in the same transaction.

Expiry is global. `versions.expires_at` is the single expiry of a version's approval:
- Set when the version enters `approved`: the decision's explicit `expires_at` if given, otherwise
  `approved_at` + the shortest `default_approval_ttl` among the decision's target feeds
  (`core.DefaultExpiry`, earliest wins; NULL if no target feed has a TTL).
- Per-feed approval rows (`feed_versions`) carry no expiry of their own; they only record which
  feeds the version was approved/promoted into and per-feed revocation. Later direct feed approvals
  never extend `expires_at`. A promotion is the exception: it resets `expires_at` to the promotion
  time plus the target feed's default expiry, capped by the `expires_at` of the requests that approved
  the version (ADR 0007, ADR 0010; F09).
- When `now >= expires_at` the expire job transitions approved -> expired, and the version stops
  being served from every feed at once.

Served in feed F = state `approved` AND (`expires_at` IS NULL OR now < `expires_at`) AND an
unrevoked `feed_versions` row for F (`Version.Servable` + `FeedApproval.Active`).

## Consequences
- The DB CHECK only validates state names; transition legality lives in Go (one table, tested).
- One expiry per version: no per-feed lapses to reason about, and `expired` means the same thing
  everywhere. A request targeting sandbox+prod together gets the shortest default (30 days); promoting
  a sandbox approval to staging/prod resets the clock to that feed's default (365 days).
- Revoked is terminal so a compromised release cannot be quietly re-approved. `POST /requests` therefore
  refuses a revoked version (409 `version_revoked`, whole request) and the pipeline rejects any item it finds on
  one (rule `version.revoked`); an item is never left waiting on a state that cannot advance.
  The request form asks `GET /packages/{format}/{name}/versions/resolve` first, so a revoked version is shown as
  terminal before anyone writes a justification; the 409 stays as the backstop.
