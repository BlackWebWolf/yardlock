# ADR 0010: Request kinds and request expiry

Status: accepted

## Context
Seeding the catalog from what is already in use (T38) put `[yardlock-seed expires=DATE]` into the
request reason because requests had no kind or expiry. Teams also need an emergency path during an
incident that is visibly different from routine requests, without weakening four-eyes review.

## Decision
- Requests carry `kind`: `normal` (default), `seed` or `break_glass`, and an optional `expires_at`.
- `expires_at` is an upper bound on the global expiry (ADR 0004) of approvals from that request,
  whatever its kind: approval expiry = min(request `expires_at`, decider/policy expiry or the earliest
  target-feed default). It can only shorten an approval, never extend it past the feed default.
  Seed plans set it to the plan expiry.
- `break_glass` requires a non-blank reason (API and DB check). It is flagged by a separate
  `request.break_glass` audit event next to `request.create` and a `request.break_glass`
  notification. It still needs a decision by an approver of every target feed who is not the
  requester: no self-approval, no bypass of approval groups or scans. Faster handling (e.g. a
  release-age waiver) would be a separate, explicit policy decision.

## Consequences
- Seed and emergency requests are filterable in the UI and audit (`GET /audit/events?type=...`).
- Existing rows default to `normal` with no request expiry; behaviour is unchanged for them.

## Addendum (2026-12-12): seed gate and renewal

Seeding an existing lockfile into staging or prod sent every package to a person (bump kind `new` matches no
auto rule), and every approval left every feed a year later with no bulk way to extend it.

- Policy rules may match the request kind: `when: {kind: [seed]}` (`normal`, `seed`, `break_glass`). A `seed`
  request counts as `seed` only when the target feed's gate admits it, otherwise it is evaluated as `normal`:

  ```yaml
  feeds:
    prod:
      seed: {groups: [yardlock-seeders], until: 2027-01-31}
  ```

  `groups`: the requester held one of them when filing (`requests.requester_groups`, recorded at creation
  and in the `request.create` audit event of seed requests). `until`: the request was filed before the end
  of that UTC day (or before an RFC 3339 time). Set at least one; a feed without `seed` admits nothing.
  The gate only chooses which rule matches: required checks, the verdict invariants (only all-pass
  auto-approves), the release-age rules and no self-approval on items sent to review all still apply.
  `examples/policy/standard.yaml` has a `seed-baseline` rule (past the age gate, pass, at most medium
  findings) and a commented gate: uncomment it for the import, remove it afterwards.
- Renewal: the jobs role runs a renewal job (`YARDLOCK_RENEWAL_EVERY`, default 1h) that puts versions
  approved in a feed whose expiry falls within `YARDLOCK_RENEWAL_WINDOW` (default 720h, `0` = off) into
  that feed's one open request of kind `renewal` (requester `system:renewal`), filing one when none is
  open. Approving an item sets the version's expiry to decision time + the feed default TTL (it never
  shortens it), audits `version.renew`, and fetches nothing. Policy never decides renewal items. A version
  already pending, or renewed or declined within the last window, is not filed again; items whose version
  expired or was revoked meanwhile are rejected so the request can close. Feeds without a default TTL get
  no renewals. Request caps (`expires_at`, e.g. of a seed plan) from before the latest renewal no longer
  bound promotions.
- `POST /requests` refuses `kind: renewal`.
