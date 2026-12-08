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
