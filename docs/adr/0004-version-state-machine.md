# ADR 0004: Version state machine

Status: accepted

## Context
Approval logic spread across handlers drifts. The lifecycle in docs/product.md must be enforced in
one place and be auditable.

## Decision
`versions.state` follows `core.AllowedTransition`:
discovered -> requested -> quarantined -> approved | needs_review | rejected;
needs_review -> approved | rejected; approved -> expired | revoked;
rejected | expired -> requested (re-request); revoked is terminal.
`Catalog.Transition` takes the expected `From` state (optimistic check, `ErrConflict` on race) and
writes an audit event in the same transaction. Per-feed visibility is separate: `feed_versions` rows
with `expires_at`/`revoked_at`. Served = state `approved` AND an active feed row.

## Consequences
- The DB CHECK only validates state names; transition legality lives in Go (one table, tested).
- A version is globally approved once; feeds add their own expiry. Global `expired` is set when the
  last feed approval lapses (open question: or never, and keep expiry purely per feed).
- Revoked is terminal so a compromised release cannot be quietly re-approved.
