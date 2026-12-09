package core

import (
	"context"
	"slices"
	"time"
)

// FeedChangedChannel is the Postgres NOTIFY channel written in the same transaction as every change to
// what a feed serves (approval, promotion, revoke, expiry, blob promotion completing). The payload is
// JSON {"version_id":N,"package_id":N}. Adapters that cache metadata must invalidate on it.
const FeedChangedChannel = "yardlock_feed_changed"

// DecideInput decides request items in one transaction. Items must belong to the request; empty = all pending items.
type DecideInput struct {
	RequestID ID
	ItemIDs   []ID
	Kind      DecisionKind // approve or reject
	Decider   Principal
	Feeds     []string // approve scope, subset of the request's feeds; empty = all of them
	ExpiresAt *time.Time
	Reason    string
	At        time.Time
}

type ItemDecision struct {
	Decision Decision
	Item     RequestItem
	Version  Version // state after the decision
}

type DecideResult struct {
	Request Request // after the decision
	Items   []ItemDecision
}

type RevokeInput struct {
	VersionID ID
	Actor     Principal
	Reason    string
	At        time.Time
}

type RevokeResult struct {
	Decision Decision
	Version  Version
}

// ApprovalFlow is the atomic form of decide and revoke: decision, state transition, feed approvals,
// item status, audit events and the follow-up promote job commit together or not at all.
// Racing deciders on one item: exactly one wins, the others get ErrConflict.
type ApprovalFlow interface {
	Decide(ctx context.Context, in DecideInput) (DecideResult, error)
	// Revoke moves an approved version to revoked and closes all its feed approvals; callers fire
	// the revocation notification from the result.
	Revoke(ctx context.Context, in RevokeInput) (RevokeResult, error)
}

// AutoDecider is the policy-driven form of Decide: a quarantined version passes through needs_review
// inside the same transaction as the decision, so nothing is left half-approved. Decider must be
// SystemPrincipal; an item that is already decided yields ErrConflict.
type AutoDecider interface {
	AutoDecide(ctx context.Context, in DecideInput) (DecideResult, error)
}

// LatestVerdicts keeps the newest run of every scanner.
func LatestVerdicts(scans []ScanVerdict) []ScanVerdict {
	var out []ScanVerdict
	for i := len(scans) - 1; i >= 0; i-- {
		if !slices.ContainsFunc(out, func(x ScanVerdict) bool { return x.Scanner == scans[i].Scanner }) {
			out = append(out, scans[i])
		}
	}
	return out
}

// AutoApproveAllowed re-asserts the policy guarantee: never approve without a verdict, or past a fail or error.
func AutoApproveAllowed(verdicts []ScanVerdict) bool {
	return len(verdicts) > 0 && !slices.ContainsFunc(verdicts, func(s ScanVerdict) bool {
		return s.Status != VerdictPass && s.Status != VerdictWarn
	})
}
