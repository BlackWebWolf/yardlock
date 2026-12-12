package core

import (
	"fmt"
	"slices"
)

// VersionState is the global lifecycle of a version (docs/product.md).
// Per-feed visibility is FeedApproval; one feed's approval lapsing or being
// revoked does not change VersionState.
type VersionState string

const (
	StateDiscovered  VersionState = "discovered"
	StateRequested   VersionState = "requested"
	StateQuarantined VersionState = "quarantined"
	StateNeedsReview VersionState = "needs_review"
	StateApproved    VersionState = "approved"
	StateRejected    VersionState = "rejected"
	StateExpired     VersionState = "expired"
	StateRevoked     VersionState = "revoked"
)

var allowedTransitions = map[VersionState][]VersionState{
	StateDiscovered:  {StateRequested},
	StateRequested:   {StateQuarantined},
	StateQuarantined: {StateApproved, StateNeedsReview, StateRejected},
	StateNeedsReview: {StateApproved, StateRejected},
	StateApproved:    {StateExpired, StateRevoked},
	// Re-requesting a rejected or lapsed version starts a fresh review (and a scan unless the pipeline reuses recent verdicts).
	StateRejected: {StateRequested},
	StateExpired:  {StateRequested},
	StateRevoked:  {},
}

func AllStates() []VersionState {
	return []VersionState{StateDiscovered, StateRequested, StateQuarantined, StateNeedsReview,
		StateApproved, StateRejected, StateExpired, StateRevoked}
}

func (s VersionState) Valid() bool {
	_, ok := allowedTransitions[s]
	return ok
}

func (s VersionState) Servable() bool { return s == StateApproved }

func AllowedTransition(from, to VersionState) bool {
	return slices.Contains(allowedTransitions[from], to)
}

func CheckTransition(from, to VersionState) error {
	if !AllowedTransition(from, to) {
		return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, from, to)
	}
	return nil
}
