package core

// RequestOutcome is what a request means for its requester; RequestStatus is only its lifecycle.
type RequestOutcome string

const (
	OutcomeScanning       RequestOutcome = "scanning"
	OutcomeInReview       RequestOutcome = "in_review"
	OutcomeApproved       RequestOutcome = "approved"
	OutcomePartlyApproved RequestOutcome = "partly_approved"
	OutcomeRejected       RequestOutcome = "rejected"
	OutcomeRevoked        RequestOutcome = "revoked"
	OutcomeLapsed         RequestOutcome = "lapsed"
	OutcomeCancelled      RequestOutcome = "cancelled"
)

// OutcomeSummary counts items by what they mean now: Approved is approved and still in force; an approved
// item whose version was since revoked counts as Revoked, and one no longer approved for another reason as Lapsed.
type OutcomeSummary struct {
	State                                               RequestOutcome
	Total, Approved, Rejected, Pending, Revoked, Lapsed int
}

// ItemNow is one request item with its version's current state.
type ItemNow struct {
	Status       ItemStatus
	VersionState VersionState
}

func SummariseOutcome(status RequestStatus, items []ItemNow) OutcomeSummary {
	s := OutcomeSummary{Total: len(items)}
	reviewable := status == RequestReview
	for _, it := range items {
		switch {
		case it.Status == ItemPending:
			s.Pending++
			switch it.VersionState {
			case StateDiscovered, StateRequested, StateQuarantined:
			default:
				reviewable = true
			}
		case it.Status == ItemRejected:
			s.Rejected++
		case it.VersionState == StateApproved:
			s.Approved++
		case it.VersionState == StateRevoked:
			s.Revoked++
		default:
			s.Lapsed++
		}
	}
	switch {
	case status == RequestCancelled:
		s.State = OutcomeCancelled
	case s.Pending > 0 || s.Total == 0:
		if reviewable {
			s.State = OutcomeInReview
		} else {
			s.State = OutcomeScanning
		}
	case s.Approved == s.Total:
		s.State = OutcomeApproved
	case s.Approved > 0:
		s.State = OutcomePartlyApproved
	case s.Rejected > 0:
		s.State = OutcomeRejected
	case s.Revoked > 0:
		s.State = OutcomeRevoked
	default:
		s.State = OutcomeLapsed
	}
	return s
}
