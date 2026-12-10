package core

import "testing"

func TestSummariseOutcome(t *testing.T) {
	ok := ItemNow{ItemApproved, StateApproved}
	rej := ItemNow{ItemRejected, StateRejected}
	pend := ItemNow{ItemPending, StateNeedsReview}
	queued := ItemNow{ItemPending, StateQuarantined}
	revoked := ItemNow{ItemApproved, StateRevoked}
	expired := ItemNow{ItemApproved, StateExpired}
	cases := []struct {
		name   string
		status RequestStatus
		items  []ItemNow
		want   OutcomeSummary
	}{
		{"all approved", RequestDecided, []ItemNow{ok, ok}, OutcomeSummary{State: OutcomeApproved, Total: 2, Approved: 2}},
		{"only item rejected", RequestDecided, []ItemNow{rej}, OutcomeSummary{State: OutcomeRejected, Total: 1, Rejected: 1}},
		{"mixed", RequestDecided, []ItemNow{ok, rej, rej}, OutcomeSummary{State: OutcomePartlyApproved, Total: 3, Approved: 1, Rejected: 2}},
		{"pending in review", RequestReview, []ItemNow{ok, pend}, OutcomeSummary{State: OutcomeInReview, Total: 2, Approved: 1, Pending: 1}},
		{"scanning", RequestScanning, []ItemNow{queued}, OutcomeSummary{State: OutcomeScanning, Total: 1, Pending: 1}},
		{"one reviewable", RequestScanning, []ItemNow{queued, pend}, OutcomeSummary{State: OutcomeInReview, Total: 2, Pending: 2}},
		{"request in review", RequestReview, []ItemNow{queued}, OutcomeSummary{State: OutcomeInReview, Total: 1, Pending: 1}},
		{"approved then revoked", RequestDecided, []ItemNow{revoked}, OutcomeSummary{State: OutcomeRevoked, Total: 1, Revoked: 1}},
		{"approved then expired", RequestDecided, []ItemNow{expired}, OutcomeSummary{State: OutcomeLapsed, Total: 1, Lapsed: 1}},
		{"one still in force", RequestDecided, []ItemNow{ok, revoked}, OutcomeSummary{State: OutcomePartlyApproved, Total: 2, Approved: 1, Revoked: 1}},
		{"rejected and revoked", RequestDecided, []ItemNow{rej, revoked}, OutcomeSummary{State: OutcomeRejected, Total: 2, Rejected: 1, Revoked: 1}},
		{"cancelled", RequestCancelled, []ItemNow{pend}, OutcomeSummary{State: OutcomeCancelled, Total: 1, Pending: 1}},
	}
	for _, c := range cases {
		if got := SummariseOutcome(c.status, c.items); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}
