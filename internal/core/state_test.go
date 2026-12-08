package core

import "testing"

func TestAllowedTransition(t *testing.T) {
	cases := []struct {
		from, to VersionState
		ok       bool
	}{
		{StateDiscovered, StateRequested, true},
		{StateRequested, StateQuarantined, true},
		{StateQuarantined, StateApproved, true},
		{StateQuarantined, StateNeedsReview, true},
		{StateNeedsReview, StateApproved, true},
		{StateApproved, StateRevoked, true},
		{StateApproved, StateExpired, true},
		{StateDiscovered, StateApproved, false},
		{StateRequested, StateApproved, false},
		{StateRejected, StateApproved, false},
		{StateRevoked, StateRequested, false},
		{StateApproved, StateApproved, false},
	}
	for _, c := range cases {
		if got := AllowedTransition(c.from, c.to); got != c.ok {
			t.Errorf("%s -> %s = %v, want %v", c.from, c.to, got, c.ok)
		}
	}
	for _, s := range AllStates() {
		if !s.Valid() {
			t.Errorf("%s not valid", s)
		}
	}
}
