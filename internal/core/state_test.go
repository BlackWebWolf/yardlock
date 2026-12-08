package core

import (
	"testing"
	"time"
)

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
		{StateExpired, StateRequested, true},
		{StateExpired, StateApproved, false},
		{StateRejected, StateRequested, true},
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

func TestVersionServableGlobalExpiry(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Second), now.Add(time.Hour)
	cases := []struct {
		state VersionState
		exp   *time.Time
		ok    bool
	}{
		{StateApproved, nil, true},
		{StateApproved, &future, true},
		{StateApproved, &past, false},
		{StateApproved, &now, false},
		{StateExpired, &future, false},
		{StateRevoked, nil, false},
	}
	for _, c := range cases {
		if got := (Version{State: c.state, ExpiresAt: c.exp}).Servable(now); got != c.ok {
			t.Errorf("%s exp=%v servable=%v, want %v", c.state, c.exp, got, c.ok)
		}
	}
}

func TestDefaultExpiryEarliestWins(t *testing.T) {
	at := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	prod := Feed{Name: "prod", DefaultApprovalTTL: 365 * 24 * time.Hour}
	sandbox := Feed{Name: "sandbox", DefaultApprovalTTL: 30 * 24 * time.Hour}
	none := Feed{Name: "x"}
	if got := DefaultExpiry(at, []Feed{prod, sandbox}); got == nil || !got.Equal(at.Add(30*24*time.Hour)) {
		t.Errorf("prod+sandbox = %v, want +30d", got)
	}
	if got := DefaultExpiry(at, []Feed{prod}); got == nil || !got.Equal(at.Add(365*24*time.Hour)) {
		t.Errorf("prod = %v, want +365d", got)
	}
	if got := DefaultExpiry(at, []Feed{none}); got != nil {
		t.Errorf("no ttl = %v, want nil", got)
	}
}
