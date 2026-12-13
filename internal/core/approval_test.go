package core

import (
	"testing"
	"time"
)

func TestHumanRejection(t *testing.T) {
	person := Principal{Subject: "oidc:bob", Kind: PrincipalUser}
	token := Principal{Subject: "token:ops", Kind: PrincipalToken}
	d := func(k DecisionKind, p Principal) Decision { return Decision{Kind: k, Decider: p} }
	cases := []struct {
		name string
		ds   []Decision
		want bool
	}{
		{"none", nil, false},
		{"system reject only", []Decision{d(DecisionReject, SystemPrincipal)}, false},
		{"person reject", []Decision{d(DecisionReject, person)}, true},
		{"token reject", []Decision{d(DecisionReject, token)}, true},
		{"person reject, later system approve", []Decision{d(DecisionReject, person), d(DecisionApprove, SystemPrincipal)}, true},
		{"person reject, later person approve", []Decision{d(DecisionReject, person), d(DecisionApprove, person)}, false},
		{"person reject, later person promotion", []Decision{d(DecisionReject, person), d(DecisionPromotion, person)}, false},
		{"person approve, later person reject", []Decision{d(DecisionApprove, person), d(DecisionReject, token)}, true},
		{"person reject, later revoke", []Decision{d(DecisionReject, person), d(DecisionRevoke, person)}, true},
	}
	for _, c := range cases {
		if got := HumanRejection(c.ds) != nil; got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestCurrentVerdicts(t *testing.T) {
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	scans := []ScanVerdict{
		{Scanner: "old", Status: VerdictPass, FinishedAt: at.Add(-VerdictReuseWindow - time.Hour)},
		{Scanner: "reused", Status: VerdictPass, FinishedAt: at.Add(-time.Hour)},
		{Scanner: "new", Status: VerdictPass, FinishedAt: at.Add(time.Hour)},
	}
	got := CurrentVerdicts(scans, Version{RequestedAt: &at})
	if len(got) != 2 || got[0].Scanner != "new" || got[1].Scanner != "reused" {
		t.Fatalf("got %+v", got)
	}
	if got := CurrentVerdicts(scans, Version{}); len(got) != 3 {
		t.Fatalf("without RequestedAt: %+v", got)
	}
}
