//go:build integration

package catalog_test

import (
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func testSnapshot(t *testing.T, h *harness) {
	open := h.version("1.0.0")
	open = h.step(open, core.StateDiscovered, core.StateRequested)
	must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod", "staging"},
		Items: []core.RequestItem{{VersionID: open.ID}}}))

	approved := h.version("2.0.0")
	approved = h.step(approved, core.StateDiscovered, core.StateRequested)
	exp := t0.Add(5 * 24 * time.Hour)
	req := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"}, Kind: core.RequestSeed,
		ExpiresAt: &exp, Items: []core.RequestItem{{VersionID: approved.ID}}}))
	h.setState(approved, core.StateNeedsReview)
	must(h.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionApprove, Decider: reviewer, Reason: "ok"}))

	h.now = t0.Add(3 * time.Hour)
	s := must(h.cat.Snapshot(ctx, 7*24*time.Hour))
	got := map[string]time.Duration{}
	for _, r := range s.Requests {
		if r.Count != 1 {
			t.Errorf("%+v: count %d", r, r.Count)
		}
		got[r.Status+"/"+r.Feed] = r.OldestAge
	}
	if len(got) != 2 || got["open/prod"] != 3*time.Hour || got["open/staging"] != 3*time.Hour {
		t.Fatalf("requests = %+v (the decided seed must not count; a two-feed request counts in both)", s.Requests)
	}
	if s.Versions["approved"] != 1 || s.Versions["requested"] != 1 {
		t.Fatalf("versions = %v", s.Versions)
	}
	if s.Expiring != 1 {
		t.Fatalf("expiring = %d", s.Expiring)
	}
	if s = must(h.cat.Snapshot(ctx, time.Hour)); s.Expiring != 0 {
		t.Fatalf("expiring within 1h = %d", s.Expiring)
	}
}
