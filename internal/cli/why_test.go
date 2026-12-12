package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func TestWhy(t *testing.T) {
	h := newHarness(t)
	id := h.cat.add(core.FormatNPM, "left-pad", "1.3.0", core.StateApproved)
	h.cat.approvals[id] = []core.FeedApproval{{FeedID: 3, FeedName: "prod", VersionID: id, ApprovedAt: t0}}
	until := t0.Add(7 * 24 * time.Hour)
	rq, err := h.cat.CreateRequest(context.Background(), core.Request{Requester: core.Principal{Subject: "token:alice"},
		Feeds: []string{"staging"}, Items: []core.RequestItem{{VersionID: id}}})
	if err != nil {
		t.Fatal(err)
	}
	h.cat.requests[rq.ID].Items[0].Outcome = &core.Outcome{Kind: core.OutcomeHold, Until: &until,
		Reasons: []string{"release age 7d not reached (published 2026-12-08)"}}
	gone := h.cat.add(core.FormatNPM, "event-stream", "3.3.6", core.StateRevoked)
	h.cat.decisions = append(h.cat.decisions, core.Decision{VersionID: gone, Kind: core.DecisionRevoke,
		Decider: core.Principal{Subject: "token:bob"}, Reason: "malicious flatmap-stream dependency", DecidedAt: t0})

	var all strings.Builder
	for _, args := range [][]string{
		{"why", "npm", "left-pad", "1.3.0", "--feed", "prod,staging", "--feed", "sandbox"},
		{"why", "npm", "never-seen", "1.0.0", "--feed", "prod"},
		{"why", "npm", "event-stream", "3.3.6", "--feed", "prod"},
	} {
		all.WriteString("$ yardlock " + strings.Join(args, " ") + "\n" + h.ok("alice", args...) + "\n")
	}
	golden(t, "why.golden.txt", strings.ReplaceAll(all.String(), h.srv.URL, "http://SERVER"))

	if code, _, errw := h.run("alice", "why", "npm", "left-pad", "1.3.0"); code != ExitUsage || !strings.Contains(errw, "--feed") {
		t.Fatalf("no feed: exit %d %s", code, errw)
	}
	if code, _, _ := h.run("alice", "why", "pypi", "x", "1", "--feed", "prod"); code != ExitUsage {
		t.Fatalf("unknown format: exit %d", code)
	}
}
