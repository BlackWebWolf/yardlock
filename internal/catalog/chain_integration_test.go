//go:build integration

package catalog_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

var chainPath = []string{"sandbox", "staging", "prod"}

// chainRequest files a request for a fresh version that follows the whole chain to prod, in needs_review.
func (h *harness) chainRequest(name string, origins ...string) (core.Request, core.Version) {
	h.t.Helper()
	v := h.version(name)
	v = h.step(v, core.StateDiscovered, core.StateRequested)
	req := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: chainPath, Target: "prod", Reason: "need it",
		OriginRequesters: origins, Items: []core.RequestItem{{VersionID: v.ID}}}))
	v = h.step(v, core.StateRequested, core.StateQuarantined)
	v = h.step(v, core.StateQuarantined, core.StateNeedsReview)
	ok(h.t, h.cat.SetRequestStatus(ctx, req.ID, core.RequestReview))
	return req, v
}

func (h *harness) approveStep(req core.Request, who core.Principal) (core.DecideResult, error) {
	return h.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionApprove, Decider: who, Reason: "ok", At: h.now})
}

func pendingSteps(req core.Request) []string {
	var out []string
	for _, it := range req.Items {
		if it.Status == core.ItemPending {
			out = append(out, it.Feed)
		}
	}
	return out
}

func testRequestChain(t *testing.T, h *harness) {
	run(t, "decided feed by feed, promotion settles the last step", func(t *testing.T) {
		req, v := h.chainRequest("1.0.0")
		if req.Target != "prod" || len(req.Items) != 1 || req.Items[0].Feed != "sandbox" {
			t.Fatalf("created = %+v", req)
		}
		if _, err := h.approveStep(req, requester); !errors.Is(err, core.ErrSelfApproval) {
			t.Fatalf("self approval err = %v", err)
		}
		h.audit.reset()
		must(h.approveStep(req, reviewer))
		got := must(h.cat.GetRequest(ctx, req.ID))
		if !slices.Equal(pendingSteps(got), []string{"staging"}) || !h.served(v, "sandbox") || h.served(v, "staging") {
			t.Fatalf("after sandbox: steps %v", pendingSteps(got))
		}
		if !slices.Contains(h.audit.actions(), "request.advance") {
			t.Fatalf("audit = %v", h.audit.actions())
		}

		// The approvals queue shows each step to that feed's approvers only.
		staging := must2(h.cat.ApprovalQueue(ctx, catalog.QueueQuery{Feeds: []string{"staging"}}))
		sandbox := must2(h.cat.ApprovalQueue(ctx, catalog.QueueQuery{Feeds: []string{"sandbox"}}))
		if len(staging) != 1 || staging[0].Item.Feed != "staging" || len(sandbox) != 0 {
			t.Fatalf("queue staging=%+v sandbox=%+v", staging, sandbox)
		}
		if _, err := h.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionApprove, Decider: reviewer,
			Feeds: []string{"prod"}, Reason: "skip", At: h.now}); !errors.Is(err, core.ErrStepNotOpen) {
			t.Fatalf("approving prod before staging: err = %v", err)
		}

		must(h.approveStep(req, reviewer))
		var from string
		if err := h.pool.QueryRow(ctx, `SELECT f.name FROM feed_versions fv JOIN feeds f ON f.id = fv.promoted_from
			WHERE fv.version_id = $1 AND fv.feed_id = $2`, v.ID, h.feeds["staging"].ID).Scan(&from); err != nil || from != "sandbox" {
			t.Fatalf("staging promoted_from = %q %v", from, err)
		}
		got = must(h.cat.GetRequest(ctx, req.ID))
		if !slices.Equal(pendingSteps(got), []string{"prod"}) || got.Status == core.RequestDecided {
			t.Fatalf("after staging: steps %v status %s", pendingSteps(got), got.Status)
		}

		// An approver's explicit promote is the prod step.
		d := must(h.promote(v, "staging", "prod"))
		got = must(h.cat.GetRequest(ctx, req.ID))
		if len(pendingSteps(got)) != 0 || got.Status != core.RequestDecided || !h.served(v, "prod") {
			t.Fatalf("after promote: %+v", got)
		}
		if !slices.Equal(d.Completed, []core.ID{req.ID}) {
			t.Fatalf("promotion completed %v", d.Completed)
		}
	})

	run(t, "a pipeline's triggering user may not approve any step", func(t *testing.T) {
		h.exec(`INSERT INTO user_identities (provider, subject, email, email_verified, first_seen_at, last_seen_at)
			VALUES ('oidc', $1, 'rev@example.com', true, $2, $2)`, reviewer.Subject, h.now)
		req, _ := h.chainRequest("2.0.0", "email:rev@example.com")
		if _, err := h.approveStep(req, reviewer); !errors.Is(err, core.ErrSelfApproval) {
			t.Fatalf("err = %v", err)
		}
		q := must2(h.cat.ApprovalQueue(ctx, catalog.QueueQuery{Feeds: chainPath, ExcludeRequester: reviewer.Subject, ExcludeEmails: true}))
		if slices.ContainsFunc(q, func(e catalog.QueueEntry) bool { return e.Request.ID == req.ID }) {
			t.Fatal("queue offers the request to its pipeline's user")
		}
	})

	run(t, "expiry lapses the pending later steps", func(t *testing.T) {
		req, v := h.chainRequest("3.0.0")
		must(h.approveStep(req, reviewer))
		h.exec(`UPDATE versions SET expires_at = $2 WHERE id = $1`, v.ID, h.now.Add(-time.Minute))
		must(h.cat.ExpireApprovals(ctx, h.now))
		got := must(h.cat.GetRequest(ctx, req.ID))
		if len(pendingSteps(got)) != 0 || got.Status != core.RequestDecided || got.Items[1].Status != core.ItemRejected {
			t.Fatalf("after expiry: %+v", got)
		}
	})

	run(t, "a rejected later step is the feed's latest decision", func(t *testing.T) {
		req, v := h.chainRequest("3.5.0")
		must(h.approveStep(req, reviewer))
		must(h.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionReject, Decider: reviewer, Reason: "no", At: h.now}))
		if got := must(h.cat.RejectedFeedsForVersion(ctx, v.ID)); !slices.Equal(got, chainPath[1:2]) {
			t.Fatalf("rejected feeds = %v, want %v", got, chainPath[1:2])
		}
	})

	run(t, "target must end the chain", func(t *testing.T) {
		v := h.version("4.0.0")
		if _, err := h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: chainPath, Target: "staging",
			Items: []core.RequestItem{{VersionID: v.ID}}}); !errors.Is(err, core.ErrInvalid) {
			t.Fatalf("err = %v", err)
		}
		if _, err := h.pool.Exec(ctx, `INSERT INTO requests (requester, feeds, target_feed, reason, kind)
			VALUES ('oidc:x', '{sandbox,staging}', 'prod', 'r', 'normal')`); err == nil || !strings.Contains(err.Error(), "requests_target_last_feed") {
			t.Fatalf("constraint: %v", err)
		}
	})
}

func testHeldStep(t *testing.T, h *harness) {
	run(t, "a person cannot approve a step held by the release-age gate", func(t *testing.T) {
		req, _ := h.chainRequest("3.0.0")
		must(h.approveStep(req, reviewer))
		step := must(h.cat.GetRequest(ctx, req.ID)).Items[1]
		until := h.now.Add(24 * time.Hour)
		ok(t, h.cat.SetItemOutcome(ctx, step.ID, core.Outcome{Kind: core.OutcomeHold, Until: &until, RuleIDs: []string{"age"}}))
		if _, err := h.approveStep(req, reviewer); !errors.Is(err, core.ErrHeld) {
			t.Fatalf("err = %v", err)
		}
		if got := must(h.cat.GetRequest(ctx, req.ID)); !slices.Equal(pendingSteps(got), []string{"staging"}) {
			t.Fatalf("refused approval changed the steps: %v", pendingSteps(got))
		}
		must(h.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionApprove, Decider: core.SystemPrincipal,
			Reason: "hold ended", At: h.now}))
	})

	run(t, "a held step can be rejected, and approved once the hold has passed", func(t *testing.T) {
		req, _ := h.chainRequest("3.1.0")
		must(h.approveStep(req, reviewer))
		step := must(h.cat.GetRequest(ctx, req.ID)).Items[1]
		past := h.now.Add(-time.Minute)
		ok(t, h.cat.SetItemOutcome(ctx, step.ID, core.Outcome{Kind: core.OutcomeHold, Until: &past}))
		must(h.approveStep(req, reviewer))

		req2, _ := h.chainRequest("3.2.0")
		must(h.approveStep(req2, reviewer))
		step2 := must(h.cat.GetRequest(ctx, req2.ID)).Items[1]
		until := h.now.Add(time.Hour)
		ok(t, h.cat.SetItemOutcome(ctx, step2.ID, core.Outcome{Kind: core.OutcomeHold, Until: &until}))
		must(h.cat.Decide(ctx, core.DecideInput{RequestID: req2.ID, Kind: core.DecisionReject, Decider: reviewer, Reason: "no", At: h.now}))
	})
}
