//go:build integration

package pipeline_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/pipeline"
	"github.com/BlackWebWolf/yardlock/internal/policy"
)

var person = core.Principal{Subject: "oidc:bob", Kind: core.PrincipalUser}

// openPolicy auto-approves a passing scan except in staging, which always goes to review.
func openPolicy(t *testing.T) core.PolicyEngine {
	t.Helper()
	rs, errs := policy.CompileFile([]byte(`
required_scanners: {npm: [integrity], oci: [integrity], terraform: [integrity], raw: [integrity], go: [integrity], terraform-module: [integrity], helm: [integrity]}
rules:
  - {id: staging-review, when: {feed: [staging]}, action: review}
  - {id: open, when: {scan: {status: [pass]}}, action: auto-approve}
default: {action: review}
`))
	if errs != nil {
		t.Fatal(errs)
	}
	return policy.NewEngine(rs, policy.Options{})
}

func (e *env) requestFor(v core.Version, feed string) core.Request {
	e.t.Helper()
	r, err := e.cat.CreateRequest(ctx, core.Request{Requester: core.Principal{Subject: "token:dev"}, Feeds: []string{feed},
		Items: []core.RequestItem{{VersionID: v.ID}}})
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *env) decide(r core.Request, kind core.DecisionKind) {
	e.t.Helper()
	if _, err := e.cat.Decide(ctx, core.DecideInput{RequestID: r.ID, Kind: kind, Decider: person, Reason: "looked at it", At: time.Now()}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) request2(r core.Request) core.Request {
	e.t.Helper()
	got, err := e.cat.GetRequest(ctx, r.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return got
}

// queuedEvaluations lists the items EnqueueEvaluations picks for newly stored verdicts.
func (e *env) queuedEvaluations() []core.ID {
	e.t.Helper()
	var ids []core.ID
	if _, err := e.cat.EnqueueEvaluations(ctx, 100, func(_ context.Context, _ pgx.Tx, it core.RequestItem) error {
		ids = append(ids, it.ID)
		return nil
	}); err != nil {
		e.t.Fatal(err)
	}
	return ids
}

func TestPipelineReviews(t *testing.T) {
	e := setup(t)
	e.p = pipeline.New(pipeline.Config{Store: e.cat, Adapters: map[core.Format]core.FormatAdapter{core.FormatRaw: e.ad},
		Policy: openPolicy(t), Queue: e.q, Notifier: e.n, Hooks: e.h, VerifyScan: func(core.ScanVerdict) bool { return true }})
	timeout := func(r core.Request) {
		t.Helper()
		late := pipeline.New(pipeline.Config{Store: e.cat, Policy: openPolicy(t), Queue: e.q, Notifier: e.n, Hooks: e.h,
			VerifyScan: func(core.ScanVerdict) bool { return true }, ScanTimeout: time.Nanosecond})
		time.Sleep(time.Millisecond)
		if err := late.HandleEvaluate(ctx, e.job(core.JobEvaluate, r)); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("a second request joins the open review", func(t *testing.T) {
		r1, v := e.request("staging")
		e.fetch(r1)
		e.scannedAs(v, core.VerdictPass, "integrity=pass")
		e.evaluate(r1)
		if e.state(v) != core.StateNeedsReview {
			t.Fatalf("state = %s", e.state(v))
		}
		r2 := e.requestFor(v, "staging")
		e.fetch(r2)
		notes := len(e.n.got)
		e.evaluate(r2)
		got := e.request2(r2)
		if got.Status != core.RequestReview || got.Items[0].Outcome == nil || got.Items[0].Outcome.Kind != core.OutcomeNeedsReview ||
			!slices.Contains(got.Items[0].Outcome.RuleIDs, "staging-review") {
			t.Fatalf("second request %+v outcome %+v", got, got.Items[0].Outcome)
		}
		if len(e.n.got) != notes+1 || e.n.got[notes].Kind != core.NotifyNeedsReview || e.n.got[notes].RequestID != r2.ID {
			t.Fatalf("notifications = %+v", e.n.got[notes:])
		}
	})

	t.Run("a second request in another feed is decided by that feed's policy", func(t *testing.T) {
		r1, v := e.request("staging")
		e.fetch(r1)
		e.scannedAs(v, core.VerdictPass, "integrity=pass")
		e.evaluate(r1)
		r2 := e.requestFor(v, "sandbox")
		e.fetch(r2)
		e.evaluate(r2)
		if got := e.request2(r2); got.Status != core.RequestDecided || got.Items[0].Status != core.ItemApproved {
			t.Fatalf("sandbox request %+v", got)
		}
		e.h.completedOnce(t, r2)
		if got := e.request2(r1); got.Items[0].Status != core.ItemPending || got.Status != core.RequestReview {
			t.Fatalf("staging review %+v", got)
		}
	})

	t.Run("late scan results re-run policy for a timed-out item", func(t *testing.T) {
		r, v := e.request("sandbox")
		e.fetch(r)
		timeout(r)
		if it := e.item(r); e.state(v) != core.StateNeedsReview || !slices.Contains(it.Outcome.RuleIDs, core.RuleScanTimeout) {
			t.Fatalf("state %s outcome %+v", e.state(v), it.Outcome)
		}
		e.queuedEvaluations()
		e.evaluate(r) // nothing new: stays in review
		if it := e.item(r); it.Status != core.ItemPending || !slices.Contains(it.Outcome.RuleIDs, core.RuleScanTimeout) {
			t.Fatalf("outcome %+v", it.Outcome)
		}

		e.scannedAs(v, core.VerdictPass, "integrity=pass")
		if ids := e.queuedEvaluations(); !slices.Contains(ids, r.Items[0].ID) {
			t.Fatalf("evaluations queued for %v", ids)
		}
		e.evaluate(r)
		if it := e.item(r); e.state(v) != core.StateApproved || it.Status != core.ItemApproved || it.Outcome.Kind != core.OutcomeAutoApprove {
			t.Fatalf("state %s item %+v %+v", e.state(v), it, it.Outcome)
		}
		e.h.completedOnce(t, r)
	})

	t.Run("a late failing scan rejects a timed-out item", func(t *testing.T) {
		r, v := e.request("sandbox")
		e.fetch(r)
		timeout(r)
		e.scannedAs(v, core.VerdictFail, "integrity=fail")
		e.evaluate(r)
		if it := e.item(r); e.state(v) != core.StateRejected || !slices.Contains(it.Outcome.RuleIDs, policy.InvariantScanFail) {
			t.Fatalf("state %s outcome %+v", e.state(v), it.Outcome)
		}
	})

	t.Run("a request joining a timed-out review waits for the scan too", func(t *testing.T) {
		r1, v := e.request("sandbox")
		e.fetch(r1)
		timeout(r1)
		r2 := e.requestFor(v, "sandbox")
		e.fetch(r2)
		e.evaluate(r2)
		if it := e.item(r2); it.Outcome == nil || !slices.Contains(it.Outcome.RuleIDs, core.RuleScanTimeout) {
			t.Fatalf("second item %+v", it.Outcome)
		}
		e.scannedAs(v, core.VerdictPass, "integrity=pass")
		if ids := e.queuedEvaluations(); !slices.Contains(ids, r1.Items[0].ID) || !slices.Contains(ids, r2.Items[0].ID) {
			t.Fatalf("evaluations queued for %v", ids)
		}
		e.evaluate(r1)
		e.evaluate(r2)
		if e.item(r1).Status != core.ItemApproved || e.item(r2).Status != core.ItemApproved {
			t.Fatalf("items %+v %+v", e.item(r1), e.item(r2))
		}
	})

	humanRejected := func(t *testing.T, r core.Request, v core.Version) {
		t.Helper()
		it := e.item(r)
		if e.state(v) != core.StateNeedsReview || it.Status != core.ItemPending || it.Outcome == nil ||
			!slices.Contains(it.Outcome.RuleIDs, policy.InvariantHumanRejected) {
			t.Fatalf("state %s item %+v %+v", e.state(v), it, it.Outcome)
		}
	}

	t.Run("a person's rejection blocks auto-approval with reused verdicts", func(t *testing.T) {
		r1, v := e.request("staging")
		e.fetch(r1)
		e.scannedAs(v, core.VerdictPass, "integrity=pass")
		e.evaluate(r1)
		e.decide(r1, core.DecisionReject)

		scans := e.q.count(core.JobScan)
		r2 := e.requestFor(v, "sandbox")
		e.fetch(r2)
		if e.q.count(core.JobScan) != scans {
			t.Fatal("verdicts were not reused")
		}
		humanRejected(t, r2, v)

		// A later approval by a person clears it.
		e.decide(r2, core.DecisionApprove)
		r3 := e.requestFor(v, "prod")
		e.fetch(r3)
		e.evaluate(r3)
		if it := e.item(r3); it.Status != core.ItemApproved || it.Outcome.Kind != core.OutcomeAutoApprove {
			t.Fatalf("after approval: item %+v %+v", it, it.Outcome)
		}
	})

	t.Run("a person's rejection blocks auto-approval after a rescan", func(t *testing.T) {
		r1, v := e.request("staging")
		e.fetch(r1)
		e.scannedAs(v, core.VerdictPass, "integrity=pass")
		e.evaluate(r1)
		e.decide(r1, core.DecisionReject)

		later := pipeline.New(pipeline.Config{Store: e.cat, Adapters: map[core.Format]core.FormatAdapter{core.FormatRaw: e.ad},
			Policy: openPolicy(t), Queue: e.q, Notifier: e.n, VerifyScan: func(core.ScanVerdict) bool { return true },
			Now: func() time.Time { return time.Now().Add(pipeline.VerdictReuseWindow + time.Hour) }})
		time.Sleep(1100 * time.Millisecond) // let the re-request's quarantine pass the first verdict
		r2 := e.requestFor(v, "sandbox")
		scans := e.q.count(core.JobScan)
		if err := later.HandleFetch(ctx, e.job(core.JobFetch, r2)); err != nil {
			t.Fatal(err)
		}
		if e.q.count(core.JobScan) != scans+1 {
			t.Fatal("not rescanned")
		}
		e.scannedAs(v, core.VerdictPass, "integrity=pass")
		if err := later.HandleEvaluate(ctx, e.job(core.JobEvaluate, r2)); err != nil {
			t.Fatal(err)
		}
		humanRejected(t, r2, v)
	})

	t.Run("a policy rejection does not block a later auto-approval", func(t *testing.T) {
		r1, v := e.request("sandbox")
		e.fetch(r1)
		e.scannedAs(v, core.VerdictError, "integrity=error")
		e.evaluate(r1)
		if _, err := e.cat.AutoDecide(ctx, core.DecideInput{RequestID: r1.ID, Kind: core.DecisionReject, Decider: core.SystemPrincipal,
			Reason: "policy reject", At: time.Now()}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1100 * time.Millisecond)
		r2 := e.requestFor(v, "sandbox")
		e.fetch(r2)
		e.scannedAs(v, core.VerdictPass, "integrity=pass")
		e.evaluate(r2)
		if e.state(v) != core.StateApproved {
			t.Fatalf("state %s outcome %+v", e.state(v), e.item(r2).Outcome)
		}
	})
}
