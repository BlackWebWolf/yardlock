//go:build integration

package schedule_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/approval"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

func (e *env) promote(v core.Version) {
	e.t.Helper()
	p := &approval.Promoter{Store: e.cat}
	e.check(p.Handle(ctx, core.Job{Kind: core.JobPromote, VersionID: v.ID}))
}

func (e *env) held(feed string) (core.Version, core.RequestItem, core.Job) {
	e.t.Helper()
	v, item := e.quarantined(t0, feed)
	hold := t0.Add(7 * 24 * time.Hour)
	e.check(e.cat.SaveScan(ctx, v.ID, core.ScanVerdict{VersionID: v.ID, Scanner: "osv", Status: core.VerdictPass,
		StartedAt: e.now, FinishedAt: e.now}))
	e.check(e.cat.SetItemOutcome(ctx, item.ID, core.Outcome{Kind: core.OutcomeHold, Until: &hold}))
	e.now = hold
	return v, item, core.Job{Kind: core.JobRecheckHold, RequestItemID: item.ID, VersionID: v.ID}
}

func (e *env) auditCount(action string) int {
	e.t.Helper()
	var n int
	e.check(e.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = $1`, action).Scan(&n))
	return n
}

func TestHoldAutoApprovalIsAtomic(t *testing.T) {
	e := setup(t)
	bob := core.Principal{Subject: "oidc:bob"}

	t.Run("servable only after the promote job ran", func(t *testing.T) {
		v, _, job := e.held("prod")
		before := e.jobs("promote")
		e.check(e.s.HandleHold(ctx, job))
		got, err := e.cat.GetVersionByID(ctx, v.ID)
		e.check(err)
		if got.State != core.StateApproved || !got.BlobsPending || e.served(v, "prod") {
			t.Fatalf("state %s pending %v served %v", got.State, got.BlobsPending, e.served(v, "prod"))
		}
		if e.jobs("promote") != before+1 || e.auditCount("feed.approve") == 0 {
			t.Fatalf("promote jobs %d (was %d), feed.approve audit %d", e.jobs("promote"), before, e.auditCount("feed.approve"))
		}
		e.promote(v)
		if !e.served(v, "prod") {
			t.Fatal("not served after promote")
		}
		e.check(e.s.HandleHold(ctx, job))
		if e.jobs("promote") != before+1 {
			t.Fatal("repeat hold enqueued another promote")
		}
	})

	t.Run("audit failure leaves nothing approved", func(t *testing.T) {
		v, item, job := e.held("prod")
		e.failAudit.Store(true)
		if err := e.s.HandleHold(ctx, job); err == nil {
			t.Fatal("expected the audit failure")
		}
		e.failAudit.Store(false)
		got, err := e.cat.GetVersionByID(ctx, v.ID)
		e.check(err)
		ds, err := e.cat.ListDecisions(ctx, v.ID)
		e.check(err)
		req, err := e.cat.GetRequestByItem(ctx, item.ID)
		e.check(err)
		if got.State != core.StateQuarantined || got.BlobsPending || len(ds) != 0 || req.Items[0].Status != core.ItemPending || e.served(v, "prod") {
			t.Fatalf("partial state: %s pending=%v decisions=%d item=%s", got.State, got.BlobsPending, len(ds), req.Items[0].Status)
		}
		e.check(e.s.HandleHold(ctx, job))
		if e.state(v) != core.StateApproved {
			t.Fatal("retry did not approve")
		}
	})

	t.Run("no verdict means no auto-approval", func(t *testing.T) {
		v, item := e.quarantined(t0, "prod")
		e.now = t0.Add(30 * 24 * time.Hour)
		e.check(e.s.HandleHold(ctx, core.Job{Kind: core.JobRecheckHold, RequestItemID: item.ID, VersionID: v.ID}))
		if e.state(v) != core.StateNeedsReview {
			t.Fatalf("state = %s", e.state(v))
		}
	})

	t.Run("human decision racing hold expiry decides once", func(t *testing.T) {
		v, item, job := e.held("prod")
		req, err := e.cat.GetRequestByItem(ctx, item.ID)
		e.check(err)
		gate := make(chan struct{})
		var wg sync.WaitGroup
		var humanErr, holdErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-gate
			holdErr = e.s.HandleHold(ctx, job)
		}()
		go func() {
			defer wg.Done()
			<-gate
			_, _ = e.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: core.StateQuarantined, To: core.StateNeedsReview, Actor: bob})
			_, humanErr = e.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, ItemIDs: []core.ID{item.ID}, Kind: core.DecisionReject,
				Decider: bob, Reason: "no"})
		}()
		close(gate)
		wg.Wait()
		if holdErr != nil {
			t.Fatalf("hold: %v", holdErr)
		}
		ds, err := e.cat.ListDecisions(ctx, v.ID)
		e.check(err)
		if len(ds) != 1 {
			t.Fatalf("decisions = %+v (human err %v)", ds, humanErr)
		}
		want := core.StateApproved
		if ds[0].Kind == core.DecisionReject {
			want = core.StateRejected
		}
		if got := e.state(v); got != want || (humanErr != nil && !errors.Is(humanErr, core.ErrConflict)) {
			t.Fatalf("state %s want %s, human err %v", got, want, humanErr)
		}
	})

	t.Run("human decision before hold expiry is not overwritten", func(t *testing.T) {
		v, item, job := e.held("prod")
		req, err := e.cat.GetRequestByItem(ctx, item.ID)
		e.check(err)
		e.step(v, core.StateQuarantined, core.StateNeedsReview)
		_, err = e.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, ItemIDs: []core.ID{item.ID}, Kind: core.DecisionReject,
			Decider: bob, Reason: "no"})
		e.check(err)
		e.check(e.s.HandleHold(ctx, job))
		ds, err := e.cat.ListDecisions(ctx, v.ID)
		e.check(err)
		if len(ds) != 1 || ds[0].Kind != core.DecisionReject || e.state(v) != core.StateRejected {
			t.Fatalf("decisions %+v state %s", ds, e.state(v))
		}
	})
}
