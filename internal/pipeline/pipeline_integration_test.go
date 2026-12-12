//go:build integration

package pipeline_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/pipeline"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

var ctx = context.Background()

type recQueue struct {
	mu   sync.Mutex
	jobs []core.Job
	opts []core.EnqueueOpts
}

func (q *recQueue) Enqueue(_ context.Context, j core.Job, o core.EnqueueOpts) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.jobs, q.opts = append(q.jobs, j), append(q.opts, o)
	return nil
}

func (q *recQueue) EnqueueTx(ctx context.Context, _ any, j core.Job, o core.EnqueueOpts) error {
	return q.Enqueue(ctx, j, o)
}

func (q *recQueue) count(k core.JobKind) (n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, j := range q.jobs {
		if j.Kind == k {
			n++
		}
	}
	return n
}

type notes struct{ got []core.Notification }

func (n *notes) Notify(_ context.Context, c core.Notification) error {
	n.got = append(n.got, c)
	return nil
}

type adapter struct {
	core.FormatAdapter
	cat *catalog.Catalog
	err error
}

func (a *adapter) FetchUpstream(ctx context.Context, k core.VersionKey) (core.UpstreamVersion, error) {
	if a.err != nil {
		return core.UpstreamVersion{}, a.err
	}
	v, err := a.cat.GetVersion(ctx, k)
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	return core.UpstreamVersion{Name: k.Version}, a.cat.PinDigest(ctx, v.ID, core.Digest(fmt.Sprintf("sha256:%064x", v.ID)), 1)
}

// hooks records the decision and completion hooks the pipeline calls.
type hooks struct {
	mu        sync.Mutex
	decisions int
	completed []core.Request
}

func (h *hooks) OnDecision(context.Context, core.DecisionEvent) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.decisions++
	return nil
}

func (h *hooks) OnRequestCompleted(_ context.Context, r core.Request) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.completed = append(h.completed, r)
	return nil
}

// completedOnce asserts the last completion hook was request r, decided, and no other call named r.
func (h *hooks) completedOnce(t *testing.T, r core.Request) {
	t.Helper()
	n := 0
	for _, c := range h.completed {
		if c.ID == r.ID {
			n++
			if c.Status != core.RequestDecided {
				t.Fatalf("completed with status %s", c.Status)
			}
		}
	}
	if n != 1 {
		t.Fatalf("request %d completed %d times", r.ID, n)
	}
}

type policyFn func(core.PolicyInput) core.Outcome

func (f policyFn) Evaluate(_ context.Context, in core.PolicyInput) (core.Outcome, error) {
	return f(in), nil
}

type env struct {
	t   *testing.T
	cat *catalog.Catalog
	q   *recQueue
	n   *notes
	h   *hooks
	ad  *adapter
	pol core.Outcome
	p   *pipeline.Pipeline
	seq int
}

func setup(t *testing.T) *env {
	t.Helper()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := catalog.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, cat: catalog.New(pool), q: &recQueue{}, n: &notes{}, h: &hooks{}}
	e.ad = &adapter{cat: e.cat}
	e.p = pipeline.New(pipeline.Config{
		Store: e.cat, Adapters: map[core.Format]core.FormatAdapter{core.FormatRaw: e.ad},
		Policy: policyFn(func(core.PolicyInput) core.Outcome { return e.pol }),
		Queue:  e.q, Notifier: e.n, Hooks: e.h, VerifyScan: func(core.ScanVerdict) bool { return true },
		Permanent: func(err error) bool { return errors.Is(err, errBadSig) },
	})
	return e
}

var errBadSig = errors.New("bad signature")

func (e *env) request(feed string) (core.Request, core.Version) {
	e.t.Helper()
	e.seq++
	ref := core.PackageRef{Format: core.FormatRaw, Name: fmt.Sprintf("acme/tool%d", e.seq)}
	if _, err := e.cat.UpsertPackage(ctx, ref, "https://up.test"); err != nil {
		e.t.Fatal(err)
	}
	v, err := e.cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: "1.0.0"})
	if err != nil {
		e.t.Fatal(err)
	}
	r, err := e.cat.CreateRequest(ctx, core.Request{Requester: core.Principal{Subject: "token:dev"}, Feeds: []string{feed},
		Items: []core.RequestItem{{VersionID: v.ID}}})
	if err != nil {
		e.t.Fatal(err)
	}
	return r, v
}

func (e *env) job(k core.JobKind, r core.Request) core.Job {
	return core.Job{Kind: k, VersionID: r.Items[0].VersionID, RequestItemID: r.Items[0].ID}
}

func (e *env) fetch(r core.Request) {
	e.t.Helper()
	if err := e.p.HandleFetch(ctx, e.job(core.JobFetch, r)); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) scanned(v core.Version, st core.VerdictStatus) {
	e.t.Helper()
	cur, err := e.cat.GetVersionByID(ctx, v.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	err = e.cat.SaveScan(ctx, v.ID, core.ScanVerdict{VersionID: v.ID, Digest: cur.Digest, Scanner: "combined", Status: st,
		FinishedAt: time.Now().Add(time.Second), KeyID: "k", SignedAt: time.Now(), Signature: make([]byte, 64)})
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) evaluate(r core.Request) {
	e.t.Helper()
	if err := e.p.HandleEvaluate(ctx, e.job(core.JobEvaluate, r)); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) state(v core.Version) core.VersionState {
	cur, err := e.cat.GetVersionByID(ctx, v.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return cur.State
}

func (e *env) item(r core.Request) core.RequestItem {
	got, err := e.cat.GetRequest(ctx, r.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return got.Items[0]
}

func TestPipeline(t *testing.T) {
	e := setup(t)
	approve := core.Outcome{Kind: core.OutcomeAutoApprove, Reasons: []string{"clean"}, RuleIDs: []string{"r1"}}

	t.Run("fetch quarantines and starts the scan", func(t *testing.T) {
		r, v := e.request("sandbox")
		e.fetch(r)
		e.fetch(r)
		if got := e.state(v); got != core.StateQuarantined {
			t.Fatalf("state = %s", got)
		}
		cur, _ := e.cat.GetVersionByID(ctx, v.ID)
		if cur.Digest == "" {
			t.Fatal("digest not pinned")
		}
		if e.q.count(core.JobScan) == 0 {
			t.Fatal("no scan job")
		}
	})

	t.Run("clean scan auto-approves as system:policy", func(t *testing.T) {
		e.pol = approve
		r, v := e.request("sandbox")
		e.fetch(r)
		e.scanned(v, core.VerdictPass)
		e.fetch(r)
		e.evaluate(r)
		it := e.item(r)
		if e.state(v) != core.StateApproved || it.Status != core.ItemApproved || it.Outcome.Kind != core.OutcomeAutoApprove {
			t.Fatalf("state %s item %+v %+v", e.state(v), it, it.Outcome)
		}
		ds, _ := e.cat.ListDecisions(ctx, v.ID)
		if len(ds) != 1 || ds[0].Decider.Subject != "system:policy" {
			t.Fatalf("decisions = %+v", ds)
		}
		e.evaluate(r)
		e.h.completedOnce(t, r)
	})

	t.Run("auto-approve is refused past an error verdict", func(t *testing.T) {
		e.pol = approve
		r, v := e.request("sandbox")
		e.fetch(r)
		e.scanned(v, core.VerdictError)
		e.evaluate(r)
		if it := e.item(r); e.state(v) != core.StateNeedsReview || it.Status != core.ItemPending || it.Outcome.Kind != core.OutcomeNeedsReview {
			t.Fatalf("state %s item %+v %+v", e.state(v), it, it.Outcome)
		}
	})

	t.Run("auto-approve is refused past a warn verdict (ADR 0006)", func(t *testing.T) {
		e.pol = approve
		r, v := e.request("sandbox")
		e.fetch(r)
		e.scanned(v, core.VerdictWarn)
		e.evaluate(r)
		it := e.item(r)
		if e.state(v) != core.StateNeedsReview || it.Status != core.ItemPending || it.Outcome.Kind != core.OutcomeNeedsReview ||
			!slices.Contains(it.Outcome.RuleIDs, "pipeline.scan-guard") {
			t.Fatalf("state %s item %+v %+v", e.state(v), it, it.Outcome)
		}
	})

	t.Run("review waits for a person", func(t *testing.T) {
		e.pol = core.Outcome{Kind: core.OutcomeNeedsReview, Reasons: []string{"human"}, RuleIDs: []string{"default"}}
		r, v := e.request("prod")
		e.fetch(r)
		e.scanned(v, core.VerdictPass)
		e.evaluate(r)
		got, _ := e.cat.GetRequest(ctx, r.ID)
		if e.state(v) != core.StateNeedsReview || got.Status != core.RequestReview || got.Items[0].Outcome.RuleIDs[0] != "default" {
			t.Fatalf("state %s request %+v", e.state(v), got)
		}
		if slices.ContainsFunc(e.h.completed, func(c core.Request) bool { return c.ID == r.ID }) {
			t.Fatal("request waiting for review reported as completed")
		}
		last := e.n.got[len(e.n.got)-1]
		if last.Kind != core.NotifyNeedsReview {
			t.Fatalf("notification = %+v", last)
		}
	})

	t.Run("policy reject", func(t *testing.T) {
		e.pol = core.Outcome{Kind: core.OutcomeReject, Reasons: []string{"bad"}, RuleIDs: []string{"r2"}}
		r, v := e.request("sandbox")
		e.fetch(r)
		e.scanned(v, core.VerdictFail)
		e.evaluate(r)
		if it := e.item(r); e.state(v) != core.StateRejected || it.Status != core.ItemRejected {
			t.Fatalf("state %s item %+v", e.state(v), it)
		}
		e.h.completedOnce(t, r)
	})

	t.Run("hold schedules a recheck", func(t *testing.T) {
		until := time.Now().Add(48 * time.Hour)
		e.pol = core.Outcome{Kind: core.OutcomeHold, Until: &until}
		r, v := e.request("prod")
		e.fetch(r)
		e.scanned(v, core.VerdictPass)
		before := e.q.count(core.JobRecheckHold)
		e.evaluate(r)
		if e.q.count(core.JobRecheckHold) != before+1 || e.state(v) != core.StateQuarantined || e.item(r).Outcome.Kind != core.OutcomeHold {
			t.Fatalf("hold not scheduled: state %s", e.state(v))
		}
	})

	t.Run("missing verdict waits, then goes to review after the timeout", func(t *testing.T) {
		e.pol = approve
		r, v := e.request("sandbox")
		e.fetch(r)
		e.evaluate(r)
		if e.state(v) != core.StateQuarantined {
			t.Fatalf("state = %s", e.state(v))
		}
		late := pipeline.New(pipeline.Config{Store: e.cat, Policy: policyFn(func(core.PolicyInput) core.Outcome { return approve }),
			Queue: e.q, ScanTimeout: time.Nanosecond})
		time.Sleep(time.Millisecond)
		if err := late.HandleEvaluate(ctx, e.job(core.JobEvaluate, r)); err != nil {
			t.Fatal(err)
		}
		if e.state(v) != core.StateNeedsReview || e.item(r).Status != core.ItemPending {
			t.Fatalf("state = %s", e.state(v))
		}
	})

	t.Run("verification failure rejects the item and raises a notification", func(t *testing.T) {
		for _, cause := range []error{core.ErrDigestMismatch, errBadSig} {
			e.ad.err = fmt.Errorf("fetch: %w", cause)
			r, v := e.request("prod")
			e.fetch(r)
			e.ad.err = nil
			got, _ := e.cat.GetRequest(ctx, r.ID)
			if got.Status != core.RequestDecided || got.Items[0].Status != core.ItemRejected || got.Items[0].Outcome.Kind != core.OutcomeReject {
				t.Fatalf("%v: request %+v", cause, got)
			}
			if last := e.n.got[len(e.n.got)-1]; last.Kind != core.NotifyFetchRejected || last.VersionID != v.ID {
				t.Fatalf("notification = %+v", last)
			}
			e.h.completedOnce(t, r)
		}
	})

	revoke := func(t *testing.T, v core.Version) {
		t.Helper()
		states := []core.VersionState{core.StateDiscovered, core.StateRequested, core.StateQuarantined, core.StateApproved, core.StateRevoked}
		for i := 1; i < len(states); i++ {
			_, err := e.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: states[i-1], To: states[i], Actor: pipeline.Actor, Reason: "test"})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	rejectedRevoked := func(t *testing.T, r core.Request, v core.Version) {
		t.Helper()
		got := e.item(r)
		if got.Status != core.ItemRejected || got.Outcome == nil || got.Outcome.Kind != core.OutcomeReject ||
			!slices.Equal(got.Outcome.RuleIDs, []string{"version.revoked"}) {
			t.Fatalf("item %+v outcome %+v", got, got.Outcome)
		}
		if last := e.n.got[len(e.n.got)-1]; last.Kind != core.NotifyItemRefused || last.VersionID != v.ID {
			t.Fatalf("notification = %+v", last)
		}
		if e.state(v) != core.StateRevoked {
			t.Fatalf("state = %s", e.state(v))
		}
	}

	t.Run("fetch of a revoked version rejects the item", func(t *testing.T) {
		r, v := e.request("prod")
		revoke(t, v)
		e.fetch(r)
		rejectedRevoked(t, r, v)
	})

	t.Run("evaluate of a revoked version rejects the item", func(t *testing.T) {
		r, v := e.request("prod")
		revoke(t, v)
		e.evaluate(r)
		rejectedRevoked(t, r, v)
	})

	t.Run("sweep resolves items stuck on a revoked version", func(t *testing.T) {
		r, v := e.request("prod")
		revoke(t, v)
		if n, err := e.p.SweepRevoked(ctx); err != nil || n < 1 {
			t.Fatalf("sweep = %d, %v", n, err)
		}
		rejectedRevoked(t, r, v)
		if got, _ := e.cat.GetRequest(ctx, r.ID); got.Status != core.RequestDecided {
			t.Fatalf("request status = %s", got.Status)
		}
		if n, err := e.p.SweepRevoked(ctx); err != nil || n != 0 {
			t.Fatalf("second sweep = %d, %v", n, err)
		}
	})

	rerequest := func(t *testing.T, v core.Version) core.Request {
		t.Helper()
		r, err := e.cat.CreateRequest(ctx, core.Request{Requester: core.Principal{Subject: "token:dev"}, Feeds: []string{"sandbox"},
			Items: []core.RequestItem{{VersionID: v.ID}}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	rejected := func(t *testing.T, st core.VerdictStatus) core.Version {
		t.Helper()
		e.pol = core.Outcome{Kind: core.OutcomeReject, Reasons: []string{"bad"}, RuleIDs: []string{"r2"}}
		r, v := e.request("sandbox")
		e.fetch(r)
		e.scanned(v, st)
		e.evaluate(r)
		if e.state(v) != core.StateRejected {
			t.Fatalf("state = %s", e.state(v))
		}
		return v
	}

	t.Run("re-request of a rejected version reuses its verdicts", func(t *testing.T) {
		v := rejected(t, core.VerdictFail)
		scans := e.q.count(core.JobScan)
		r := rerequest(t, v)
		e.fetch(r)
		got, _ := e.cat.GetRequest(ctx, r.ID)
		if e.q.count(core.JobScan) != scans || got.Status != core.RequestDecided || got.Items[0].Status != core.ItemRejected {
			t.Fatalf("scan jobs %d -> %d, request %+v", scans, e.q.count(core.JobScan), got)
		}
		if e.state(v) != core.StateRejected {
			t.Fatalf("state = %s", e.state(v))
		}
		e.h.completedOnce(t, r)
	})

	t.Run("a human-rejected clean version goes back to review without a rescan", func(t *testing.T) {
		v := rejected(t, core.VerdictPass)
		e.pol = core.Outcome{Kind: core.OutcomeNeedsReview, Reasons: []string{"human"}, RuleIDs: []string{"default"}}
		scans := e.q.count(core.JobScan)
		r := rerequest(t, v)
		e.fetch(r)
		if e.q.count(core.JobScan) != scans || e.state(v) != core.StateNeedsReview || e.item(r).Status != core.ItemPending {
			t.Fatalf("scan jobs %d -> %d, state %s", scans, e.q.count(core.JobScan), e.state(v))
		}
	})

	t.Run("error or stale verdicts of a rejected version are scanned again", func(t *testing.T) {
		later := pipeline.New(pipeline.Config{Store: e.cat, Adapters: map[core.Format]core.FormatAdapter{core.FormatRaw: e.ad},
			Policy: policyFn(func(core.PolicyInput) core.Outcome { return e.pol }), Queue: e.q, VerifyScan: func(core.ScanVerdict) bool { return true },
			Now: func() time.Time { return time.Now().Add(pipeline.VerdictReuseWindow + time.Hour) }})
		for name, tc := range map[string]struct {
			v core.Version
			p *pipeline.Pipeline
		}{
			"error": {rejected(t, core.VerdictError), e.p},
			"stale": {rejected(t, core.VerdictFail), later},
		} {
			time.Sleep(1100 * time.Millisecond) // scanned() finishes verdicts 1s ahead; let the re-request's quarantine pass them
			v := tc.v
			scans := e.q.count(core.JobScan)
			r := rerequest(t, v)
			if err := tc.p.HandleFetch(ctx, e.job(core.JobFetch, r)); err != nil {
				t.Fatal(err)
			}
			if e.q.count(core.JobScan) != scans+1 || e.state(v) != core.StateQuarantined || e.item(r).Status != core.ItemPending {
				t.Fatalf("%s: scan jobs %d -> %d, state %s", name, scans, e.q.count(core.JobScan), e.state(v))
			}
		}
	})

	t.Run("transient fetch errors are returned for retry", func(t *testing.T) {
		e.ad.err = fmt.Errorf("%w: connection reset", core.ErrUpstream)
		defer func() { e.ad.err = nil }()
		r, v := e.request("prod")
		if err := e.p.HandleFetch(ctx, e.job(core.JobFetch, r)); !errors.Is(err, core.ErrUpstream) {
			t.Fatalf("err = %v", err)
		}
		if e.state(v) != core.StateRequested || e.item(r).Status != core.ItemPending {
			t.Fatalf("state = %s", e.state(v))
		}
	})
}
