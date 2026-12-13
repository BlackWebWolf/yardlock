package schedule

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"

	"github.com/riverqueue/river"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/queue"
	"github.com/BlackWebWolf/yardlock/internal/scan"
)

var (
	t0      = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	scanKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
)

func verifyScan(v core.ScanVerdict) bool {
	return scan.VerifyVerdict(scanKey.Public().(ed25519.PublicKey), v) == nil
}

// signed binds sv to version 1 of holdSetup and signs it with the trusted scan key.
func signed(sv core.ScanVerdict) core.ScanVerdict {
	sv, err := scan.SignVerdict(scanKey, 1, "", sv, t0)
	if err != nil {
		panic(err)
	}
	return sv
}

type fakeCatalog struct {
	core.Catalog
	feeds    map[string]core.Feed
	versions map[core.ID]core.Version
	scans    map[core.ID][]core.ScanVerdict
	decided  []core.Decision
	promoted []core.Decision
	approved []core.FeedApproval
	expireAt []time.Time
	// inFeed lists versions approved per feed, for ApprovedVersions.
	inFeed map[string][]core.Version
	// completes is what Promote settles.
	completes []core.ID
}

func (c *fakeCatalog) GetRequest(_ context.Context, id core.ID) (core.Request, error) {
	return core.Request{ID: id, Status: core.RequestDecided}, nil
}

type completions struct{ got []core.ID }

func (h *completions) OnRequestCompleted(_ context.Context, r core.Request) error {
	h.got = append(h.got, r.ID)
	return nil
}

func (c *fakeCatalog) ApprovedVersions(_ context.Context, feed string, _ core.ID, _ time.Time) ([]core.Version, error) {
	return c.inFeed[feed], nil
}

func (c *fakeCatalog) ListFeeds(context.Context) ([]core.Feed, error) {
	var out []core.Feed
	for _, f := range c.feeds {
		out = append(out, f)
	}
	return out, nil
}
func (c *fakeCatalog) GetFeed(_ context.Context, n string) (core.Feed, error) { return c.feeds[n], nil }
func (c *fakeCatalog) GetVersionByID(_ context.Context, id core.ID) (core.Version, error) {
	return c.versions[id], nil
}
func (c *fakeCatalog) ListScans(_ context.Context, id core.ID) ([]core.ScanVerdict, error) {
	return c.scans[id], nil
}
func (c *fakeCatalog) SetItemOutcome(context.Context, core.ID, core.Outcome) error { return nil }
func (c *fakeCatalog) SetRequestStatus(context.Context, core.ID, core.RequestStatus) error {
	return nil
}
func (c *fakeCatalog) RecordDecision(_ context.Context, d core.Decision) (core.Decision, error) {
	d.ID = core.ID(len(c.decided) + 1)
	c.decided = append(c.decided, d)
	return d, nil
}
func (c *fakeCatalog) ListDecisions(context.Context, core.ID) ([]core.Decision, error) {
	return c.decided, nil
}
func (c *fakeCatalog) Transition(_ context.Context, in core.TransitionInput) (core.Version, error) {
	v := c.versions[in.VersionID]
	v.State = in.To
	c.versions[in.VersionID] = v
	return v, nil
}
func (c *fakeCatalog) AutoDecide(_ context.Context, in core.DecideInput) (core.DecideResult, error) {
	if len(c.decided) > 0 {
		return core.DecideResult{}, core.ErrConflict
	}
	c.decided = append(c.decided, core.Decision{ID: 1, Kind: in.Kind, Decider: in.Decider, Feeds: in.Feeds})
	v := c.versions[1]
	v.State = core.StateApproved
	c.versions[1] = v
	c.approved = append(c.approved, core.FeedApproval{VersionID: v.ID})
	return core.DecideResult{Request: core.Request{ID: in.RequestID, Status: core.RequestDecided}}, nil
}
func (c *fakeCatalog) ApproveInFeed(_ context.Context, a core.FeedApproval) error {
	c.approved = append(c.approved, a)
	return nil
}
func (c *fakeCatalog) Promote(_ context.Context, d core.Decision) (core.Decision, error) {
	c.promoted = append(c.promoted, d)
	d.Completed = c.completes
	return d, nil
}
func (c *fakeCatalog) ExpireApprovals(_ context.Context, now time.Time) ([]core.ID, error) {
	c.expireAt = append(c.expireAt, now)
	return nil, nil
}
func (c *fakeCatalog) ListVersions(_ context.Context, f core.VersionFilter) ([]core.Version, string, error) {
	var out []core.Version
	for id := core.ID(1); int(id) <= len(c.versions); id++ {
		if v := c.versions[id]; len(f.States) == 0 || v.State == f.States[0] {
			out = append(out, v)
		}
	}
	return out, "", nil
}

type enqueued struct {
	job  core.Job
	opts core.EnqueueOpts
}

type fakeQueue struct{ got []enqueued }

func (q *fakeQueue) Enqueue(_ context.Context, j core.Job, o core.EnqueueOpts) error {
	q.got = append(q.got, enqueued{j, o})
	return nil
}
func (q *fakeQueue) EnqueueTx(ctx context.Context, _ any, j core.Job, o core.EnqueueOpts) error {
	return q.Enqueue(ctx, j, o)
}

type fakeStore struct {
	req       core.Request
	approvals map[core.ID][]Approval
}

func (s fakeStore) RequestForItem(context.Context, core.ID) (core.Request, error) { return s.req, nil }
func (s fakeStore) ActiveApprovals(_ context.Context, id core.ID) ([]Approval, error) {
	return s.approvals[id], nil
}

type ageGate struct{}

func (ageGate) Evaluate(_ context.Context, in core.PolicyInput) (core.Outcome, error) {
	until := in.Version.UpstreamPublishedAt.Add(in.Feed.MinReleaseAge)
	if in.Now.Before(until) {
		return core.Outcome{Kind: core.OutcomeHold, Until: &until}, nil
	}
	return core.Outcome{Kind: core.OutcomeAutoApprove}, nil
}

func holdSetup() (*Scheduler, *fakeCatalog, *fakeQueue, *time.Time) {
	now := t0
	pub := t0
	cat := &fakeCatalog{
		feeds:    map[string]core.Feed{"prod": {ID: 1, Name: "prod", MinReleaseAge: 7 * 24 * time.Hour}},
		versions: map[core.ID]core.Version{1: {ID: 1, State: core.StateQuarantined, UpstreamPublishedAt: &pub}},
	}
	q := &fakeQueue{}
	s := &Scheduler{Catalog: cat, Policy: ageGate{}, Queue: q, Now: func() time.Time { return now }, VerifyScan: verifyScan,
		Store: fakeStore{req: core.Request{ID: 1, Feeds: []string{"prod"}, Items: []core.RequestItem{{ID: 5, RequestID: 1, VersionID: 1, Status: core.ItemPending}}}}}
	return s, cat, q, &now
}

type recordPolicy struct{ got []core.PolicyInput }

func (p *recordPolicy) Evaluate(_ context.Context, in core.PolicyInput) (core.Outcome, error) {
	p.got = append(p.got, in)
	return core.Outcome{Kind: core.OutcomeNeedsReview}, nil
}

func TestHoldPassesApprovedBaseline(t *testing.T) {
	s, cat, _, now := holdSetup()
	*now = t0.Add(30 * 24 * time.Hour)
	cat.inFeed = map[string][]core.Version{"prod": {{ID: 7, Name: "1.0.0"}}}
	p := &recordPolicy{}
	s.Policy = p
	if err := s.HandleHold(context.Background(), core.Job{Kind: core.JobRecheckHold, RequestItemID: 5}); err != nil {
		t.Fatal(err)
	}
	if len(p.got) != 1 {
		t.Fatalf("evaluations = %d", len(p.got))
	}
	if vs, ok := p.got[0].Approved["prod"]; !ok || len(vs) != 1 || vs[0].Name != "1.0.0" {
		t.Fatalf("approved = %v", p.got[0].Approved)
	}
}

func TestHoldReschedulesWhileYoung(t *testing.T) {
	s, cat, q, now := holdSetup()
	*now = t0.Add(24 * time.Hour)
	if err := s.HandleHold(context.Background(), core.Job{Kind: core.JobRecheckHold, RequestItemID: 5}); err != nil {
		t.Fatal(err)
	}
	if len(cat.decided) != 0 || len(q.got) != 1 {
		t.Fatalf("decided=%d enqueued=%d", len(cat.decided), len(q.got))
	}
	if want := t0.Add(7 * 24 * time.Hour); !q.got[0].opts.RunAt.Equal(want) {
		t.Fatalf("run at %v, want %v", q.got[0].opts.RunAt, want)
	}
}

func TestHoldApprovesWhenOldEnough(t *testing.T) {
	s, cat, _, now := holdSetup()
	cat.scans = map[core.ID][]core.ScanVerdict{1: {signed(core.ScanVerdict{Scanner: "osv", Status: core.VerdictPass})}}
	*now = t0.Add(7 * 24 * time.Hour)
	job := core.Job{Kind: core.JobRecheckHold, RequestItemID: 5}
	if err := s.HandleHold(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if len(cat.decided) != 1 || cat.decided[0].Decider.Subject != core.SystemPrincipal.Subject || len(cat.approved) != 1 {
		t.Fatalf("decided=%+v approved=%+v", cat.decided, cat.approved)
	}
	if cat.versions[1].State != core.StateApproved {
		t.Fatalf("state = %s", cat.versions[1].State)
	}
	if err := s.HandleHold(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if len(cat.decided) != 1 || len(cat.approved) != 1 {
		t.Fatal("second run was not a no-op")
	}
}

type rejectOnFail struct{}

func (rejectOnFail) Evaluate(_ context.Context, in core.PolicyInput) (core.Outcome, error) {
	for _, sc := range in.Scans {
		if sc.Status == core.VerdictFail {
			return core.Outcome{Kind: core.OutcomeReject, Reasons: []string{sc.Scanner + " failed"}}, nil
		}
	}
	return core.Outcome{Kind: core.OutcomeAutoApprove}, nil
}

func TestHoldUsesLatestVerdictPerScanner(t *testing.T) {
	s, cat, _, now := holdSetup()
	s.Policy = rejectOnFail{}
	cat.scans = map[core.ID][]core.ScanVerdict{1: {
		signed(core.ScanVerdict{Scanner: "osv", Status: core.VerdictFail, FinishedAt: t0.Add(time.Hour)}),
		signed(core.ScanVerdict{Scanner: "osv", Status: core.VerdictPass, FinishedAt: t0.Add(2 * time.Hour)}),
	}}
	*now = t0.Add(7 * 24 * time.Hour)
	if err := s.HandleHold(context.Background(), core.Job{Kind: core.JobRecheckHold, RequestItemID: 5}); err != nil {
		t.Fatal(err)
	}
	if len(cat.decided) != 1 || cat.decided[0].Kind != core.DecisionApprove {
		t.Fatalf("decided = %+v", cat.decided)
	}
}

func TestHoldIgnoresUnsignedVerdicts(t *testing.T) {
	forged := signed(core.ScanVerdict{Scanner: "osv", Status: core.VerdictPass, FinishedAt: t0.Add(2 * time.Hour)})
	forged.Signature[0] ^= 0xff
	other := signed(core.ScanVerdict{Scanner: "osv", Status: core.VerdictPass, FinishedAt: t0.Add(2 * time.Hour)})
	other.VersionID = 2
	for _, tc := range []struct {
		name    string
		newer   core.ScanVerdict
		approve bool
	}{
		{"unsigned", core.ScanVerdict{Scanner: "osv", Status: core.VerdictPass, VersionID: 1, FinishedAt: t0.Add(2 * time.Hour)}, false},
		{"forged", forged, false},
		{"other version", other, false},
		{"signed", signed(core.ScanVerdict{Scanner: "osv", Status: core.VerdictPass, FinishedAt: t0.Add(2 * time.Hour)}), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, cat, _, now := holdSetup()
			s.Policy = rejectOnFail{}
			cat.scans = map[core.ID][]core.ScanVerdict{1: {
				signed(core.ScanVerdict{Scanner: "osv", Status: core.VerdictWarn, FinishedAt: t0.Add(time.Hour)}),
				tc.newer,
			}}
			*now = t0.Add(7 * 24 * time.Hour)
			if err := s.HandleHold(context.Background(), core.Job{Kind: core.JobRecheckHold, RequestItemID: 5}); err != nil {
				t.Fatal(err)
			}
			approved := len(cat.decided) == 1 && cat.decided[0].Kind == core.DecisionApprove
			if approved != tc.approve {
				t.Fatalf("approved = %v, want %v (decided %+v)", approved, tc.approve, cat.decided)
			}
			if !tc.approve && cat.versions[1].State != core.StateNeedsReview {
				t.Fatalf("state = %s, want needs_review", cat.versions[1].State)
			}
		})
	}
}

func TestHoldIgnoresNonQuarantined(t *testing.T) {
	s, cat, q, now := holdSetup()
	*now = t0.Add(30 * 24 * time.Hour)
	v := cat.versions[1]
	v.State = core.StateNeedsReview
	cat.versions[1] = v
	if err := s.HandleHold(context.Background(), core.Job{Kind: core.JobRecheckHold, RequestItemID: 5}); err != nil {
		t.Fatal(err)
	}
	if len(cat.decided)+len(q.got) != 0 {
		t.Fatal("acted on a version in review")
	}
}

func promoteSetup(approvedAt time.Time, scans ...core.ScanVerdict) (*Scheduler, *fakeCatalog, *time.Time) {
	now := approvedAt
	src, dst := core.ID(1), core.ID(2)
	cat := &fakeCatalog{
		feeds: map[string]core.Feed{
			"staging": {ID: src, Name: "staging"},
			"prod":    {ID: dst, Name: "prod", PromotesFrom: &src, PromotionMode: core.PromotionAuto, PromotionMinAge: 72 * time.Hour},
		},
		scans: map[core.ID][]core.ScanVerdict{9: scans},
	}
	s := &Scheduler{Catalog: cat, Now: func() time.Time { return now },
		Store: fakeStore{approvals: map[core.ID][]Approval{src: {{VersionID: 9, ApprovedAt: approvedAt}}}}}
	return s, cat, &now
}

func TestPromoteAfterMinAge(t *testing.T) {
	s, cat, now := promoteSetup(t0)
	*now = t0.Add(71 * time.Hour)
	if err := s.PromoteDue(context.Background()); err != nil || len(cat.promoted) != 0 {
		t.Fatalf("err=%v promoted=%d", err, len(cat.promoted))
	}
	*now = t0.Add(72 * time.Hour)
	if err := s.PromoteDue(context.Background()); err != nil || len(cat.promoted) != 1 {
		t.Fatalf("err=%v promoted=%d", err, len(cat.promoted))
	}
	if d := cat.promoted[0]; d.Decider.Subject != core.SystemPrincipal.Subject || d.SourceFeed != "staging" || d.Feeds[0] != "prod" {
		t.Fatalf("decision = %+v", d)
	}
}

func TestPromoteBlockedByNewerNonPass(t *testing.T) {
	for _, tc := range []struct {
		name   string
		v      core.ScanVerdict
		wantOK bool
	}{
		{"newer fail", core.ScanVerdict{Status: core.VerdictFail, FinishedAt: t0.Add(time.Hour)}, false},
		{"newer error", core.ScanVerdict{Status: core.VerdictError, FinishedAt: t0.Add(time.Hour)}, false},
		{"newer pass", core.ScanVerdict{Status: core.VerdictPass, FinishedAt: t0.Add(time.Hour)}, true},
		{"older warn", core.ScanVerdict{Status: core.VerdictWarn, FinishedAt: t0.Add(-time.Hour)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, cat, now := promoteSetup(t0, tc.v)
			*now = t0.Add(100 * time.Hour)
			if err := s.PromoteDue(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := len(cat.promoted) == 1; got != tc.wantOK {
				t.Fatalf("promoted = %v, want %v", got, tc.wantOK)
			}
		})
	}
}

func TestPromoteSkipsManualFeedsAndExisting(t *testing.T) {
	s, cat, now := promoteSetup(t0)
	*now = t0.Add(100 * time.Hour)
	f := cat.feeds["prod"]
	f.PromotionMode = core.PromotionManual
	cat.feeds["prod"] = f
	if err := s.PromoteDue(context.Background()); err != nil || len(cat.promoted) != 0 {
		t.Fatalf("manual feed promoted: %v %d", err, len(cat.promoted))
	}
	f.PromotionMode = core.PromotionAuto
	cat.feeds["prod"] = f
	s.Store = fakeStore{approvals: map[core.ID][]Approval{1: {{VersionID: 9, ApprovedAt: t0}}, 2: {{VersionID: 9, ApprovedAt: t0}}}}
	if err := s.PromoteDue(context.Background()); err != nil || len(cat.promoted) != 0 {
		t.Fatalf("already in target promoted: %v %d", err, len(cat.promoted))
	}
}

func TestRecheckBatches(t *testing.T) {
	cat := &fakeCatalog{versions: map[core.ID]core.Version{}}
	for i := core.ID(1); i <= 5; i++ {
		cat.versions[i] = core.Version{ID: i, State: core.StateApproved, Digest: core.Digest(fmt.Sprintf("sha256:%d", i))}
	}
	cat.versions[6] = core.Version{ID: 6, State: core.StateDiscovered}
	q := &fakeQueue{}
	s := &Scheduler{Catalog: cat, Queue: q, Now: func() time.Time { return t0 }, RecheckBatchSize: 2, RecheckBatchGap: time.Minute}
	if err := s.RecheckAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(q.got) != 5 {
		t.Fatalf("enqueued %d, want 5", len(q.got))
	}
	for i, e := range q.got {
		if e.job.Kind != core.JobScan || e.job.VersionID != core.ID(i+1) || e.opts.UniqueKey == "" {
			t.Fatalf("job %d = %+v", i, e)
		}
		wantDelay := time.Duration(i/2) * time.Minute
		switch {
		case wantDelay == 0 && e.opts.RunAt != nil:
			t.Fatalf("job %d scheduled, want immediate", i)
		case wantDelay > 0 && (e.opts.RunAt == nil || !e.opts.RunAt.Equal(t0.Add(wantDelay))):
			t.Fatalf("job %d run at %v, want +%v", i, e.opts.RunAt, wantDelay)
		}
	}
}

func TestExpireUsesClock(t *testing.T) {
	cat := &fakeCatalog{}
	s := &Scheduler{Catalog: cat, Now: func() time.Time { return t0 }}
	if _, err := s.Expire(context.Background()); err != nil || len(cat.expireAt) != 1 || !cat.expireAt[0].Equal(t0) {
		t.Fatalf("err=%v at=%v", err, cat.expireAt)
	}
}

func TestPeriodicJobsAndSchedule(t *testing.T) {
	if n := len(PeriodicJobs(PeriodicConfig{})); n != 3 {
		t.Fatalf("periodic jobs = %d", n)
	}
	if n := len(PeriodicJobs(PeriodicConfig{BlobGCEvery: time.Hour})); n != 4 {
		t.Fatalf("periodic jobs with blob gc = %d", n)
	}
	w := river.NewWorkers()
	if err := (&Scheduler{}).Register(w); err != nil {
		t.Fatal(err)
	}
	for _, k := range []core.JobKind{core.JobFeedPromote, core.JobAdvisoryRecheck} {
		if err := queue.Register(w, k, func(context.Context, core.Job) error { return nil }); err == nil {
			t.Fatalf("%s not registered by the scheduler", k)
		}
	}
	d := newRecheckAt(2, 24*time.Hour)
	if got, want := d.Next(t0), time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("next = %v, want %v", got, want)
	}
	if got, want := d.Next(time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)), time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("next = %v, want %v", got, want)
	}
}

func TestReleaseGate(t *testing.T) {
	pub := t0
	v := core.Version{UpstreamPublishedAt: &pub}
	feeds := []core.Feed{{MinReleaseAge: 0}, {MinReleaseAge: 7 * 24 * time.Hour}}
	if g := ReleaseGate(v, feeds); g == nil || !g.Equal(t0.Add(7*24*time.Hour)) {
		t.Fatalf("gate = %v", g)
	}
	if ReleaseGate(v, feeds[:1]) != nil || ReleaseGate(core.Version{}, feeds) != nil {
		t.Fatal("expected no gate")
	}
}

func TestRecheckInterval(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 12, 8, h, m, 0, 0, time.UTC) }
	six := newRecheckAt(2, 6*time.Hour)
	for _, c := range []struct{ in, want time.Time }{
		{at(0, 0), at(2, 0)}, {at(2, 0), at(8, 0)}, {at(9, 30), at(14, 0)}, {at(21, 0), time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)},
	} {
		if got := six.Next(c.in); !got.Equal(c.want) {
			t.Errorf("6h: next(%v) = %v, want %v", c.in, got, c.want)
		}
	}
	if got := six.slot(at(9, 30)); !got.Equal(at(8, 0)) {
		t.Errorf("slot = %v", got)
	}
	two := newRecheckAt(0, 48*time.Hour)
	n := two.Next(at(1, 0))
	if n.Hour() != 0 || n.Sub(at(1, 0)) > 48*time.Hour || two.Next(n).Sub(n) != 48*time.Hour {
		t.Errorf("48h: next = %v", n)
	}
	if d := newRecheckAt(-1, 0); d.hour != defaultRecheckAt || d.every != 24*time.Hour {
		t.Errorf("defaults = %+v", d)
	}

	cat := &fakeCatalog{versions: map[core.ID]core.Version{1: {ID: 1, State: core.StateApproved, Digest: "sha256:1"}}}
	q := &fakeQueue{}
	now := at(9, 30)
	s := &Scheduler{Catalog: cat, Queue: q, Now: func() time.Time { return now }, RecheckHour: 2, RecheckInterval: 6 * time.Hour}
	for _, n := range []time.Time{at(9, 30), at(13, 59), at(14, 1)} {
		now = n
		if err := s.RecheckAll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(q.got) != 3 || q.got[0].opts.UniqueKey != q.got[1].opts.UniqueKey || q.got[1].opts.UniqueKey == q.got[2].opts.UniqueKey {
		t.Fatalf("jobs = %+v", q.got)
	}
}

func TestHoldPassesHumanRejection(t *testing.T) {
	s, cat, _, now := holdSetup()
	pol := &recordPolicy{}
	s.Policy = pol
	*now = t0.Add(7 * 24 * time.Hour)
	cat.decided = []core.Decision{{ID: 1, Kind: core.DecisionReject, Decider: core.Principal{Subject: "oidc:bob", Kind: core.PrincipalUser}}}
	if err := s.HandleHold(context.Background(), core.Job{Kind: core.JobRecheckHold, RequestItemID: 5}); err != nil {
		t.Fatal(err)
	}
	if len(pol.got) != 1 || pol.got[0].HumanRejection == nil || pol.got[0].HumanRejection.Decider.Subject != "oidc:bob" {
		t.Fatalf("policy input = %+v", pol.got)
	}
}

func TestHoldApprovalCompletesRequest(t *testing.T) {
	s, cat, _, now := holdSetup()
	hooks := &completions{}
	s.Hooks = hooks
	cat.scans = map[core.ID][]core.ScanVerdict{1: {signed(core.ScanVerdict{Scanner: "osv", Status: core.VerdictPass})}}
	*now = t0.Add(7 * 24 * time.Hour)
	if err := s.HandleHold(context.Background(), core.Job{Kind: core.JobRecheckHold, RequestItemID: 5}); err != nil {
		t.Fatal(err)
	}
	if len(hooks.got) != 1 || hooks.got[0] != 1 {
		t.Fatalf("completed = %v", hooks.got)
	}
}

func TestPromotionCompletesRequests(t *testing.T) {
	s, cat, now := promoteSetup(t0)
	hooks := &completions{}
	s.Hooks = hooks
	cat.completes = []core.ID{42}
	*now = t0.Add(72 * time.Hour)
	if err := s.PromoteDue(context.Background()); err != nil || len(cat.promoted) != 1 {
		t.Fatalf("err=%v promoted=%d", err, len(cat.promoted))
	}
	if len(hooks.got) != 1 || hooks.got[0] != 42 {
		t.Fatalf("completed = %v", hooks.got)
	}
}
