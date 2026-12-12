//go:build integration

package schedule_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	blobfs "github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/queue"
	"github.com/BlackWebWolf/yardlock/internal/scan"
	"github.com/BlackWebWolf/yardlock/internal/schedule"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

var (
	ctx     = context.Background()
	t0      = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	scanKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
)

func verifyScan(v core.ScanVerdict) bool {
	return scan.VerifyVerdict(scanKey.Public().(ed25519.PublicKey), v) == nil
}

// saveSigned stores sv for v signed by the trusted scan key.
func (e *env) saveSigned(v core.Version, sv core.ScanVerdict) {
	e.t.Helper()
	sv, err := scan.SignVerdict(scanKey, v.ID, v.Digest, sv, e.now)
	e.check(err)
	e.check(e.cat.SaveScan(ctx, v.ID, sv))
}

type ageGate struct{}

func (ageGate) Evaluate(_ context.Context, in core.PolicyInput) (core.Outcome, error) {
	until := in.Version.UpstreamPublishedAt.Add(in.Feed.MinReleaseAge)
	if in.Now.Before(until) {
		return core.Outcome{Kind: core.OutcomeHold, Until: &until}, nil
	}
	return core.Outcome{Kind: core.OutcomeAutoApprove, ExpiresAt: core.DefaultExpiry(in.Now, []core.Feed{in.Feed})}, nil
}

type env struct {
	t     *testing.T
	pool  *pgxpool.Pool
	cat   *catalog.Catalog
	blobs *blobfs.Store
	s     *schedule.Scheduler
	now   time.Time
	feeds map[string]core.Feed
	n     int
	// failAudit makes every audit append fail, to prove decisions commit all or nothing.
	failAudit atomic.Bool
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
	if err := queue.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, pool: pool, now: t0}
	if e.blobs, err = blobfs.New(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	q, err := queue.New(pool)
	if err != nil {
		t.Fatal(err)
	}
	appendAudit := func(ctx context.Context, tx pgx.Tx, ev core.AuditEvent) (core.AuditEvent, error) {
		if e.failAudit.Load() {
			return core.AuditEvent{}, errors.New("audit down")
		}
		return audit.AppendTx(ctx, tx, ev)
	}
	e.cat = catalog.New(pool, catalog.WithClock(func() time.Time { return e.now }), catalog.WithAudit(appendAudit), catalog.WithQueue(q))
	e.s = &schedule.Scheduler{Catalog: e.cat, Policy: ageGate{}, Queue: q, Now: func() time.Time { return e.now },
		VerifyScan: verifyScan, RecheckBatchSize: 2, RecheckBatchGap: time.Minute}
	e.feeds = map[string]core.Feed{}
	e.reloadFeeds()
	return e
}

func (e *env) reloadFeeds() {
	fs, err := e.cat.ListFeeds(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, f := range fs {
		e.feeds[f.Name] = f
	}
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) check(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) discover(published time.Time) core.Version {
	e.t.Helper()
	e.n++
	ref := core.PackageRef{Format: core.FormatNPM, Name: "lodash"}
	_, err := e.cat.UpsertPackage(ctx, ref, "https://registry.npmjs.org")
	e.check(err)
	v, err := e.cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: fmt.Sprintf("1.0.%d", e.n)})
	e.check(err)
	e.exec(`UPDATE versions SET upstream_published_at = $2 WHERE id = $1`, v.ID, published)
	b, err := e.blobs.Put(ctx, "", strings.NewReader(v.Name))
	e.check(err)
	e.check(e.cat.PinDigest(ctx, v.ID, b.Digest, b.Size))
	v, err = e.cat.GetVersionByID(ctx, v.ID)
	e.check(err)
	return v
}

func (e *env) step(v core.Version, from, to core.VersionState) {
	e.t.Helper()
	_, err := e.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: from, To: to, Actor: core.SystemPrincipal})
	e.check(err)
}

// quarantined returns a request item whose version waits in quarantine.
func (e *env) quarantined(published time.Time, feeds ...string) (core.Version, core.RequestItem) {
	e.t.Helper()
	v := e.discover(published)
	e.step(v, core.StateDiscovered, core.StateRequested)
	req, err := e.cat.CreateRequest(ctx, core.Request{Requester: core.Principal{Subject: "oidc:alice"}, Feeds: feeds,
		Items: []core.RequestItem{{VersionID: v.ID}}})
	e.check(err)
	e.step(v, core.StateRequested, core.StateQuarantined)
	return v, req.Items[0]
}

func (e *env) approved(feeds ...string) core.Version {
	e.t.Helper()
	v, item := e.quarantined(e.now.Add(-30*24*time.Hour), feeds...)
	d, err := e.cat.RecordDecision(ctx, core.Decision{RequestItemID: item.ID, VersionID: v.ID, Kind: core.DecisionApprove,
		Decider: core.Principal{Subject: "oidc:bob"}, Feeds: feeds})
	e.check(err)
	e.step(v, core.StateQuarantined, core.StateApproved)
	for _, f := range feeds {
		e.check(e.cat.ApproveInFeed(ctx, core.FeedApproval{FeedID: e.feeds[f].ID, VersionID: v.ID, DecisionID: d.ID}))
	}
	v, err = e.cat.GetVersionByID(ctx, v.ID)
	e.check(err)
	return v
}

func (e *env) state(v core.Version) core.VersionState {
	e.t.Helper()
	got, err := e.cat.GetVersionByID(ctx, v.ID)
	e.check(err)
	return got.State
}

func (e *env) served(v core.Version, feed string) bool {
	e.t.Helper()
	ok, err := e.cat.ApprovedVersions(ctx, feed, v.PackageID, e.now)
	e.check(err)
	for _, a := range ok {
		if a.ID == v.ID {
			return true
		}
	}
	return false
}

func (e *env) jobs(kind string) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM river_job WHERE kind = $1`, kind).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestSchedule(t *testing.T) {
	e := setup(t)

	t.Run("hold becomes approved when old enough", func(t *testing.T) {
		v, item := e.quarantined(t0, "prod")
		hold := t0.Add(7 * 24 * time.Hour)
		e.saveSigned(v, core.ScanVerdict{Scanner: "osv", Status: core.VerdictPass, StartedAt: t0, FinishedAt: t0})
		e.check(e.cat.SetItemOutcome(ctx, item.ID, core.Outcome{Kind: core.OutcomeHold, Until: &hold}))
		e.check(schedule.ScheduleHold(ctx, e.s.Queue, item.ID, v.ID, hold))
		var at time.Time
		if err := e.pool.QueryRow(ctx, `SELECT scheduled_at FROM river_job WHERE kind = 'recheck_hold'`).Scan(&at); err != nil || !at.Equal(hold) {
			t.Fatalf("scheduled_at = %v err %v, want %v", at, err, hold)
		}
		job := core.Job{Kind: core.JobRecheckHold, RequestItemID: item.ID, VersionID: v.ID}

		e.now = t0.Add(24 * time.Hour)
		e.check(e.s.HandleHold(ctx, job))
		if e.state(v) != core.StateQuarantined || e.served(v, "prod") {
			t.Fatal("young version was approved")
		}

		e.now = hold
		e.check(e.s.HandleHold(ctx, job))
		e.promote(v)
		if e.state(v) != core.StateApproved || !e.served(v, "prod") {
			t.Fatalf("state = %s, served = %v", e.state(v), e.served(v, "prod"))
		}
		got, err := e.cat.GetVersionByID(ctx, v.ID)
		e.check(err)
		if got.ExpiresAt == nil || !got.ExpiresAt.Equal(hold.Add(365*24*time.Hour)) {
			t.Fatalf("expires_at = %v", got.ExpiresAt)
		}
		e.check(e.s.HandleHold(ctx, job))
		ds, err := e.cat.ListDecisions(ctx, v.ID)
		e.check(err)
		if len(ds) != 1 || ds[0].Decider.Subject != core.SystemPrincipal.Subject {
			t.Fatalf("decisions = %+v", ds)
		}
	})

	t.Run("approval past expiry becomes expired", func(t *testing.T) {
		e.now = t0
		v := e.approved("sandbox")
		got, _ := e.cat.GetVersionByID(ctx, v.ID)
		if got.ExpiresAt == nil || !got.ExpiresAt.Equal(t0.Add(30*24*time.Hour)) {
			t.Fatalf("expires_at = %v", got.ExpiresAt)
		}
		e.now = t0.Add(29 * 24 * time.Hour)
		if ids, err := e.s.Expire(ctx); err != nil || len(ids) != 0 || e.state(v) != core.StateApproved {
			t.Fatalf("expired early: %v %v", ids, err)
		}
		e.now = t0.Add(30 * 24 * time.Hour)
		if ids, err := e.s.Expire(ctx); err != nil || len(ids) != 1 || ids[0] != v.ID {
			t.Fatalf("ids = %v err %v", ids, err)
		}
		if e.state(v) != core.StateExpired || e.served(v, "sandbox") {
			t.Fatal("version still served")
		}
	})

	t.Run("auto promotion needs min age and no newer failing verdict", func(t *testing.T) {
		e.exec(`UPDATE feeds SET promotion_mode = 'auto', promotion_min_age = interval '72 hours' WHERE name = 'staging'`)
		e.reloadFeeds()
		e.now = t0.Add(60 * 24 * time.Hour)
		start := e.now
		good, bad := e.approved("sandbox"), e.approved("sandbox")
		e.check(e.cat.SaveScan(ctx, bad.ID, core.ScanVerdict{Scanner: "osv", Status: core.VerdictFail,
			StartedAt: start.Add(time.Hour), FinishedAt: start.Add(time.Hour)}))

		e.now = start.Add(71 * time.Hour)
		e.check(e.s.PromoteDue(ctx))
		if e.served(good, "staging") {
			t.Fatal("promoted before min age")
		}
		e.now = start.Add(72 * time.Hour)
		e.check(e.s.PromoteDue(ctx))
		if !e.served(good, "staging") {
			t.Fatal("not promoted after min age")
		}
		if e.served(bad, "staging") {
			t.Fatal("promoted despite a newer failing verdict")
		}
		ds, err := e.cat.ListDecisions(ctx, good.ID)
		e.check(err)
		last := ds[len(ds)-1]
		if last.Kind != core.DecisionPromotion || last.Decider.Subject != core.SystemPrincipal.Subject || last.SourceFeed != "sandbox" {
			t.Fatalf("decision = %+v", last)
		}
		e.check(e.s.PromoteDue(ctx))
	})

	t.Run("recheck enqueues one scan per approved version", func(t *testing.T) {
		e.now = t0.Add(61 * 24 * time.Hour)
		want := 0
		e.check(e.pool.QueryRow(ctx, `SELECT count(*) FROM versions WHERE state = 'approved' AND digest IS NOT NULL`).Scan(&want))
		if want < 3 {
			t.Fatalf("only %d approved versions to re-check", want)
		}
		before := e.jobs("scan")
		e.check(e.s.RecheckAll(ctx))
		e.check(e.s.RecheckAll(ctx))
		if got := e.jobs("scan") - before; got != want {
			t.Fatalf("scan jobs = %d, want %d", got, want)
		}
		var future int
		e.check(e.pool.QueryRow(ctx, `SELECT count(*) FROM river_job WHERE kind = 'scan' AND scheduled_at > $1`, e.now.Add(time.Second)).Scan(&future))
		if future != want-2 {
			t.Fatalf("batched (delayed) scan jobs = %d, want %d", future, want-2)
		}
		var changed int
		e.check(e.pool.QueryRow(ctx, `SELECT count(*) FROM versions WHERE state = 'approved'`).Scan(&changed))
		if changed != want {
			t.Fatal("recheck changed version state")
		}
	})
}
