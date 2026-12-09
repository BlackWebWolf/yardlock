//go:build integration

package approval

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	fsblob "github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/queue"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

// flakyBlobs fails the first failN Promote calls and holds every Promote until gate is closed (if set).
type flakyBlobs struct {
	core.BlobStore
	failN atomic.Int32
	gate  chan struct{}
}

func (f *flakyBlobs) Promote(ctx context.Context, d core.Digest) error {
	if f.gate != nil {
		select {
		case <-f.gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if f.failN.Add(-1) >= 0 {
		return errors.New("transient blob error")
	}
	return f.BlobStore.Promote(ctx, d)
}

type env struct {
	t     *testing.T
	pool  *pgxpool.Pool
	cat   *catalog.Catalog
	blobs *flakyBlobs
	log   *audit.Log
	n     int
}

func setup(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	must(t, err)
	t.Cleanup(pool.Close)
	must(t, catalog.Migrate(ctx, pool))
	must(t, queue.Migrate(ctx, pool))

	store, err := fsblob.New(t.TempDir())
	must(t, err)
	blobs := &flakyBlobs{BlobStore: store}
	p := &Promoter{Blobs: blobs}
	w := river.NewWorkers()
	must(t, p.Register(w))
	must(t, queue.Register(w, core.JobFetch, func(context.Context, core.Job) error { return nil }))
	q, err := queue.New(pool, queue.WithWorkers(w), queue.WithMaxAttempts(5))
	must(t, err)
	cat := catalog.New(pool, catalog.WithAudit(audit.AppendTx), catalog.WithQueue(q))
	p.Store = cat
	must(t, q.Start(ctx))
	t.Cleanup(func() { _ = q.Stop(context.Background()) })
	return &env{t: t, pool: pool, cat: cat, blobs: blobs, log: audit.New(pool)}
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (e *env) eventually(what string, cond func() bool) {
	e.t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	e.t.Fatalf("timed out waiting for %s", what)
}

var (
	requester = core.Principal{Subject: "oidc:alice", Kind: core.PrincipalUser}
	approver  = core.Principal{Subject: "oidc:carol", Kind: core.PrincipalUser}
)

type fixture struct {
	itemID, requestID, versionID, pkgID core.ID
	digest                              core.Digest
}

// needsReview creates a package version with one quarantined blob, requested into feeds.
func (e *env) needsReview(feeds ...string) fixture {
	e.t.Helper()
	ctx := context.Background()
	e.n++
	ref := core.PackageRef{Format: core.FormatNPM, Name: fmt.Sprintf("pkg%d", e.n)}
	pkg, err := e.cat.UpsertPackage(ctx, ref, "https://registry.npmjs.org")
	must(e.t, err)
	v, err := e.cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: "1.0.0"})
	must(e.t, err)
	data := []byte(fmt.Sprintf("tarball %d", e.n))
	sum := sha256.Sum256(data)
	d := core.Digest("sha256:" + hex.EncodeToString(sum[:]))
	_, err = e.blobs.Put(ctx, d, bytes.NewReader(data))
	must(e.t, err)
	must(e.t, e.cat.PinFile(ctx, v.ID, core.VersionFile{Path: "pkg.tgz", Digest: d, Size: int64(len(data))}))
	must(e.t, e.cat.PutFiles(ctx, v.ID, []core.VersionFile{{Path: "pkg.tgz", Digest: d, Size: int64(len(data))}}))
	for _, to := range []core.VersionState{core.StateRequested, core.StateQuarantined, core.StateNeedsReview} {
		v, err = e.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: v.State, To: to, Actor: core.SystemPrincipal})
		must(e.t, err)
	}
	req, err := e.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: feeds, Reason: "need",
		Items: []core.RequestItem{{VersionID: v.ID}}})
	must(e.t, err)
	return fixture{itemID: req.Items[0].ID, requestID: req.ID, versionID: v.ID, pkgID: pkg.ID, digest: d}
}

func (e *env) approve(f fixture, feeds ...string) (core.DecideResult, error) {
	return e.cat.Decide(context.Background(), core.DecideInput{RequestID: f.requestID, Kind: core.DecisionApprove,
		Decider: approver, Feeds: feeds, Reason: "ok"})
}

func (e *env) servable(feed string, f fixture) bool {
	e.t.Helper()
	ok, err := e.cat.IsServable(context.Background(), feed, f.digest, time.Now())
	must(e.t, err)
	return ok
}

func (e *env) listed(feed string, f fixture) int {
	e.t.Helper()
	vs, err := e.cat.ApprovedVersions(context.Background(), feed, f.pkgID, time.Now())
	must(e.t, err)
	return len(vs)
}

func TestApproveCopiesBlobsThenServes(t *testing.T) {
	e := setup(t)
	e.blobs.gate = make(chan struct{})
	f := e.needsReview("prod", "staging")

	res, err := e.approve(f)
	must(t, err)
	if v := res.Items[0].Version; v.State != core.StateApproved || !v.BlobsPending {
		t.Fatalf("version after decide: %+v", v)
	}
	if res.Request.Status != core.RequestDecided || res.Items[0].Item.Status != core.ItemApproved {
		t.Fatalf("request %+v", res.Request)
	}
	if e.servable("prod", f) || e.listed("prod", f) != 0 {
		t.Fatal("version served before blobs were copied")
	}
	if _, _, err := e.blobs.Get(context.Background(), core.ZoneApproved, f.digest); err == nil {
		t.Fatal("approved copy exists before the job ran")
	}

	close(e.blobs.gate)
	e.eventually("version servable", func() bool { return e.servable("prod", f) })
	if !e.servable("staging", f) || e.listed("prod", f) != 1 || e.listed("staging", f) != 1 {
		t.Fatal("approved in both feeds expected")
	}
	rc, _, err := e.blobs.Get(context.Background(), core.ZoneApproved, f.digest)
	must(t, err)
	_ = rc.Close()
	must(t, e.log.Verify(context.Background(), 0, 0))
}

func TestPromoteJobRetriesTransientBlobError(t *testing.T) {
	e := setup(t)
	e.blobs.failN.Store(2)
	f := e.needsReview("sandbox")
	_, err := e.approve(f)
	must(t, err)
	e.eventually("version servable after retries", func() bool { return e.servable("sandbox", f) })
	if e.blobs.failN.Load() >= 0 {
		t.Fatal("injected failures were not consumed")
	}
}

func TestPromoteHealsCorruptApprovedCopy(t *testing.T) {
	e := setup(t)
	f := e.needsReview("sandbox")
	ctx := context.Background()
	must(t, e.blobs.Promote(ctx, f.digest))
	must(t, e.blobs.Delete(ctx, core.ZoneApproved, f.digest))
	p := &Promoter{Store: e.cat, Blobs: e.blobs.BlobStore}
	must(t, p.promoteOne(ctx, f.digest))
}

func TestApproveExpireRevokeChangeServability(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	exp, rev := e.needsReview("prod"), e.needsReview("prod")
	for _, f := range []fixture{exp, rev} {
		_, err := e.approve(f)
		must(t, err)
		e.eventually("servable", func() bool { return e.servable("prod", f) })
	}

	ids, err := e.cat.ExpireApprovals(ctx, time.Now().Add(400*24*time.Hour))
	must(t, err)
	if len(ids) != 2 {
		t.Fatalf("expired %v", ids)
	}
	for _, f := range []fixture{exp, rev} {
		if e.servable("prod", f) || e.listed("prod", f) != 0 {
			t.Fatalf("expired version %d still served", f.versionID)
		}
	}

	live := e.needsReview("prod")
	_, err = e.approve(live)
	must(t, err)
	e.eventually("servable", func() bool { return e.servable("prod", live) })
	res, err := e.cat.Revoke(ctx, core.RevokeInput{VersionID: live.versionID, Actor: approver, Reason: "compromised"})
	must(t, err)
	if res.Version.State != core.StateRevoked || res.Decision.Kind != core.DecisionRevoke || len(res.Decision.Feeds) != 1 {
		t.Fatalf("revoke result %+v", res)
	}
	if e.servable("prod", live) || e.listed("prod", live) != 0 {
		t.Fatal("revoked version still served")
	}
	aps, err := e.cat.FeedApprovals(ctx, live.versionID)
	must(t, err)
	if len(aps) != 1 || aps[0].Active() {
		t.Fatalf("feed approvals %+v", aps)
	}
	if _, err := e.cat.Revoke(ctx, core.RevokeInput{VersionID: live.versionID, Actor: approver, Reason: "again"}); !errors.Is(err, core.ErrInvalidTransition) {
		t.Fatalf("second revoke: %v", err)
	}
	must(t, e.log.Verify(ctx, 0, 0))
}

func TestConcurrentDecideExactlyOneWins(t *testing.T) {
	e := setup(t)
	f := e.needsReview("prod")
	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = e.cat.Decide(context.Background(), core.DecideInput{RequestID: f.requestID, Kind: core.DecisionApprove,
				Decider: core.Principal{Subject: fmt.Sprintf("oidc:approver%d", i), Kind: core.PrincipalUser}, Reason: "ok"})
		}()
	}
	close(start)
	wg.Wait()
	wins := 0
	for _, err := range errs {
		switch {
		case err == nil:
			wins++
		case !errors.Is(err, core.ErrConflict):
			t.Fatalf("loser got %v, want ErrConflict", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d winners", wins)
	}
	ds, err := e.cat.ListDecisions(context.Background(), f.versionID)
	must(t, err)
	if len(ds) != 1 {
		t.Fatalf("decisions %+v", ds)
	}
	if _, err := e.approve(f); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("decide again: %v", err)
	}
}

func TestDecideRejectsAndSelfApproval(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	f := e.needsReview("prod")
	_, err := e.cat.Decide(ctx, core.DecideInput{RequestID: f.requestID, Kind: core.DecisionApprove, Decider: requester, Reason: "me"})
	if !errors.Is(err, core.ErrSelfApproval) {
		t.Fatalf("self approval: %v", err)
	}
	res, err := e.cat.Decide(ctx, core.DecideInput{RequestID: f.requestID, Kind: core.DecisionReject, Decider: approver, Reason: "no"})
	must(t, err)
	if res.Items[0].Version.State != core.StateRejected || res.Request.Status != core.RequestDecided || res.Items[0].Version.BlobsPending {
		t.Fatalf("reject result %+v", res)
	}
}

func TestWatcherSeesApprovalWithinSeconds(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &Watcher{Pool: e.pool, Interval: time.Hour}
	got := make(chan FeedChange, 16)
	w.Subscribe(func(c FeedChange) { got <- c })
	go func() { _ = w.Run(ctx) }()
	select {
	case c := <-got:
		if !c.Resync {
			t.Fatalf("first event %+v", c)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("watcher did not start")
	}

	f := e.needsReview("sandbox")
	begin := time.Now()
	_, err := e.approve(f)
	must(t, err)
	deadline := time.After(10 * time.Second)
	for {
		select {
		case c := <-got:
			if c.VersionID == f.versionID && c.PackageID == f.pkgID {
				t.Logf("change seen after %s", time.Since(begin))
				return
			}
		case <-deadline:
			t.Fatal("no feed change notification within 10s")
		}
	}
}
