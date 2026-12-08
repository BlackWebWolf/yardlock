//go:build integration

package queue

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

func setup(t *testing.T, h Handler) (*Queue, *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	w := river.NewWorkers()
	if err := Register(w, core.JobScan, h); err != nil {
		t.Fatal(err)
	}
	q, err := New(pool, WithWorkers(w), WithMaxAttempts(2))
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Stop(context.Background()) })
	return q, pool
}

func TestEnqueueRuns(t *testing.T) {
	got := make(chan core.Job, 1)
	q, _ := setup(t, func(_ context.Context, j core.Job) error { got <- j; return nil })
	if err := q.Enqueue(context.Background(), core.Job{Kind: core.JobScan, VersionID: 7, Scanner: "osv"}, core.EnqueueOpts{}); err != nil {
		t.Fatal(err)
	}
	select {
	case j := <-got:
		if j.VersionID != 7 || j.Scanner != "osv" {
			t.Fatalf("job = %+v", j)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("job not run")
	}
}

func TestFailingJobDiscarded(t *testing.T) {
	q, _ := setup(t, func(context.Context, core.Job) error { return errors.New("boom") })
	ctx := context.Background()
	if err := q.Enqueue(ctx, core.Job{Kind: core.JobScan, VersionID: 9}, core.EnqueueOpts{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		dead, err := q.ListDiscarded(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(dead) == 1 {
			if dead[0].Attempt != 2 || dead[0].Job.VersionID != 9 || dead[0].LastError == "" {
				t.Fatalf("dead = %+v", dead[0])
			}
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatal("job never discarded")
}

func TestEnqueueTxRollback(t *testing.T) {
	ran := make(chan struct{}, 1)
	q, pool := setup(t, func(context.Context, core.Job) error { ran <- struct{}{}; return nil })
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.EnqueueTx(ctx, tx, core.Job{Kind: core.JobScan, VersionID: 1}, core.EnqueueOpts{}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ran:
		t.Fatal("rolled back job ran")
	case <-time.After(3 * time.Second):
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM river_job").Scan(&n); err != nil || n != 0 {
		t.Fatalf("river_job count = %d, err %v", n, err)
	}
	if err := q.EnqueueTx(ctx, "nope", core.Job{Kind: core.JobScan}, core.EnqueueOpts{}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}

func TestPeriodicJobsRun(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	got := make(chan core.JobKind, 4)
	w := river.NewWorkers()
	for _, k := range []core.JobKind{core.JobFeedPromote, core.JobAdvisoryRecheck} {
		if err := Register(w, k, func(_ context.Context, j core.Job) error { got <- j.Kind; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	onStart := &river.PeriodicJobOpts{RunOnStart: true}
	q, err := New(pool, WithWorkers(w), WithPeriodicJobs(
		Periodic(river.PeriodicInterval(time.Hour), core.Job{Kind: core.JobFeedPromote}, onStart),
		Periodic(river.PeriodicInterval(time.Hour), core.Job{Kind: core.JobAdvisoryRecheck}, onStart),
	))
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Stop(context.Background()) })
	seen := map[core.JobKind]bool{}
	timeout := time.After(30 * time.Second)
	for len(seen) < 2 {
		select {
		case k := <-got:
			seen[k] = true
		case <-timeout:
			t.Fatalf("periodic jobs not run, seen %v", seen)
		}
	}
	if err := q.Enqueue(ctx, core.Job{Kind: core.JobFeedPromote}, core.EnqueueOpts{}); err != nil {
		t.Fatalf("enqueue feed_promote: %v", err)
	}
}
