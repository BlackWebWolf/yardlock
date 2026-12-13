//go:build integration

package queue

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/telemetry/telemetrytest"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

func TestBacklogAndMiddlewareOnRiver(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}

	// Insert-only: the jobs stay queued.
	ins, err := New(pool)
	if err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	for _, o := range []core.EnqueueOpts{{}, {RunAt: &later}} {
		if err := ins.Enqueue(ctx, core.Job{Kind: core.JobEvaluate, VersionID: 1}, o); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE river_job SET scheduled_at = now() - interval '10 minutes' WHERE state = 'available'`); err != nil {
		t.Fatal(err)
	}
	m := telemetrytest.New()
	if err := ObserveBacklog(m.Meter(), pool, time.Minute); err != nil {
		t.Fatal(err)
	}
	jobs := m.Points(t, "yardlock.queue.jobs")
	for _, state := range []string{"available", "scheduled"} {
		if p, ok := telemetrytest.Find(jobs, map[string]string{"queue": "default", "job.kind": "evaluate", "state": state}); !ok || p.Value != 1 {
			t.Errorf("%s: %+v", state, jobs)
		}
	}
	age := m.Points(t, "yardlock.queue.oldest_available_age")
	if len(age) != 1 || age[0].Value < 590 || age[0].Value > 700 {
		t.Fatalf("oldest available age = %+v, want ~600s", age)
	}

	// A worker with the middleware records the job it runs.
	done := make(chan struct{}, 1)
	w := river.NewWorkers()
	if err := Register(w, core.JobEvaluate, func(context.Context, core.Job) error { done <- struct{}{}; return nil }); err != nil {
		t.Fatal(err)
	}
	q, err := New(pool, WithWorkers(w), WithMiddleware(NewMiddleware(m.Meter())))
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Stop(context.Background()) })
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("job not run")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if p, ok := telemetrytest.Find(m.Points(t, "yardlock.job.duration"), map[string]string{"job.kind": "evaluate", "outcome": "ok"}); ok && p.Value == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("job duration not recorded: %+v", m.Points(t, "yardlock.job.duration"))
		}
		time.Sleep(50 * time.Millisecond)
	}
	if wait := m.Points(t, "yardlock.job.wait"); len(wait) != 1 || wait[0].Sum < 590 {
		t.Fatalf("job wait = %+v, want the ~10 minutes the job sat due", wait)
	}
}
