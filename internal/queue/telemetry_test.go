package queue

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/BlackWebWolf/yardlock/internal/telemetry/telemetrytest"
)

func TestJobOutcome(t *testing.T) {
	last := &rivertype.JobRow{Attempt: 8, MaxAttempts: 8}
	early := &rivertype.JobRow{Attempt: 1, MaxAttempts: 8}
	for _, tc := range []struct {
		job  *rivertype.JobRow
		err  error
		want string
	}{
		{early, nil, OutcomeOK},
		{early, errors.New("boom"), OutcomeRetry},
		{last, errors.New("boom"), OutcomeDiscarded},
		{early, river.JobSnooze(time.Second), OutcomeSnoozed},
		{early, river.JobCancel(errors.New("gone")), OutcomeCancelled},
		{last, fmt.Errorf("scan: %w", context.DeadlineExceeded), OutcomeTimeout},
	} {
		if got := jobOutcome(tc.job, tc.err); got != tc.want {
			t.Errorf("jobOutcome(attempt %d, %v) = %s, want %s", tc.job.Attempt, tc.err, got, tc.want)
		}
	}
}

func TestMiddlewareRecordsDurationWaitAndOutcome(t *testing.T) {
	r := telemetrytest.New()
	mw := NewMiddleware(r.Meter())
	due := time.Now().Add(-3 * time.Second)
	started := due.Add(2 * time.Second)
	job := &rivertype.JobRow{ID: 1, Kind: "scan", Queue: "scan_large", Attempt: 1, MaxAttempts: 8, ScheduledAt: due, AttemptedAt: &started}

	if err := mw.Work(context.Background(), job, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := mw.Work(context.Background(), job, func(context.Context) error { return errors.New("x") }); err == nil {
		t.Fatal("error swallowed")
	}

	dur := r.Points(t, "yardlock.job.duration")
	for _, outcome := range []string{OutcomeOK, OutcomeRetry} {
		if _, ok := telemetrytest.Find(dur, map[string]string{"job.kind": "scan", "queue": "scan_large", "outcome": outcome}); !ok {
			t.Errorf("no duration point for outcome %s: %+v", outcome, dur)
		}
	}
	wait := r.Points(t, "yardlock.job.wait")
	if len(wait) != 1 || wait[0].Value != 2 || wait[0].Sum < 3.9 || wait[0].Sum > 4.1 {
		t.Fatalf("wait: %+v (want two records of 2s)", wait)
	}
}

func TestMiddlewareRecordsPanicsAndRepanics(t *testing.T) {
	r := telemetrytest.New()
	mw := NewMiddleware(r.Meter())
	job := &rivertype.JobRow{Kind: "notify", Queue: "default", Attempt: 1, MaxAttempts: 8}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("panic swallowed")
			}
		}()
		_ = mw.Work(context.Background(), job, func(context.Context) error { panic("bad") })
	}()
	if _, ok := telemetrytest.Find(r.Points(t, "yardlock.job.duration"), map[string]string{"outcome": OutcomePanic}); !ok {
		t.Fatal("panic not recorded")
	}
}
