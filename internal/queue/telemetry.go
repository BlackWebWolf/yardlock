package queue

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/BlackWebWolf/yardlock/internal/telemetry"
)

// Job outcomes recorded on yardlock.job.duration.
const (
	OutcomeOK        = "ok"
	OutcomeRetry     = "retry"     // failed; River tries again
	OutcomeDiscarded = "discarded" // failed on its last attempt; needs a person
	OutcomeTimeout   = "timeout"   // the job's own deadline passed
	OutcomeSnoozed   = "snoozed"   // put back without using an attempt (scan slot busy)
	OutcomeCancelled = "cancelled"
	OutcomePanic     = "panic"
)

// Middleware records every job a River client works: how long it ran, how long it waited after it became
// due, and how it ended; and wraps it in a span.
type Middleware struct {
	river.WorkerMiddlewareDefaults
	duration metric.Float64Histogram
	wait     metric.Float64Histogram
	now      func() time.Time
}

func NewMiddleware(m metric.Meter) *Middleware {
	return &Middleware{
		duration: telemetry.Must(m.Float64Histogram("yardlock.job.duration",
			metric.WithDescription("Time a job ran, by kind, queue and outcome."), metric.WithUnit("s"),
			metric.WithExplicitBucketBoundaries(telemetry.FastSeconds...))),
		wait: telemetry.Must(m.Float64Histogram("yardlock.job.wait",
			metric.WithDescription("Time from a job becoming due to a worker starting it."), metric.WithUnit("s"),
			metric.WithExplicitBucketBoundaries(telemetry.FastSeconds...))),
		now: time.Now,
	}
}

func (mw *Middleware) Work(ctx context.Context, job *rivertype.JobRow, doInner func(context.Context) error) (err error) {
	attrs := []attribute.KeyValue{attribute.String("job.kind", job.Kind), attribute.String("queue", job.Queue)}
	start := mw.now()
	if job.AttemptedAt != nil && !job.AttemptedAt.Before(job.ScheduledAt) {
		mw.wait.Record(ctx, job.AttemptedAt.Sub(job.ScheduledAt).Seconds(), metric.WithAttributes(attrs...))
	}
	ctx, span := otel.Tracer(telemetry.ScopeName).Start(ctx, "job "+job.Kind, trace.WithSpanKind(trace.SpanKindConsumer),
		trace.WithAttributes(append(attrs, attribute.Int64("job.id", job.ID), attribute.Int("job.attempt", job.Attempt))...))
	defer func() {
		outcome := jobOutcome(job, err)
		if p := recover(); p != nil {
			outcome = OutcomePanic
			err = fmt.Errorf("panic: %v", p)
			defer panic(p)
		}
		mw.duration.Record(ctx, mw.now().Sub(start).Seconds(), metric.WithAttributes(append(attrs, attribute.String("outcome", outcome))...))
		span.SetAttributes(attribute.String("job.outcome", outcome))
		if outcome != OutcomeOK && outcome != OutcomeSnoozed {
			span.RecordError(err)
			span.SetStatus(codes.Error, outcome)
		}
		span.End()
	}()
	return doInner(ctx)
}

func jobOutcome(job *rivertype.JobRow, err error) string {
	var snooze *rivertype.JobSnoozeError
	var cancel *rivertype.JobCancelError
	switch {
	case err == nil:
		return OutcomeOK
	case errors.As(err, &snooze):
		return OutcomeSnoozed
	case errors.As(err, &cancel):
		return OutcomeCancelled
	case errors.Is(err, context.DeadlineExceeded):
		return OutcomeTimeout
	case job.MaxAttempts > 0 && job.Attempt >= job.MaxAttempts:
		return OutcomeDiscarded
	}
	return OutcomeRetry
}

// WithMiddleware installs River middleware (NewMiddleware) on the client.
func WithMiddleware(m ...rivertype.Middleware) Option {
	return func(c *config) { c.middleware = append(c.middleware, m...) }
}

// ObserveBacklog exports the river_job backlog: jobs per queue, kind and state, and how long the oldest
// available job has been due. A growing age on the scan lanes means the scan workers cannot keep up.
// Every jobs replica reports the same numbers; aggregate with max, not sum.
func ObserveBacklog(m metric.Meter, pool *pgxpool.Pool, cacheFor time.Duration) error {
	jobs, err := m.Int64ObservableGauge("yardlock.queue.jobs",
		metric.WithDescription("Jobs not yet finished, by queue, kind and state."), metric.WithUnit("{job}"))
	if err != nil {
		return err
	}
	age, err := m.Float64ObservableGauge("yardlock.queue.oldest_available_age",
		metric.WithDescription("How long the oldest available job of a queue and kind has been due."), metric.WithUnit("s"))
	if err != nil {
		return err
	}
	snap := telemetry.Cached(cacheFor, func(ctx context.Context) ([]backlogRow, error) { return backlog(ctx, pool) })
	_, err = m.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		rows, err := snap(ctx)
		if err != nil {
			return err
		}
		for _, r := range rows {
			o.ObserveInt64(jobs, r.count, metric.WithAttributes(attribute.String("queue", r.queue),
				attribute.String("job.kind", r.kind), attribute.String("state", r.state)))
			if r.state == string(rivertype.JobStateAvailable) {
				o.ObserveFloat64(age, r.oldest, metric.WithAttributes(attribute.String("queue", r.queue), attribute.String("job.kind", r.kind)))
			}
		}
		return nil
	}, jobs, age)
	return err
}

type backlogRow struct {
	queue, kind, state string
	count              int64
	oldest             float64
}

func backlog(ctx context.Context, pool *pgxpool.Pool) ([]backlogRow, error) {
	rows, err := pool.Query(ctx, `
SELECT queue, kind, state::text, count(*),
       EXTRACT(EPOCH FROM now() - min(scheduled_at))::float8
FROM river_job
WHERE state IN ('available', 'pending', 'retryable', 'running', 'scheduled')
GROUP BY queue, kind, state`)
	if err != nil {
		return nil, fmt.Errorf("queue backlog: %w", err)
	}
	defer rows.Close()
	var out []backlogRow
	for rows.Next() {
		var r backlogRow
		if err := rows.Scan(&r.queue, &r.kind, &r.state, &r.count, &r.oldest); err != nil {
			return nil, err
		}
		r.oldest = max(r.oldest, 0)
		out = append(out, r)
	}
	return out, rows.Err()
}
