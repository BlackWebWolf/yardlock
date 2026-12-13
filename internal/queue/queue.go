package queue

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertype"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const DefaultMaxAttempts = 8

// DefaultJobTimeout covers fetching and promoting multi-GB images.
const DefaultJobTimeout = 30 * time.Minute

type payload struct {
	Job       core.Job `json:"job"`
	UniqueKey string   `json:"unique_key,omitempty"`
}

type (
	FetchArgs           payload
	ScanArgs            payload
	EvaluateArgs        payload
	PromoteArgs         payload
	ExpireArgs          payload
	NotifyArgs          payload
	RecheckHoldArgs     payload
	FeedPromoteArgs     payload
	AdvisoryRecheckArgs payload
	BlobGCArgs          payload
	RenewalArgs         payload
)

func (FetchArgs) Kind() string           { return string(core.JobFetch) }
func (ScanArgs) Kind() string            { return string(core.JobScan) }
func (EvaluateArgs) Kind() string        { return string(core.JobEvaluate) }
func (PromoteArgs) Kind() string         { return string(core.JobPromote) }
func (ExpireArgs) Kind() string          { return string(core.JobExpire) }
func (NotifyArgs) Kind() string          { return string(core.JobNotify) }
func (RecheckHoldArgs) Kind() string     { return string(core.JobRecheckHold) }
func (FeedPromoteArgs) Kind() string     { return string(core.JobFeedPromote) }
func (AdvisoryRecheckArgs) Kind() string { return string(core.JobAdvisoryRecheck) }
func (BlobGCArgs) Kind() string          { return string(core.JobBlobGC) }
func (RenewalArgs) Kind() string         { return string(core.JobRenewal) }

func (a FetchArgs) body() payload           { return payload(a) }
func (a ScanArgs) body() payload            { return payload(a) }
func (a EvaluateArgs) body() payload        { return payload(a) }
func (a PromoteArgs) body() payload         { return payload(a) }
func (a ExpireArgs) body() payload          { return payload(a) }
func (a NotifyArgs) body() payload          { return payload(a) }
func (a RecheckHoldArgs) body() payload     { return payload(a) }
func (a FeedPromoteArgs) body() payload     { return payload(a) }
func (a AdvisoryRecheckArgs) body() payload { return payload(a) }
func (a BlobGCArgs) body() payload          { return payload(a) }
func (a RenewalArgs) body() payload         { return payload(a) }

type bodyArgs interface {
	river.JobArgs
	body() payload
}

type Handler func(context.Context, core.Job) error

type worker[T bodyArgs] struct {
	river.WorkerDefaults[T]
	h Handler
}

func (w *worker[T]) Work(ctx context.Context, j *river.Job[T]) error {
	return w.h(ctx, j.Args.body().Job)
}

// Register adds a handler for one job kind.
func Register(w *river.Workers, kind core.JobKind, h Handler) error {
	switch kind {
	case core.JobFetch:
		return river.AddWorkerSafely(w, &worker[FetchArgs]{h: h})
	case core.JobScan:
		return river.AddWorkerSafely(w, &worker[ScanArgs]{h: h})
	case core.JobEvaluate:
		return river.AddWorkerSafely(w, &worker[EvaluateArgs]{h: h})
	case core.JobPromote:
		return river.AddWorkerSafely(w, &worker[PromoteArgs]{h: h})
	case core.JobExpire:
		return river.AddWorkerSafely(w, &worker[ExpireArgs]{h: h})
	case core.JobNotify:
		return river.AddWorkerSafely(w, &worker[NotifyArgs]{h: h})
	case core.JobRecheckHold:
		return river.AddWorkerSafely(w, &worker[RecheckHoldArgs]{h: h})
	case core.JobFeedPromote:
		return river.AddWorkerSafely(w, &worker[FeedPromoteArgs]{h: h})
	case core.JobAdvisoryRecheck:
		return river.AddWorkerSafely(w, &worker[AdvisoryRecheckArgs]{h: h})
	case core.JobBlobGC:
		return river.AddWorkerSafely(w, &worker[BlobGCArgs]{h: h})
	case core.JobRenewal:
		return river.AddWorkerSafely(w, &worker[RenewalArgs]{h: h})
	}
	return fmt.Errorf("%w: unknown job kind %q", core.ErrInvalid, kind)
}

func argsFor(kind core.JobKind, p payload) (river.JobArgs, error) {
	switch kind {
	case core.JobFetch:
		return FetchArgs(p), nil
	case core.JobScan:
		return ScanArgs(p), nil
	case core.JobEvaluate:
		return EvaluateArgs(p), nil
	case core.JobPromote:
		return PromoteArgs(p), nil
	case core.JobExpire:
		return ExpireArgs(p), nil
	case core.JobNotify:
		return NotifyArgs(p), nil
	case core.JobRecheckHold:
		return RecheckHoldArgs(p), nil
	case core.JobFeedPromote:
		return FeedPromoteArgs(p), nil
	case core.JobAdvisoryRecheck:
		return AdvisoryRecheckArgs(p), nil
	case core.JobBlobGC:
		return BlobGCArgs(p), nil
	case core.JobRenewal:
		return RenewalArgs(p), nil
	}
	return nil, fmt.Errorf("%w: unknown job kind %q", core.ErrInvalid, kind)
}

// Queue implements core.Queue on River.
type Queue struct {
	client      *river.Client[pgx.Tx]
	maxAttempts int
}

type config struct {
	maxAttempts int
	workers     *river.Workers
	queues      map[string]river.QueueConfig
	periodic    []*river.PeriodicJob
	jobTimeout  time.Duration
	middleware  []rivertype.Middleware
}

type Option func(*config)

func WithMaxAttempts(n int) Option { return func(c *config) { c.maxAttempts = n } }

// WithJobTimeout bounds one job run; River's own default (1 minute) is too short for image layers.
func WithJobTimeout(d time.Duration) Option { return func(c *config) { c.jobTimeout = d } }

// WithWorkers makes the queue process jobs; without it the client only inserts.
func WithWorkers(w *river.Workers) Option {
	return func(c *config) {
		c.workers = w
		c.queues = map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: 10}}
	}
}

// WithPeriodicJobs schedules jobs on the elected leader; it needs WithWorkers to take effect.
func WithPeriodicJobs(jobs ...*river.PeriodicJob) Option {
	return func(c *config) { c.periodic = append(c.periodic, jobs...) }
}

// Periodic builds a periodic job of j.Kind; it panics on a kind Register does not know,
// which is a programming error caught at startup.
func Periodic(s river.PeriodicSchedule, j core.Job, opts *river.PeriodicJobOpts) *river.PeriodicJob {
	args, err := argsFor(j.Kind, payload{Job: j})
	if err != nil {
		panic(err)
	}
	return river.NewPeriodicJob(s, func() (river.JobArgs, *river.InsertOpts) { return args, nil }, opts)
}

func New(pool *pgxpool.Pool, opts ...Option) (*Queue, error) {
	cfg := config{maxAttempts: DefaultMaxAttempts, jobTimeout: DefaultJobTimeout}
	for _, o := range opts {
		o(&cfg)
	}
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{
		MaxAttempts:  cfg.maxAttempts,
		JobTimeout:   cfg.jobTimeout,
		Workers:      cfg.workers,
		Queues:       cfg.queues,
		PeriodicJobs: cfg.periodic,
		Middleware:   cfg.middleware,
	})
	if err != nil {
		return nil, fmt.Errorf("river client: %w", err)
	}
	return &Queue{client: client, maxAttempts: cfg.maxAttempts}, nil
}

func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	m, err := rivermigrate.New(riverpgxv5.New(pool), nil)
	if err != nil {
		return fmt.Errorf("rivermigrate: %w", err)
	}
	if _, err := m.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		return fmt.Errorf("river migrate: %w", err)
	}
	return nil
}

func (q *Queue) Start(ctx context.Context) error { return q.client.Start(ctx) }
func (q *Queue) Stop(ctx context.Context) error  { return q.client.Stop(ctx) }

func (q *Queue) insertOpts(o core.EnqueueOpts) *river.InsertOpts {
	io := &river.InsertOpts{MaxAttempts: q.maxAttempts}
	if o.RunAt != nil {
		io.ScheduledAt = *o.RunAt
	}
	if o.UniqueKey != "" {
		io.UniqueOpts = river.UniqueOpts{
			ByArgs: true,
			ByState: []rivertype.JobState{
				rivertype.JobStateAvailable, rivertype.JobStatePending,
				rivertype.JobStateRunning, rivertype.JobStateRetryable, rivertype.JobStateScheduled,
			},
		}
	}
	return io
}

func (q *Queue) Enqueue(ctx context.Context, j core.Job, o core.EnqueueOpts) error {
	args, err := argsFor(j.Kind, payload{Job: j, UniqueKey: o.UniqueKey})
	if err != nil {
		return err
	}
	_, err = q.client.Insert(ctx, args, q.insertOpts(o))
	return err
}

func (q *Queue) EnqueueTx(ctx context.Context, tx any, j core.Job, o core.EnqueueOpts) error {
	pt, ok := tx.(pgx.Tx)
	if !ok {
		return fmt.Errorf("%w: EnqueueTx needs a pgx.Tx, got %T", core.ErrInvalid, tx)
	}
	args, err := argsFor(j.Kind, payload{Job: j, UniqueKey: o.UniqueKey})
	if err != nil {
		return err
	}
	_, err = q.client.InsertTx(ctx, pt, args, q.insertOpts(o))
	return err
}

type DeadJob struct {
	ID          int64
	Job         core.Job
	Attempt     int
	LastError   string
	DiscardedAt time.Time
}

// ListDiscarded returns jobs that exhausted their retries, newest first.
func (q *Queue) ListDiscarded(ctx context.Context, limit int) ([]DeadJob, error) {
	res, err := q.client.JobList(ctx, river.NewJobListParams().
		States(rivertype.JobStateDiscarded).
		OrderBy(river.JobListOrderByTime, river.SortOrderDesc).
		First(limit))
	if err != nil {
		return nil, err
	}
	out := make([]DeadJob, 0, len(res.Jobs))
	for _, r := range res.Jobs {
		d := DeadJob{ID: r.ID, Attempt: r.Attempt}
		var p payload
		if err := json.Unmarshal(r.EncodedArgs, &p); err == nil {
			d.Job = p.Job
		}
		if n := len(r.Errors); n > 0 {
			d.LastError = r.Errors[n-1].Error
		}
		if r.FinalizedAt != nil {
			d.DiscardedAt = *r.FinalizedAt
		}
		out = append(out, d)
	}
	return out, nil
}
