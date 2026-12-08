// Package schedule holds the time-driven jobs: release-age hold re-checks, approval expiry,
// automatic feed promotion (ADR 0007) and the nightly advisory re-scan.
package schedule

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/riverqueue/river"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/queue"
)

const (
	KindFeedPromote = string(core.JobFeedPromote)
	KindRecheckAll  = "advisory_recheck"

	defaultBatchSize = 100
	defaultBatchGap  = time.Minute
	minHoldDelay     = time.Minute
	defaultRecheckAt = 2
)

// Store reads what core.Catalog does not expose.
type Store interface {
	RequestForItem(ctx context.Context, itemID core.ID) (core.Request, error)
	// ActiveApprovals lists unrevoked approvals of approved versions in a feed.
	ActiveApprovals(ctx context.Context, feedID core.ID) ([]Approval, error)
}

type Approval struct {
	VersionID  core.ID
	ApprovedAt time.Time
}

type Scheduler struct {
	Catalog core.Catalog
	Policy  core.PolicyEngine
	Queue   core.Queue
	Store   Store
	Now     func() time.Time
	Logger  *slog.Logger

	// RecheckBatchSize versions are scanned per RecheckBatchGap during the nightly re-check.
	RecheckBatchSize int
	RecheckBatchGap  time.Duration
}

func (s *Scheduler) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Scheduler) log() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

type PromoteArgs struct{}

func (PromoteArgs) Kind() string { return KindFeedPromote }

type RecheckArgs struct{}

func (RecheckArgs) Kind() string { return KindRecheckAll }

type fnWorker[T river.JobArgs] struct {
	river.WorkerDefaults[T]
	fn func(context.Context) error
}

func (w *fnWorker[T]) Work(ctx context.Context, _ *river.Job[T]) error { return w.fn(ctx) }

// Register adds the workers for recheck_hold, expire, feed_promote and advisory_recheck.
func (s *Scheduler) Register(w *river.Workers) error {
	if err := queue.Register(w, core.JobRecheckHold, s.HandleHold); err != nil {
		return err
	}
	if err := queue.Register(w, core.JobExpire, func(ctx context.Context, _ core.Job) error {
		_, err := s.Expire(ctx)
		return err
	}); err != nil {
		return err
	}
	if err := river.AddWorkerSafely(w, &fnWorker[PromoteArgs]{fn: s.PromoteDue}); err != nil {
		return err
	}
	return river.AddWorkerSafely(w, &fnWorker[RecheckArgs]{fn: s.RecheckAll})
}

type PeriodicConfig struct {
	ExpireEvery  time.Duration // default 5m
	PromoteEvery time.Duration // default 15m
	RecheckHour  int           // UTC hour of the nightly advisory re-check; default 2
}

type dailyAt struct{ hour int }

func (d dailyAt) Next(t time.Time) time.Time {
	t = t.UTC()
	n := time.Date(t.Year(), t.Month(), t.Day(), d.hour, 0, 0, 0, time.UTC)
	if !n.After(t) {
		n = n.AddDate(0, 0, 1)
	}
	return n
}

// PeriodicJobs are meant for river.Config.PeriodicJobs of the worker client.
func PeriodicJobs(c PeriodicConfig) []*river.PeriodicJob {
	if c.ExpireEvery <= 0 {
		c.ExpireEvery = 5 * time.Minute
	}
	if c.PromoteEvery <= 0 {
		c.PromoteEvery = 15 * time.Minute
	}
	if c.RecheckHour <= 0 || c.RecheckHour > 23 {
		c.RecheckHour = defaultRecheckAt
	}
	return []*river.PeriodicJob{
		river.NewPeriodicJob(river.PeriodicInterval(c.ExpireEvery), func() (river.JobArgs, *river.InsertOpts) {
			return queue.ExpireArgs{Job: core.Job{Kind: core.JobExpire}}, nil
		}, nil),
		river.NewPeriodicJob(river.PeriodicInterval(c.PromoteEvery), func() (river.JobArgs, *river.InsertOpts) {
			return PromoteArgs{}, nil
		}, nil),
		river.NewPeriodicJob(dailyAt{hour: c.RecheckHour}, func() (river.JobArgs, *river.InsertOpts) {
			return RecheckArgs{}, nil
		}, nil),
	}
}

// ScheduleHold enqueues the re-evaluation of a held request item at until (release time + min age).
func ScheduleHold(ctx context.Context, q core.Queue, itemID, versionID core.ID, until time.Time) error {
	return q.Enqueue(ctx, holdJob(itemID, versionID), holdOpts(itemID, until))
}

// ScheduleHoldTx is ScheduleHold inside the caller's transaction.
func ScheduleHoldTx(ctx context.Context, q core.Queue, tx any, itemID, versionID core.ID, until time.Time) error {
	return q.EnqueueTx(ctx, tx, holdJob(itemID, versionID), holdOpts(itemID, until))
}

func holdJob(itemID, versionID core.ID) core.Job {
	return core.Job{Kind: core.JobRecheckHold, RequestItemID: itemID, VersionID: versionID}
}

func holdOpts(itemID core.ID, until time.Time) core.EnqueueOpts {
	until = until.UTC()
	return core.EnqueueOpts{RunAt: &until, UniqueKey: fmt.Sprintf("hold:%d:%d", itemID, until.UnixNano())}
}

// ReleaseGate is publish time + the longest release-age gate of feeds; nil when nothing gates.
func ReleaseGate(v core.Version, feeds []core.Feed) *time.Time {
	if v.UpstreamPublishedAt == nil {
		return nil
	}
	var age time.Duration
	for _, f := range feeds {
		age = max(age, f.MinReleaseAge)
	}
	if age <= 0 {
		return nil
	}
	t := v.UpstreamPublishedAt.Add(age)
	return &t
}
