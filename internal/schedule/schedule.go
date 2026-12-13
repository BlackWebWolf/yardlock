// Package schedule holds the time-driven jobs: release-age hold re-checks, approval expiry,
// automatic feed promotion (ADR 0007), the nightly advisory re-scan, renewal requests and the blob_gc trigger.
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
	KindRecheckAll  = string(core.JobAdvisoryRecheck)

	defaultBatchSize = 100
	defaultBatchGap  = time.Minute
	minHoldDelay     = time.Minute
	defaultRecheckAt = 2
)

// Store is the scheduler's read model; a nil Scheduler.Store means CatalogStore.
type Store interface {
	RequestForItem(ctx context.Context, itemID core.ID) (core.Request, error)
	// ActiveApprovals lists unrevoked approvals of approved versions in a feed.
	ActiveApprovals(ctx context.Context, feedID core.ID) ([]Approval, error)
}

type Approval struct {
	VersionID  core.ID
	ApprovedAt time.Time
}

// CompletionHook is told when a request has no pending item left (notify.Notifier satisfies it).
type CompletionHook interface {
	OnRequestCompleted(ctx context.Context, r core.Request) error
}

type Scheduler struct {
	Catalog core.Catalog
	Policy  core.PolicyEngine
	Queue   core.Queue
	Store   Store
	Now     func() time.Time
	Logger  *slog.Logger
	// VerifyScan reports whether a stored verdict carries a valid signature from a trusted key; nil trusts none.
	VerifyScan func(core.ScanVerdict) bool
	// Hooks hear about requests the jobs decide (a held item approved, a promotion settling the last chain step).
	Hooks CompletionHook

	// RecheckBatchSize versions are scanned per RecheckBatchGap during the re-check.
	RecheckBatchSize int
	RecheckBatchGap  time.Duration
	// RecheckHour and RecheckInterval place the re-check runs (recheckAt); they key its scan jobs per run.
	RecheckHour     int
	RecheckInterval time.Duration

	// Renewals files renewal requests for approvals expiring within RenewalWindow; nil or 0 = off.
	Renewals      Renewals
	RenewalWindow time.Duration
}

func (s *Scheduler) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Scheduler) store() Store {
	if s.Store != nil {
		return s.Store
	}
	return CatalogStore{Catalog: s.Catalog}
}

func (s *Scheduler) log() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

// Register adds the workers for recheck_hold, expire, feed_promote, advisory_recheck and renewal.
func (s *Scheduler) Register(w *river.Workers) error {
	handlers := []struct {
		kind core.JobKind
		h    queue.Handler
	}{
		{core.JobRecheckHold, s.HandleHold},
		{core.JobExpire, func(ctx context.Context, _ core.Job) error {
			_, err := s.Expire(ctx)
			return err
		}},
		{core.JobFeedPromote, func(ctx context.Context, _ core.Job) error { return s.PromoteDue(ctx) }},
		{core.JobAdvisoryRecheck, func(ctx context.Context, _ core.Job) error { return s.RecheckAll(ctx) }},
		{core.JobRenewal, func(ctx context.Context, _ core.Job) error { return s.Renew(ctx) }},
	}
	for _, x := range handlers {
		if err := queue.Register(w, x.kind, x.h); err != nil {
			return err
		}
	}
	return nil
}

type PeriodicConfig struct {
	ExpireEvery  time.Duration // default 5m
	PromoteEvery time.Duration // default 15m
	RecheckHour  int           // UTC hour (0-23) the advisory re-check is anchored at; out of range = 2
	// RecheckInterval is the re-check cadence from RecheckHour; 0 = 24h. It must divide 24h or be whole days.
	RecheckInterval time.Duration
	BlobGCEvery     time.Duration // 0 = no blob_gc job
	RenewEvery      time.Duration // 0 = no renewal job
}

// recheckAt runs every interval on a grid through hour:00 UTC: at 24h once a day at hour, at 6h four times.
type recheckAt struct {
	hour  int
	every time.Duration
}

func newRecheckAt(hour int, every time.Duration) recheckAt {
	if hour < 0 || hour > 23 {
		hour = defaultRecheckAt
	}
	if every <= 0 {
		every = 24 * time.Hour
	}
	return recheckAt{hour: hour, every: every}
}

// slot is the latest grid point at or before t.
func (d recheckAt) slot(t time.Time) time.Time {
	base := time.Date(1970, 1, 1, d.hour, 0, 0, 0, time.UTC)
	n := t.UTC().Sub(base) / d.every
	if t.UTC().Before(base.Add(n * d.every)) {
		n--
	}
	return base.Add(n * d.every)
}

func (d recheckAt) Next(t time.Time) time.Time { return d.slot(t).Add(d.every) }

// PeriodicJobs are meant for queue.WithPeriodicJobs on the worker queue.
func PeriodicJobs(c PeriodicConfig) []*river.PeriodicJob {
	if c.ExpireEvery <= 0 {
		c.ExpireEvery = 5 * time.Minute
	}
	if c.PromoteEvery <= 0 {
		c.PromoteEvery = 15 * time.Minute
	}
	jobs := []*river.PeriodicJob{
		queue.Periodic(river.PeriodicInterval(c.ExpireEvery), core.Job{Kind: core.JobExpire}, nil),
		queue.Periodic(river.PeriodicInterval(c.PromoteEvery), core.Job{Kind: core.JobFeedPromote}, nil),
		queue.Periodic(newRecheckAt(c.RecheckHour, c.RecheckInterval), core.Job{Kind: core.JobAdvisoryRecheck}, nil),
	}
	if c.BlobGCEvery > 0 {
		jobs = append(jobs, queue.Periodic(river.PeriodicInterval(c.BlobGCEvery), core.Job{Kind: core.JobBlobGC}, nil))
	}
	if c.RenewEvery > 0 {
		jobs = append(jobs, queue.Periodic(river.PeriodicInterval(c.RenewEvery), core.Job{Kind: core.JobRenewal}, nil))
	}
	return jobs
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
