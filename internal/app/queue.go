package app

import (
	"context"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/queue"
)

// ScanQueue and ScanLargeQueue are the River queues (lanes) the isolated scan workers consume (ADR 0006);
// every other kind stays on the default queue, so neither worker role fetches jobs it has no handler for.
// Big artifacts scan in their own lane so they cannot hold up small ones.
const (
	ScanQueue      = "scan"
	ScanLargeQueue = "scan_large"
)

// routedQueue implements core.Queue: scan jobs go to a scan lane, the rest through queue.Queue.
type routedQueue struct {
	def   *queue.Queue
	scan  *river.Client[pgx.Tx]
	lanes *scanLanes
}

// scanLanes picks the lane of a version's scan from its format and size.
type scanLanes struct {
	minSize int64
	formats []core.Format
	version func(context.Context, core.ID) (core.Version, error)
	files   func(context.Context, core.ID) ([]core.VersionFile, error)
}

func (l *scanLanes) queue(ctx context.Context, versionID core.ID) string {
	if l == nil || l.version == nil {
		return ScanQueue
	}
	v, err := l.version(ctx, versionID)
	if err != nil {
		return ScanQueue
	}
	if slices.Contains(l.formats, v.Ref.Format) {
		return ScanLargeQueue
	}
	size := v.Size
	if fs, err := l.files(ctx, versionID); err == nil {
		var sum int64
		for _, f := range fs {
			sum += f.Size
		}
		size = max(size, sum)
	}
	if l.minSize > 0 && size >= l.minSize {
		return ScanLargeQueue
	}
	return ScanQueue
}

func newRoutedQueue(pool *pgxpool.Pool, def *queue.Queue) (*routedQueue, error) {
	c, err := river.NewClient(riverpgxv5.New(pool), &river.Config{MaxAttempts: queue.DefaultMaxAttempts, JobTimeout: queue.DefaultJobTimeout})
	if err != nil {
		return nil, fmt.Errorf("river scan client: %w", err)
	}
	return &routedQueue{def: def, scan: c}, nil
}

func scanInsert(lane string, j core.Job, o core.EnqueueOpts) (river.JobArgs, *river.InsertOpts) {
	io := &river.InsertOpts{Queue: lane, MaxAttempts: queue.DefaultMaxAttempts}
	if o.RunAt != nil {
		io.ScheduledAt = *o.RunAt
	}
	if o.UniqueKey != "" {
		io.UniqueOpts = river.UniqueOpts{ByArgs: true, ByState: []rivertype.JobState{
			rivertype.JobStateAvailable, rivertype.JobStatePending, rivertype.JobStateRunning,
			rivertype.JobStateRetryable, rivertype.JobStateScheduled,
		}}
	}
	return queue.ScanArgs{Job: j, UniqueKey: o.UniqueKey}, io
}

func (q *routedQueue) Enqueue(ctx context.Context, j core.Job, o core.EnqueueOpts) error {
	if j.Kind != core.JobScan {
		return q.def.Enqueue(ctx, j, o)
	}
	args, io := scanInsert(q.lanes.queue(ctx, j.VersionID), j, o)
	_, err := q.scan.Insert(ctx, args, io)
	return err
}

func (q *routedQueue) EnqueueTx(ctx context.Context, tx any, j core.Job, o core.EnqueueOpts) error {
	if j.Kind != core.JobScan {
		return q.def.EnqueueTx(ctx, tx, j, o)
	}
	pt, ok := tx.(pgx.Tx)
	if !ok {
		return fmt.Errorf("%w: EnqueueTx needs a pgx.Tx, got %T", core.ErrInvalid, tx)
	}
	args, io := scanInsert(q.lanes.queue(ctx, j.VersionID), j, o)
	_, err := q.scan.InsertTx(ctx, pt, args, io)
	return err
}
