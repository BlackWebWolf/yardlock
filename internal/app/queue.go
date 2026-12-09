package app

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/queue"
)

// ScanQueue is the River queue the isolated scan workers consume (ADR 0006); every other kind
// stays on the default queue, so neither worker role fetches jobs it has no handler for.
const ScanQueue = "scan"

// routedQueue implements core.Queue: scan jobs go to ScanQueue, the rest through queue.Queue.
type routedQueue struct {
	def  *queue.Queue
	scan *river.Client[pgx.Tx]
}

func newRoutedQueue(pool *pgxpool.Pool, def *queue.Queue) (*routedQueue, error) {
	c, err := river.NewClient(riverpgxv5.New(pool), &river.Config{MaxAttempts: queue.DefaultMaxAttempts, JobTimeout: queue.DefaultJobTimeout})
	if err != nil {
		return nil, fmt.Errorf("river scan client: %w", err)
	}
	return &routedQueue{def: def, scan: c}, nil
}

func scanInsert(j core.Job, o core.EnqueueOpts) (river.JobArgs, *river.InsertOpts) {
	io := &river.InsertOpts{Queue: ScanQueue, MaxAttempts: queue.DefaultMaxAttempts}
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
	args, io := scanInsert(j, o)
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
	args, io := scanInsert(j, o)
	_, err := q.scan.InsertTx(ctx, pt, args, io)
	return err
}
