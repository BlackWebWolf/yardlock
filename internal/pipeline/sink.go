package pipeline

import (
	"context"
	"fmt"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan"
)

// ScanSink stores a verdict and then queues the evaluation of every request item waiting on that version.
// Rescans of approved versions have no waiting items and trigger nothing.
type ScanSink struct {
	scan.VerdictSink
	Items interface {
		PendingItemsForVersion(ctx context.Context, versionID core.ID) ([]core.RequestItem, error)
	}
	Queue core.Queue
}

func (s ScanSink) SaveScan(ctx context.Context, versionID core.ID, v core.ScanVerdict) error {
	if err := s.VerdictSink.SaveScan(ctx, versionID, v); err != nil {
		return err
	}
	items, err := s.Items.PendingItemsForVersion(ctx, versionID)
	if err != nil {
		return err
	}
	for _, it := range items {
		err := s.Queue.Enqueue(ctx, core.Job{Kind: core.JobEvaluate, VersionID: versionID, RequestItemID: it.ID},
			core.EnqueueOpts{UniqueKey: fmt.Sprintf("evaluate:%d", it.ID)})
		if err != nil {
			return err
		}
	}
	return nil
}
