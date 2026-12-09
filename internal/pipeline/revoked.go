package pipeline

import (
	"context"
	"fmt"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// RuleVersionRevoked is the outcome rule of an item closed because its version is revoked.
const RuleVersionRevoked = "version.revoked"

// SweepBatch is the page size of SweepRevoked.
const SweepBatch = 100

// rejectRevoked closes an item whose version was revoked: revoked is terminal (ADR 0004), so waiting
// for a scan or a decision would leave it hanging forever.
func (p *Pipeline) rejectRevoked(ctx context.Context, req core.Request, item core.RequestItem, v core.Version) error {
	reason := "version is revoked; revoked versions cannot be requested again"
	return p.rejectItem(ctx, item, RuleVersionRevoked, reason, core.Notification{Kind: core.NotifyItemRefused,
		RequestID: req.ID, VersionID: v.ID, Subject: fmt.Sprintf("Rejected %s@%s: version is revoked", v.Ref, v.Name), Body: reason})
}

// SweepRevoked rejects pending items whose version is already revoked (filed before the pipeline
// handled that state). It returns how many items it handled; SweepBatch means there may be more.
func (p *Pipeline) SweepRevoked(ctx context.Context) (int, error) {
	items, err := p.cfg.Store.PendingItemsOnRevoked(ctx, SweepBatch)
	if err != nil {
		return 0, err
	}
	for _, it := range items {
		req, err := p.cfg.Store.GetRequestByItem(ctx, it.ID)
		if err != nil {
			return 0, err
		}
		v, err := p.cfg.Store.GetVersionByID(ctx, it.VersionID)
		if err != nil {
			return 0, err
		}
		if err := p.rejectRevoked(ctx, req, it, v); err != nil {
			return 0, err
		}
	}
	return len(items), nil
}
