package schedule

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// Expire moves approvals past their global expiry to expired (ADR 0004).
func (s *Scheduler) Expire(ctx context.Context) ([]core.ID, error) {
	ids, err := s.Catalog.ExpireApprovals(ctx, s.now())
	if err != nil {
		return nil, err
	}
	if len(ids) > 0 {
		s.log().Info("approvals expired", "count", len(ids))
	}
	return ids, nil
}

// PromoteDue auto-promotes (ADR 0007): approved in the source feed for PromotionMinAge and no
// non-pass verdict finished since it entered.
func (s *Scheduler) PromoteDue(ctx context.Context) error {
	feeds, err := s.Catalog.ListFeeds(ctx)
	if err != nil {
		return err
	}
	byID := make(map[core.ID]core.Feed, len(feeds))
	for _, f := range feeds {
		byID[f.ID] = f
	}
	now := s.now()
	var errs []error
	for _, target := range feeds {
		if target.PromotionMode != core.PromotionAuto || target.PromotesFrom == nil {
			continue
		}
		source, ok := byID[*target.PromotesFrom]
		if !ok {
			continue
		}
		if err := s.promoteFeed(ctx, source, target, now); err != nil {
			errs = append(errs, fmt.Errorf("promote %s -> %s: %w", source.Name, target.Name, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Scheduler) promoteFeed(ctx context.Context, source, target core.Feed, now time.Time) error {
	src, err := s.store().ActiveApprovals(ctx, source.ID)
	if err != nil {
		return err
	}
	have, err := s.store().ActiveApprovals(ctx, target.ID)
	if err != nil {
		return err
	}
	inTarget := make(map[core.ID]bool, len(have))
	for _, a := range have {
		inTarget[a.VersionID] = true
	}
	var errs []error
	for _, a := range src {
		if inTarget[a.VersionID] || now.Sub(a.ApprovedAt) < target.PromotionMinAge {
			continue
		}
		scans, err := s.Catalog.ListScans(ctx, a.VersionID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if newFinding(scans, a.ApprovedAt) {
			continue
		}
		d, err := s.Catalog.Promote(ctx, core.Decision{
			VersionID: a.VersionID, Kind: core.DecisionPromotion, Decider: core.SystemPrincipal,
			Feeds: []string{target.Name}, SourceFeed: source.Name, DecidedAt: now,
			Reason: fmt.Sprintf("auto promotion after %s in %s", target.PromotionMinAge, source.Name),
		})
		switch {
		case err == nil:
			s.log().Info("auto promoted", "version", a.VersionID, "from", source.Name, "to", target.Name)
			s.promotionCompleted(ctx, d)
		case errors.Is(err, core.ErrNotApproved), errors.Is(err, core.ErrAlreadyExists):
		default:
			errs = append(errs, fmt.Errorf("version %d: %w", a.VersionID, err))
		}
	}
	return errors.Join(errs...)
}

// promotionCompleted tells the hooks about the requests whose last chain step the promotion settled.
func (s *Scheduler) promotionCompleted(ctx context.Context, d core.Decision) {
	for _, id := range d.Completed {
		r, err := s.Catalog.GetRequest(ctx, id)
		if err != nil {
			s.log().ErrorContext(ctx, "request after promotion", "request", id, "err", err)
			continue
		}
		s.completed(ctx, r)
	}
}

func newFinding(scans []core.ScanVerdict, since time.Time) bool {
	for _, v := range scans {
		if v.Status != core.VerdictPass && v.FinishedAt.After(since) {
			return true
		}
	}
	return false
}

// RecheckAll enqueues one scan per approved version, spread over time in batches.
// It changes no state: the scan result and policy do that later.
func (s *Scheduler) RecheckAll(ctx context.Context) error {
	size, gap := s.RecheckBatchSize, s.RecheckBatchGap
	if size <= 0 {
		size = defaultBatchSize
	}
	if gap <= 0 {
		gap = defaultBatchGap
	}
	now := s.now()
	run := newRecheckAt(s.RecheckHour, s.RecheckInterval).slot(now).Format(time.RFC3339)
	n := 0
	cursor := ""
	for {
		vs, next, err := s.Catalog.ListVersions(ctx, core.VersionFilter{
			States: []core.VersionState{core.StateApproved}, Page: core.Page{Limit: 500, Cursor: cursor}})
		if err != nil {
			return err
		}
		for _, v := range vs {
			if v.Digest == "" {
				continue
			}
			opts := core.EnqueueOpts{UniqueKey: fmt.Sprintf("recheck:%d:%s", v.ID, run)}
			if batch := n / size; batch > 0 {
				at := now.Add(time.Duration(batch) * gap)
				opts.RunAt = &at
			}
			if err := s.Queue.Enqueue(ctx, core.Job{Kind: core.JobScan, VersionID: v.ID}, opts); err != nil {
				return fmt.Errorf("enqueue scan for version %d: %w", v.ID, err)
			}
			n++
		}
		if next == "" {
			break
		}
		cursor = next
	}
	s.log().Info("advisory recheck enqueued", "versions", n)
	return nil
}
