package app

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/monitor"
)

const (
	monitorPoll      = 30 * time.Second
	monitorDueEvery  = time.Minute
	monitorUsageDays = 90
	monitorUsedByMax = 10
)

// shadowFeed is the serving mode feedModes resolves: stored mode, else YARDLOCK_FEED_MODES; a protected-ref feed
// only runs in shadow with YARDLOCK_ALLOW_SHADOW_PROTECTED.
func (d *Deps) shadowFeed(f core.Feed) bool {
	mode := blocked.Mode(f.Mode)
	if mode == "" {
		mode = d.Config.FeedModes[f.Name]
	}
	return mode.IsShadow() && (d.Config.AllowShadowProtected || !slices.Contains(d.Config.ProtectedRefFeeds, f.Name))
}

// monitorLoops runs the approved-version monitor: new findings of stored verdicts, then due revocations.
func (w *Worker) monitorLoops(ctx context.Context, verify func(core.ScanVerdict) bool) {
	go w.pollScanRuns(ctx, "approved-version monitor", monitorPoll, func(ctx context.Context) (int, error) {
		n, err := w.monitorRuns(ctx, verify)
		if err == nil && n > 0 {
			_, err = w.monitorRevocations(ctx)
		}
		return n, err
	})
	go w.pollScanRuns(ctx, "monitor revocations", monitorDueEvery, w.monitorRevocations)
}

func (w *Worker) monitorRuns(ctx context.Context, verify func(core.ScanVerdict) bool) (int, error) {
	assess := func(_ context.Context, in monitor.Input) (monitor.Result, error) {
		trusted := func(s core.ScanVerdict) bool {
			return verify != nil && verify(s) && s.Digest == in.Version.Digest && s.VersionID == in.Version.ID
		}
		if !trusted(in.Run) {
			return monitor.Result{}, nil
		}
		in.History = slices.DeleteFunc(in.History, func(s core.ScanVerdict) bool { return !trusted(s) })
		for i := range in.Feeds {
			in.Feeds[i].Shadow = w.shadowFeed(in.Feeds[i].Feed)
		}
		in.Now = w.Now().UTC()
		return monitor.Assess(in), nil
	}
	notify := func(ctx context.Context, a monitor.Alert) error {
		w.Log.InfoContext(ctx, "approved version has new findings", "version", a.Version.ID, "feed", a.Feed.Name,
			"action", a.Action(), "findings", len(a.Findings))
		return w.Notifier.VersionVulnerable(ctx, a, w.usedBy(ctx, a.Version, a.Feed.Name))
	}
	return w.Catalog.MonitorScanRuns(ctx, scanPollBatch, assess, notify)
}

// usedBy names the clients that pulled the version from feed lately; best effort.
func (w *Worker) usedBy(ctx context.Context, v core.Version, feed string) []string {
	rows, err := w.Catalog.PackageUsage(ctx, catalog.UsageQuery{PackageID: v.PackageID, Versions: []core.ID{v.ID}, Feed: feed,
		Since: w.Now().Add(-monitorUsageDays * 24 * time.Hour)})
	if err != nil {
		w.Log.WarnContext(ctx, "where-used for vulnerable version", "version", v.ID, "err", err)
		return nil
	}
	var out []string
	for _, r := range rows {
		name := r.ClientDisplay
		if name == "" {
			name = r.Client
		}
		if name == "" {
			name = "anonymous"
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
		if len(out) == monitorUsedByMax {
			break
		}
	}
	return out
}

// monitorRevocations revokes feed approvals whose revoke_after window has ended without an accepted risk.
func (w *Worker) monitorRevocations(ctx context.Context) (int, error) {
	now := w.Now().UTC()
	dues, err := w.Catalog.DueRevocations(ctx, now, scanPollBatch)
	if err != nil || len(dues) == 0 {
		return 0, err
	}
	feeds, err := w.Catalog.ListFeeds(ctx)
	if err != nil {
		return 0, err
	}
	byID := map[core.ID]core.Feed{}
	for _, f := range feeds {
		byID[f.ID] = f
	}
	revoke, cancel := monitor.Revocable(dues, byID, w.shadowFeed)
	var errs []error
	for _, d := range cancel {
		w.Log.InfoContext(ctx, "pending revocation cancelled: the feed no longer revokes", "version", d.VersionID, "feed", d.Feed)
		errs = append(errs, w.Catalog.CancelRevocation(ctx, d, "feed is in shadow mode or monitor.revoke_at no longer matches"))
	}
	feedsOf := map[core.ID][]core.ID{}
	var order []core.ID
	for _, d := range revoke {
		if _, ok := feedsOf[d.VersionID]; !ok {
			order = append(order, d.VersionID)
		}
		feedsOf[d.VersionID] = append(feedsOf[d.VersionID], d.FeedID)
	}
	for _, vid := range order {
		res, ok, err := w.Catalog.MonitorRevoke(ctx, vid, feedsOf[vid], now)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ok {
			continue
		}
		w.Log.InfoContext(ctx, "monitor revoked", "version", vid, "feeds", res.Decision.Feeds, "state", res.Version.State)
		if err := w.Notifier.OnDecision(ctx, core.DecisionEvent{Decision: res.Decision, Version: res.Version}); err != nil {
			w.Log.ErrorContext(ctx, "revocation notification", "version", vid, "err", err)
		}
	}
	return len(dues), errors.Join(errs...)
}
