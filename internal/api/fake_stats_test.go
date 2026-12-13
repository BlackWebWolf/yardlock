package api

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// statsData backs the stats read endpoints on the fakes; a nil map or slice means nothing recorded.
type statsData struct {
	pulls        map[core.ID]core.PullSummary
	blocked      []core.BlockedStat
	events       []core.AuditEvent // ascending seq
	scans        []core.ScanSummary
	lastBlocked  core.BlockedFilter
	lastAudit    core.AuditFilter
	lastScans    core.ScanFilter
	lastExpiring time.Time
}

func (f *fakeCatalog) LastPulled(_ context.Context, ids []core.ID) (map[core.ID]core.PullSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[core.ID]core.PullSummary{}
	for _, id := range ids {
		if p, ok := f.stats.pulls[id]; ok {
			out[id] = p
		}
	}
	return out, nil
}

func (f *fakeCatalog) MostBlocked(_ context.Context, fl core.BlockedFilter) ([]core.BlockedStat, error) {
	f.stats.lastBlocked = fl
	var out []core.BlockedStat
	for _, s := range f.stats.blocked {
		if fl.Feed == "" || s.Feed == fl.Feed {
			out = append(out, s)
		}
	}
	return out, nil
}

func (f *fakeCatalog) ListAuditEvents(_ context.Context, fl core.AuditFilter) ([]core.AuditEvent, string, error) {
	f.stats.lastAudit = fl
	var all []core.AuditEvent
	for _, e := range slices.Backward(f.stats.events) {
		if fl.Action != "" && e.Action != fl.Action || fl.Actor != "" && e.Actor != fl.Actor {
			continue
		}
		if fl.RequestID != 0 && e.Subject != "request:"+strconv.FormatInt(int64(fl.RequestID), 10) {
			continue
		}
		all = append(all, e)
	}
	if fl.Oldest {
		slices.Reverse(all)
	}
	return page(all, fl.Page)
}

func (f *fakeCatalog) ExpiringVersions(_ context.Context, feed string, before time.Time, _ int) ([]core.Version, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stats.lastExpiring = before
	var out []core.Version
	for id := core.ID(1); int(id) <= len(f.versions); id++ {
		v := f.versions[id]
		if v == nil || v.State != core.StateApproved || v.ExpiresAt == nil || !v.ExpiresAt.Before(before) {
			continue
		}
		if feed != "" {
			fd := slices.IndexFunc(f.feeds, func(x core.Feed) bool { return x.Name == feed })
			if fd < 0 || !f.approvals[[2]core.ID{f.feeds[fd].ID, id}] {
				continue
			}
		}
		out = append(out, *v)
	}
	return out, nil
}

func (f *fakeCatalog) RecentScans(_ context.Context, fl core.ScanFilter) ([]core.ScanSummary, error) {
	f.stats.lastScans = fl
	var out []core.ScanSummary
	for _, s := range f.stats.scans {
		if len(fl.Statuses) == 0 || slices.Contains(fl.Statuses, s.Status) {
			out = append(out, s)
		}
	}
	return out, nil
}
