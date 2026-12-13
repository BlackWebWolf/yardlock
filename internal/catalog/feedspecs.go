package catalog

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/feedconfig"
)

// feedSpecsLockKey serialises concurrent applies (several gateway replicas starting at once).
const feedSpecsLockKey int64 = 0x79617264_66656564

// FeedChange is one planned or applied change. Before is nil for a create, After nil for a removal.
type FeedChange struct {
	Feed   string
	Action string // create, update, delete
	Before map[string]any
	After  map[string]any
}

// FeedPlan is what ApplyFeedSpecs did (or, with DryRun, would do).
type FeedPlan struct {
	Changes []FeedChange
	// Unlisted are feeds in the database but not in the specs; they are removed only with Prune.
	Unlisted []string
}

// ApplyFeedOptions controls ApplyFeedSpecs.
type ApplyFeedOptions struct {
	Actor  string
	Source string
	Prune  bool
	DryRun bool
	// KeepUnlisted leaves feeds the specs do not name as they are instead of failing (serve: a feed added by
	// `yardlock feeds apply` must not stop a gateway whose own file is older).
	KeepUnlisted bool
}

// ErrUnlistedFeeds means the database holds feeds the specs do not name and Prune was not set.
var ErrUnlistedFeeds = errors.New("feeds exist in the database but not in the feeds file")

// ApplyFeedSpecs makes the feeds table match specs in one transaction, auditing every change
// (feed.create, feed.update with before/after, feed.delete). It is a no-op when nothing differs.
func (c *Catalog) ApplyFeedSpecs(ctx context.Context, specs []feedconfig.Spec, o ApplyFeedOptions) (FeedPlan, error) {
	var plan FeedPlan
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		plan = FeedPlan{}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, feedSpecsLockKey); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+feedCols+` FROM feeds ORDER BY id FOR UPDATE`)
		if err != nil {
			return err
		}
		current, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.Feed, error) { return scanFeed(r) })
		if err != nil {
			return mapErr(err)
		}
		byName := map[string]core.Feed{}
		idName := map[core.ID]string{}
		for _, f := range current {
			byName[f.Name], idName[f.ID] = f, f.Name
		}
		want := map[string]feedconfig.Spec{}
		for _, s := range specs {
			want[s.Name] = s
		}
		for _, f := range current {
			if _, ok := want[f.Name]; !ok {
				plan.Unlisted = append(plan.Unlisted, f.Name)
			}
		}
		for _, s := range specs {
			after := specState(s)
			cur, ok := byName[s.Name]
			if !ok {
				plan.Changes = append(plan.Changes, FeedChange{Feed: s.Name, Action: "create", After: after})
				continue
			}
			before := feedState(cur, idName)
			if b, a := diff(before, after); len(a) > 0 {
				plan.Changes = append(plan.Changes, FeedChange{Feed: s.Name, Action: "update", Before: b, After: a})
			}
		}
		if o.Prune {
			for _, n := range plan.Unlisted {
				plan.Changes = append(plan.Changes, FeedChange{Feed: n, Action: "delete", Before: feedState(byName[n], idName)})
			}
		}
		if len(plan.Unlisted) > 0 && !o.Prune && !o.KeepUnlisted {
			return fmt.Errorf("%w: %s would be removed; list them in the file or apply with --prune",
				ErrUnlistedFeeds, strings.Join(plan.Unlisted, ", "))
		}
		if o.DryRun || len(plan.Changes) == 0 {
			return nil
		}
		return c.writeFeedSpecs(ctx, tx, specs, plan, o)
	})
	return plan, err
}

func (c *Catalog) writeFeedSpecs(ctx context.Context, tx pgx.Tx, specs []feedconfig.Spec, plan FeedPlan, o ApplyFeedOptions) error {
	changed := map[string]bool{}
	for _, ch := range plan.Changes {
		changed[ch.Feed] = true
		if ch.Action == "create" {
			if _, err := tx.Exec(ctx, `INSERT INTO feeds (name) VALUES ($1)`, ch.Feed); err != nil {
				return mapErr(err)
			}
		}
	}
	for _, ch := range plan.Changes {
		if ch.Action == "delete" {
			if _, err := tx.Exec(ctx, `UPDATE feeds SET promotes_from = NULL, promotion_mode = 'manual' WHERE name = $1`, ch.Feed); err != nil {
				return mapErr(err)
			}
		}
	}
	for _, s := range specs {
		if !changed[s.Name] {
			continue
		}
		var ttl *time.Duration
		if s.DefaultTTL > 0 {
			ttl = &s.DefaultTTL
		}
		var from *string
		if s.PromotesFrom != "" {
			from = &s.PromotesFrom
		}
		_, err := tx.Exec(ctx, `UPDATE feeds SET approver_groups = $2,
				default_approval_ttl = make_interval(secs => $3::double precision),
				min_release_age = make_interval(secs => $4::double precision),
				promotes_from = (SELECT id FROM feeds WHERE name = $5::text),
				promotion_mode = $6, promotion_min_age = make_interval(secs => $7::double precision), mode = $8,
				monitor_notify_at = $9, monitor_revoke_at = $10, monitor_revoke_after = make_interval(secs => $11::double precision)
			WHERE name = $1`,
			s.Name, orEmptyStrings(s.ApproverGroups), secs(ttl), s.MinReleaseAge.Seconds(), from, s.PromotionMode, s.PromotionMinAge.Seconds(), specMode(s),
			core.MonitorLevel(s.Monitor.NotifyAt), core.MonitorLevel(s.Monitor.RevokeAt), s.Monitor.RevokeAfter.Seconds())
		if err != nil {
			return mapErr(err)
		}
	}
	for _, ch := range plan.Changes {
		if ch.Action != "delete" {
			continue
		}
		if _, err := tx.Exec(ctx, `DELETE FROM feeds WHERE name = $1`, ch.Feed); err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == "23503" {
				return fmt.Errorf("%w: feed %s still has approvals or history (%s) and cannot be pruned", core.ErrInvalid, ch.Feed, pe.ConstraintName)
			}
			return mapErr(err)
		}
	}
	now := c.now().UTC()
	for _, ch := range plan.Changes {
		data := map[string]any{"feed": ch.Feed, "source": o.Source}
		if ch.Before != nil {
			data["before"] = ch.Before
		}
		if ch.After != nil {
			data["after"] = ch.After
		}
		if err := c.emit(ctx, tx, now, o.Actor, "feed."+ch.Action, "feed:"+ch.Feed, data); err != nil {
			return err
		}
	}
	return nil
}

func secs(d *time.Duration) *float64 {
	if d == nil {
		return nil
	}
	s := d.Seconds()
	return &s
}

// feedState and specState render the comparable settings in the file's vocabulary.
func feedState(f core.Feed, idName map[core.ID]string) map[string]any {
	from := ""
	if f.PromotesFrom != nil {
		from = idName[*f.PromotesFrom]
	}
	ttl := "never"
	if f.DefaultApprovalTTL > 0 {
		ttl = feedconfig.FormatDuration(f.DefaultApprovalTTL)
	}
	groups := slices.Compact(slices.Sorted(slices.Values(f.ApproverGroups)))
	out := map[string]any{
		"approver_groups": orEmptyStrings(groups), "default_ttl": ttl, "min_release_age": feedconfig.FormatDuration(f.MinReleaseAge),
		"promotes_from": from, "promotion_mode": string(f.PromotionMode), "promotion_min_age": feedconfig.FormatDuration(f.PromotionMinAge),
		"mode": modeState(f.Mode),
	}
	addMonitorState(out, f.Monitor)
	return out
}

func addMonitorState(out map[string]any, m core.FeedMonitor) {
	out["monitor.notify_at"] = core.MonitorLevel(m.NotifyAt)
	out["monitor.revoke_at"] = core.MonitorLevel(m.RevokeAt)
	out["monitor.revoke_after"] = feedconfig.FormatDuration(m.RevokeAfter)
}

func specState(s feedconfig.Spec) map[string]any {
	ttl := "never"
	if s.DefaultTTL > 0 {
		ttl = feedconfig.FormatDuration(s.DefaultTTL)
	}
	out := map[string]any{
		"approver_groups": orEmptyStrings(s.ApproverGroups), "default_ttl": ttl, "min_release_age": feedconfig.FormatDuration(s.MinReleaseAge),
		"promotes_from": s.PromotesFrom, "promotion_mode": s.PromotionMode, "promotion_min_age": feedconfig.FormatDuration(s.PromotionMinAge),
		"mode": modeState(ptrOr(specMode(s), "")),
	}
	addMonitorState(out, s.Monitor)
	return out
}

// ModeUnset is how plans and audit events show a feed whose mode no feeds file sets.
const ModeUnset = "unset"

func modeState(m string) string {
	if m == "" {
		return ModeUnset
	}
	return m
}

func specMode(s feedconfig.Spec) *string {
	if s.Mode == nil {
		return nil
	}
	m := string(*s.Mode)
	return &m
}

func ptrOr[T any](p *T, def T) T {
	if p == nil {
		return def
	}
	return *p
}

// diff returns the before and after values of the keys that differ.
func diff(before, after map[string]any) (map[string]any, map[string]any) {
	b, a := map[string]any{}, map[string]any{}
	for _, k := range slices.Sorted(maps.Keys(after)) {
		if fmt.Sprint(before[k]) != fmt.Sprint(after[k]) {
			b[k], a[k] = before[k], after[k]
		}
	}
	return b, a
}
