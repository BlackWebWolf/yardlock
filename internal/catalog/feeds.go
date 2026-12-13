package catalog

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const feedCols = `id, name, (EXTRACT(EPOCH FROM min_release_age) * 1000000)::bigint,
	(EXTRACT(EPOCH FROM default_approval_ttl) * 1000000)::bigint, promotes_from, promotion_mode,
	(EXTRACT(EPOCH FROM promotion_min_age) * 1000000)::bigint, created_at, approver_groups, COALESCE(mode, ''),
	monitor_notify_at, monitor_revoke_at, (EXTRACT(EPOCH FROM monitor_revoke_after) * 1000000)::bigint`

func scanFeed(r pgx.Row) (core.Feed, error) {
	var f core.Feed
	var minAge, minPromo, revokeAfter int64
	var ttl *int64
	var mode, notifyAt, revokeAt string
	err := r.Scan(&f.ID, &f.Name, &minAge, &ttl, &f.PromotesFrom, &mode, &minPromo, &f.CreatedAt, &f.ApproverGroups, &f.Mode,
		&notifyAt, &revokeAt, &revokeAfter)
	if err != nil {
		return f, err
	}
	if f.Monitor.NotifyAt, err = core.ParseMonitorLevel(notifyAt); err != nil {
		return f, err
	}
	if f.Monitor.RevokeAt, err = core.ParseMonitorLevel(revokeAt); err != nil {
		return f, err
	}
	f.Monitor.RevokeAfter = time.Duration(revokeAfter) * time.Microsecond
	f.MinReleaseAge = time.Duration(minAge) * time.Microsecond
	if ttl != nil {
		f.DefaultApprovalTTL = time.Duration(*ttl) * time.Microsecond
	}
	f.PromotionMode = core.PromotionMode(mode)
	f.PromotionMinAge = time.Duration(minPromo) * time.Microsecond
	return f, err
}

func (c *Catalog) ListFeeds(ctx context.Context) ([]core.Feed, error) {
	rows, err := c.pool.Query(ctx, `SELECT `+feedCols+` FROM feeds ORDER BY id`)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.Feed, error) { return scanFeed(r) })
	return out, mapErr(err)
}

func getFeed(ctx context.Context, q querier, name string) (core.Feed, error) {
	f, err := scanFeed(q.QueryRow(ctx, `SELECT `+feedCols+` FROM feeds WHERE name = $1`, name))
	return f, mapErr(err)
}

func (c *Catalog) GetFeed(ctx context.Context, name string) (core.Feed, error) {
	return getFeed(ctx, c.pool, name)
}

func feedsByName(ctx context.Context, q querier, names []string) ([]core.Feed, error) {
	rows, err := q.Query(ctx, `SELECT `+feedCols+` FROM feeds WHERE name = ANY($1) ORDER BY id`, names)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.Feed, error) { return scanFeed(r) })
	if err != nil {
		return nil, mapErr(err)
	}
	if len(out) != len(uniq(names)) {
		return nil, invalid("unknown feed in %v", names)
	}
	return out, nil
}

func uniq(s []string) map[string]struct{} {
	m := make(map[string]struct{}, len(s))
	for _, v := range s {
		m[v] = struct{}{}
	}
	return m
}

func feedName(ctx context.Context, q querier, id core.ID) (string, error) {
	var n string
	err := q.QueryRow(ctx, `SELECT name FROM feeds WHERE id = $1`, id).Scan(&n)
	return n, mapErr(err)
}

// upsertFeedVersion re-opens a closed row: a lapsed or revoked feed approval may be granted again
// by a new decision, but an active one is never overwritten.
func upsertFeedVersion(ctx context.Context, tx pgx.Tx, a core.FeedApproval) error {
	tag, err := tx.Exec(ctx, `
		INSERT INTO feed_versions (feed_id, version_id, decision_id, approved_at, promoted_from)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (feed_id, version_id) DO UPDATE SET decision_id = EXCLUDED.decision_id,
			approved_at = EXCLUDED.approved_at, promoted_from = EXCLUDED.promoted_from, revoked_at = NULL
		WHERE feed_versions.revoked_at IS NOT NULL`,
		a.FeedID, a.VersionID, a.DecisionID, a.ApprovedAt, a.PromotedFrom)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: version %d already approved in feed %d", core.ErrAlreadyExists, a.VersionID, a.FeedID)
	}
	return notifyFeedChange(ctx, tx, a.VersionID)
}

func (c *Catalog) ApproveInFeed(ctx context.Context, a core.FeedApproval) error {
	return c.inTx(ctx, func(tx pgx.Tx) error {
		v, err := loadVersion(ctx, tx, a.VersionID, true)
		if err != nil {
			return err
		}
		switch v.State {
		case core.StateRejected, core.StateExpired, core.StateRevoked:
			return fmt.Errorf("%w: version is %s", core.ErrNotApproved, v.State)
		}
		fname, err := feedName(ctx, tx, a.FeedID)
		if err != nil {
			return err
		}
		a.ApprovedAt = orNow(a.ApprovedAt, c.now().UTC())
		a.PromotedFrom = nil
		if err := upsertFeedVersion(ctx, tx, a); err != nil {
			return err
		}
		var actor string
		if err := tx.QueryRow(ctx, `SELECT decider FROM decisions WHERE id = $1`, a.DecisionID).Scan(&actor); err != nil {
			return err
		}
		return c.emit(ctx, tx, a.ApprovedAt, actor, "feed.approve", versionSubject(v),
			map[string]any{"feed": fname, "decision_id": int64(a.DecisionID)})
	})
}

func (c *Catalog) RevokeInFeed(ctx context.Context, feedID, versionID core.ID, at time.Time) error {
	return c.inTx(ctx, func(tx pgx.Tx) error {
		v, err := loadVersion(ctx, tx, versionID, true)
		if err != nil {
			return err
		}
		at = orNow(at, c.now().UTC())
		tag, err := tx.Exec(ctx, `UPDATE feed_versions SET revoked_at = $3
			WHERE feed_id = $1 AND version_id = $2 AND revoked_at IS NULL`, feedID, versionID, at)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: no active approval", core.ErrNotFound)
		}
		fname, err := feedName(ctx, tx, feedID)
		if err != nil {
			return err
		}
		if err := notifyFeedChange(ctx, tx, versionID); err != nil {
			return err
		}
		return c.emit(ctx, tx, at, catalogActor, "feed.revoke", versionSubject(v), map[string]any{"feed": fname})
	})
}

func (c *Catalog) FeedApprovals(ctx context.Context, versionID core.ID) ([]core.FeedApproval, error) {
	rows, err := c.pool.Query(ctx, `SELECT fv.feed_id, f.name, fv.version_id, fv.decision_id, fv.approved_at,
			fv.promoted_from, fv.revoked_at
		FROM feed_versions fv JOIN feeds f ON f.id = fv.feed_id WHERE fv.version_id = $1 ORDER BY fv.feed_id`, versionID)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (a core.FeedApproval, err error) {
		err = r.Scan(&a.FeedID, &a.FeedName, &a.VersionID, &a.DecisionID, &a.ApprovedAt, &a.PromotedFrom, &a.RevokedAt)
		return a, err
	})
	return out, mapErr(err)
}

func (c *Catalog) ApprovedVersions(ctx context.Context, feed string, packageID core.ID, now time.Time) ([]core.Version, error) {
	rows, err := c.pool.Query(ctx, `SELECT `+versionCols+versionFrom+`
		JOIN feed_versions fv ON fv.version_id = v.id JOIN feeds f ON f.id = fv.feed_id
		WHERE f.name = $1 AND v.package_id = $2 AND fv.revoked_at IS NULL AND v.state = 'approved' AND NOT v.blobs_pending
		  AND (v.expires_at IS NULL OR $3 < v.expires_at)
		ORDER BY v.id`, feed, packageID, now)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.Version, error) { return scanVersion(r) })
	return out, mapErr(err)
}

func (c *Catalog) IsServable(ctx context.Context, feed string, d core.Digest, now time.Time) (bool, error) {
	var ok bool
	err := c.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM versions v
		JOIN feed_versions fv ON fv.version_id = v.id JOIN feeds f ON f.id = fv.feed_id
		WHERE f.name = $1 AND fv.revoked_at IS NULL AND v.state = 'approved' AND NOT v.blobs_pending
		  AND (v.expires_at IS NULL OR $3 < v.expires_at)
		  AND (v.digest = $2 OR EXISTS (SELECT 1 FROM version_files vf WHERE vf.version_id = v.id AND vf.digest = $2)))`,
		feed, string(d), now).Scan(&ok)
	return ok, mapErr(err)
}

func (c *Catalog) ExpireApprovals(ctx context.Context, now time.Time) ([]core.ID, error) {
	var ids []core.ID
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		ids = nil
		rows, err := tx.Query(ctx, `SELECT `+versionCols+versionFrom+`
			WHERE v.state = 'approved' AND v.expires_at IS NOT NULL AND v.expires_at <= $1
			ORDER BY v.id FOR UPDATE OF v`, now)
		if err != nil {
			return err
		}
		due, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.Version, error) { return scanVersion(r) })
		if err != nil {
			return err
		}
		for _, v := range due {
			if err := core.CheckTransition(v.State, core.StateExpired); err != nil {
				return err
			}
			if err := c.applyState(ctx, tx, v, core.StateExpired, now.UTC()); err != nil {
				return err
			}
			if err := c.emit(ctx, tx, now.UTC(), core.SystemPrincipal.Subject, "version.expire", versionSubject(v),
				map[string]any{"expires_at": v.ExpiresAt.UTC().Format(time.RFC3339Nano)}); err != nil {
				return err
			}
			if err := c.lapseStepsTx(ctx, tx, v.ID, now.UTC()); err != nil {
				return err
			}
			ids = append(ids, v.ID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

func (c *Catalog) Promote(ctx context.Context, d core.Decision) (core.Decision, error) {
	if len(d.Feeds) != 1 || d.SourceFeed == "" || d.Feeds[0] == d.SourceFeed {
		return core.Decision{}, invalid("promotion needs one target feed and a different source feed")
	}
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		target, err := getFeed(ctx, tx, d.Feeds[0])
		if err != nil {
			return err
		}
		source, err := getFeed(ctx, tx, d.SourceFeed)
		if err != nil {
			return err
		}
		if target.PromotesFrom == nil || *target.PromotesFrom != source.ID {
			return invalid("feed %s does not promote from %s", target.Name, source.Name)
		}
		v, err := loadVersion(ctx, tx, d.VersionID, true)
		if err != nil {
			return err
		}
		now := orNow(d.DecidedAt, c.now().UTC())
		if !v.Approved(now) {
			return fmt.Errorf("%w: version is %s", core.ErrNotApproved, v.State)
		}
		var active bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM feed_versions
			WHERE feed_id = $1 AND version_id = $2 AND revoked_at IS NULL)`, source.ID, v.ID).Scan(&active); err != nil {
			return err
		}
		if !active {
			return fmt.Errorf("%w: no active approval in %s", core.ErrNotApproved, source.Name)
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO decisions (version_id, kind, decider, decider_kind, feeds, source_feed, reason, decided_at)
			VALUES ($1, 'promotion', $2, $3, $4, $5, $6, $7) RETURNING id`,
			v.ID, d.Decider.Subject, deciderKind(d.Decider.Kind), d.Feeds, d.SourceFeed, d.Reason, now).Scan(&d.ID)
		if err != nil {
			return err
		}
		if err := upsertFeedVersion(ctx, tx, core.FeedApproval{FeedID: target.ID, VersionID: v.ID,
			DecisionID: d.ID, ApprovedAt: now, PromotedFrom: &source.ID}); err != nil {
			return err
		}
		expires := core.DefaultExpiry(now, []core.Feed{target})
		capAt, err := requestExpiryCap(ctx, tx, v.ID)
		if err != nil {
			return err
		}
		if capAt != nil && (expires == nil || capAt.Before(*expires)) {
			expires = capAt
		}
		if _, err := tx.Exec(ctx, `UPDATE versions SET expires_at = $2 WHERE id = $1`, v.ID, expires); err != nil {
			return err
		}
		d.Kind, d.DecidedAt, d.RequestItemID, d.ExpiresAt = core.DecisionPromotion, now, 0, nil
		data := map[string]any{"from": source.Name, "to": target.Name, "decision_id": int64(d.ID), "reason": d.Reason,
			"expires_at": expiryString(expires)}
		if d.CI != nil {
			data["ci"] = ciData(*d.CI)
		}
		if err := c.emit(ctx, tx, now, d.Decider.Subject, "version.promote", versionSubject(v), data); err != nil {
			return err
		}
		d.Completed, err = c.settlePromotedTx(ctx, tx, d, target.Name, now)
		return err
	})
	if err != nil {
		return core.Decision{}, err
	}
	return d, nil
}

func expiryString(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func ciData(ci core.CIContext) map[string]any {
	return map[string]any{"project_path": ci.ProjectPath, "pipeline_id": ci.PipelineID, "job_id": ci.JobID,
		"ref": ci.Ref, "ref_type": ci.RefType, "ref_protected": ci.RefProtected}
}
