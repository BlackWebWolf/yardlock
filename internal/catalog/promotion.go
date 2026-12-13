package catalog

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func requestExpiryCap(ctx context.Context, q querier, versionID core.ID) (*time.Time, error) {
	var t *time.Time
	err := q.QueryRow(ctx, `SELECT min(r.expires_at) FROM decisions d
		JOIN request_items i ON i.id = d.request_item_id JOIN requests r ON r.id = i.request_id
		WHERE d.version_id = $1 AND d.kind = 'approve'
		  AND d.id >= COALESCE((SELECT max(rd.id) FROM decisions rd
		      JOIN request_items ri ON ri.id = rd.request_item_id JOIN requests rr ON rr.id = ri.request_id
		      WHERE rd.version_id = $1 AND rd.kind = 'approve' AND rr.kind = 'renewal'), 0)`, versionID).Scan(&t)
	return t, mapErr(err)
}

// RequestExpiryCap is the earliest expires_at of the requests whose approve decisions cover the version,
// counting only decisions since its latest renewal; nil = uncapped. Promotion never lifts it (F09).
func (c *Catalog) RequestExpiryCap(ctx context.Context, versionID core.ID) (*time.Time, error) {
	return requestExpiryCap(ctx, c.pool, versionID)
}

// LatestFeedItem is the newest item for the version in an uncancelled request that decides it in feed alone:
// a chain step in feed, or an item of a request whose only target is feed.
func (c *Catalog) LatestFeedItem(ctx context.Context, versionID core.ID, feed string) (core.RequestItem, bool, error) {
	var it core.RequestItem
	var st string
	err := c.pool.QueryRow(ctx, `SELECT i.id, i.request_id, i.version_id, i.status, COALESCE(i.feed, '') FROM request_items i
		JOIN requests r ON r.id = i.request_id
		WHERE i.version_id = $1 AND (i.feed = $2 OR (i.feed IS NULL AND r.feeds = ARRAY[$2]::text[]))
		  AND r.status <> 'cancelled' AND r.kind <> 'renewal'
		ORDER BY i.id DESC LIMIT 1`, versionID, feed).Scan(&it.ID, &it.RequestID, &it.VersionID, &st, &it.Feed)
	if errors.Is(err, pgx.ErrNoRows) {
		return it, false, nil
	}
	if err != nil {
		return it, false, mapErr(err)
	}
	it.Status = core.ItemStatus(st)
	return it, true, nil
}

// OriginRequesters lists who asked for the version to enter feed: the requester and origin requesters of
// the request whose approval put it there, and the people who promoted it, following promotions back to
// the first feed. The system principal is left out.
func (c *Catalog) OriginRequesters(ctx context.Context, versionID core.ID, feed string) ([]string, error) {
	rows, err := c.pool.Query(ctx, `
		WITH RECURSIVE chain (feed_id, depth) AS (
			SELECT id, 0 FROM feeds WHERE name = $2
			UNION
			SELECT fv.promoted_from, c.depth + 1 FROM chain c
			JOIN feed_versions fv ON fv.feed_id = c.feed_id AND fv.version_id = $1
			WHERE fv.promoted_from IS NOT NULL AND c.depth < 32
		)
		SELECT DISTINCT s FROM chain c
		JOIN feed_versions fv ON fv.feed_id = c.feed_id AND fv.version_id = $1
		JOIN decisions d ON d.id = fv.decision_id
		LEFT JOIN request_items i ON i.id = d.request_item_id
		LEFT JOIN requests r ON r.id = i.request_id
		CROSS JOIN LATERAL unnest(ARRAY[CASE WHEN d.kind = 'promotion' AND d.decider_kind <> 'system' THEN d.decider END, r.requester]
			|| coalesce(r.origin_requesters, '{}')) s
		WHERE s IS NOT NULL AND s <> $3
		ORDER BY s`, versionID, feed, core.SystemPrincipal.Subject)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	return out, mapErr(err)
}

// AddOriginRequesters adds subjects to the request's origin requesters.
func (c *Catalog) AddOriginRequesters(ctx context.Context, requestID core.ID, subjects []string) error {
	if len(subjects) == 0 {
		return nil
	}
	return c.inTx(ctx, func(tx pgx.Tx) error {
		var have []string
		if err := tx.QueryRow(ctx, `SELECT origin_requesters FROM requests WHERE id = $1 FOR UPDATE`, requestID).Scan(&have); err != nil {
			return mapErr(err)
		}
		var added []string
		for _, s := range subjects {
			if !slices.Contains(have, s) && !slices.Contains(added, s) {
				added = append(added, s)
			}
		}
		if len(added) == 0 {
			return nil
		}
		now := c.now().UTC()
		if _, err := tx.Exec(ctx, `UPDATE requests SET origin_requesters = origin_requesters || $2::text[], updated_at = $3 WHERE id = $1`,
			requestID, added, now); err != nil {
			return err
		}
		return c.emit(ctx, tx, now, catalogActor, "request.origin_requesters", fmt.Sprintf("request:%d", requestID),
			map[string]any{"added": added})
	})
}
