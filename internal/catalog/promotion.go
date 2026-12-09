package catalog

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func requestExpiryCap(ctx context.Context, q querier, versionID core.ID) (*time.Time, error) {
	var t *time.Time
	err := q.QueryRow(ctx, `SELECT min(r.expires_at) FROM decisions d
		JOIN request_items i ON i.id = d.request_item_id JOIN requests r ON r.id = i.request_id
		WHERE d.version_id = $1 AND d.kind = 'approve'`, versionID).Scan(&t)
	return t, mapErr(err)
}

// RequestExpiryCap is the earliest expires_at of the requests whose approve decisions cover the version;
// nil = uncapped. Promotion never lifts it (F09).
func (c *Catalog) RequestExpiryCap(ctx context.Context, versionID core.ID) (*time.Time, error) {
	return requestExpiryCap(ctx, c.pool, versionID)
}

// LatestFeedItem is the newest item for the version in an uncancelled request whose only target is feed.
func (c *Catalog) LatestFeedItem(ctx context.Context, versionID core.ID, feed string) (core.RequestItem, bool, error) {
	var it core.RequestItem
	var st string
	err := c.pool.QueryRow(ctx, `SELECT i.id, i.request_id, i.version_id, i.status FROM request_items i
		JOIN requests r ON r.id = i.request_id
		WHERE i.version_id = $1 AND r.feeds = ARRAY[$2]::text[] AND r.status <> 'cancelled'
		ORDER BY i.id DESC LIMIT 1`, versionID, feed).Scan(&it.ID, &it.RequestID, &it.VersionID, &st)
	if errors.Is(err, pgx.ErrNoRows) {
		return it, false, nil
	}
	if err != nil {
		return it, false, mapErr(err)
	}
	it.Status = core.ItemStatus(st)
	return it, true, nil
}
