package schedule

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// PGStore implements Store on the catalog database.
type PGStore struct {
	Pool    *pgxpool.Pool
	Catalog core.Catalog
}

func (s PGStore) RequestForItem(ctx context.Context, itemID core.ID) (core.Request, error) {
	var rid core.ID
	err := s.Pool.QueryRow(ctx, `SELECT request_id FROM request_items WHERE id = $1`, itemID).Scan(&rid)
	if errors.Is(err, pgx.ErrNoRows) {
		return core.Request{}, core.ErrNotFound
	}
	if err != nil {
		return core.Request{}, err
	}
	return s.Catalog.GetRequest(ctx, rid)
}

func (s PGStore) ActiveApprovals(ctx context.Context, feedID core.ID) ([]Approval, error) {
	rows, err := s.Pool.Query(ctx, `SELECT fv.version_id, fv.approved_at FROM feed_versions fv
		JOIN versions v ON v.id = fv.version_id
		WHERE fv.feed_id = $1 AND fv.revoked_at IS NULL AND v.state = 'approved' ORDER BY fv.version_id`, feedID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (a Approval, err error) {
		err = r.Scan(&a.VersionID, &a.ApprovedAt)
		return a, err
	})
}
