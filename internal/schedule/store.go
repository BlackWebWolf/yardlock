package schedule

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// CatalogStore implements Store with core.Catalog methods only.
type CatalogStore struct {
	Catalog core.Catalog
}

func (s CatalogStore) RequestForItem(ctx context.Context, itemID core.ID) (core.Request, error) {
	return s.Catalog.GetRequestByItem(ctx, itemID)
}

func (s CatalogStore) ActiveApprovals(ctx context.Context, feedID core.ID) ([]Approval, error) {
	feeds, err := s.Catalog.ListFeeds(ctx)
	if err != nil {
		return nil, err
	}
	name := ""
	for _, f := range feeds {
		if f.ID == feedID {
			name = f.Name
		}
	}
	if name == "" {
		return nil, core.ErrNotFound
	}
	var out []Approval
	cursor := ""
	for {
		vs, next, err := s.Catalog.ListVersions(ctx, core.VersionFilter{
			States: []core.VersionState{core.StateApproved}, Feed: name, Page: core.Page{Limit: 500, Cursor: cursor}})
		if err != nil {
			return nil, err
		}
		for _, v := range vs {
			rows, err := s.Catalog.FeedApprovals(ctx, v.ID)
			if err != nil {
				return nil, err
			}
			for _, a := range rows {
				if a.FeedID == feedID && a.Active() {
					out = append(out, Approval{VersionID: v.ID, ApprovedAt: a.ApprovedAt})
				}
			}
		}
		if next == "" {
			return out, nil
		}
		cursor = next
	}
}

// PGStore is the former direct-SQL store, now backed by CatalogStore.
//
// Deprecated: use CatalogStore; Pool is ignored.
type PGStore struct {
	Pool    *pgxpool.Pool
	Catalog core.Catalog
}

func (s PGStore) RequestForItem(ctx context.Context, itemID core.ID) (core.Request, error) {
	return CatalogStore{s.Catalog}.RequestForItem(ctx, itemID)
}

func (s PGStore) ActiveApprovals(ctx context.Context, feedID core.ID) ([]Approval, error) {
	return CatalogStore{s.Catalog}.ActiveApprovals(ctx, feedID)
}
