package catalog

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// pendingItemsForVersion lists the undecided request items of open requests whose version is quarantined, or in
// review only because no scan had finished (core.RuleScanTimeout).
func pendingItemsForVersion(ctx context.Context, tx pgx.Tx, versionID core.ID) ([]core.RequestItem, error) {
	rows, err := tx.Query(ctx, `SELECT i.id, i.request_id, i.version_id FROM request_items i
		JOIN requests r ON r.id = i.request_id JOIN versions v ON v.id = i.version_id
		WHERE i.version_id = $1 AND i.status = 'pending'
		  AND (v.state = 'quarantined' OR (v.state = 'needs_review' AND $2 = ANY(i.outcome_rule_ids)))
		  AND r.status IN ('open', 'scanning', 'needs_review') ORDER BY i.id`, versionID, core.RuleScanTimeout)
	if err != nil {
		return nil, mapErr(err)
	}
	items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (it core.RequestItem, err error) {
		err = r.Scan(&it.ID, &it.RequestID, &it.VersionID)
		return it, err
	})
	return items, mapErr(err)
}

// RejectItem rejects one request item without touching its version, for items that fail before
// the version reaches a decidable state. A decided item returns ErrConflict.
func (c *Catalog) RejectItem(ctx context.Context, itemID core.ID, decider core.Principal, reason string) error {
	if reason == "" || decider.Subject == "" {
		return invalid("reject needs decider and reason")
	}
	return c.inTx(ctx, func(tx pgx.Tx) error {
		var versionID, requestID core.ID
		var status string
		if err := tx.QueryRow(ctx, `SELECT version_id, status, request_id FROM request_items WHERE id = $1 FOR UPDATE`, itemID).
			Scan(&versionID, &status, &requestID); err != nil {
			return err
		}
		if status != string(core.ItemPending) {
			return fmt.Errorf("%w: item %d is already %s", core.ErrConflict, itemID, status)
		}
		now := c.now().UTC()
		if _, err := c.recordDecisionTx(ctx, tx, core.Decision{RequestItemID: itemID, VersionID: versionID,
			Kind: core.DecisionReject, Decider: decider, Reason: reason, DecidedAt: now}, []string{}); err != nil {
			return err
		}
		return c.closeRequestIfDecided(ctx, tx, requestID, now)
	})
}

// PendingItemsOnRevoked lists undecided request items whose version is revoked, oldest first.
func (c *Catalog) PendingItemsOnRevoked(ctx context.Context, limit int) ([]core.RequestItem, error) {
	rows, err := c.pool.Query(ctx, `SELECT i.id, i.request_id, i.version_id FROM request_items i
		JOIN requests r ON r.id = i.request_id JOIN versions v ON v.id = i.version_id
		WHERE i.status = 'pending' AND v.state = 'revoked' AND r.status NOT IN ('decided', 'cancelled')
		ORDER BY i.id LIMIT $1`, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (it core.RequestItem, err error) {
		err = r.Scan(&it.ID, &it.RequestID, &it.VersionID)
		return it, err
	})
	return items, mapErr(err)
}
