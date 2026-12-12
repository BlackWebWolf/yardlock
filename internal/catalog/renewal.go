package catalog

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// RenewalResult is what one FileRenewals call changed for a feed.
type RenewalResult struct {
	// RequestID is the feed's open renewal request; zero when there is none.
	RequestID core.ID
	Added     int
	// Lapsed counts pending renewal items closed because their version is no longer approved.
	Lapsed int
}

// FileRenewals adds the versions approved in feed whose approval expires within window to the feed's one open
// renewal request, filing it when there is none. A version already pending, or renewed or declined within the
// last window, is skipped. Feeds without a default TTL get nothing: approving would not set an expiry.
func (c *Catalog) FileRenewals(ctx context.Context, feed string, window time.Duration, now time.Time) (RenewalResult, error) {
	var res RenewalResult
	if window <= 0 {
		return res, invalid("renewal window must be positive")
	}
	now = now.UTC()
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		res = RenewalResult{}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('yardlock:renewal:' || $1, 0))`, feed); err != nil {
			return err
		}
		f, err := getFeed(ctx, tx, feed)
		if err != nil {
			return err
		}
		if res.Lapsed, err = c.lapseRenewals(ctx, tx, feed, now); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT id FROM requests WHERE kind = 'renewal' AND feeds = ARRAY[$1]::text[]
			AND status NOT IN ('decided', 'cancelled') ORDER BY id LIMIT 1 FOR UPDATE`, feed).Scan(&res.RequestID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if f.DefaultApprovalTTL <= 0 {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT v.id, v.expires_at FROM versions v
			JOIN feed_versions fv ON fv.version_id = v.id AND fv.feed_id = $1 AND fv.revoked_at IS NULL
			WHERE v.state = 'approved' AND v.expires_at > $2 AND v.expires_at <= $3
			  AND NOT EXISTS (SELECT 1 FROM request_items i JOIN requests r ON r.id = i.request_id
			      WHERE i.version_id = v.id AND r.kind = 'renewal' AND r.feeds = ARRAY[$4]::text[]
			        AND (i.status = 'pending' OR EXISTS (SELECT 1 FROM decisions d
			             WHERE d.request_item_id = i.id AND d.decided_at > $2 - $5::interval)))
			ORDER BY v.expires_at, v.id`, f.ID, now, now.Add(window), feed, window)
		if err != nil {
			return err
		}
		type due struct {
			id      core.ID
			expires time.Time
		}
		dues, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (d due, err error) {
			err = r.Scan(&d.id, &d.expires)
			return d, err
		})
		if err != nil || len(dues) == 0 {
			return err
		}
		subject := fmt.Sprintf("request:%d", res.RequestID)
		if res.RequestID == 0 {
			reason := fmt.Sprintf("Approvals in %s that expire within %s. Approving an item extends it to %s after the decision (feed default TTL); nothing is fetched again.",
				feed, window, f.DefaultApprovalTTL)
			p := core.RenewalPrincipal
			if err := tx.QueryRow(ctx, `INSERT INTO requests (requester, requester_display, reason, feeds, kind, status, created_at, updated_at)
				VALUES ($1, $2, $3, $4, 'renewal', 'needs_review', $5, $5) RETURNING id`,
				p.Subject, p.Display, reason, []string{feed}, now).Scan(&res.RequestID); err != nil {
				return err
			}
			subject = fmt.Sprintf("request:%d", res.RequestID)
			if err := c.emit(ctx, tx, now, p.Subject, "request.create", subject,
				map[string]any{"feeds": []string{feed}, "items": len(dues), "reason": reason, "kind": string(core.RequestRenewal)}); err != nil {
				return err
			}
		}
		var added []int64
		for _, d := range dues {
			tag, err := tx.Exec(ctx, `INSERT INTO request_items (request_id, version_id, outcome, outcome_reasons, outcome_rule_ids, evaluated_at)
				VALUES ($1, $2, 'needs_review', $3, '{renewal}', $4) ON CONFLICT (request_id, version_id) DO NOTHING`,
				res.RequestID, d.id, []string{"approval expires " + d.expires.UTC().Format(time.RFC3339)}, now)
			if err != nil {
				return err
			}
			if tag.RowsAffected() > 0 {
				added = append(added, int64(d.id))
			}
		}
		res.Added = len(added)
		if res.Added == 0 {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE requests SET status = 'needs_review', updated_at = $2 WHERE id = $1`, res.RequestID, now); err != nil {
			return err
		}
		return c.emit(ctx, tx, now, core.RenewalPrincipal.Subject, "request.renewal_items", subject,
			map[string]any{"feed": feed, "version_ids": added})
	})
	if err != nil {
		return RenewalResult{}, mapErr(err)
	}
	return res, nil
}

// lapseRenewals rejects pending renewal items of feed whose version left the approved state (expired or revoked),
// so the open request can close.
func (c *Catalog) lapseRenewals(ctx context.Context, tx pgx.Tx, feed string, now time.Time) (int, error) {
	rows, err := tx.Query(ctx, `SELECT i.id, i.version_id, i.request_id FROM request_items i
		JOIN requests r ON r.id = i.request_id JOIN versions v ON v.id = i.version_id
		WHERE r.kind = 'renewal' AND r.feeds = ARRAY[$1]::text[] AND i.status = 'pending' AND v.state <> 'approved'
		ORDER BY i.id`, feed)
	if err != nil {
		return 0, err
	}
	items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (it core.RequestItem, err error) {
		err = r.Scan(&it.ID, &it.VersionID, &it.RequestID)
		return it, err
	})
	if err != nil {
		return 0, err
	}
	for _, it := range items {
		if _, err := c.recordDecisionTx(ctx, tx, core.Decision{RequestItemID: it.ID, VersionID: it.VersionID,
			Kind: core.DecisionReject, Decider: core.SystemPrincipal, Reason: "approval ended before it was renewed", DecidedAt: now},
			[]string{}); err != nil {
			return 0, err
		}
		if err := c.closeRequestIfDecided(ctx, tx, it.RequestID, now); err != nil {
			return 0, err
		}
	}
	return len(items), nil
}
