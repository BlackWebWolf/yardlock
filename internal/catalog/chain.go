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

// activeFeeds lists the feeds the version is servable-approved in at now (blob copy aside).
func activeFeeds(ctx context.Context, q querier, versionID core.ID, now time.Time) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT f.name FROM feed_versions fv JOIN feeds f ON f.id = fv.feed_id
		JOIN versions v ON v.id = fv.version_id
		WHERE fv.version_id = $1 AND fv.revoked_at IS NULL AND v.state = 'approved' AND (v.expires_at IS NULL OR v.expires_at > $2)`,
		versionID, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// firstPendingStep is the first feed of path the version is not yet approved in; a version approved in all of
// them gets its target step anyway, which approves nothing new.
func firstPendingStep(ctx context.Context, q querier, versionID core.ID, path []string, now time.Time) (string, error) {
	active, err := activeFeeds(ctx, q, versionID, now)
	if err != nil {
		return "", err
	}
	for _, f := range path {
		if !slices.Contains(active, f) {
			return f, nil
		}
	}
	return path[len(path)-1], nil
}

// chainHeader is what advancing a chain needs to know about the request.
type chainHeader struct {
	id     core.ID
	feeds  []string
	target string
}

func loadChainHeader(ctx context.Context, tx pgx.Tx, requestID core.ID) (chainHeader, error) {
	h := chainHeader{id: requestID}
	var target *string
	if err := tx.QueryRow(ctx, `SELECT feeds, target_feed FROM requests WHERE id = $1`, requestID).Scan(&h.feeds, &target); err != nil {
		return h, err
	}
	if target != nil {
		h.target = *target
	}
	return h, nil
}

// previousStep is the feed before feed on the request's chain; "" for the head or a non-chain request.
func (h chainHeader) previousStep(feed string) string {
	i := slices.Index(h.feeds, feed)
	if h.target == "" || i <= 0 {
		return ""
	}
	return h.feeds[i-1]
}

// advanceTx files the next step of a chain after the version was approved in feed: the next feed of the chain
// it is not yet active in gets a pending item and an evaluate job, so that feed's policy and approvers decide it.
func (c *Catalog) advanceTx(ctx context.Context, tx pgx.Tx, h chainHeader, versionID core.ID, feed, actor string, now time.Time) error {
	if h.target == "" || feed == h.target {
		return nil
	}
	i := slices.Index(h.feeds, feed)
	if i < 0 {
		return nil
	}
	active, err := activeFeeds(ctx, tx, versionID, now)
	if err != nil {
		return err
	}
	for _, next := range h.feeds[i+1:] {
		if slices.Contains(active, next) {
			continue
		}
		var itemID core.ID
		err := tx.QueryRow(ctx, `INSERT INTO request_items (request_id, version_id, feed) VALUES ($1, $2, $3)
			ON CONFLICT DO NOTHING RETURNING id`, h.id, versionID, next).Scan(&itemID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if c.queue != nil {
			if err := c.queue.EnqueueTx(ctx, tx, core.Job{Kind: core.JobEvaluate, VersionID: versionID, RequestItemID: itemID},
				core.EnqueueOpts{UniqueKey: fmt.Sprintf("evaluate:%d", itemID)}); err != nil {
				return fmt.Errorf("enqueue evaluate: %w", err)
			}
		}
		return c.emit(ctx, tx, now, actor, "request.advance", fmt.Sprintf("request:%d", h.id),
			map[string]any{"version_id": int64(versionID), "from": feed, "to": next, "request_item_id": int64(itemID)})
	}
	return nil
}

// settlePromotedTx closes the pending chain steps of the version in feed after a promotion approved it there,
// and files their next steps. It returns the requests this decided.
func (c *Catalog) settlePromotedTx(ctx context.Context, tx pgx.Tx, d core.Decision, feed string, now time.Time) ([]core.ID, error) {
	rows, err := tx.Query(ctx, `UPDATE request_items i SET status = 'approved',
			outcome_reasons = i.outcome_reasons || $3::text
		FROM requests r WHERE r.id = i.request_id AND i.version_id = $1 AND i.feed = $2 AND i.status = 'pending'
		  AND r.target_feed IS NOT NULL AND r.status <> 'cancelled'
		RETURNING i.id, i.request_id`, d.VersionID, feed, fmt.Sprintf("promoted by %s (decision %d)", d.Decider.Subject, d.ID))
	if err != nil {
		return nil, err
	}
	type settled struct{ item, request core.ID }
	done, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (s settled, err error) {
		err = r.Scan(&s.item, &s.request)
		return s, err
	})
	if err != nil {
		return nil, err
	}
	var completed []core.ID
	for _, s := range done {
		if err := c.emit(ctx, tx, now, d.Decider.Subject, "request.item_promoted", fmt.Sprintf("request:%d", s.request),
			map[string]any{"request_item_id": int64(s.item), "feed": feed, "decision_id": int64(d.ID)}); err != nil {
			return nil, err
		}
		h, err := loadChainHeader(ctx, tx, s.request)
		if err != nil {
			return nil, err
		}
		if err := c.advanceTx(ctx, tx, h, d.VersionID, feed, d.Decider.Subject, now); err != nil {
			return nil, err
		}
		closed, err := c.closeRequest(ctx, tx, s.request, now)
		if err != nil {
			return nil, err
		}
		if closed {
			completed = append(completed, s.request)
		}
	}
	return completed, nil
}

// emailOriginBlocks reports whether subject signed in with a verified email recorded as an origin requester
// (core.EmailOrigin). Only people have identities; the jobs role cannot read them, so others are never matched.
func emailOriginBlocks(ctx context.Context, q querier, decider core.Principal, origins []string) (bool, error) {
	if decider.Kind != core.PrincipalUser || !slices.ContainsFunc(origins, isEmailOrigin) {
		return false, nil
	}
	var hit bool
	err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_identities
		WHERE subject = $1 AND email_verified AND email <> '' AND 'email:' || email = ANY($2))`, decider.Subject, origins).Scan(&hit)
	return hit, err
}

func isEmailOrigin(s string) bool { return len(s) > 6 && s[:6] == "email:" }

// lapseStepsTx rejects the pending later chain steps of a version whose approval ended: they advance an
// approval that no longer exists, and the request could not close otherwise.
func (c *Catalog) lapseStepsTx(ctx context.Context, tx pgx.Tx, versionID core.ID, now time.Time) error {
	rows, err := tx.Query(ctx, `SELECT i.id, i.request_id FROM request_items i JOIN requests r ON r.id = i.request_id
		WHERE i.version_id = $1 AND i.status = 'pending' AND i.feed IS NOT NULL AND i.feed <> r.feeds[1]
		  AND r.status <> 'cancelled' ORDER BY i.id FOR UPDATE OF i`, versionID)
	if err != nil {
		return err
	}
	type step struct{ item, request core.ID }
	steps, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (s step, err error) {
		err = r.Scan(&s.item, &s.request)
		return s, err
	})
	if err != nil {
		return err
	}
	for _, s := range steps {
		if _, err := c.recordDecisionTx(ctx, tx, core.Decision{RequestItemID: s.item, VersionID: versionID, Kind: core.DecisionReject,
			Decider: core.SystemPrincipal, Reason: "approval ended before this promotion step was decided", DecidedAt: now}, []string{}); err != nil {
			return err
		}
		if err := c.closeRequestIfDecided(ctx, tx, s.request, now); err != nil {
			return err
		}
	}
	return nil
}
