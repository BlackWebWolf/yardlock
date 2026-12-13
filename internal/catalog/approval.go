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

const promoteActor = "system:promote"

// Decide records decisions for request items, moves their versions, approves them into the feeds and
// enqueues the blob promotion in one transaction. Items and versions are locked in id order; the
// second of two racing deciders finds the item decided and gets ErrConflict.
func (c *Catalog) Decide(ctx context.Context, in core.DecideInput) (core.DecideResult, error) {
	return c.decide(ctx, in, false)
}

// AutoDecide is Decide for policy: a quarantined version is moved to needs_review inside the same
// transaction first, so the transition, decision, feed rows, promote job and audit commit together.
func (c *Catalog) AutoDecide(ctx context.Context, in core.DecideInput) (core.DecideResult, error) {
	if in.Decider.Subject != core.SystemPrincipal.Subject {
		return core.DecideResult{}, invalid("auto decision needs the system principal")
	}
	return c.decide(ctx, in, true)
}

func (c *Catalog) decide(ctx context.Context, in core.DecideInput, fromQuarantine bool) (core.DecideResult, error) {
	if in.Kind != core.DecisionApprove && in.Kind != core.DecisionReject {
		return core.DecideResult{}, invalid("decision kind %q", in.Kind)
	}
	if in.Reason == "" || in.Decider.Subject == "" {
		return core.DecideResult{}, invalid("decision needs decider and reason")
	}
	var out []core.ItemDecision
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		out = nil
		now := orNow(in.At, c.now().UTC())
		var req core.Request
		if err := tx.QueryRow(ctx, `SELECT requester, origin_requesters FROM requests WHERE id = $1`, in.RequestID).Scan(
			&req.Requester.Subject, &req.OriginRequesters); err != nil {
			return err
		}
		if err := checkNotRequester(ctx, tx, req, in.Decider); err != nil {
			return err
		}
		h, err := loadChainHeader(ctx, tx, in.RequestID)
		if err != nil {
			return err
		}
		scope := h.feeds
		if len(in.Feeds) > 0 {
			scope = slices.Compact(slices.Sorted(slices.Values(in.Feeds)))
			for _, f := range scope {
				if !contains(h.feeds, f) {
					return invalid("feed %s is not in the request", f)
				}
			}
		}
		items, err := c.lockItems(ctx, tx, in, scope)
		if err != nil {
			if errors.Is(err, core.ErrConflict) {
				if e := checkStepsOpen(ctx, tx, h, in, scope); e != nil {
					return e
				}
			}
			return err
		}
		for _, it := range items {
			itemScope := scope
			if it.Feed != "" {
				itemScope = []string{it.Feed}
			}
			d, err := c.decideItem(ctx, tx, in, it, itemScope, h.previousStep(it.Feed), now, fromQuarantine)
			if err != nil {
				return err
			}
			out = append(out, d)
			if in.Kind == core.DecisionApprove && it.Feed != "" {
				if err := c.advanceTx(ctx, tx, h, it.VersionID, it.Feed, in.Decider.Subject, now); err != nil {
					return err
				}
			}
		}
		return c.closeRequestIfDecided(ctx, tx, in.RequestID, now)
	})
	if err != nil {
		return core.DecideResult{}, err
	}
	req, err := c.GetRequest(ctx, in.RequestID)
	if err != nil {
		return core.DecideResult{}, err
	}
	for i := range out {
		if out[i].Version, err = c.GetVersionByID(ctx, out[i].Version.ID); err != nil {
			return core.DecideResult{}, err
		}
	}
	return core.DecideResult{Request: req, Items: out}, nil
}

// lockItems locks the items to decide; chain steps outside scope are skipped, or refused when named.
func (c *Catalog) lockItems(ctx context.Context, tx pgx.Tx, in core.DecideInput, scope []string) ([]core.RequestItem, error) {
	ids := make([]int64, len(in.ItemIDs))
	for i, id := range in.ItemIDs {
		ids[i] = int64(id)
	}
	rows, err := tx.Query(ctx, `SELECT id, request_id, version_id, status, COALESCE(feed, '') FROM request_items
		WHERE request_id = $1 AND (cardinality($2::bigint[]) = 0 OR id = ANY($2)) ORDER BY id FOR UPDATE`, in.RequestID, ids)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (it core.RequestItem, err error) {
		var st string
		err = r.Scan(&it.ID, &it.RequestID, &it.VersionID, &st, &it.Feed)
		it.Status = core.ItemStatus(st)
		return it, err
	})
	if err != nil {
		return nil, err
	}
	outside := func(it core.RequestItem) bool { return it.Feed != "" && !contains(scope, it.Feed) }
	if len(ids) == 0 {
		items = slices.DeleteFunc(items, func(it core.RequestItem) bool { return it.Status != core.ItemPending || outside(it) })
		if len(items) == 0 {
			return nil, fmt.Errorf("%w: request has no undecided items", core.ErrConflict)
		}
		return items, nil
	}
	if want := len(uniq64(ids)); len(items) != want {
		return nil, invalid("an item is not part of request %d", in.RequestID)
	}
	for _, it := range items {
		if it.Status != core.ItemPending {
			return nil, fmt.Errorf("%w: item %d is already %s", core.ErrConflict, it.ID, it.Status)
		}
		if outside(it) {
			return nil, invalid("item %d is decided in feed %s, outside the decision's feeds", it.ID, it.Feed)
		}
	}
	return items, nil
}

// checkNotHeld keeps the release-age gate unwaivable: in a chain the version is already approved upstream, so
// the version state alone does not stop a person approving a held step.
func checkNotHeld(ctx context.Context, q querier, itemID core.ID, now time.Time) error {
	var until *time.Time
	var outcome *string
	if err := q.QueryRow(ctx, `SELECT outcome, outcome_until FROM request_items WHERE id = $1`, itemID).Scan(&outcome, &until); err != nil {
		return err
	}
	if outcome != nil && core.OutcomeKind(*outcome) == core.OutcomeHold && (until == nil || until.After(now)) {
		if until != nil {
			return fmt.Errorf("%w: item %d until %s", core.ErrHeld, itemID, until.UTC().Format(time.RFC3339))
		}
		return fmt.Errorf("%w: item %d", core.ErrHeld, itemID)
	}
	return nil
}

// checkStepsOpen explains a decision with nothing to decide: a chain feed in scope has no step yet.
func checkStepsOpen(ctx context.Context, q querier, h chainHeader, in core.DecideInput, scope []string) error {
	if h.target == "" || len(in.ItemIDs) > 0 {
		return nil
	}
	for _, f := range scope {
		var n int
		if err := q.QueryRow(ctx, `SELECT count(*) FROM request_items WHERE request_id = $1 AND feed = $2`, h.id, f).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%w: request %d has no step in %s yet", core.ErrStepNotOpen, h.id, f)
		}
	}
	return nil
}

// checkNotRequester enforces four-eyes: neither the requester nor an origin requester (by subject or by the
// verified email of a pipeline's triggering user) decides the request.
func checkNotRequester(ctx context.Context, q querier, req core.Request, decider core.Principal) error {
	if req.RequestedBy(decider.Subject) {
		return core.ErrSelfApproval
	}
	blocked, err := emailOriginBlocks(ctx, q, decider, req.OriginRequesters)
	if err != nil {
		return err
	}
	if blocked {
		return core.ErrSelfApproval
	}
	return nil
}

func uniq64(s []int64) map[int64]struct{} {
	m := make(map[int64]struct{}, len(s))
	for _, v := range s {
		m[v] = struct{}{}
	}
	return m
}

// decideItem decides one item in scope; prev is the chain feed before the item's step ("" if none).
func (c *Catalog) decideItem(ctx context.Context, tx pgx.Tx, in core.DecideInput, it core.RequestItem, scope []string, prev string, now time.Time, fromQuarantine bool) (core.ItemDecision, error) {
	res := core.ItemDecision{Item: it}
	v, err := loadVersion(ctx, tx, it.VersionID, true)
	if err != nil {
		return res, err
	}
	approve := in.Kind == core.DecisionApprove
	// A later step whose version lapsed or was revoked meanwhile can still be declined, so the request closes.
	if !approve && prev != "" && v.State != core.StateNeedsReview && v.State != core.StateApproved {
		d := core.Decision{RequestItemID: it.ID, VersionID: v.ID, Kind: in.Kind, Decider: in.Decider, Reason: in.Reason, DecidedAt: now}
		if d, err = c.recordDecisionTx(ctx, tx, d, []string{}); err != nil {
			return res, err
		}
		res.Decision, res.Version, res.Item.Status = d, v, core.ItemRejected
		return res, nil
	}
	if fromQuarantine && v.State == core.StateQuarantined {
		if err := c.transitionTx(ctx, tx, v, core.StateNeedsReview, in.Decider.Subject, in.Reason, now); err != nil {
			return res, err
		}
		v.State = core.StateNeedsReview
	}
	if v.State != core.StateNeedsReview && v.State != core.StateApproved {
		return res, fmt.Errorf("%w: item %d: version is %s, not decidable as %s", core.ErrConflict, it.ID, v.State, in.Kind)
	}
	d := core.Decision{RequestItemID: it.ID, VersionID: v.ID, Kind: in.Kind, Decider: in.Decider, Reason: in.Reason, DecidedAt: now}
	feeds := []string{}
	if approve {
		if in.Decider.Kind != core.PrincipalSystem {
			if err := checkNotHeld(ctx, tx, it.ID, now); err != nil {
				return res, err
			}
		}
		d.Feeds, d.ExpiresAt, feeds = scope, in.ExpiresAt, scope
		if c.scanGate && in.Decider.Kind != core.PrincipalSystem {
			scanned, err := hasCurrentVerdicts(ctx, tx, v)
			if err != nil {
				return res, err
			}
			if !scanned && !in.OverrideScans {
				return res, fmt.Errorf("%w: item %d: no check has reported on %s@%s since it was requested", core.ErrScansMissing, it.ID, v.Ref, v.Name)
			}
			d.OverrideScans = !scanned
		}
	}
	if d, err = c.recordDecisionTx(ctx, tx, d, feeds); err != nil {
		return res, err
	}
	res.Decision, res.Version = d, v
	// Rejecting an item of an already approved version (e.g. a pending promotion, F09) only declines that feed.
	to := core.StateRejected
	if approve || v.State == core.StateApproved {
		to = core.StateApproved
	}
	pending := false
	if v.State != to {
		if err := core.CheckTransition(v.State, to); err != nil {
			return res, err
		}
		if err := c.transitionTx(ctx, tx, v, to, in.Decider.Subject, in.Reason, now); err != nil {
			return res, err
		}
		pending = approve && c.queue != nil
		if pending {
			if _, err := tx.Exec(ctx, `UPDATE versions SET blobs_pending = true WHERE id = $1`, v.ID); err != nil {
				return res, err
			}
		}
	}
	if approve {
		if err := c.approveFeeds(ctx, tx, v, d, scope, prev, now); err != nil {
			return res, err
		}
		if !pending {
			pending = v.BlobsPending
		}
	}
	if pending {
		if err := c.queue.EnqueueTx(ctx, tx, core.Job{Kind: core.JobPromote, VersionID: v.ID},
			core.EnqueueOpts{UniqueKey: fmt.Sprintf("promote:%d", v.ID)}); err != nil {
			return res, fmt.Errorf("enqueue promote: %w", err)
		}
	}
	res.Item.Status = core.ItemRejected
	if approve {
		res.Item.Status = core.ItemApproved
	}
	return res, nil
}

// approveFeeds adds the feed rows; prev marks a chain step, which records the feed it advanced from.
func (c *Catalog) approveFeeds(ctx context.Context, tx pgx.Tx, v core.Version, d core.Decision, scope []string, prev string, now time.Time) error {
	targets, err := feedsByName(ctx, tx, scope)
	if err != nil {
		return err
	}
	var from *core.ID
	if prev != "" {
		src, err := getFeed(ctx, tx, prev)
		if err != nil {
			return err
		}
		from = &src.ID
	}
	for _, f := range targets {
		err := upsertFeedVersion(ctx, tx, core.FeedApproval{FeedID: f.ID, VersionID: v.ID, DecisionID: d.ID, ApprovedAt: now, PromotedFrom: from})
		if errors.Is(err, core.ErrAlreadyExists) {
			continue
		}
		if err != nil {
			return err
		}
		data := map[string]any{"feed": f.Name, "decision_id": int64(d.ID)}
		if prev != "" {
			data["promoted_from"] = prev
		}
		if err := c.emit(ctx, tx, now, d.Decider.Subject, "feed.approve", versionSubject(v), data); err != nil {
			return err
		}
	}
	return nil
}

// hasCurrentVerdicts reports whether a scan run of v counts for its current request (core.CurrentVerdicts).
func hasCurrentVerdicts(ctx context.Context, q querier, v core.Version) (bool, error) {
	var since *time.Time
	if v.RequestedAt != nil {
		t := v.RequestedAt.Add(-core.VerdictReuseWindow)
		since = &t
	}
	var ok bool
	err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM scan_runs WHERE version_id = $1
		AND ($2::timestamptz IS NULL OR finished_at >= $2))`, v.ID, since).Scan(&ok)
	return ok, err
}

func (c *Catalog) closeRequestIfDecided(ctx context.Context, tx pgx.Tx, id core.ID, now time.Time) error {
	_, err := c.closeRequest(ctx, tx, id, now)
	return err
}

// closeRequest marks the request decided once no item is pending; closed is true when this call did it.
func (c *Catalog) closeRequest(ctx context.Context, tx pgx.Tx, id core.ID, now time.Time) (closed bool, err error) {
	tag, err := tx.Exec(ctx, `UPDATE requests SET status = 'decided', updated_at = $2
		WHERE id = $1 AND status <> 'decided' AND NOT EXISTS (SELECT 1 FROM request_items WHERE request_id = $1 AND status = 'pending')`, id, now)
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}
	return true, c.emit(ctx, tx, now, catalogActor, "request.status", fmt.Sprintf("request:%d", id), map[string]any{"to": string(core.RequestDecided)})
}

// Revoke ends an approval at once: the version becomes revoked (terminal) and every feed approval closes.
func (c *Catalog) Revoke(ctx context.Context, in core.RevokeInput) (core.RevokeResult, error) {
	if in.Reason == "" || in.Actor.Subject == "" {
		return core.RevokeResult{}, invalid("revoke needs actor and reason")
	}
	var res core.RevokeResult
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		now := orNow(in.At, c.now().UTC())
		v, err := loadVersion(ctx, tx, in.VersionID, true)
		if err != nil {
			return err
		}
		if err := core.CheckTransition(v.State, core.StateRevoked); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT f.name FROM feed_versions fv JOIN feeds f ON f.id = fv.feed_id
			WHERE fv.version_id = $1 AND fv.revoked_at IS NULL ORDER BY f.name`, v.ID)
		if err != nil {
			return err
		}
		feeds, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if feeds == nil {
			feeds = []string{}
		}
		d, err := c.recordDecisionTx(ctx, tx, core.Decision{VersionID: v.ID, Kind: core.DecisionRevoke, Decider: in.Actor,
			Feeds: feeds, Reason: in.Reason, DecidedAt: now}, feeds)
		if err != nil {
			return err
		}
		if err := c.transitionTx(ctx, tx, v, core.StateRevoked, in.Actor.Subject, in.Reason, now); err != nil {
			return err
		}
		res.Decision = d
		return nil
	})
	if err != nil {
		return core.RevokeResult{}, err
	}
	res.Version, err = c.GetVersionByID(ctx, in.VersionID)
	return res, err
}

// MarkBlobsPromoted clears BlobsPending once every blob of the version is in approved/; it reports
// whether it changed anything.
func (c *Catalog) MarkBlobsPromoted(ctx context.Context, versionID core.ID) (bool, error) {
	changed := false
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		changed = false
		v, err := loadVersion(ctx, tx, versionID, true)
		if err != nil {
			return err
		}
		if !v.BlobsPending {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE versions SET blobs_pending = false WHERE id = $1`, v.ID); err != nil {
			return err
		}
		changed = true
		if err := c.emit(ctx, tx, c.now().UTC(), promoteActor, "version.blobs_promoted", versionSubject(v), nil); err != nil {
			return err
		}
		return notifyFeedChange(ctx, tx, v.ID)
	})
	return changed, err
}
