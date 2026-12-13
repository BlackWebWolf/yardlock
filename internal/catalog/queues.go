package catalog

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// ListRequestsByFeed is ListRequests restricted to requests that target feed.
func (c *Catalog) ListRequestsByFeed(ctx context.Context, feed string, f core.RequestFilter) ([]core.Request, string, error) {
	return c.listRequests(ctx, f, feed)
}

// OpenRequestsForVersion lists the open requests (not decided or cancelled) holding an undecided item on
// the version, newest first; Items is empty.
func (c *Catalog) OpenRequestsForVersion(ctx context.Context, versionID core.ID) ([]core.Request, error) {
	rows, err := c.pool.Query(ctx, `SELECT DISTINCT r.id, r.feeds, r.status, r.created_at FROM requests r
		JOIN request_items i ON i.request_id = r.id
		WHERE i.version_id = $1 AND i.status = 'pending' AND r.status NOT IN ('decided', 'cancelled')
		ORDER BY r.id DESC`, versionID)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r core.Request, err error) {
		var status string
		err = row.Scan(&r.ID, &r.Feeds, &status, &r.CreatedAt)
		r.Status = core.RequestStatus(status)
		return r, err
	})
	return out, mapErr(err)
}

// RejectedFeedsForVersion lists the feeds whose latest decided item on the version was rejected.
func (c *Catalog) RejectedFeedsForVersion(ctx context.Context, versionID core.ID) ([]string, error) {
	rows, err := c.pool.Query(ctx, `SELECT feed FROM (
		SELECT DISTINCT ON (f.feed) f.feed, i.status FROM request_items i
		JOIN requests r ON r.id = i.request_id
		CROSS JOIN LATERAL unnest(CASE WHEN i.feed IS NULL THEN r.feeds ELSE ARRAY[i.feed] END) AS f(feed)
		WHERE i.version_id = $1 AND i.status IN ('approved', 'rejected')
		ORDER BY f.feed, i.id DESC) last
		WHERE status = 'rejected' ORDER BY feed`, versionID)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	return out, mapErr(err)
}

// QueueQuery selects undecided request items for an approver.
type QueueQuery struct {
	// Feeds are the feeds the caller approves; a chain step qualifies when its feed is among them, any other item
	// when every target feed of its request is.
	Feeds []string
	// ExcludeRequester hides the requests this subject asked for, directly or upstream of a promotion.
	ExcludeRequester string
	// ExcludeEmails also hides requests whose origin requesters name a verified email of ExcludeRequester's
	// identities (a pipeline's triggering user); only the gateway role may read identities.
	ExcludeEmails bool
	Page          core.Page
}

// QueueEntry is one pending item together with the header of its request (Request.Items is empty).
type QueueEntry struct {
	Request core.Request
	Item    core.RequestItem
}

// ApprovalQueue lists pending items of requests awaiting review, oldest item first; the cursor is the last item id.
func (c *Catalog) ApprovalQueue(ctx context.Context, q QueueQuery) ([]QueueEntry, string, error) {
	if len(q.Feeds) == 0 {
		return nil, "", nil
	}
	after, hasAfter, err := decodeCursor(q.Page.Cursor)
	if err != nil {
		return nil, "", err
	}
	limit := pageLimit(q.Page)
	rows, err := c.pool.Query(ctx, `
		SELECT r.id, r.requester, r.requester_display, r.reason, r.feeds, r.status, r.kind, r.expires_at, r.created_at, r.updated_at,
		       COALESCE(r.target_feed, ''), i.id, i.version_id, p.format, p.name, v.version, i.status,
		       i.outcome, i.outcome_until, i.outcome_reasons, i.outcome_rule_ids, i.outcome_expires_at, COALESCE(i.feed, '')
		FROM request_items i JOIN requests r ON r.id = i.request_id
		     JOIN versions v ON v.id = i.version_id JOIN packages p ON p.id = v.package_id
		WHERE r.status = 'needs_review' AND i.status = 'pending' AND r.requester <> $1 AND NOT $1 = ANY(r.origin_requesters)
		  AND (i.feed IS NULL AND r.feeds <@ $2::text[] OR i.feed = ANY($2)) AND (NOT $3 OR i.id > $4)
		  AND NOT EXISTS (SELECT 1 FROM user_identities u WHERE $6 AND u.subject = $1 AND u.email_verified AND u.email <> ''
		      AND 'email:' || u.email = ANY(r.origin_requesters))
		ORDER BY i.id LIMIT $5`, q.ExcludeRequester, q.Feeds, hasAfter, after, limit+1, q.ExcludeEmails)
	if err != nil {
		return nil, "", mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (e QueueEntry, err error) {
		var rstatus, rkind, format, istatus string
		var outcome *string
		var until, expires *time.Time
		var reasons, ruleIDs []string
		r, it := &e.Request, &e.Item
		err = row.Scan(&r.ID, &r.Requester.Subject, &r.Requester.Display, &r.Reason, &r.Feeds, &rstatus, &rkind, &r.ExpiresAt,
			&r.CreatedAt, &r.UpdatedAt, &r.Target, &it.ID, &it.VersionID, &format, &it.Key.Ref.Name, &it.Key.Version, &istatus,
			&outcome, &until, &reasons, &ruleIDs, &expires, &it.Feed)
		r.Status, r.Kind = core.RequestStatus(rstatus), core.RequestKind(rkind)
		it.RequestID, it.Key.Ref.Format, it.Status = r.ID, core.Format(format), core.ItemStatus(istatus)
		if outcome != nil {
			it.Outcome = &core.Outcome{Kind: core.OutcomeKind(*outcome), Until: until, ExpiresAt: expires, Reasons: reasons, RuleIDs: ruleIDs}
		}
		return e, err
	})
	if err != nil {
		return nil, "", mapErr(err)
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = encodeCursor(int64(out[limit-1].Item.ID))
	}
	return out, next, nil
}

// PromotableQuery selects versions that could be promoted from Source into Target.
type PromotableQuery struct {
	Source, Target string
	Now            time.Time
	Limit          int
}

// PromotableEntry is a version holding an active approval in the source feed.
type PromotableEntry struct {
	Version core.Version
	// InSourceSince is when the source-feed approval was recorded.
	InSourceSince time.Time
}

// Promotable lists approved, unexpired versions active in Source and not active in Target, longest in Source first.
func (c *Catalog) Promotable(ctx context.Context, q PromotableQuery) ([]PromotableEntry, error) {
	rows, err := c.pool.Query(ctx, `SELECT `+versionCols+`, fv.approved_at`+versionFrom+`
		JOIN feed_versions fv ON fv.version_id = v.id JOIN feeds sf ON sf.id = fv.feed_id
		WHERE sf.name = $1 AND fv.revoked_at IS NULL AND v.state = 'approved'
		  AND (v.expires_at IS NULL OR v.expires_at > $3)
		  AND NOT EXISTS (SELECT 1 FROM feed_versions t JOIN feeds tf ON tf.id = t.feed_id
		       WHERE t.version_id = v.id AND tf.name = $2 AND t.revoked_at IS NULL)
		ORDER BY fv.approved_at, v.id LIMIT $4`, q.Source, q.Target, q.Now, pageLimit(core.Page{Limit: q.Limit}))
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (e PromotableEntry, err error) {
		var format, state string
		var digest *string
		var size *int64
		v := &e.Version
		err = r.Scan(&v.ID, &v.PackageID, &format, &v.Ref.Name, &v.Name, &digest, &size, &v.UpstreamPublishedAt, &state,
			&v.DiscoveredAt, &v.StateChangedAt, &v.ExpiresAt, &v.BlobsPending, &v.RequestedAt, &e.InSourceSince)
		v.Ref.Format, v.State = core.Format(format), core.VersionState(state)
		if digest != nil {
			v.Digest = core.Digest(*digest)
		}
		if size != nil {
			v.Size = *size
		}
		return e, err
	})
	return out, mapErr(err)
}
