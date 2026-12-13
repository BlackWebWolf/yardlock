package catalog

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const catalogActor = "system:catalog"

func (c *Catalog) CreateRequest(ctx context.Context, r core.Request) (core.Request, error) {
	if r.Requester.Subject == "" || len(r.Feeds) == 0 || len(r.Items) == 0 {
		return core.Request{}, invalid("request needs requester, feeds and items")
	}
	if r.Kind == "" {
		r.Kind = core.RequestNormal
	}
	if !r.Kind.Valid() {
		return core.Request{}, invalid("request kind %q", r.Kind)
	}
	if r.Kind == core.RequestBreakGlass && strings.TrimSpace(r.Reason) == "" {
		return core.Request{}, invalid("break_glass request needs a reason")
	}
	if r.Target != "" && r.Feeds[len(r.Feeds)-1] != r.Target {
		return core.Request{}, invalid("a chain request's feeds must end at its target")
	}
	var id core.ID
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := feedsByName(ctx, tx, r.Feeds); err != nil {
			return err
		}
		now := c.now().UTC()
		if err := tx.QueryRow(ctx, `
			INSERT INTO requests (requester, requester_display, reason, feeds, kind, expires_at, origin_requesters, requester_groups, created_at, updated_at, target_feed)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $10) RETURNING id`,
			r.Requester.Subject, r.Requester.Display, r.Reason, r.Feeds, string(r.Kind), r.ExpiresAt, orEmptyStrings(r.OriginRequesters),
			orEmptyStrings(r.Requester.Groups), now, nullable(r.Target)).Scan(&id); err != nil {
			return err
		}
		for _, it := range r.Items {
			vid := it.VersionID
			if vid == 0 {
				err := tx.QueryRow(ctx, `SELECT v.id FROM versions v JOIN packages p ON p.id = v.package_id
					WHERE p.format = $1 AND p.name = $2 AND v.version = $3`,
					string(it.Key.Ref.Format), it.Key.Ref.Name, it.Key.Version).Scan(&vid)
				if err != nil {
					return mapErr(err)
				}
			}
			var feed *string
			if r.Target != "" {
				f, err := firstPendingStep(ctx, tx, vid, r.Feeds, now)
				if err != nil {
					return err
				}
				feed = &f
			}
			var itemID core.ID
			if err := tx.QueryRow(ctx, `INSERT INTO request_items (request_id, version_id, feed) VALUES ($1, $2, $3) RETURNING id`,
				id, vid, feed).Scan(&itemID); err != nil {
				return err
			}
			if c.queue == nil {
				continue
			}
			if err := c.queue.EnqueueTx(ctx, tx, core.Job{Kind: core.JobFetch, VersionID: vid, RequestItemID: itemID},
				core.EnqueueOpts{UniqueKey: fmt.Sprintf("fetch:%d", itemID)}); err != nil {
				return fmt.Errorf("enqueue fetch: %w", err)
			}
		}
		subject := fmt.Sprintf("request:%d", id)
		data := map[string]any{"feeds": r.Feeds, "items": len(r.Items), "reason": r.Reason, "kind": string(r.Kind)}
		if r.Target != "" {
			data["target"] = r.Target
		}
		if len(r.OriginRequesters) > 0 {
			data["origin_requesters"] = r.OriginRequesters
		}
		if r.Kind == core.RequestSeed {
			data["requester_groups"] = orEmptyStrings(r.Requester.Groups)
		}
		if r.ExpiresAt != nil {
			data["expires_at"] = r.ExpiresAt.UTC().Format(time.RFC3339Nano)
		}
		if err := c.emit(ctx, tx, now, r.Requester.Subject, "request.create", subject, data); err != nil {
			return err
		}
		if r.Kind != core.RequestBreakGlass {
			return nil
		}
		return c.emit(ctx, tx, now, r.Requester.Subject, "request.break_glass", subject,
			map[string]any{"feeds": r.Feeds, "items": len(r.Items), "reason": r.Reason})
	})
	if err != nil {
		return core.Request{}, err
	}
	return c.GetRequest(ctx, id)
}

func (c *Catalog) GetRequest(ctx context.Context, id core.ID) (core.Request, error) {
	var r core.Request
	var status, subj, kind string
	var target *string
	err := c.pool.QueryRow(ctx, `SELECT id, requester, requester_display, reason, feeds, status, kind, expires_at, origin_requesters,
		requester_groups, created_at, updated_at, target_feed FROM requests WHERE id = $1`, id).Scan(&r.ID, &subj, &r.Requester.Display, &r.Reason,
		&r.Feeds, &status, &kind, &r.ExpiresAt, &r.OriginRequesters, &r.Requester.Groups, &r.CreatedAt, &r.UpdatedAt, &target)
	if err != nil {
		return core.Request{}, mapErr(err)
	}
	r.Requester.Subject = subj
	r.Kind = core.RequestKind(kind)
	r.Status = core.RequestStatus(status)
	if target != nil {
		r.Target = *target
	}
	rows, err := c.pool.Query(ctx, `
		SELECT i.id, i.request_id, i.version_id, p.format, p.name, v.version, i.status,
		       i.outcome, i.outcome_until, i.outcome_reasons, i.outcome_rule_ids, i.outcome_expires_at, COALESCE(i.feed, '')
		FROM request_items i JOIN versions v ON v.id = i.version_id JOIN packages p ON p.id = v.package_id
		WHERE i.request_id = $1 ORDER BY i.id`, id)
	if err != nil {
		return core.Request{}, mapErr(err)
	}
	r.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (core.RequestItem, error) {
		var it core.RequestItem
		var format, status string
		var outcome *string
		var until *time.Time
		var expires *time.Time
		var reasons, ruleIDs []string
		err := row.Scan(&it.ID, &it.RequestID, &it.VersionID, &format, &it.Key.Ref.Name, &it.Key.Version, &status,
			&outcome, &until, &reasons, &ruleIDs, &expires, &it.Feed)
		it.Key.Ref.Format = core.Format(format)
		it.Status = core.ItemStatus(status)
		if outcome != nil {
			it.Outcome = &core.Outcome{Kind: core.OutcomeKind(*outcome), Until: until, ExpiresAt: expires, Reasons: reasons, RuleIDs: ruleIDs}
		}
		return it, err
	})
	return r, mapErr(err)
}

func (c *Catalog) GetRequestByItem(ctx context.Context, itemID core.ID) (core.Request, error) {
	var rid core.ID
	if err := c.pool.QueryRow(ctx, `SELECT request_id FROM request_items WHERE id = $1`, itemID).Scan(&rid); err != nil {
		return core.Request{}, mapErr(err)
	}
	return c.GetRequest(ctx, rid)
}

func (c *Catalog) ListRequests(ctx context.Context, f core.RequestFilter) ([]core.Request, string, error) {
	return c.listRequests(ctx, f, "")
}

// listRequests pages requests newest first; feed non-empty keeps only requests targeting that feed.
func (c *Catalog) listRequests(ctx context.Context, f core.RequestFilter, feed string) ([]core.Request, string, error) {
	before, hasBefore, err := decodeCursor(f.Page.Cursor)
	if err != nil {
		return nil, "", err
	}
	limit := pageLimit(f.Page)
	statuses := make([]string, len(f.Statuses))
	for i, s := range f.Statuses {
		statuses[i] = string(s)
	}
	rows, err := c.pool.Query(ctx, `SELECT id FROM requests
		WHERE ($1 = '' OR requester = $1) AND (cardinality($2::text[]) = 0 OR status = ANY($2))
		  AND (NOT $3 OR id < $4) AND ($6 = '' OR $6 = ANY(feeds))
		ORDER BY id DESC LIMIT $5`, f.Requester, statuses, hasBefore, before, limit+1, feed)
	if err != nil {
		return nil, "", mapErr(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[core.ID])
	if err != nil {
		return nil, "", mapErr(err)
	}
	next := ""
	if len(ids) > limit {
		ids = ids[:limit]
		next = encodeCursor(int64(ids[limit-1]))
	}
	out := make([]core.Request, 0, len(ids))
	for _, id := range ids {
		r, err := c.GetRequest(ctx, id)
		if err != nil {
			return nil, "", err
		}
		out = append(out, r)
	}
	return out, next, nil
}

func (c *Catalog) SetRequestStatus(ctx context.Context, id core.ID, s core.RequestStatus) error {
	return c.inTx(ctx, func(tx pgx.Tx) error {
		now := c.now().UTC()
		var old string
		err := tx.QueryRow(ctx, `UPDATE requests r SET status = $2, updated_at = $3
			FROM (SELECT status FROM requests WHERE id = $1 FOR UPDATE) o WHERE r.id = $1 RETURNING o.status`,
			id, string(s), now).Scan(&old)
		if err != nil {
			return err
		}
		return c.emit(ctx, tx, now, catalogActor, "request.status", fmt.Sprintf("request:%d", id),
			map[string]any{"from": old, "to": string(s)})
	})
}

func (c *Catalog) SetItemOutcome(ctx context.Context, itemID core.ID, o core.Outcome) error {
	if o.Kind == core.OutcomeHold && o.Until == nil {
		return invalid("hold outcome needs Until")
	}
	reasons := o.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	ruleIDs := o.RuleIDs
	if ruleIDs == nil {
		ruleIDs = []string{}
	}
	tag, err := c.pool.Exec(ctx, `UPDATE request_items SET outcome = $2, outcome_until = $3, outcome_reasons = $4,
		outcome_rule_ids = $5, outcome_expires_at = $6, evaluated_at = $7 WHERE id = $1`,
		itemID, string(o.Kind), o.Until, reasons, ruleIDs, o.ExpiresAt, c.now().UTC())
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return core.ErrNotFound
	}
	return nil
}

func (c *Catalog) AddComment(ctx context.Context, cm core.Comment) (core.Comment, error) {
	if cm.Body == "" || cm.Author.Subject == "" {
		return core.Comment{}, invalid("comment needs author and body")
	}
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		now := c.now().UTC()
		if err := tx.QueryRow(ctx, `INSERT INTO request_comments (request_id, author, body, created_at)
			VALUES ($1, $2, $3, $4) RETURNING id, created_at`,
			cm.RequestID, cm.Author.Subject, cm.Body, now).Scan(&cm.ID, &cm.CreatedAt); err != nil {
			return err
		}
		return c.emit(ctx, tx, now, cm.Author.Subject, "request.comment", fmt.Sprintf("request:%d", cm.RequestID),
			map[string]any{"comment_id": int64(cm.ID)})
	})
	return cm, err
}

func (c *Catalog) ListComments(ctx context.Context, requestID core.ID) ([]core.Comment, error) {
	rows, err := c.pool.Query(ctx, `SELECT id, request_id, author, body, created_at FROM request_comments
		WHERE request_id = $1 ORDER BY id`, requestID)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.Comment, error) {
		var cm core.Comment
		err := r.Scan(&cm.ID, &cm.RequestID, &cm.Author.Subject, &cm.Body, &cm.CreatedAt)
		return cm, err
	})
	return out, mapErr(err)
}

// RecordDecision stores the decision and, for approve/reject, the item status. An approve also sets the
// version's global expiry (explicit, else earliest target-feed default) unless it is already approved:
// later approvals never extend it (ADR 0004). The state change itself is a separate Transition.
func (c *Catalog) RecordDecision(ctx context.Context, d core.Decision) (core.Decision, error) {
	switch d.Kind {
	case core.DecisionApprove, core.DecisionReject:
		if d.RequestItemID == 0 {
			return core.Decision{}, invalid("%s decision needs a request item", d.Kind)
		}
	case core.DecisionRevoke:
	default:
		return core.Decision{}, invalid("decision kind %q (use Promote for promotions)", d.Kind)
	}
	if d.Decider.Subject == "" {
		return core.Decision{}, invalid("decider")
	}
	feeds := d.Feeds
	if feeds == nil {
		feeds = []string{}
	}
	err := c.inTx(ctx, func(tx pgx.Tx) (err error) {
		d, err = c.recordDecisionTx(ctx, tx, d, feeds)
		return err
	})
	if err != nil {
		return core.Decision{}, err
	}
	return d, nil
}

func (c *Catalog) recordDecisionTx(ctx context.Context, tx pgx.Tx, d core.Decision, feeds []string) (core.Decision, error) {
	now := orNow(d.DecidedAt, c.now().UTC())
	if d.Kind != core.DecisionRevoke {
		if err := c.checkItemDecision(ctx, tx, &d, feeds, now); err != nil {
			return d, err
		}
	}
	v, err := loadVersion(ctx, tx, d.VersionID, true)
	if err != nil {
		return d, err
	}
	if err := tx.QueryRow(ctx, `
		INSERT INTO decisions (request_item_id, version_id, kind, decider, decider_kind, feeds, reason, expires_at, decided_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
		nullable(d.RequestItemID), d.VersionID, string(d.Kind), d.Decider.Subject, deciderKind(d.Decider.Kind),
		feeds, d.Reason, d.ExpiresAt, now).Scan(&d.ID); err != nil {
		return d, err
	}
	d.DecidedAt = now
	data := map[string]any{"decision_id": int64(d.ID), "feeds": feeds, "reason": d.Reason, "request_item_id": int64(d.RequestItemID)}
	if d.OverrideScans {
		data["override_scans"] = true
	}
	return d, c.emit(ctx, tx, now, d.Decider.Subject, "decision."+string(d.Kind), versionSubject(v), data)
}

func (c *Catalog) checkItemDecision(ctx context.Context, tx pgx.Tx, d *core.Decision, feeds []string, now time.Time) error {
	var req core.Request
	var reqFeeds []string
	var itemVersion core.ID
	var reqExpires *time.Time
	var status, kind, itemFeed string
	var target *string
	err := tx.QueryRow(ctx, `SELECT r.requester, r.origin_requesters, r.feeds, i.version_id, r.expires_at, i.status, r.kind,
		COALESCE(i.feed, ''), r.target_feed FROM request_items i
		JOIN requests r ON r.id = i.request_id WHERE i.id = $1 FOR UPDATE OF i`, d.RequestItemID).Scan(&req.Requester.Subject,
		&req.OriginRequesters, &reqFeeds, &itemVersion, &reqExpires, &status, &kind, &itemFeed, &target)
	if err != nil {
		return err
	}
	if err := checkNotRequester(ctx, tx, req, d.Decider); err != nil {
		return err
	}
	// A decided item is final: a late policy job must not overwrite a person's decision (or vice versa).
	if status != string(core.ItemPending) {
		return fmt.Errorf("%w: request item %d is already %s", core.ErrConflict, d.RequestItemID, status)
	}
	if itemVersion != d.VersionID {
		return invalid("item belongs to another version")
	}
	if d.Kind == core.DecisionReject {
		_, err = tx.Exec(ctx, `UPDATE request_items SET status = 'rejected' WHERE id = $1`, d.RequestItemID)
		return err
	}
	if len(feeds) == 0 {
		return invalid("approve needs target feeds")
	}
	for _, f := range feeds {
		if !contains(reqFeeds, f) {
			return invalid("feed %s is not in the request", f)
		}
	}
	if itemFeed != "" && (len(feeds) != 1 || feeds[0] != itemFeed) {
		return invalid("item %d is decided in feed %s only", d.RequestItemID, itemFeed)
	}
	targets, err := feedsByName(ctx, tx, feeds)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE request_items SET status = 'approved' WHERE id = $1`, d.RequestItemID); err != nil {
		return err
	}
	// An explicit expiry may only shorten the feeds' default TTL and the request's cap; this holds for versions
	// that are already approved too, so the decision never records a longer window than the rules allow.
	bound := core.DefaultExpiry(now, targets)
	if reqExpires != nil && (bound == nil || reqExpires.Before(*bound)) {
		bound = reqExpires
	}
	expires := d.ExpiresAt
	if bound != nil && (expires == nil || expires.After(*bound)) {
		if d.ExpiresAt != nil || bound == reqExpires {
			d.ExpiresAt = bound
		}
		expires = bound
	}
	if kind == string(core.RequestRenewal) {
		return c.renewTx(ctx, tx, d, expires, now)
	}
	if target != nil && itemFeed != "" && itemFeed != reqFeeds[0] {
		return c.stepExpiryTx(ctx, tx, d, expires)
	}
	_, err = tx.Exec(ctx, `UPDATE versions SET expires_at = $2 WHERE id = $1 AND state <> 'approved'`, d.VersionID, expires)
	return err
}

// stepExpiryTx sets the global expiry when a later chain step approves, as a promotion does (ADR 0007): the
// step feed's default and the decision bound expires, never past what the approving requests allow.
func (c *Catalog) stepExpiryTx(ctx context.Context, tx pgx.Tx, d *core.Decision, expires *time.Time) error {
	capAt, err := requestExpiryCap(ctx, tx, d.VersionID)
	if err != nil {
		return err
	}
	if capAt != nil && (expires == nil || capAt.Before(*expires)) {
		expires = capAt
	}
	_, err = tx.Exec(ctx, `UPDATE versions SET expires_at = $2 WHERE id = $1`, d.VersionID, expires)
	return err
}

// renewTx moves the expiry of an approved version out to expires; it never shortens it.
func (c *Catalog) renewTx(ctx context.Context, tx pgx.Tx, d *core.Decision, expires *time.Time, now time.Time) error {
	v, err := loadVersion(ctx, tx, d.VersionID, true)
	if err != nil {
		return err
	}
	if v.State != core.StateApproved || v.ExpiresAt == nil || expires == nil || !expires.After(*v.ExpiresAt) {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE versions SET expires_at = $2 WHERE id = $1`, v.ID, *expires); err != nil {
		return err
	}
	d.ExpiresAt = expires
	return c.emit(ctx, tx, now, d.Decider.Subject, "version.renew", versionSubject(v), map[string]any{
		"from": v.ExpiresAt.UTC().Format(time.RFC3339Nano), "to": expires.UTC().Format(time.RFC3339Nano),
		"request_item_id": int64(d.RequestItemID)})
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func (c *Catalog) ListDecisions(ctx context.Context, versionID core.ID) ([]core.Decision, error) {
	rows, err := c.pool.Query(ctx, `SELECT id, request_item_id, version_id, kind, decider, decider_kind, feeds,
		source_feed, reason, expires_at, decided_at FROM decisions WHERE version_id = $1 ORDER BY id`, versionID)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.Decision, error) {
		var d core.Decision
		var item *core.ID
		var kind, dk string
		var src *string
		err := r.Scan(&d.ID, &item, &d.VersionID, &kind, &d.Decider.Subject, &dk, &d.Feeds, &src, &d.Reason, &d.ExpiresAt, &d.DecidedAt)
		d.Kind, d.Decider.Kind = core.DecisionKind(kind), core.PrincipalKind(dk)
		if item != nil {
			d.RequestItemID = *item
		}
		if src != nil {
			d.SourceFeed = *src
		}
		return d, err
	})
	return out, mapErr(err)
}

func (c *Catalog) SaveScan(ctx context.Context, versionID core.ID, v core.ScanVerdict) error {
	return c.inTx(ctx, func(tx pgx.Tx) error {
		now := c.now().UTC()
		started, finished := orNow(v.StartedAt, now), orNow(v.FinishedAt, now)
		var keyID *string
		var signedAt *time.Time
		var sig []byte
		if len(v.Signature) > 0 {
			keyID, signedAt, sig = &v.KeyID, &v.SignedAt, v.Signature
		}
		var runID int64
		if err := tx.QueryRow(ctx, `INSERT INTO scan_runs (version_id, scanner, status, summary, started_at, finished_at,
				digest, key_id, signed_at, signature)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id`,
			versionID, v.Scanner, string(v.Status), v.Summary, started, finished,
			nullable(string(v.Digest)), keyID, signedAt, sig).Scan(&runID); err != nil {
			return err
		}
		for _, f := range v.Findings {
			if _, err := tx.Exec(ctx, `INSERT INTO findings (scan_run_id, rule_id, severity, title, description, location, fixed_in, url)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
				runID, f.ID, f.Severity.String(), f.Title, f.Description, f.Location, f.FixedIn, f.URL); err != nil {
				return err
			}
		}
		return nil
	})
}

func (c *Catalog) ListScans(ctx context.Context, versionID core.ID) ([]core.ScanVerdict, error) {
	runs, err := c.ListScanRuns(ctx, versionID)
	if err != nil {
		return nil, err
	}
	out := make([]core.ScanVerdict, len(runs))
	for i, r := range runs {
		out[i] = r.Verdict
	}
	return out, nil
}

// ListScanRuns is ListScans with the run ids, oldest first.
func (c *Catalog) ListScanRuns(ctx context.Context, versionID core.ID) ([]ScanRun, error) {
	rows, err := c.pool.Query(ctx, `SELECT id, scanner, status, summary, started_at, finished_at, digest, key_id, signed_at, signature FROM scan_runs
		WHERE version_id = $1 ORDER BY id`, versionID)
	if err != nil {
		return nil, mapErr(err)
	}
	type run struct {
		id int64
		v  core.ScanVerdict
	}
	runs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (run, error) {
		var x run
		var st string
		var digest, keyID *string
		var signedAt *time.Time
		err := r.Scan(&x.id, &x.v.Scanner, &st, &x.v.Summary, &x.v.StartedAt, &x.v.FinishedAt,
			&digest, &keyID, &signedAt, &x.v.Signature)
		x.v.VersionID, x.v.Status = versionID, core.VerdictStatus(st)
		if digest != nil {
			x.v.Digest = core.Digest(*digest)
		}
		if keyID != nil {
			x.v.KeyID = *keyID
		}
		if signedAt != nil {
			x.v.SignedAt = *signedAt
		}
		return x, err
	})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]ScanRun, 0, len(runs))
	for _, x := range runs {
		frows, err := c.pool.Query(ctx, `SELECT rule_id, severity, title, description, location, fixed_in, url
			FROM findings WHERE scan_run_id = $1 ORDER BY id`, x.id)
		if err != nil {
			return nil, mapErr(err)
		}
		x.v.Findings, err = pgx.CollectRows(frows, func(r pgx.CollectableRow) (core.Finding, error) {
			var f core.Finding
			var sev string
			err := r.Scan(&f.ID, &sev, &f.Title, &f.Description, &f.Location, &f.FixedIn, &f.URL)
			if err != nil {
				return f, err
			}
			f.Severity, err = core.ParseSeverity(sev)
			return f, err
		})
		if err != nil {
			return nil, mapErr(err)
		}
		out = append(out, ScanRun{ID: x.id, Verdict: x.v})
	}
	return out, nil
}

func (c *Catalog) LogPull(ctx context.Context, p core.PullRecord) error {
	_, err := c.pool.Exec(ctx, `INSERT INTO pull_log (at, feed, version_id, digest, client, client_display, served)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`, orNow(p.At, c.now().UTC()), p.Feed, nullable(p.VersionID),
		nullable(string(p.Digest)), p.Client, p.ClientDisplay, p.Served)
	return mapErr(err)
}
