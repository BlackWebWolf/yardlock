package catalog

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func (c *Catalog) LastPulled(ctx context.Context, versionIDs []core.ID) (map[core.ID]core.PullSummary, error) {
	out := map[core.ID]core.PullSummary{}
	if len(versionIDs) == 0 {
		return out, nil
	}
	ids := make([]int64, len(versionIDs))
	for i, id := range versionIDs {
		ids[i] = int64(id)
	}
	rows, err := c.pool.Query(ctx, `SELECT DISTINCT ON (version_id) version_id, at, client, feed FROM pull_log
		WHERE served AND version_id = ANY($1) ORDER BY version_id, at DESC, id DESC`, ids)
	if err != nil {
		return nil, mapErr(err)
	}
	var id core.ID
	var p core.PullSummary
	_, err = pgx.ForEachRow(rows, []any{&id, &p.At, &p.Principal, &p.Feed}, func() error {
		out[id] = p
		return nil
	})
	return out, mapErr(err)
}

func (c *Catalog) LogBlocked(ctx context.Context, b core.BlockedRecord) error {
	if b.Feed == "" || !b.Ref.Format.Valid() || b.Ref.Name == "" {
		return invalid("blocked fetch needs feed, format and package")
	}
	_, err := c.pool.Exec(ctx, `INSERT INTO blocked_fetches (at, feed, format, package, version, client, would_block, ci_project, ci_pipeline)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, orNow(b.At, c.now().UTC()), b.Feed, string(b.Ref.Format), b.Ref.Name, b.Version, b.Client,
		b.WouldBlock, b.CIProject, b.CIPipeline)
	return mapErr(err)
}

func (c *Catalog) MostBlocked(ctx context.Context, f core.BlockedFilter) ([]core.BlockedStat, error) {
	limit := pageLimit(core.Page{Limit: f.Limit})
	var since *time.Time
	if !f.Since.IsZero() {
		since = &f.Since
	}
	rows, err := c.pool.Query(ctx, `SELECT feed, format, package, version, count(*),
			count(DISTINCT nullif(client, '')), min(at), max(at), would_block,
			coalesce(array_agg(DISTINCT ci_project) FILTER (WHERE ci_project <> ''), '{}'),
			coalesce(array_agg(DISTINCT ci_pipeline) FILTER (WHERE ci_pipeline <> ''), '{}')
		FROM blocked_fetches WHERE ($1 = '' OR feed = $1) AND ($2::timestamptz IS NULL OR at >= $2) AND (NOT $4 OR would_block)
		GROUP BY feed, format, package, version, would_block
		ORDER BY count(*) DESC, max(at) DESC, feed, format, package, version, would_block LIMIT $3`, f.Feed, since, limit, f.WouldBlock)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (s core.BlockedStat, err error) {
		var format string
		err = r.Scan(&s.Feed, &format, &s.Ref.Name, &s.Version, &s.Count, &s.Principals, &s.FirstAt, &s.LastAt, &s.WouldBlock, &s.Projects, &s.Pipelines)
		s.Ref.Format = core.Format(format)
		return s, err
	})
	return out, mapErr(err)
}

// ListAuditEvents pages newest first; the cursor is the last returned seq.
func (c *Catalog) ListAuditEvents(ctx context.Context, f core.AuditFilter) ([]core.AuditEvent, string, error) {
	before, hasBefore, err := decodeCursor(f.Page.Cursor)
	if err != nil {
		return nil, "", err
	}
	limit := pageLimit(f.Page)
	var subjects []string
	if f.VersionID != 0 {
		v, err := loadVersion(ctx, c.pool, f.VersionID, false)
		if err != nil {
			return nil, "", err
		}
		subjects = append(subjects, versionSubject(v))
	}
	if f.RequestID != 0 {
		subjects = append(subjects, fmt.Sprintf("request:%d", f.RequestID))
	}
	var from, to *time.Time
	if !f.From.IsZero() {
		from = &f.From
	}
	if !f.To.IsZero() {
		to = &f.To
	}
	cmp, order := "seq <", "DESC"
	if f.Oldest {
		cmp, order = "seq >", "ASC"
	}
	rows, err := c.pool.Query(ctx, `SELECT seq, at, actor, action, subject, data, prev_hash, hash FROM audit_events
		WHERE ($1 = '' OR action = $1) AND ($2 = '' OR actor = $2)
		  AND (cardinality($3::text[]) = 0 OR subject = ALL($3))
		  AND ($4::timestamptz IS NULL OR at >= $4) AND ($5::timestamptz IS NULL OR at < $5)
		  AND (NOT $6 OR `+cmp+` $7)
		ORDER BY seq `+order+` LIMIT $8`, f.Action, f.Actor, orEmptyStrings(subjects), from, to, hasBefore, before, limit+1)
	if err != nil {
		return nil, "", mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (e core.AuditEvent, err error) {
		var data []byte
		if err = r.Scan(&e.Seq, &e.At, &e.Actor, &e.Action, &e.Subject, &data, &e.PrevHash, &e.Hash); err != nil {
			return e, err
		}
		return e, json.Unmarshal(data, &e.Data)
	})
	if err != nil {
		return nil, "", mapErr(err)
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = encodeCursor(out[limit-1].Seq)
	}
	return out, next, nil
}

func (c *Catalog) ExpiringVersions(ctx context.Context, feed string, before time.Time, limit int) ([]core.Version, error) {
	rows, err := c.pool.Query(ctx, `SELECT `+versionCols+versionFrom+`
		WHERE v.state = 'approved' AND v.expires_at IS NOT NULL AND v.expires_at < $1
		  AND ($2 = '' OR EXISTS (SELECT 1 FROM feed_versions fv JOIN feeds f ON f.id = fv.feed_id
		       WHERE fv.version_id = v.id AND f.name = $2 AND fv.revoked_at IS NULL))
		ORDER BY v.expires_at, v.id LIMIT $3`, before, feed, pageLimit(core.Page{Limit: limit}))
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.Version, error) { return scanVersion(r) })
	return out, mapErr(err)
}

const severityRank = `CASE f.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3
	WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END`

func (c *Catalog) RecentScans(ctx context.Context, f core.ScanFilter) ([]core.ScanSummary, error) {
	statuses := make([]string, len(f.Statuses))
	for i, s := range f.Statuses {
		statuses[i] = string(s)
	}
	var since *time.Time
	if !f.Since.IsZero() {
		since = &f.Since
	}
	rows, err := c.pool.Query(ctx, `SELECT s.version_id, p.format, p.name, v.version, s.scanner, s.status, s.summary,
			(SELECT count(*) FROM findings f WHERE f.scan_run_id = s.id),
			(SELECT coalesce(max(`+severityRank+`), 0) FROM findings f WHERE f.scan_run_id = s.id),
			s.finished_at
		FROM scan_runs s JOIN versions v ON v.id = s.version_id JOIN packages p ON p.id = v.package_id
		WHERE (cardinality($1::text[]) = 0 OR s.status = ANY($1)) AND ($2::timestamptz IS NULL OR s.finished_at >= $2)
		ORDER BY s.finished_at DESC, s.id DESC LIMIT $3`, statuses, since, pageLimit(core.Page{Limit: f.Limit}))
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (s core.ScanSummary, err error) {
		var format, status string
		var sev int
		err = r.Scan(&s.VersionID, &format, &s.Key.Ref.Name, &s.Key.Version, &s.Scanner, &status, &s.Summary,
			&s.Findings, &sev, &s.FinishedAt)
		s.Key.Ref.Format, s.Status, s.MaxSeverity = core.Format(format), core.VerdictStatus(status), core.Severity(sev)
		return s, err
	})
	return out, mapErr(err)
}

func orEmptyStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
