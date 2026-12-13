package catalog

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/monitor"
)

const monitorCols = `m.version_id, m.feed_id, f.name, m.finding_id, m.severity, m.title, m.first_seen_at, m.scan_run_id,
	m.notified_at, m.revoke_due_at, m.would_revoke_at, m.revoked_at`

const monitorFrom = ` FROM monitor_findings m JOIN feeds f ON f.id = m.feed_id `

// monitorPending is true for a row whose scheduled revocation still stands: not done, not accepted, and the
// feed approval it was found under is still the active one (a later re-approval saw the finding).
const monitorPending = `(m.revoke_due_at IS NOT NULL AND m.revoked_at IS NULL
	AND NOT EXISTS (SELECT 1 FROM accepted_findings a WHERE a.version_id = m.version_id AND a.feed_id = m.feed_id AND a.finding_id = m.finding_id)
	AND EXISTS (SELECT 1 FROM feed_versions fv JOIN versions v ON v.id = fv.version_id
		WHERE fv.version_id = m.version_id AND fv.feed_id = m.feed_id AND fv.revoked_at IS NULL
			AND fv.approved_at < m.first_seen_at AND v.state = 'approved'))`

func scanMonitorFinding(r pgx.Row, extra ...any) (core.MonitorFinding, error) {
	var m core.MonitorFinding
	var sev string
	dest := append([]any{&m.VersionID, &m.FeedID, &m.Feed, &m.ID, &sev, &m.Title, &m.FirstSeenAt, &m.ScanRunID,
		&m.NotifiedAt, &m.RevokeDueAt, &m.WouldRevokeAt, &m.RevokedAt}, extra...)
	if err := r.Scan(dest...); err != nil {
		return m, err
	}
	var err error
	m.Severity, err = core.ParseSeverity(sev)
	return m, err
}

// MonitorScanRuns claims up to limit scan runs the monitor has not looked at, oldest first (SKIP LOCKED keeps
// jobs-worker replicas apart). For a run of an approved version with findings and an active feed approval it
// fills a monitor.Input (every verdict as History, no trust filtering, no Shadow, no Now: assess adds those),
// stores the rows assess returns, audits each alert as version.vulnerable and passes it to notify, then stamps
// the run. A notify error rolls the batch back, so it is retried.
func (c *Catalog) MonitorScanRuns(ctx context.Context, limit int,
	assess func(ctx context.Context, in monitor.Input) (monitor.Result, error),
	notify func(ctx context.Context, a monitor.Alert) error,
) (int, error) {
	n := 0
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		n = 0
		rows, err := tx.Query(ctx, `SELECT id, version_id FROM scan_runs WHERE monitored_at IS NULL
			ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED`, limit)
		if err != nil {
			return err
		}
		type run struct {
			id  int64
			vid core.ID
		}
		runs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (run, error) {
			var x run
			return x, r.Scan(&x.id, &x.vid)
		})
		if err != nil || len(runs) == 0 {
			return err
		}
		feedRows, err := tx.Query(ctx, `SELECT `+feedCols+` FROM feeds`)
		if err != nil {
			return err
		}
		feeds, err := pgx.CollectRows(feedRows, func(r pgx.CollectableRow) (core.Feed, error) { return scanFeed(r) })
		if err != nil {
			return err
		}
		byID := map[core.ID]core.Feed{}
		for _, f := range feeds {
			byID[f.ID] = f
		}
		now := c.now().UTC()
		for _, x := range runs {
			if err := c.monitorRun(ctx, tx, x.id, x.vid, byID, now, assess, notify); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE scan_runs SET monitored_at = $2 WHERE id = $1`, x.id, now); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return 0, mapErr(err)
	}
	return n, nil
}

func (c *Catalog) monitorRun(ctx context.Context, tx pgx.Tx, runID int64, vid core.ID, feeds map[core.ID]core.Feed, now time.Time,
	assess func(ctx context.Context, in monitor.Input) (monitor.Result, error),
	notify func(ctx context.Context, a monitor.Alert) error,
) error {
	// The version lock serialises replicas working on runs of the same version, so a finding is notified once.
	v, err := loadVersion(ctx, tx, vid, true)
	if err != nil || v.State != core.StateApproved {
		return err
	}
	var hasFindings bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM findings WHERE scan_run_id = $1)`, runID).Scan(&hasFindings); err != nil || !hasFindings {
		return err
	}
	in := monitor.Input{Version: v, RunID: runID, Accepted: map[monitor.Key]bool{}}
	rows, err := tx.Query(ctx, `SELECT feed_id, approved_at FROM feed_versions WHERE version_id = $1 AND revoked_at IS NULL ORDER BY feed_id`, vid)
	if err != nil {
		return err
	}
	var fid core.ID
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&fid, &at}, func() error {
		if f, ok := feeds[fid]; ok {
			in.Feeds = append(in.Feeds, monitor.FeedApproval{Feed: f, ApprovedAt: at})
		}
		return nil
	}); err != nil || len(in.Feeds) == 0 {
		return err
	}
	runs, err := c.ListScanRuns(ctx, vid)
	if err != nil {
		return err
	}
	found := false
	for _, r := range runs {
		in.History = append(in.History, r.Verdict)
		if r.ID == runID {
			in.Run, found = r.Verdict, true
		}
	}
	if !found {
		return nil
	}
	known, err := tx.Query(ctx, `SELECT `+monitorCols+monitorFrom+`WHERE m.version_id = $1`, vid)
	if err != nil {
		return err
	}
	if in.Known, err = pgx.CollectRows(known, func(r pgx.CollectableRow) (core.MonitorFinding, error) { return scanMonitorFinding(r) }); err != nil {
		return err
	}
	acc, err := tx.Query(ctx, `SELECT feed_id, finding_id FROM accepted_findings WHERE version_id = $1`, vid)
	if err != nil {
		return err
	}
	var finding string
	if _, err := pgx.ForEachRow(acc, []any{&fid, &finding}, func() error {
		in.Accepted[monitor.Key{FeedID: fid, Finding: finding}] = true
		return nil
	}); err != nil {
		return err
	}
	res, err := assess(ctx, in)
	if err != nil {
		return err
	}
	for _, m := range res.Upserts {
		if _, err := tx.Exec(ctx, `INSERT INTO monitor_findings (version_id, feed_id, finding_id, severity, title, first_seen_at,
				scan_run_id, notified_at, revoke_due_at, would_revoke_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (version_id, feed_id, finding_id) DO UPDATE SET severity = EXCLUDED.severity, title = EXCLUDED.title,
				notified_at = EXCLUDED.notified_at, revoke_due_at = EXCLUDED.revoke_due_at, would_revoke_at = EXCLUDED.would_revoke_at`,
			vid, m.FeedID, m.ID, m.Severity.String(), m.Title, m.FirstSeenAt, m.ScanRunID, m.NotifiedAt, m.RevokeDueAt, m.WouldRevokeAt); err != nil {
			return err
		}
	}
	for _, a := range res.Alerts {
		data := map[string]any{"feed": a.Feed.Name, "action": a.Action(), "findings": findingList(a.Findings), "scan_run_id": runID}
		if a.RevokeDueAt != nil {
			data["revoke_due_at"] = a.RevokeDueAt.UTC().Format(time.RFC3339)
		}
		if err := c.emit(ctx, tx, now, core.MonitorPrincipal.Subject, "version.vulnerable", versionSubject(v), data); err != nil {
			return err
		}
		if err := notify(ctx, a); err != nil {
			return err
		}
	}
	return nil
}

func findingList(fs []core.MonitorFinding) []any {
	out := make([]any, len(fs))
	for i, f := range fs {
		out[i] = map[string]any{"id": f.ID, "severity": f.Severity.String()}
	}
	return out
}

// DueRevocations lists feed approvals whose scheduled revocation has come by now, grouped per version and feed.
func (c *Catalog) DueRevocations(ctx context.Context, now time.Time, limit int) ([]monitor.Due, error) {
	rows, err := c.pool.Query(ctx, `SELECT `+monitorCols+monitorFrom+`WHERE m.revoke_due_at <= $1 AND `+monitorPending+`
		ORDER BY m.version_id, m.feed_id, m.finding_id LIMIT $2`, now, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	ms, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.MonitorFinding, error) { return scanMonitorFinding(r) })
	if err != nil {
		return nil, mapErr(err)
	}
	return groupDue(ms), nil
}

func groupDue(ms []core.MonitorFinding) []monitor.Due {
	var out []monitor.Due
	for _, m := range ms {
		if n := len(out); n > 0 && out[n-1].VersionID == m.VersionID && out[n-1].FeedID == m.FeedID {
			out[n-1].Findings = append(out[n-1].Findings, m)
			continue
		}
		out = append(out, monitor.Due{VersionID: m.VersionID, FeedID: m.FeedID, Feed: m.Feed, Findings: []core.MonitorFinding{m}})
	}
	return out
}

// CancelRevocation drops the scheduled revocation of d's findings (the feed no longer revokes them) and audits it.
func (c *Catalog) CancelRevocation(ctx context.Context, d monitor.Due, why string) error {
	return c.inTx(ctx, func(tx pgx.Tx) error {
		v, err := loadVersion(ctx, tx, d.VersionID, false)
		if err != nil {
			return err
		}
		ids := make([]string, len(d.Findings))
		for i, f := range d.Findings {
			ids[i] = f.ID
		}
		if _, err := tx.Exec(ctx, `UPDATE monitor_findings SET revoke_due_at = NULL
			WHERE version_id = $1 AND feed_id = $2 AND finding_id = ANY($3) AND revoked_at IS NULL`, d.VersionID, d.FeedID, ids); err != nil {
			return err
		}
		return c.emit(ctx, tx, c.now().UTC(), core.MonitorPrincipal.Subject, "monitor.revoke_cancelled", versionSubject(v),
			map[string]any{"feed": d.Feed, "findings": findingList(d.Findings), "reason": why})
	})
}

// MonitorRevoke revokes the version in the feeds among feedIDs whose scheduled revocation is due at at, as
// core.MonitorPrincipal with a reason naming the findings and rule monitor.revoke_at. When those feeds are all
// the version's active feeds it is the ordinary revoke (version revoked, terminal); otherwise only their feed
// approvals close and the version stays approved elsewhere. ok is false when nothing was due any more.
func (c *Catalog) MonitorRevoke(ctx context.Context, versionID core.ID, feedIDs []core.ID, at time.Time) (res core.RevokeResult, ok bool, err error) {
	err = c.inTx(ctx, func(tx pgx.Tx) error {
		ok = false
		v, err := loadVersion(ctx, tx, versionID, true)
		if err != nil || v.State != core.StateApproved {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+monitorCols+monitorFrom+`WHERE m.version_id = $1 AND m.feed_id = ANY($2)
			AND m.revoke_due_at <= $3 AND `+monitorPending+` ORDER BY m.feed_id, m.finding_id FOR UPDATE OF m`, versionID, feedIDs, at)
		if err != nil {
			return err
		}
		ms, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.MonitorFinding, error) { return scanMonitorFinding(r) })
		if err != nil || len(ms) == 0 {
			return err
		}
		dues := groupDue(ms)
		names := make([]string, len(dues))
		for i, d := range dues {
			names[i] = d.Feed
		}
		fs, err := feedsByName(ctx, tx, names)
		if err != nil {
			return err
		}
		level := map[string]string{}
		for _, f := range fs {
			level[f.Name] = core.MonitorLevel(f.Monitor.RevokeAt)
		}
		parts := make([]string, len(dues))
		for i, d := range dues {
			ids := make([]string, len(d.Findings))
			for j, f := range d.Findings {
				ids[j] = fmt.Sprintf("%s (%s)", f.ID, f.Severity)
			}
			parts[i] = fmt.Sprintf("%s=%s in %s: re-scan found %s", core.RuleMonitorRevoke, level[d.Feed], d.Feed, strings.Join(ids, ", "))
		}
		reason := strings.Join(parts, "; ")
		active, err := activeFeedNames(ctx, tx, versionID)
		if err != nil {
			return err
		}
		full := !slices.ContainsFunc(active, func(n string) bool { return !slices.Contains(names, n) })
		scope := names
		if full {
			scope = active
		}
		d, err := c.recordDecisionTx(ctx, tx, core.Decision{VersionID: v.ID, Kind: core.DecisionRevoke, Decider: core.MonitorPrincipal,
			Feeds: scope, Reason: reason, DecidedAt: at}, scope)
		if err != nil {
			return err
		}
		if full {
			if err := c.transitionTx(ctx, tx, v, core.StateRevoked, core.MonitorPrincipal.Subject, reason, at); err != nil {
				return err
			}
		} else {
			ids := make([]core.ID, len(dues))
			for i, du := range dues {
				ids[i] = du.FeedID
			}
			if _, err := tx.Exec(ctx, `UPDATE feed_versions SET revoked_at = $3 WHERE version_id = $1 AND feed_id = ANY($2) AND revoked_at IS NULL`,
				versionID, ids, at); err != nil {
				return err
			}
			for _, n := range names {
				if err := c.emit(ctx, tx, at, core.MonitorPrincipal.Subject, "feed.revoke", versionSubject(v),
					map[string]any{"feed": n, "decision_id": int64(d.ID)}); err != nil {
					return err
				}
			}
			if err := notifyFeedChange(ctx, tx, versionID); err != nil {
				return err
			}
		}
		for _, m := range ms {
			if _, err := tx.Exec(ctx, `UPDATE monitor_findings SET revoked_at = $4 WHERE version_id = $1 AND feed_id = $2 AND finding_id = $3`,
				versionID, m.FeedID, m.ID, at); err != nil {
				return err
			}
		}
		res.Decision, ok = d, true
		return nil
	})
	if err != nil || !ok {
		return core.RevokeResult{}, false, err
	}
	res.Version, err = c.GetVersionByID(ctx, versionID)
	return res, true, err
}

func activeFeedNames(ctx context.Context, tx pgx.Tx, versionID core.ID) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT f.name FROM feed_versions fv JOIN feeds f ON f.id = fv.feed_id
		WHERE fv.version_id = $1 AND fv.revoked_at IS NULL ORDER BY f.name`, versionID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// AcceptFinding records an approver accepting one finding of an approved version in one feed, cancels its pending
// revocation there and audits it as finding.accept. Callers check that the actor approves the feed.
func (c *Catalog) AcceptFinding(ctx context.Context, a core.AcceptedFinding) (core.AcceptedFinding, error) {
	a.FindingID, a.Reason = strings.TrimSpace(a.FindingID), strings.TrimSpace(a.Reason)
	if a.FindingID == "" || a.Reason == "" || a.AcceptedBy == "" || a.Feed == "" {
		return a, invalid("accepting a finding needs feed, finding, reason and actor")
	}
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		a.AcceptedAt = orNow(a.AcceptedAt, c.now().UTC())
		v, err := loadVersion(ctx, tx, a.VersionID, true)
		if err != nil {
			return err
		}
		if v.State != core.StateApproved {
			return fmt.Errorf("%w: version is %s", core.ErrNotApproved, v.State)
		}
		f, err := getFeed(ctx, tx, a.Feed)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO accepted_findings (version_id, feed_id, finding_id, reason, accepted_by, accepted_at)
			VALUES ($1, $2, $3, $4, $5, $6)`, a.VersionID, f.ID, a.FindingID, a.Reason, a.AcceptedBy, a.AcceptedAt); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE monitor_findings SET revoke_due_at = NULL
			WHERE version_id = $1 AND feed_id = $2 AND finding_id = $3 AND revoked_at IS NULL AND revoke_due_at IS NOT NULL`,
			a.VersionID, f.ID, a.FindingID)
		if err != nil {
			return err
		}
		return c.emit(ctx, tx, a.AcceptedAt, a.AcceptedBy, "finding.accept", versionSubject(v), map[string]any{
			"feed": f.Name, "finding": a.FindingID, "reason": a.Reason, "revocation_cancelled": tag.RowsAffected() > 0})
	})
	if err != nil {
		return core.AcceptedFinding{}, err
	}
	return a, nil
}

// VersionMonitor lists what the monitor found on a version after approval (Pending and Accepted filled) and the
// findings approvers accepted, by feed and id.
func (c *Catalog) VersionMonitor(ctx context.Context, versionID core.ID) ([]core.MonitorFinding, []core.AcceptedFinding, error) {
	rows, err := c.pool.Query(ctx, `SELECT `+monitorCols+`, `+monitorPending+`,
			EXISTS (SELECT 1 FROM accepted_findings a WHERE a.version_id = m.version_id AND a.feed_id = m.feed_id AND a.finding_id = m.finding_id)
		`+monitorFrom+`WHERE m.version_id = $1 ORDER BY f.name, m.finding_id`, versionID)
	if err != nil {
		return nil, nil, mapErr(err)
	}
	ms, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.MonitorFinding, error) {
		var pending, accepted bool
		m, err := scanMonitorFinding(r, &pending, &accepted)
		m.Pending, m.Accepted = pending, accepted
		return m, err
	})
	if err != nil {
		return nil, nil, mapErr(err)
	}
	arows, err := c.pool.Query(ctx, `SELECT a.version_id, f.name, a.finding_id, a.reason, a.accepted_by, a.accepted_at
		FROM accepted_findings a JOIN feeds f ON f.id = a.feed_id WHERE a.version_id = $1 ORDER BY f.name, a.finding_id`, versionID)
	if err != nil {
		return nil, nil, mapErr(err)
	}
	acc, err := pgx.CollectRows(arows, func(r pgx.CollectableRow) (core.AcceptedFinding, error) {
		var a core.AcceptedFinding
		return a, r.Scan(&a.VersionID, &a.Feed, &a.FindingID, &a.Reason, &a.AcceptedBy, &a.AcceptedAt)
	})
	return ms, acc, mapErr(err)
}
