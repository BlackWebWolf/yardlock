package catalog

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// InventoryEntry is one version that may be used in a feed now, with the evidence of its approval.
type InventoryEntry struct {
	Version      core.Version
	Files        []core.VersionFile // the pinned files, for versions without a single digest (Terraform providers)
	Tags         []string           // OCI tags that point at the version, most recently seen first
	ApprovedAt   time.Time          // when it entered this feed
	PromotedFrom string             // source feed; empty unless it was promoted here
	// Decision is the decision that put the version into this feed: an approval, or a promotion.
	Decision        core.Decision
	DeciderDisplay  string
	RequestID       core.ID // the request of the latest approval; zero if there is none
	Requester       string
	RequesterReason string
	Rules           []string   // the policy outcome reasons of that request item
	LastPulled      *time.Time // the latest served pull from this feed
}

// FeedInventory lists the versions servable from feed at now: approved there, not revoked, not expired, with
// all blobs stored. Ordered by format, package name and version id.
func (c *Catalog) FeedInventory(ctx context.Context, feed string, now time.Time) ([]InventoryEntry, error) {
	if _, err := c.GetFeed(ctx, feed); err != nil {
		return nil, err
	}
	rows, err := c.pool.Query(ctx, `SELECT `+versionCols+`, fv.approved_at, COALESCE(pf.name, ''),
			d.id, d.kind, d.decider, d.decider_kind, d.reason, d.decided_at, COALESCE(ui.display, ''),
			COALESCE(ri.request_id, 0), COALESCE(NULLIF(r.requester_display, ''), r.requester, ''), COALESCE(r.reason, ''),
			COALESCE(ri.outcome_reasons, '{}'), lp.at
		`+versionFrom+`
		JOIN feed_versions fv ON fv.version_id = v.id JOIN feeds f ON f.id = fv.feed_id
		JOIN decisions d ON d.id = fv.decision_id
		LEFT JOIN feeds pf ON pf.id = fv.promoted_from
		LEFT JOIN LATERAL (SELECT u.display FROM user_identities u WHERE u.subject = d.decider AND u.display <> ''
			ORDER BY u.last_seen_at DESC LIMIT 1) ui ON true
		LEFT JOIN LATERAL (SELECT od.request_item_id FROM decisions od WHERE od.version_id = v.id AND od.kind = 'approve'
			AND od.request_item_id IS NOT NULL ORDER BY od.decided_at DESC, od.id DESC LIMIT 1) od ON true
		LEFT JOIN request_items ri ON ri.id = COALESCE(d.request_item_id, od.request_item_id)
		LEFT JOIN requests r ON r.id = ri.request_id
		LEFT JOIN LATERAL (SELECT max(pl.at) AS at FROM pull_log pl
			WHERE pl.version_id = v.id AND pl.feed = f.name AND pl.served) lp ON true
		WHERE f.name = $1 AND fv.revoked_at IS NULL AND v.state = 'approved' AND NOT v.blobs_pending
		  AND (v.expires_at IS NULL OR $2 < v.expires_at)
		ORDER BY p.format, p.name, v.id`, feed, now)
	if err != nil {
		return nil, mapErr(err)
	}
	var ids, oci []core.ID
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (InventoryEntry, error) {
		var e InventoryEntry
		var format, state, kind, dk string
		var digest *string
		var size *int64
		v := &e.Version
		err := r.Scan(&v.ID, &v.PackageID, &format, &v.Ref.Name, &v.Name, &digest, &size,
			&v.UpstreamPublishedAt, &state, &v.DiscoveredAt, &v.StateChangedAt, &v.ExpiresAt, &v.BlobsPending, &v.RequestedAt,
			&e.ApprovedAt, &e.PromotedFrom,
			&e.Decision.ID, &kind, &e.Decision.Decider.Subject, &dk, &e.Decision.Reason, &e.Decision.DecidedAt, &e.DeciderDisplay,
			&e.RequestID, &e.Requester, &e.RequesterReason, &e.Rules, &e.LastPulled)
		v.Ref.Format, v.State = core.Format(format), core.VersionState(state)
		if digest != nil {
			v.Digest = core.Digest(*digest)
		}
		if size != nil {
			v.Size = *size
		}
		e.Decision.VersionID, e.Decision.Kind, e.Decision.Decider.Kind = v.ID, core.DecisionKind(kind), core.PrincipalKind(dk)
		e.Decision.Decider.Display = principalLabel(e.Decision.Decider.Subject, e.DeciderDisplay)
		if v.Digest == "" {
			ids = append(ids, v.ID)
		}
		if v.Ref.Format == core.FormatOCI {
			oci = append(oci, v.ID)
		}
		return e, err
	})
	if err != nil {
		return nil, mapErr(err)
	}
	files, err := c.filesOf(ctx, ids)
	if err != nil {
		return nil, err
	}
	tags, err := c.tagsOf(ctx, oci)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Files, out[i].Tags = files[out[i].Version.ID], tags[out[i].Version.ID]
	}
	return out, nil
}

func int64s(ids []core.ID) []int64 {
	out := make([]int64, len(ids))
	for i, id := range ids {
		out[i] = int64(id)
	}
	return out
}

func (c *Catalog) tagsOf(ctx context.Context, ids []core.ID) (map[core.ID][]string, error) {
	out := map[core.ID][]string{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := c.pool.Query(ctx, `SELECT version_id, alias FROM version_aliases
		WHERE version_id = ANY($1) ORDER BY version_id, updated_at DESC, alias`, int64s(ids))
	if err != nil {
		return nil, mapErr(err)
	}
	var id core.ID
	var tag string
	_, err = pgx.ForEachRow(rows, []any{&id, &tag}, func() error {
		out[id] = append(out[id], tag)
		return nil
	})
	return out, mapErr(err)
}

func (c *Catalog) filesOf(ctx context.Context, ids []core.ID) (map[core.ID][]core.VersionFile, error) {
	out := map[core.ID][]core.VersionFile{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := c.pool.Query(ctx, `SELECT version_id, path, digest, size FROM version_files
		WHERE version_id = ANY($1) ORDER BY version_id, path`, int64s(ids))
	if err != nil {
		return nil, mapErr(err)
	}
	var id core.ID
	var f core.VersionFile
	var d string
	_, err = pgx.ForEachRow(rows, []any{&id, &f.Path, &d, &f.Size}, func() error {
		f.Digest = core.Digest(d)
		out[id] = append(out[id], f)
		return nil
	})
	return out, mapErr(err)
}

// principalLabel is the readable name of a decider or client: the stored display name if there is one, the
// subject without its "system:" prefix for Yardlock's own principals, otherwise the subject.
func principalLabel(subject, display string) string {
	switch {
	case display != "":
		return display
	case strings.HasPrefix(subject, "system:"):
		return strings.TrimPrefix(subject, "system:")
	}
	return subject
}

// UsageQuery selects served pulls of one package.
type UsageQuery struct {
	PackageID core.ID
	Versions  []core.ID // empty = every version
	Feed      string    // empty = every feed
	Since     time.Time
}

// UsageRow aggregates the served pulls of one version by one client from one feed. Anonymous pulls have an
// empty Client and are counted together.
type UsageRow struct {
	VersionID     core.ID
	Version       string
	Feed          string
	Client        string
	ClientDisplay string
	FirstAt       time.Time
	LastAt        time.Time
	Pulls         int64
}

// PackageUsage answers "where is this package used": who pulled which version from which feed, and when.
// Rows are ordered by the latest pull, newest first.
func (c *Catalog) PackageUsage(ctx context.Context, q UsageQuery) ([]UsageRow, error) {
	rows, err := c.pool.Query(ctx, `SELECT pl.version_id, v.version, pl.feed, pl.client,
			COALESCE((array_agg(pl.client_display ORDER BY pl.at DESC) FILTER (WHERE pl.client_display <> ''))[1], ''),
			min(pl.at), max(pl.at), count(*)
		FROM pull_log pl JOIN versions v ON v.id = pl.version_id
		WHERE pl.served AND v.package_id = $1 AND (cardinality($2::bigint[]) = 0 OR pl.version_id = ANY($2))
		  AND ($3 = '' OR pl.feed = $3) AND pl.at >= $4
		GROUP BY pl.version_id, v.version, pl.feed, pl.client
		ORDER BY max(pl.at) DESC, pl.version_id, pl.feed, pl.client`, q.PackageID, int64s(q.Versions), q.Feed, q.Since)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (UsageRow, error) {
		var u UsageRow
		err := r.Scan(&u.VersionID, &u.Version, &u.Feed, &u.Client, &u.ClientDisplay, &u.FirstAt, &u.LastAt, &u.Pulls)
		return u, err
	})
	return out, mapErr(err)
}

// ChangeKind is what happened to a version in a feed.
type ChangeKind string

const (
	ChangeApproved ChangeKind = "approved"
	ChangePromoted ChangeKind = "promoted"
	ChangeRejected ChangeKind = "rejected"
	ChangeRevoked  ChangeKind = "revoked"
	ChangeExpired  ChangeKind = "expired"
)

// Change is one entry of the changes report.
type Change struct {
	At         time.Time
	Kind       ChangeKind
	Version    core.Version
	Actor      string // subject; empty for expiry
	ActorLabel string
	Reason     string
	RequestID  core.ID // zero for promotions, revocations and expiry
	SourceFeed string  // promotions only
}

// FeedChanges lists what was approved, promoted, rejected, revoked or expired in feed during [since, until),
// oldest first. Expiry is reported when an approval lapsed while the version was still in the feed.
func (c *Catalog) FeedChanges(ctx context.Context, feed string, since, until time.Time) ([]Change, error) {
	if _, err := c.GetFeed(ctx, feed); err != nil {
		return nil, err
	}
	rows, err := c.pool.Query(ctx, `SELECT `+versionCols+`, x.at, x.kind, x.actor, x.reason, x.request_id, x.source_feed,
			COALESCE(ui.display, '')
		FROM (
			SELECT d.version_id, d.decided_at AS at,
				CASE d.kind WHEN 'approve' THEN 'approved' WHEN 'reject' THEN 'rejected'
					WHEN 'revoke' THEN 'revoked' ELSE 'promoted' END AS kind,
				d.decider AS actor, d.reason, COALESCE(ri.request_id, 0) AS request_id, COALESCE(d.source_feed, '') AS source_feed
			FROM decisions d
			LEFT JOIN request_items ri ON ri.id = d.request_item_id
			LEFT JOIN requests r ON r.id = ri.request_id
			WHERE d.decided_at >= $2 AND d.decided_at < $3
			  AND CASE d.kind WHEN 'reject' THEN $1 = ANY(CASE WHEN ri.feed IS NULL THEN r.feeds ELSE ARRAY[ri.feed] END) ELSE $1 = ANY(d.feeds) END
			UNION ALL
			SELECT v.id, v.expires_at, 'expired', '', '', 0, ''
			FROM versions v JOIN feed_versions fv ON fv.version_id = v.id JOIN feeds f ON f.id = fv.feed_id
			WHERE f.name = $1 AND v.expires_at >= $2 AND v.expires_at < $3 AND v.expires_at <= $4
			  AND fv.approved_at < v.expires_at AND (fv.revoked_at IS NULL OR fv.revoked_at > v.expires_at)
		) x
		JOIN versions v ON v.id = x.version_id JOIN packages p ON p.id = v.package_id
		LEFT JOIN LATERAL (SELECT u.display FROM user_identities u WHERE u.subject = x.actor AND u.display <> ''
			ORDER BY u.last_seen_at DESC LIMIT 1) ui ON true
		ORDER BY x.at, v.id, x.kind`, feed, since, until, c.now().UTC())
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Change, error) {
		var ch Change
		var format, state, kind, display string
		var digest *string
		var size *int64
		v := &ch.Version
		err := r.Scan(&v.ID, &v.PackageID, &format, &v.Ref.Name, &v.Name, &digest, &size,
			&v.UpstreamPublishedAt, &state, &v.DiscoveredAt, &v.StateChangedAt, &v.ExpiresAt, &v.BlobsPending, &v.RequestedAt,
			&ch.At, &kind, &ch.Actor, &ch.Reason, &ch.RequestID, &ch.SourceFeed, &display)
		v.Ref.Format, v.State, ch.Kind = core.Format(format), core.VersionState(state), ChangeKind(kind)
		if digest != nil {
			v.Digest = core.Digest(*digest)
		}
		if size != nil {
			v.Size = *size
		}
		if ch.Actor != "" {
			ch.ActorLabel = principalLabel(ch.Actor, display)
		}
		return ch, err
	})
	return out, mapErr(err)
}
