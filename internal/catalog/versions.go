package catalog

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func (c *Catalog) UpsertPackage(ctx context.Context, ref core.PackageRef, upstream string) (core.Package, error) {
	if !ref.Format.Valid() || ref.Name == "" {
		return core.Package{}, invalid("package ref %q", ref)
	}
	var p core.Package
	p.Ref = ref
	err := c.pool.QueryRow(ctx, `
		INSERT INTO packages (format, name, upstream, created_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (format, name) DO UPDATE SET upstream = EXCLUDED.upstream
		RETURNING id, upstream, created_at`, string(ref.Format), ref.Name, upstream, c.now().UTC()).
		Scan(&p.ID, &p.Upstream, &p.CreatedAt)
	return p, mapErr(err)
}

func (c *Catalog) GetPackage(ctx context.Context, ref core.PackageRef) (core.Package, error) {
	p := core.Package{Ref: ref}
	err := c.pool.QueryRow(ctx, `SELECT id, upstream, created_at FROM packages WHERE format = $1 AND name = $2`,
		string(ref.Format), ref.Name).Scan(&p.ID, &p.Upstream, &p.CreatedAt)
	return p, mapErr(err)
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func (c *Catalog) SearchPackages(ctx context.Context, f core.PackageFilter) ([]core.Package, string, error) {
	after, hasAfter, err := decodeCursor(f.Page.Cursor)
	if err != nil {
		return nil, "", err
	}
	limit := pageLimit(f.Page)
	rows, err := c.pool.Query(ctx, `
		SELECT id, format, name, upstream, created_at FROM packages
		WHERE ($1 = '' OR format = $1)
		  AND ($2 = '' OR name ILIKE '%' || $2 || '%' ESCAPE '\')
		  AND (NOT $3 OR id > $4)
		ORDER BY id LIMIT $5`,
		string(f.Format), likeEscaper.Replace(f.Query), hasAfter, after, limit+1)
	if err != nil {
		return nil, "", mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.Package, error) {
		var p core.Package
		var format string
		err := r.Scan(&p.ID, &format, &p.Ref.Name, &p.Upstream, &p.CreatedAt)
		p.Ref.Format = core.Format(format)
		return p, err
	})
	if err != nil {
		return nil, "", mapErr(err)
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = encodeCursor(int64(out[limit-1].ID))
	}
	return out, next, nil
}

const versionCols = `v.id, v.package_id, p.format, p.name, v.version, v.digest, v.size,
	v.upstream_published_at, v.state, v.discovered_at, v.state_changed_at, v.expires_at`

const versionFrom = ` FROM versions v JOIN packages p ON p.id = v.package_id `

func scanVersion(r pgx.Row) (core.Version, error) {
	var v core.Version
	var format, state string
	var digest *string
	var size *int64
	err := r.Scan(&v.ID, &v.PackageID, &format, &v.Ref.Name, &v.Name, &digest, &size,
		&v.UpstreamPublishedAt, &state, &v.DiscoveredAt, &v.StateChangedAt, &v.ExpiresAt)
	v.Ref.Format = core.Format(format)
	v.State = core.VersionState(state)
	if digest != nil {
		v.Digest = core.Digest(*digest)
	}
	if size != nil {
		v.Size = *size
	}
	return v, err
}

func loadVersion(ctx context.Context, q querier, id core.ID, lock bool) (core.Version, error) {
	sql := `SELECT ` + versionCols + versionFrom + `WHERE v.id = $1`
	if lock {
		sql += ` FOR UPDATE OF v`
	}
	v, err := scanVersion(q.QueryRow(ctx, sql, id))
	return v, mapErr(err)
}

func versionSubject(v core.Version) string {
	return "version:" + v.Ref.String() + "@" + v.Name
}

func (c *Catalog) DiscoverVersion(ctx context.Context, v core.Version) (core.Version, error) {
	if v.Name == "" {
		return core.Version{}, invalid("version name")
	}
	pkg, err := c.GetPackage(ctx, v.Ref)
	if err != nil {
		return core.Version{}, err
	}
	now := c.now().UTC()
	_, err = c.pool.Exec(ctx, `
		INSERT INTO versions (package_id, format, version, upstream_published_at, discovered_at, state_changed_at)
		VALUES ($1, $2, $3, $4, $5, $5) ON CONFLICT (format, package_id, version) DO NOTHING`,
		pkg.ID, string(v.Ref.Format), v.Name, v.UpstreamPublishedAt, now)
	if err != nil {
		return core.Version{}, mapErr(err)
	}
	return c.GetVersion(ctx, core.VersionKey{Ref: v.Ref, Version: v.Name})
}

func (c *Catalog) GetVersion(ctx context.Context, k core.VersionKey) (core.Version, error) {
	v, err := scanVersion(c.pool.QueryRow(ctx, `SELECT `+versionCols+versionFrom+
		`WHERE p.format = $1 AND p.name = $2 AND v.version = $3`, string(k.Ref.Format), k.Ref.Name, k.Version))
	return v, mapErr(err)
}

func (c *Catalog) GetVersionByID(ctx context.Context, id core.ID) (core.Version, error) {
	return loadVersion(ctx, c.pool, id, false)
}

func (c *Catalog) ListVersions(ctx context.Context, f core.VersionFilter) ([]core.Version, string, error) {
	after, hasAfter, err := decodeCursor(f.Page.Cursor)
	if err != nil {
		return nil, "", err
	}
	limit := pageLimit(f.Page)
	states := make([]string, len(f.States))
	for i, s := range f.States {
		states[i] = string(s)
	}
	rows, err := c.pool.Query(ctx, `SELECT `+versionCols+versionFrom+`
		WHERE ($1 = 0 OR v.package_id = $1)
		  AND (cardinality($2::text[]) = 0 OR v.state = ANY($2))
		  AND ($3 = '' OR EXISTS (SELECT 1 FROM feed_versions fv JOIN feeds f ON f.id = fv.feed_id
		       WHERE fv.version_id = v.id AND f.name = $3 AND fv.revoked_at IS NULL))
		  AND (NOT $4 OR v.id > $5)
		ORDER BY v.id LIMIT $6`, f.PackageID, states, f.Feed, hasAfter, after, limit+1)
	if err != nil {
		return nil, "", mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.Version, error) { return scanVersion(r) })
	if err != nil {
		return nil, "", mapErr(err)
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = encodeCursor(int64(out[limit-1].ID))
	}
	return out, next, nil
}

func (c *Catalog) PinDigest(ctx context.Context, versionID core.ID, d core.Digest, size int64) error {
	if d == "" || size < 0 {
		return invalid("digest or size")
	}
	var mismatch *core.AuditEvent
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		v, err := loadVersion(ctx, tx, versionID, true)
		if err != nil {
			return err
		}
		if v.Digest == d {
			return nil
		}
		now := c.now().UTC()
		if v.Digest != "" {
			mismatch = &core.AuditEvent{At: now, Actor: "system:gateway", Action: "version.digest_mismatch",
				Subject: versionSubject(v), Data: map[string]any{"pinned": string(v.Digest), "seen": string(d)}}
			return core.ErrDigestMismatch
		}
		if _, err := tx.Exec(ctx, `UPDATE versions SET digest = $2, size = $3, digest_pinned_at = $4 WHERE id = $1`,
			versionID, string(d), size, now); err != nil {
			return err
		}
		return c.emit(ctx, tx, now, "system:gateway", "version.pin", versionSubject(v),
			map[string]any{"digest": string(d), "size": size})
	})
	if mismatch != nil && c.audit != nil {
		// The pin tx rolled back; the alert must still be recorded.
		e := *mismatch
		_ = c.inTx(ctx, func(tx pgx.Tx) error { return c.emit(ctx, tx, e.At, e.Actor, e.Action, e.Subject, e.Data) })
	}
	return err
}

func (c *Catalog) PutFiles(ctx context.Context, versionID core.ID, files []core.VersionFile) error {
	return c.inTx(ctx, func(tx pgx.Tx) error {
		for _, f := range files {
			if f.Path == "" || f.Digest == "" {
				return invalid("file path and digest required")
			}
			tag, err := tx.Exec(ctx, `
				INSERT INTO version_files (version_id, path, digest, size, media_type) VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (version_id, path) DO NOTHING`, versionID, f.Path, string(f.Digest), f.Size, f.MediaType)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				continue
			}
			var have string
			if err := tx.QueryRow(ctx, `SELECT digest FROM version_files WHERE version_id = $1 AND path = $2`,
				versionID, f.Path).Scan(&have); err != nil {
				return err
			}
			if have != string(f.Digest) {
				return core.ErrDigestMismatch
			}
		}
		return nil
	})
}

func (c *Catalog) ListFiles(ctx context.Context, versionID core.ID) ([]core.VersionFile, error) {
	rows, err := c.pool.Query(ctx, `SELECT version_id, path, digest, size, media_type FROM version_files
		WHERE version_id = $1 ORDER BY path`, versionID)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.VersionFile, error) {
		var f core.VersionFile
		var d string
		err := r.Scan(&f.VersionID, &f.Path, &d, &f.Size, &f.MediaType)
		f.Digest = core.Digest(d)
		return f, err
	})
	return out, mapErr(err)
}

func (c *Catalog) SetAlias(ctx context.Context, a core.VersionAlias) error {
	if a.Alias == "" {
		return invalid("alias")
	}
	tag, err := c.pool.Exec(ctx, `
		INSERT INTO version_aliases (package_id, alias, version_id, updated_at)
		SELECT $1, $2, v.id, $4 FROM versions v WHERE v.id = $3 AND v.package_id = $1
		ON CONFLICT (package_id, alias) DO UPDATE SET version_id = EXCLUDED.version_id, updated_at = EXCLUDED.updated_at`,
		a.PackageID, a.Alias, a.VersionID, c.now().UTC())
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return invalid("version %d is not in package %d", a.VersionID, a.PackageID)
	}
	return nil
}

func (c *Catalog) ResolveAlias(ctx context.Context, packageID core.ID, alias string) (core.Version, error) {
	v, err := scanVersion(c.pool.QueryRow(ctx, `SELECT `+versionCols+versionFrom+
		`JOIN version_aliases a ON a.version_id = v.id WHERE a.package_id = $1 AND a.alias = $2`, packageID, alias))
	return v, mapErr(err)
}

func (c *Catalog) Transition(ctx context.Context, in core.TransitionInput) (core.Version, error) {
	if err := core.CheckTransition(in.From, in.To); err != nil {
		return core.Version{}, err
	}
	var out core.Version
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		v, err := loadVersion(ctx, tx, in.VersionID, true)
		if err != nil {
			return err
		}
		if v.State != in.From {
			return fmt.Errorf("%w: version is %s, expected %s", core.ErrConflict, v.State, in.From)
		}
		now := c.now().UTC()
		if err := c.applyState(ctx, tx, v, in.To, now); err != nil {
			return err
		}
		if err := c.emit(ctx, tx, now, in.Actor.Subject, "version.transition", versionSubject(v),
			map[string]any{"from": string(in.From), "to": string(in.To), "reason": in.Reason}); err != nil {
			return err
		}
		out, err = loadVersion(ctx, tx, in.VersionID, false)
		return err
	})
	return out, err
}

// applyState writes the new state; leaving approved closes every feed approval so a
// later re-approval cannot silently reactivate old ones, and re-requesting clears the old expiry.
func (c *Catalog) applyState(ctx context.Context, tx pgx.Tx, v core.Version, to core.VersionState, now time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE versions SET state = $2, state_changed_at = $3,
		expires_at = CASE WHEN $2 = 'requested' THEN NULL ELSE expires_at END WHERE id = $1`, v.ID, string(to), now); err != nil {
		return err
	}
	if v.State == core.StateApproved {
		_, err := tx.Exec(ctx, `UPDATE feed_versions SET revoked_at = $2 WHERE version_id = $1 AND revoked_at IS NULL`, v.ID, now)
		return err
	}
	return nil
}
