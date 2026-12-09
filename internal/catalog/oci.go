package catalog

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// IndexChild is one manifest of an OCI image index, in index order.
type IndexChild struct {
	VersionID core.ID
	Digest    core.Digest
	OS        string
	Arch      string
	Variant   string
}

// VersionMeta is the OCI structure of a version: its index children (platforms), the index it
// belongs to, and the unverified image-config creation time.
type VersionMeta struct {
	ParentID      core.ID
	Platforms     []IndexChild
	ConfigCreated *time.Time
}

// RecordIndexChildren stores the children of an index; re-recording updates their platforms.
func (c *Catalog) RecordIndexChildren(ctx context.Context, indexID core.ID, children []IndexChild) error {
	return c.inTx(ctx, func(tx pgx.Tx) error {
		for i, ch := range children {
			if ch.VersionID == indexID {
				return invalid("index %d lists itself", indexID)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO oci_index_children (index_id, child_id, position, os, architecture, variant)
				VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT (index_id, child_id) DO UPDATE SET position = EXCLUDED.position, os = EXCLUDED.os,
					architecture = EXCLUDED.architecture, variant = EXCLUDED.variant`,
				indexID, ch.VersionID, i, ch.OS, ch.Arch, ch.Variant); err != nil {
				return err
			}
		}
		return nil
	})
}

// RecordImageCreated stores the `created` time of a version's image config (display only).
func (c *Catalog) RecordImageCreated(ctx context.Context, versionID core.ID, created time.Time) error {
	_, err := c.pool.Exec(ctx, `INSERT INTO oci_image_configs (version_id, created_at) VALUES ($1, $2)
		ON CONFLICT (version_id) DO UPDATE SET created_at = EXCLUDED.created_at`, versionID, created.UTC())
	return mapErr(err)
}

// ObserveAlias records alias -> version in the alias history without making it the current alias:
// a tag resolved upstream for a version that is not pinned yet.
func (c *Catalog) ObserveAlias(ctx context.Context, a core.VersionAlias) error {
	if a.Alias == "" {
		return invalid("alias")
	}
	tag, err := c.pool.Exec(ctx, `
		INSERT INTO version_alias_history (package_id, alias, version_id, first_seen, last_seen)
		SELECT $1, $2, v.id, $4, $4 FROM versions v WHERE v.id = $3 AND v.package_id = $1
		ON CONFLICT (package_id, alias, version_id) DO UPDATE
			SET last_seen = GREATEST(version_alias_history.last_seen, EXCLUDED.last_seen)`,
		a.PackageID, a.Alias, a.VersionID, c.now().UTC())
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return invalid("version %d is not in package %d", a.VersionID, a.PackageID)
	}
	return nil
}

// VersionMeta returns the OCI structure of each version that has any; others are absent.
// ParentID is the oldest index listing the version.
func (c *Catalog) VersionMeta(ctx context.Context, ids []core.ID) (map[core.ID]VersionMeta, error) {
	out := map[core.ID]VersionMeta{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := c.pool.Query(ctx, `
		SELECT x.index_id, x.child_id, v.version, x.os, x.architecture, x.variant FROM oci_index_children x
		JOIN versions v ON v.id = x.child_id WHERE x.index_id = ANY($1) ORDER BY x.index_id, x.position`, ids)
	if err != nil {
		return nil, mapErr(err)
	}
	var idx core.ID
	var ch IndexChild
	var name string
	if _, err := pgx.ForEachRow(rows, []any{&idx, &ch.VersionID, &name, &ch.OS, &ch.Arch, &ch.Variant}, func() error {
		m := out[idx]
		ch.Digest = core.Digest(name)
		m.Platforms = append(m.Platforms, ch)
		out[idx] = m
		return nil
	}); err != nil {
		return nil, mapErr(err)
	}
	rows, err = c.pool.Query(ctx, `SELECT child_id, min(index_id) FROM oci_index_children WHERE child_id = ANY($1) GROUP BY child_id`, ids)
	if err != nil {
		return nil, mapErr(err)
	}
	var child, parent core.ID
	if _, err := pgx.ForEachRow(rows, []any{&child, &parent}, func() error {
		m := out[child]
		m.ParentID = parent
		out[child] = m
		return nil
	}); err != nil {
		return nil, mapErr(err)
	}
	rows, err = c.pool.Query(ctx, `SELECT version_id, created_at FROM oci_image_configs WHERE version_id = ANY($1)`, ids)
	if err != nil {
		return nil, mapErr(err)
	}
	var vid core.ID
	var created time.Time
	if _, err := pgx.ForEachRow(rows, []any{&vid, &created}, func() error {
		m := out[vid]
		t := created
		m.ConfigCreated = &t
		out[vid] = m
		return nil
	}); err != nil {
		return nil, mapErr(err)
	}
	return out, nil
}

// ScanRun is one stored verdict with its row id.
type ScanRun struct {
	ID      int64
	Verdict core.ScanVerdict
}
