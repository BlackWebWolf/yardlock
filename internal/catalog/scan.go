package catalog

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// ScanStore is the slice of the catalog the isolated scan worker uses (ADR 0006): version, file and
// provenance reads and verdict inserts, exactly what the scan DB role is granted (RoleStatements).
type ScanStore struct{ c *Catalog }

func NewScanStore(pool *pgxpool.Pool) *ScanStore { return &ScanStore{c: New(pool)} }

func (s *ScanStore) GetVersionByID(ctx context.Context, id core.ID) (core.Version, error) {
	return s.c.GetVersionByID(ctx, id)
}

// ApprovedVersions lists up to limit approved, pinned versions of a package, newest first.
func (s *ScanStore) ApprovedVersions(ctx context.Context, packageID core.ID, limit int) ([]core.Version, error) {
	rows, err := s.c.pool.Query(ctx, `SELECT `+versionCols+versionFrom+`
		WHERE v.package_id = $1 AND v.state = $2 AND v.digest IS NOT NULL ORDER BY v.id DESC LIMIT $3`,
		packageID, string(core.StateApproved), limit)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (core.Version, error) { return scanVersion(r) })
	return out, mapErr(err)
}

func (s *ScanStore) ListFiles(ctx context.Context, versionID core.ID) ([]core.VersionFile, error) {
	return s.c.ListFiles(ctx, versionID)
}

func (s *ScanStore) ListProvenance(ctx context.Context, versionID core.ID) ([]core.Provenance, error) {
	return s.c.ListProvenance(ctx, versionID)
}

func (s *ScanStore) SigningKeys(ctx context.Context, namespace string) ([]SigningKey, error) {
	return s.c.SigningKeys(ctx, namespace)
}

func (s *ScanStore) SaveScan(ctx context.Context, versionID core.ID, v core.ScanVerdict) error {
	return s.c.SaveScan(ctx, versionID, v)
}

// NotifyScanFailures passes up to limit error/fail scan runs not yet notified to fn, oldest first,
// and marks each notified once fn returns nil; it stops at the first fn error. Rows are locked with
// SKIP LOCKED so jobs-worker replicas do not notify twice. Returns how many runs were marked.
func (c *Catalog) NotifyScanFailures(ctx context.Context, limit int,
	fn func(ctx context.Context, v core.Version, sv core.ScanVerdict) error,
) (int, error) {
	n := 0
	var fnErr error
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, version_id, scanner, status, summary, started_at, finished_at FROM scan_runs
			WHERE notified_at IS NULL AND status IN ('error', 'fail') ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED`, limit)
		if err != nil {
			return err
		}
		type run struct {
			id  int64
			sv  core.ScanVerdict
			vid core.ID
		}
		runs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (run, error) {
			var x run
			var st string
			err := r.Scan(&x.id, &x.vid, &x.sv.Scanner, &st, &x.sv.Summary, &x.sv.StartedAt, &x.sv.FinishedAt)
			x.sv.Status, x.sv.VersionID = core.VerdictStatus(st), x.vid
			return x, err
		})
		if err != nil {
			return err
		}
		now := c.now().UTC()
		for _, x := range runs {
			v, err := loadVersion(ctx, tx, x.vid, false)
			if err != nil {
				return err
			}
			if fnErr = fn(ctx, v, x.sv); fnErr != nil {
				break
			}
			if _, err := tx.Exec(ctx, `UPDATE scan_runs SET notified_at = $2 WHERE id = $1`, x.id, now); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return 0, mapErr(err)
	}
	return n, fnErr
}

// EnqueueEvaluations claims up to limit scan runs whose evaluation is not yet enqueued, oldest first,
// calls enqueue for every pending request item of each run's version inside the claiming
// transaction, and stamps the runs. SKIP LOCKED keeps replicas apart; any error rolls back the batch.
func (c *Catalog) EnqueueEvaluations(ctx context.Context, limit int,
	enqueue func(ctx context.Context, tx pgx.Tx, it core.RequestItem) error,
) (int, error) {
	n := 0
	err := c.inTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, version_id FROM scan_runs WHERE evaluation_enqueued_at IS NULL
			ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED`, limit)
		if err != nil {
			return err
		}
		var ids []int64
		var vids []core.ID
		var id int64
		var vid core.ID
		if _, err := pgx.ForEachRow(rows, []any{&id, &vid}, func() error {
			ids = append(ids, id)
			if !slices.Contains(vids, vid) {
				vids = append(vids, vid)
			}
			return nil
		}); err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		for _, v := range vids {
			items, err := pendingItemsForVersion(ctx, tx, v)
			if err != nil {
				return err
			}
			for _, it := range items {
				if err := enqueue(ctx, tx, it); err != nil {
					return err
				}
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE scan_runs SET evaluation_enqueued_at = $2 WHERE id = ANY($1)`, ids, c.now().UTC())
		n = int(tag.RowsAffected())
		return err
	})
	if err != nil {
		return 0, mapErr(err)
	}
	return n, nil
}
