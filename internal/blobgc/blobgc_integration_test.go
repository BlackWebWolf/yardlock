//go:build integration

package blobgc_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/blobgc"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

var ctx = context.Background()

const grace = 7 * 24 * time.Hour

type env struct {
	t     *testing.T
	pool  *pgxpool.Pool
	cat   *catalog.Catalog
	blobs *fs.Store
	n     int
}

func setup(t *testing.T) *env {
	t.Helper()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := catalog.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	s, err := fs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, pool: pool, cat: catalog.New(pool), blobs: s}
}

func (e *env) put(data string) core.BlobInfo {
	e.t.Helper()
	info, err := e.blobs.Put(ctx, "", bytes.NewReader([]byte(data)))
	if err != nil {
		e.t.Fatal(err)
	}
	return info
}

// version creates a version pinned to pin (if set) with files, moved to state as of changed.
func (e *env) version(state core.VersionState, changed time.Time, pin core.Digest, files ...core.Digest) core.Version {
	e.t.Helper()
	e.n++
	ref := core.PackageRef{Format: core.FormatNPM, Name: "pkg"}
	if _, err := e.cat.UpsertPackage(ctx, ref, "https://registry.npmjs.org"); err != nil {
		e.t.Fatal(err)
	}
	v, err := e.cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: "1.0." + string(rune('0'+e.n))})
	if err != nil {
		e.t.Fatal(err)
	}
	if pin != "" {
		if err := e.cat.PinDigest(ctx, v.ID, pin, 1); err != nil {
			e.t.Fatal(err)
		}
	}
	var vf []core.VersionFile
	for i, d := range files {
		vf = append(vf, core.VersionFile{Path: "f" + string(rune('0'+i)), Digest: d, Size: 1})
	}
	if len(vf) > 0 {
		if err := e.cat.PutFiles(ctx, v.ID, vf); err != nil {
			e.t.Fatal(err)
		}
	}
	if _, err := e.pool.Exec(ctx, `UPDATE versions SET state = $2, state_changed_at = $3 WHERE id = $1`,
		v.ID, string(state), changed); err != nil {
		e.t.Fatal(err)
	}
	return v
}

func (e *env) has(z core.Zone, d core.Digest) bool {
	e.t.Helper()
	rc, _, err := e.blobs.Get(ctx, z, d)
	if errors.Is(err, core.ErrNotFound) {
		return false
	}
	if err != nil {
		e.t.Fatal(err)
	}
	_ = rc.Close()
	return true
}

func (e *env) gcEvents() []map[string]any {
	e.t.Helper()
	rows, err := e.pool.Query(ctx, `SELECT data FROM audit_events WHERE action = $1 ORDER BY seq`, blobgc.Action)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var m map[string]any
		if err := rows.Scan(&m); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func TestBlobGC(t *testing.T) {
	e := setup(t)
	start := time.Now().UTC()
	later := start.Add(grace + time.Hour)
	old := start.Add(-30 * 24 * time.Hour)

	rejected := e.put("rejected only")
	e.version(core.StateRejected, old, rejected.Digest)
	shared := e.put("shared with a live version")
	e.version(core.StateRejected, old, "", shared.Digest)
	e.version(core.StateNeedsReview, old, "", shared.Digest)
	approved := e.put("approved")
	e.version(core.StateApproved, old, approved.Digest)
	if err := e.blobs.Promote(ctx, approved.Digest); err != nil {
		t.Fatal(err)
	}
	revoked := e.put("revoked")
	e.version(core.StateRevoked, old, revoked.Digest)
	if err := e.blobs.Promote(ctx, revoked.Digest); err != nil {
		t.Fatal(err)
	}
	expired := e.put("expired")
	e.version(core.StateExpired, old, expired.Digest)
	if err := e.blobs.Promote(ctx, expired.Digest); err != nil {
		t.Fatal(err)
	}
	recent := e.put("rejected recently")
	e.version(core.StateRejected, later.Add(-time.Hour), recent.Digest)
	prov := e.put("provenance of an approved version")
	pv := e.version(core.StateApproved, old, "")
	if err := e.cat.PutProvenance(ctx, pv.ID, []core.Provenance{{Kind: core.ProvTFShasums, Digest: prov.Digest, Size: prov.Size}}); err != nil {
		t.Fatal(err)
	}
	orphan := e.put("referenced by nothing")

	now := start
	reg := prometheus.NewRegistry()
	gc, err := blobgc.New(blobgc.Config{Catalog: e.cat, Blobs: e.blobs, Audit: audit.New(e.pool), Grace: grace,
		Now: func() time.Time { return now }, Registerer: reg})
	if err != nil {
		t.Fatal(err)
	}

	res, err := gc.Run(ctx)
	if err != nil || res[core.ZoneQuarantine].Deleted != 0 {
		t.Fatalf("run inside grace: %+v, %v", res, err)
	}
	if ev := e.gcEvents(); len(ev) != 0 {
		t.Fatalf("a run that deleted nothing was audited: %v", ev)
	}

	now = later
	res, err = gc.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	q := res[core.ZoneQuarantine]
	wantBytes := rejected.Size + orphan.Size
	if q.Deleted != 2 || q.Bytes != wantBytes || q.Failed != 0 || q.Scanned != 8 {
		t.Fatalf("quarantine = %+v", q)
	}
	if _, ok := res[core.ZoneApproved]; ok {
		t.Fatal("approved zone collected without a retention")
	}
	for name, d := range map[string]core.Digest{"rejected": rejected.Digest, "orphan": orphan.Digest} {
		if e.has(core.ZoneQuarantine, d) {
			t.Errorf("%s blob kept", name)
		}
	}
	for name, d := range map[string]core.Digest{"shared": shared.Digest, "approved": approved.Digest,
		"revoked": revoked.Digest, "expired": expired.Digest, "recently rejected": recent.Digest, "provenance": prov.Digest} {
		if !e.has(core.ZoneQuarantine, d) {
			t.Errorf("%s quarantine copy deleted", name)
		}
	}
	for _, d := range []core.Digest{approved.Digest, revoked.Digest, expired.Digest} {
		if !e.has(core.ZoneApproved, d) {
			t.Errorf("approved copy of %s deleted", d)
		}
	}
	if got := metric(t, reg, "yardlock_blob_gc_deleted_blobs_total"); got != 2 {
		t.Errorf("deleted blobs metric = %v", got)
	}
	if got := metric(t, reg, "yardlock_blob_gc_reclaimed_bytes_total"); got != float64(wantBytes) {
		t.Errorf("reclaimed bytes metric = %v, want %d", got, wantBytes)
	}
	ev := e.gcEvents()
	if len(ev) != 1 {
		t.Fatalf("audit events = %v", ev)
	}
	if z, _ := ev[0]["quarantine"].(map[string]any); z["deleted"] != float64(2) || z["bytes"] != float64(wantBytes) {
		t.Fatalf("audit data = %v", ev[0])
	}

	if res, err := gc.Run(ctx); err != nil || res[core.ZoneQuarantine].Deleted != 0 || len(e.gcEvents()) != 1 {
		t.Fatalf("second run: %+v, %v, events %d", res, err, len(e.gcEvents()))
	}

	gc2, err := blobgc.New(blobgc.Config{Catalog: e.cat, Blobs: e.blobs, Audit: audit.New(e.pool), Grace: grace,
		ApprovedRetention: grace, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	res, err = gc2.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if a := res[core.ZoneApproved]; a.Deleted != 2 || a.Scanned != 3 {
		t.Fatalf("approved = %+v", a)
	}
	if !e.has(core.ZoneApproved, approved.Digest) || e.has(core.ZoneApproved, revoked.Digest) || e.has(core.ZoneApproved, expired.Digest) {
		t.Fatal("approved retention kept the wrong copies")
	}
	if !e.has(core.ZoneQuarantine, revoked.Digest) || !e.has(core.ZoneQuarantine, expired.Digest) {
		t.Fatal("approved retention deleted quarantine copies")
	}
	if ev := e.gcEvents(); len(ev) != 2 || ev[1]["approved"] == nil {
		t.Fatalf("audit events = %v", ev)
	}
}

func metric(t *testing.T, reg *prometheus.Registry, name string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var sum float64
	for _, mf := range mfs {
		if mf.GetName() == name {
			for _, m := range mf.GetMetric() {
				sum += m.GetCounter().GetValue()
			}
		}
	}
	return sum
}
