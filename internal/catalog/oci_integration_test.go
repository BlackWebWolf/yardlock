//go:build integration

package catalog_test

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/migrations"
)

func testOCIStructure(t *testing.T, h *harness) {
	ref := core.PackageRef{Format: core.FormatOCI, Name: "docker.io/library/ruby"}
	pkg := must(h.cat.UpsertPackage(ctx, ref, "https://registry-1.docker.io"))
	digest := func(i int) string { return "sha256:" + strings.Repeat(fmt.Sprintf("%x", i), 64) }
	ver := func(i int) core.Version {
		v := must(h.cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: digest(i)}))
		ok(t, h.cat.PinDigest(ctx, v.ID, core.Digest(v.Name), 100))
		return v
	}
	idx, amd, arm := ver(1), ver(2), ver(3)

	run(t, "migration backfills children of indexes fetched before it", func(t *testing.T) {
		ok(t, h.cat.PutFiles(ctx, idx.ID, []core.VersionFile{
			{Path: digest(2)[7:19] + "/manifest", Digest: core.Digest(digest(2)), Size: 1},
			{Path: digest(2)[7:19] + "/config", Digest: core.Digest(digest(9)), Size: 1},
			{Path: digest(3)[7:19] + "/manifest", Digest: core.Digest(digest(3)), Size: 1},
		}))
		raw := string(must(fs.ReadFile(migrations.FS, "0011_oci_index_children.sql")))
		i, j := strings.Index(raw, "INSERT INTO oci_index_children"), strings.Index(raw, "ON CONFLICT DO NOTHING;")
		h.exec(raw[i:j] + "ON CONFLICT DO NOTHING")
		m := must(h.cat.VersionMeta(ctx, []core.ID{idx.ID, amd.ID}))
		if len(m[idx.ID].Platforms) != 2 || m[idx.ID].Platforms[0].VersionID != amd.ID || m[amd.ID].ParentID != idx.ID {
			t.Fatalf("backfill %+v", m)
		}
	})

	run(t, "children recorded with platforms and hidden from lists", func(t *testing.T) {
		ok(t, h.cat.RecordIndexChildren(ctx, idx.ID, []catalog.IndexChild{
			{VersionID: amd.ID, OS: "linux", Arch: "amd64"}, {VersionID: arm.ID, OS: "linux", Arch: "arm64", Variant: "v8"}}))
		created := t0.Add(-time.Hour)
		ok(t, h.cat.RecordImageCreated(ctx, idx.ID, created))
		m := must(h.cat.VersionMeta(ctx, []core.ID{idx.ID, arm.ID}))[idx.ID]
		if len(m.Platforms) != 2 || m.Platforms[1].Variant != "v8" || string(m.Platforms[1].Digest) != arm.Name ||
			m.ConfigCreated == nil || !m.ConfigCreated.Equal(created) {
			t.Fatalf("meta %+v", m)
		}
		if err := h.cat.RecordIndexChildren(ctx, idx.ID, []catalog.IndexChild{{VersionID: idx.ID}}); !errors.Is(err, core.ErrInvalid) {
			t.Fatalf("self child: %v", err)
		}
		vs := must2(h.cat.ListVersions(ctx, core.VersionFilter{PackageID: pkg.ID, ExcludeChildren: true, Page: core.Page{Limit: 10}}))
		if len(vs) != 1 || vs[0].ID != idx.ID {
			t.Fatalf("listed %+v", vs)
		}
	})

	run(t, "observed alias stays in history only", func(t *testing.T) {
		ok(t, h.cat.ObserveAlias(ctx, core.VersionAlias{PackageID: pkg.ID, Alias: "4.1", VersionID: arm.ID}))
		if _, err := h.cat.ResolveAlias(ctx, pkg.ID, "4.1"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("observed alias is current: %v", err)
		}
		if hist := must(h.cat.AliasHistory(ctx, pkg.ID, "4.1")); len(hist) != 1 || hist[0].VersionID != arm.ID {
			t.Fatalf("history %+v", hist)
		}
		other := h.version("1.0.0")
		if err := h.cat.ObserveAlias(ctx, core.VersionAlias{PackageID: pkg.ID, Alias: "x", VersionID: other.ID}); !errors.Is(err, core.ErrInvalid) {
			t.Fatalf("foreign version: %v", err)
		}
	})

	run(t, "scan runs carry ids", func(t *testing.T) {
		for _, st := range []core.VerdictStatus{core.VerdictError, core.VerdictPass} {
			ok(t, h.cat.SaveScan(ctx, idx.ID, core.ScanVerdict{Scanner: "combined", Status: st, StartedAt: t0, FinishedAt: t0}))
		}
		runs := must(h.cat.ListScanRuns(ctx, idx.ID))
		if len(runs) != 2 || runs[0].ID >= runs[1].ID || runs[0].Verdict.Status != core.VerdictError {
			t.Fatalf("runs %+v", runs)
		}
	})
}
