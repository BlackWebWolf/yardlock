package shadowreport_test

import (
	"bytes"
	"context"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/shadowreport"
)

var update = flag.Bool("update", false, "rewrite golden files")

type statsCatalog struct {
	core.Catalog
	filter core.BlockedFilter
	stats  []core.BlockedStat
}

func (c *statsCatalog) MostBlocked(_ context.Context, f core.BlockedFilter) ([]core.BlockedStat, error) {
	c.filter = f
	return c.stats, nil
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from golden (run with -update):\n%s", name, got)
	}
}

func TestReportGolden(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	cat := &statsCatalog{stats: []core.BlockedStat{
		{Feed: "prod", Ref: core.PackageRef{Format: core.FormatNPM, Name: "left-pad"}, Version: "1.3.0", Count: 7, FirstAt: t0, LastAt: t0.Add(48 * time.Hour),
			WouldBlock: true, Projects: []string{"acme/api", "acme/web"}, Pipelines: []string{"101", "102"}},
		{Feed: "prod", Ref: core.PackageRef{Format: core.FormatOCI, Name: "docker.io/library/alpine"}, Version: "3.20", Count: 2, FirstAt: t0, LastAt: t0, WouldBlock: true,
			Projects: []string{}, Pipelines: nil},
		{Feed: "dev", Ref: core.PackageRef{Format: core.FormatTerraform, Name: "hashicorp/aws"}, Version: "5.0.0", Count: 1, FirstAt: t0, LastAt: t0, WouldBlock: true,
			Projects: []string{"acme/infra"}, Pipelines: []string{"9|9"}},
	}}
	rep, err := shadowreport.Build(context.Background(), cat, "", t0.Add(-24*time.Hour), t0.Add(72*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !cat.filter.WouldBlock || cat.filter.Since.IsZero() {
		t.Fatalf("filter = %+v", cat.filter)
	}
	var md, js bytes.Buffer
	if err := rep.Markdown(&md); err != nil {
		t.Fatal(err)
	}
	if err := rep.JSON(&js); err != nil {
		t.Fatal(err)
	}
	golden(t, "report.md", md.Bytes())
	golden(t, "report.json", js.Bytes())
}

func TestEmptyReport(t *testing.T) {
	rep, err := shadowreport.Build(context.Background(), &statsCatalog{}, "prod", time.Time{}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	var md bytes.Buffer
	if err := rep.Markdown(&md); err != nil || !bytes.Contains(md.Bytes(), []byte("No shadow-mode requests")) {
		t.Fatalf("%v %s", err, md.Bytes())
	}
}
