package vuln

import (
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func TestTrivyEOL(t *testing.T) {
	fs, err := trivyEOL(fixture(t, "trivy_eosl.json"), "docker.io/library/node", time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 || fs[0].ID != "eol.os" || fs[0].Title != "debian 10.13 is end of life" || fs[1].ID != "eol.runtime" ||
		fs[0].Severity != core.SeverityHigh {
		t.Fatalf("findings %+v", fs)
	}
	v := Finish("trivy", Config{Thresholds: Thresholds{Warn: core.SeverityCritical, Fail: core.SeverityCritical}}, time.Now(), fs)
	if v.Status != core.VerdictWarn || !strings.Contains(v.Summary, "debian 10.13 is end of life") {
		t.Fatalf("end of life must warn at least: %s %q", v.Status, v.Summary)
	}
	if fs, _ := trivyEOL(fixture(t, "trivy_clean.json"), "docker.io/library/alpine", time.Now()); len(fs) != 0 {
		t.Fatalf("clean report flagged: %+v", fs)
	}
}
