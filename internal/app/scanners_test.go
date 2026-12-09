package app

import (
	"slices"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/policy"
)

// policy.ScannerFormats validates required_scanners at policy load; it must match what the scanners scan.
func TestPolicyScannerTableMatchesScanners(t *testing.T) {
	names := slices.DeleteFunc(slices.Clone(config.KnownScanners), func(s string) bool { return s == "noop" })
	ss, err := buildScanners(config.Config{Scanners: names, VulnCacheDir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != len(policy.ScannerFormats) {
		t.Fatalf("policy knows %d scanners, worker builds %d", len(policy.ScannerFormats), len(ss))
	}
	for _, s := range ss {
		want, ok := policy.ScannerFormats[s.Name()]
		if !ok {
			t.Fatalf("policy does not know scanner %s", s.Name())
		}
		for _, f := range []core.Format{core.FormatTerraform, core.FormatNPM, core.FormatOCI, core.FormatRaw} {
			if s.Applies(f) != slices.Contains(want, f) {
				t.Errorf("%s applies to %s: scanner %v, policy table %v", s.Name(), f, s.Applies(f), !s.Applies(f))
			}
		}
	}
}
