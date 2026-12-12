package app

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/check/builtin"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// fakeBins puts executables named like every built-in check binary on PATH.
func fakeBins(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for _, b := range []string{"trivy", "osv-scanner", "grype"} {
		if err := os.WriteFile(filepath.Join(dir, b), []byte("#!/bin/sh\n"), 0o755); err != nil { //nolint:gosec // test binary
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// The worker builds every registered check, and each check's Applies matches the formats its descriptor declares
// (policy load validates required_scanners against the descriptors).
func TestWorkerBuildsChecksFromRegistry(t *testing.T) {
	fakeBins(t)
	reg := builtin.Registry()
	cfg := config.Config{Scanners: reg.Names(), CheckSettings: map[string]string{"VULN_CACHE_DIR": t.TempDir()}}
	ss, err := buildScanners(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != len(reg.Names()) {
		t.Fatalf("built %d of %d checks", len(ss), len(reg.Names()))
	}
	for _, s := range ss {
		d, _ := reg.Get(s.Name())
		for _, f := range []core.Format{core.FormatTerraform, core.FormatNPM, core.FormatOCI, core.FormatRaw} {
			if s.Applies(f) != slices.Contains(d.Formats, f) {
				t.Errorf("%s applies to %s: scanner %v, descriptor %v", s.Name(), f, s.Applies(f), !s.Applies(f))
			}
		}
	}
}

func TestWorkerBuildFailsFast(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, err := buildScanners(config.Config{Scanners: []string{"grype"}, CheckSettings: map[string]string{"VULN_CACHE_DIR": "/x"}}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "GRYPE_BINARY") {
		t.Fatalf("missing binary: %v", err)
	}
	fakeBins(t)
	_, err = buildScanners(config.Config{Scanners: []string{"grype"}, CheckSettings: map[string]string{"VULN_CACHE_DIR": "/x",
		"GRYPE_FAIL_SEVERITY": "severe"}}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "severity threshold") {
		t.Fatalf("bad threshold: %v", err)
	}
	if _, err := buildScanners(config.Config{Scanners: []string{"clamav"}}, nil, nil); err == nil {
		t.Fatal("unknown check built")
	}
}

func TestWorkerBuildsExternalCheck(t *testing.T) {
	fakeBins(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "checks.yaml")
	if err := os.WriteFile(f, []byte("checks:\n  - {name: grype-sarif, kinds: [vulnerability], formats: [npm], command: grype, args: ['-o', sarif, 'dir:{dir}'], output: sarif}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(func(k string) string {
		return map[string]string{"YARDLOCK_CHECKS_FILE": f, "YARDLOCK_SCANNERS": "integrity,grype-sarif"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	ss, err := buildScanners(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 2 || ss[1].Name() != "grype-sarif" || !ss[1].Applies(core.FormatNPM) || ss[1].Applies(core.FormatOCI) {
		t.Fatalf("built %v", ss)
	}
}
