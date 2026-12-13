package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// vuln-db updates exactly the configured checks that have a database, through the registry.
func TestVulnDBFromRegistry(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	bin := filepath.Join(dir, "fake-grype")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$*\" >> "+log+"\n"), 0o755); err != nil { //nolint:gosec // test binary
		t.Fatal(err)
	}
	cache := filepath.Join(dir, "cache")
	t.Setenv("YARDLOCK_GRYPE_BINARY", bin)
	t.Setenv("YARDLOCK_SCANNERS", "integrity,eol,grype")
	var out, errb bytes.Buffer
	if rc := vulnDBCmd([]string{"update", "--cache-dir", cache}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	calls, _ := os.ReadFile(log)
	if !strings.Contains(string(calls), "db update") || strings.Count(out.String(), "updated") != 1 ||
		!strings.Contains(out.String(), "grype database updated") {
		t.Fatalf("calls %q out %q", calls, out.String())
	}
	if _, err := os.Stat(filepath.Join(cache, "grype")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if rc := vulnDBCmd([]string{"update", "--cache-dir", cache, "--scanners", "eol"}, &out, &errb); rc != 1 ||
		!strings.Contains(errb.String(), "no offline database") {
		t.Fatalf("eol: rc %d %q", rc, errb.String())
	}
	if rc := vulnDBCmd([]string{"update", "--cache-dir", cache, "--scanners", "clamav"}, &out, &errb); rc != 1 {
		t.Fatalf("unknown check: rc %d", rc)
	}
}
