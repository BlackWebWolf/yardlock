//go:build scanners

package grype

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan/vuln"
)

// YARDLOCK_TEST_VULN_CACHE_DIR/grype must already hold a database (`yardlock vuln-db update --scanners grype`).
func TestRealGrypeOffline(t *testing.T) {
	bin, err := exec.LookPath("grype")
	if err != nil {
		t.Skip("grype not installed")
	}
	cache := os.Getenv("YARDLOCK_TEST_VULN_CACHE_DIR")
	if _, err := os.Stat(filepath.Join(cache, "grype")); cache == "" || err != nil {
		t.Skip("no grype database under YARDLOCK_TEST_VULN_CACHE_DIR")
	}
	s, err := New(vuln.Config{Binary: bin, CacheDir: cache, TempDir: t.TempDir()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.Scan(t.Context(), npmArtifact(t))
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != core.VerdictFail || v.MaxSeverity() != core.SeverityCritical {
		t.Fatalf("verdict %+v", v)
	}
}
