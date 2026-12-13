//go:build scanners

package vuln

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// TRIVY_CACHE_DIR / OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY must already hold downloaded databases.
func TestRealTrivyOffline(t *testing.T) {
	bin, err := exec.LookPath("trivy")
	if err != nil {
		t.Skip("trivy not installed")
	}
	cache := os.Getenv("TRIVY_CACHE_DIR")
	if cache == "" {
		uc, _ := os.UserCacheDir()
		cache = filepath.Join(uc, "trivy")
	}
	if _, err := os.Stat(filepath.Join(cache, "db", "trivy.db")); err != nil {
		t.Skip("no trivy DB in " + cache)
	}
	s, err := NewTrivy(Config{Binary: bin, CacheDir: cache, TempDir: t.TempDir()})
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

func TestRealOSVOffline(t *testing.T) {
	bin, err := exec.LookPath("osv-scanner")
	if err != nil {
		t.Skip("osv-scanner not installed")
	}
	cache := os.Getenv("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY")
	if cache == "" {
		t.Skip("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY not set")
	}
	s, err := NewOSV(Config{Binary: bin, CacheDir: cache, TempDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.Scan(t.Context(), npmArtifact(t))
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != core.VerdictFail {
		t.Fatalf("verdict %+v", v)
	}
	if v, err = s.Scan(t.Context(), goArtifact()); err != nil {
		t.Fatal(err)
	}
	if v.Status == core.VerdictPass || len(v.Findings) == 0 {
		t.Fatalf("go verdict %+v", v)
	}
}
