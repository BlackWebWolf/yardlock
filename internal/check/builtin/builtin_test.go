package builtin

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

func TestBuiltinRegistry(t *testing.T) {
	r := Registry()
	want := []string{"noop", "integrity", "npm-heuristics", "eol", "trivy", "osv", "grype", "trivy-config", "helm-images"}
	if !slices.Equal(r.Names(), want) {
		t.Fatalf("names %v", r.Names())
	}
	if got := r.Providers(check.KindVulnerability, core.FormatOCI); !slices.Equal(got, []string{"trivy", "grype"}) {
		t.Fatalf("oci vulnerability checks %v", got)
	}
	if got := r.Providers(check.KindEOL, core.FormatOCI); !slices.Equal(got, []string{"eol"}) {
		t.Fatalf("eol checks %v", got)
	}
	if r.HasKind("noop", check.KindIntegrity) {
		t.Fatal("noop must be inert")
	}
	if got := r.Updatable(r.Names()); !slices.Equal(got, []string{"trivy", "osv", "grype"}) {
		t.Fatalf("updatable %v", got)
	}
}

func TestLoadChecksFile(t *testing.T) {
	read := func(m map[string]string) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			if s, ok := m[p]; ok {
				return []byte(s), nil
			}
			return nil, os.ErrNotExist
		}
	}
	if r, err := Load(read(nil), ""); err != nil || r != Registry() {
		t.Fatalf("no file: %v", err)
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "checks", "external.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := Load(read(map[string]string{"/c.yaml": string(b)}), "/c.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !r.HasKind("grype-vex", check.KindVulnerability) || !r.Applies("grype-sarif", core.FormatOCI) || Registry().IsKind("x") {
		t.Fatalf("external checks not registered: %v", r.Names())
	}
	if _, err := Load(read(nil), "/missing.yaml"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	dup := "checks:\n  - {name: trivy, kinds: [vulnerability], formats: [oci], command: sh, output: sarif}\n"
	if _, err := Load(read(map[string]string{"/d.yaml": dup}), "/d.yaml"); err == nil || !strings.Contains(err.Error(), "registered twice") {
		t.Fatalf("duplicate of a built-in: %v", err)
	}
	kindName := "checks:\n  - {name: vulnerability, kinds: [license], formats: [oci], command: sh, output: sarif}\n"
	if _, err := Load(read(map[string]string{"/k.yaml": kindName}), "/k.yaml"); err == nil {
		t.Fatal("a check named like another kind was accepted")
	}
}
