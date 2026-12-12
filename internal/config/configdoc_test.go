package config

import (
	"go/scanner"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var envName = regexp.MustCompile(`YARDLOCK_[A-Z0-9_]+`)

// envNames returns the complete YARDLOCK_* names in s; prefixes such as "YARDLOCK_OCI_" are skipped.
func envNames(s string) []string {
	var out []string
	for _, n := range envName.FindAllString(s, -1) {
		if !strings.HasSuffix(n, "_") {
			out = append(out, n)
		}
	}
	return out
}

// literalEnvNames collects YARDLOCK_* names from string literals of non-test Go files under roots.
func literalEnvNames(t *testing.T, roots ...string) map[string]string {
	t.Helper()
	found := map[string]string{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			fset := token.NewFileSet()
			var s scanner.Scanner
			s.Init(fset.AddFile(p, -1, len(src)), src, nil, 0)
			for {
				_, tok, lit := s.Scan()
				if tok == token.EOF {
					break
				}
				if tok == token.STRING {
					for _, n := range envNames(lit) {
						found[n] = p
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return found
}

func TestConfigurationDocComplete(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "configuration.md"))
	if err != nil {
		t.Fatal(err)
	}
	documented := envNames(string(b))

	read := map[string]string{}
	for _, n := range EnvVars() {
		read[n] = "internal/config"
	}
	for n, p := range literalEnvNames(t, filepath.Join("..", "..", "internal"), filepath.Join("..", "..", "cmd")) {
		if _, ok := read[n]; !ok {
			read[n] = p
		}
	}
	if len(read) < 50 {
		t.Fatalf("found only %d variables in the code", len(read))
	}

	for n, p := range read {
		if !slices.Contains(documented, n) {
			t.Errorf("%s (read in %s) is missing from docs/configuration.md", n, p)
		}
	}
	for _, n := range documented {
		if _, ok := read[n]; !ok && !keychainVar.MatchString(n) {
			t.Errorf("docs/configuration.md lists %s, which no code reads", n)
		}
	}
}
