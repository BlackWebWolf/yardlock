package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestREADMEPolicyCompiles keeps the "Policy in one screen" example in README.md loadable, with a
// required_scanners entry for every format enabled by default (YARDLOCK_FORMATS=terraform,npm,oci,raw).
func TestREADMEPolicyCompiles(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	i := strings.Index(s, "## Policy in one screen")
	if i < 0 {
		t.Fatal("README.md has no \"Policy in one screen\" section")
	}
	s = s[i:]
	start := strings.Index(s, "```yaml\n")
	if start < 0 {
		t.Fatal("no yaml block in the policy section")
	}
	s = s[start+len("```yaml\n"):]
	end := strings.Index(s, "```")
	if end < 0 {
		t.Fatal("unterminated yaml block")
	}
	src := s[:end]
	if _, errs := CompileFile([]byte(src)); errs != nil {
		t.Fatalf("README policy does not compile: %v", errs)
	}
	for _, f := range []string{"terraform", "npm", "oci", "raw"} {
		if !strings.Contains(src, "\n  "+f+": [") {
			t.Errorf("README policy has no required_scanners entry for default format %q", f)
		}
	}
}
