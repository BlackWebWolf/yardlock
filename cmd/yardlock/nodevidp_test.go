package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The dev OIDC provider must never ship: yardlock may not link it, even when built with the devidp tag.
func TestDoesNotLinkDevIdP(t *testing.T) {
	for _, tags := range []string{"", "devidp"} {
		out, err := exec.Command("go", "list", "-deps", "-tags", tags, ".").CombinedOutput()
		if err != nil {
			t.Fatalf("go list (tags %q): %v\n%s", tags, err, out)
		}
		for _, pkg := range strings.Fields(string(out)) {
			if strings.Contains(pkg, "devidp") {
				t.Fatalf("yardlock links %s (tags %q)", pkg, tags)
			}
		}
	}
}
