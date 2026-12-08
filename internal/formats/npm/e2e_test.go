//go:build e2e

package npm_test

import (
	"encoding/json"
	"os/exec"
	"slices"
	"testing"
)

func TestNPMViewListsOnlyApproved(t *testing.T) {
	bin, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("npm not installed")
	}
	f := newFixture(t, map[string][]string{"prod": {"1.0.0", "2.0.0"}})
	dir := t.TempDir()
	out, err := exec.Command(bin, "view", "tiny", "versions", "--json",
		"--registry", f.srv.URL+"/prod/npm/", "--cache", dir, "--userconfig", dir+"/npmrc", "--fetch-retries", "0").CombinedOutput()
	if err != nil {
		t.Fatalf("npm view: %v\n%s", err, out)
	}
	var got []string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("output %q: %v", out, err)
	}
	if !slices.Equal(got, []string{"1.0.0", "2.0.0"}) {
		t.Fatalf("versions = %v", got)
	}
}
