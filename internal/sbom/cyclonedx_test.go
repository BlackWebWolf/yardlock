package sbom

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

var update = flag.Bool("update", false, "regenerate golden files")

func entries() []catalog.InventoryEntry {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	exp := t0.AddDate(1, 0, 0)
	pulled := t0.Add(48 * time.Hour)
	policy := core.Principal{Subject: "system:policy", Display: "policy", Kind: core.PrincipalSystem}
	carol := core.Principal{Subject: "oidc:carol", Display: "Carol", Kind: core.PrincipalUser}
	ver := func(id core.ID, f core.Format, name, version, digest string) core.Version {
		return core.Version{ID: id, Ref: core.PackageRef{Format: f, Name: name}, Name: version, Digest: core.Digest(digest),
			State: core.StateApproved, ExpiresAt: &exp}
	}
	return []catalog.InventoryEntry{
		{Version: ver(1, core.FormatNPM, "@types/node", "22.10.1", "sha512:"+strings.Repeat("ab", 64)),
			ApprovedAt: t0, Decision: core.Decision{Kind: core.DecisionApprove, Decider: policy},
			RequestID: 7, Requester: "alice", RequesterReason: "types for the API client", Rules: []string{"patch-minor-clean"},
			LastPulled: &pulled},
		{Version: ver(2, core.FormatOCI, "docker.io/library/alpine", "sha256:"+strings.Repeat("1f", 32), "sha256:"+strings.Repeat("1f", 32)),
			Tags: []string{"3.20", "latest"}, ApprovedAt: t0, PromotedFrom: "staging",
			Decision:  core.Decision{Kind: core.DecisionPromotion, Decider: carol, Reason: "base image for prod"},
			RequestID: 9, Requester: "bob"},
		{Version: ver(3, core.FormatTerraform, "hashicorp/random", "3.6.3", ""),
			Files: []core.VersionFile{
				{Path: "terraform-provider-random_3.6.3_linux_amd64.zip", Digest: core.Digest("sha256:" + strings.Repeat("aa", 32))},
				{Path: "terraform-provider-random_3.6.3_linux_arm64.zip", Digest: core.Digest("sha256:" + strings.Repeat("bb", 32))},
			},
			ApprovedAt: t0, Decision: core.Decision{Kind: core.DecisionApprove, Decider: carol, Reason: "reviewed"}, RequestID: 11, Requester: "alice"},
		{Version: ver(4, core.FormatRaw, "jqlang/jq", "1.7.1", "sha256:"+strings.Repeat("4d", 32)),
			ApprovedAt: t0, Decision: core.Decision{Kind: core.DecisionApprove, Decider: policy}, RequestID: 12, Requester: "alice"},
		{Version: ver(5, core.FormatGo, "github.com/google/uuid", "v1.6.0", "sha256:"+strings.Repeat("cd", 32)),
			ApprovedAt: t0, Decision: core.Decision{Kind: core.DecisionApprove, Decider: policy}, RequestID: 13, Requester: "alice"},
	}
}

func TestBuildGolden(t *testing.T) {
	doc := Build(entries(), Options{Feed: "prod", At: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC),
		RequestURL: func(id core.ID) string { return fmt.Sprintf("https://yardlock.example.com/requests/%d", id) }})
	got, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	path := filepath.Join("testdata", "prod.cdx.golden.json")
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("document differs from %s (run with -update):\n%s", path, got)
	}
}

func TestPURL(t *testing.T) {
	for _, tc := range []struct {
		f         core.Format
		name, ver string
		tags      []string
		want      string
	}{
		{core.FormatNPM, "@types/node", "22.10.1", nil, "pkg:npm/%40types/node@22.10.1"},
		{core.FormatNPM, "is-number", "7.0.0", nil, "pkg:npm/is-number@7.0.0"},
		{core.FormatGo, "github.com/google/uuid", "v1.6.0", nil, "pkg:golang/github.com/google/uuid@v1.6.0"},
		{core.FormatOCI, "docker.io/library/Alpine", "sha256:ab", []string{"3.20"},
			"pkg:oci/alpine@sha256%3Aab?repository_url=docker.io%2Flibrary%2FAlpine&tag=3.20"},
		{core.FormatTerraform, "hashicorp/random", "3.6.3", nil, "pkg:generic/hashicorp/random@3.6.3?type=terraform"},
		{core.FormatRaw, "kubectl", "v1.33.0", nil, "pkg:generic/kubectl@v1.33.0?type=raw"},
		{core.FormatHelm, "bitnami/redis", "20.1.0", nil, "pkg:generic/bitnami/redis@20.1.0?type=helm"},
	} {
		e := catalog.InventoryEntry{Version: core.Version{Ref: core.PackageRef{Format: tc.f, Name: tc.name}, Name: tc.ver}, Tags: tc.tags}
		if got := purl(e); got != tc.want {
			t.Errorf("%s %s: purl %q, want %q", tc.f, tc.name, got, tc.want)
		}
	}
}

func TestSerialIsStableAndValid(t *testing.T) {
	o := Options{Feed: "prod", At: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	a, b := Build(entries(), o), Build(entries(), o)
	if a.SerialNumber != b.SerialNumber {
		t.Fatalf("serial changes between builds: %s, %s", a.SerialNumber, b.SerialNumber)
	}
	o.Feed = "staging"
	if c := Build(entries(), o); c.SerialNumber == a.SerialNumber {
		t.Fatal("serial does not depend on the feed")
	}
	s := strings.TrimPrefix(a.SerialNumber, "urn:uuid:")
	if len(s) != 36 || s[14] != '8' || !strings.ContainsRune("89ab", rune(s[19])) {
		t.Fatalf("serial %s is not an RFC 9562 version 8 UUID", a.SerialNumber)
	}
}

func TestEmptyFeedHasEmptyComponents(t *testing.T) {
	got, _ := json.Marshal(Build(nil, Options{Feed: "prod", At: time.Unix(0, 0)}))
	if !bytes.Contains(got, []byte(`"components":[]`)) {
		t.Fatalf("empty inventory should give an empty components array: %s", got)
	}
}
