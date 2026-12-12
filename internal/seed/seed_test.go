package seed

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/lockfile"
)

var update = flag.Bool("update", false, "rewrite golden files")

var now = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func buildFixture(t *testing.T) *Plan {
	t.Helper()
	p, err := Build(Options{
		Repos: []Repo{
			{Dir: "testdata/repo-a", Name: "repo-a"},
			{Dir: "testdata/repo-b", Name: "repo-b", Feeds: []string{"sandbox", "staging"}},
		},
		Clusters: []Cluster{{
			Name: "prod", File: "testdata/kubectl-pods.json",
			NamespaceFeeds: map[string][]string{"tools": {"sandbox"}},
		}},
		Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func find(t *testing.T, p *Plan, key string) Entry {
	t.Helper()
	for _, e := range p.Entries {
		if fmt.Sprintf("%s:%s@%s", e.Format, e.Package, e.Version) == key {
			return e
		}
	}
	t.Fatalf("entry %s missing", key)
	return Entry{}
}

func locations(e Entry) []string {
	var out []string
	for _, s := range e.Sources {
		out = append(out, s.Kind+" "+s.Location)
	}
	return out
}

const (
	dgDistroless = "sha256:6ec5aa99dc335666e79dc64e4a6c8b89c33a543a1967f5e46e4a0a2d1fd4d4f1"
	dgApp        = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

func TestPlanDedupAndSources(t *testing.T) {
	p := buildFixture(t)
	seen := map[string]bool{}
	for _, e := range p.Entries {
		k := fmt.Sprintf("%s:%s@%s", e.Format, e.Package, e.Version)
		if seen[k] {
			t.Errorf("duplicate entry %s", k)
		}
		seen[k] = true
	}
	want := []string{
		"npm:lodash@4.17.21", "npm:next@15.0.0-rc.1", "npm:ms@2.1.3", "terraform:hashicorp/aws@5.62.0",
		"oci:docker.io/library/node@22", "oci:gcr.io/distroless/static-debian12@" + dgDistroless,
		"oci:ghcr.io/acme/app@v1.2.3", "oci:ghcr.io/acme/app@" + dgApp,
		"oci:docker.io/library/busybox@sha256:" + strings.Repeat("1", 64),
		"oci:docker.io/library/nginx@sha256:" + strings.Repeat("3", 64),
		"oci:docker.io/library/redis@7", "raw:hashicorp/terragrunt@0.99.4",
	}
	if len(p.Entries) != len(want) {
		t.Errorf("got %d entries, want %d", len(p.Entries), len(want))
	}
	for _, k := range want {
		find(t, p, k)
	}
	for _, e := range p.Entries {
		if strings.Contains(e.Package, "ignored") {
			t.Errorf("skipped dir leaked: %s", e.Package)
		}
	}

	if got, want := locations(find(t, p, "npm:lodash@4.17.21")),
		[]string{"repo repo-a/package-lock.json", "repo repo-b/package-lock.json"}; !slices.Equal(got, want) {
		t.Errorf("lodash sources = %v", got)
	}
	if got, want := locations(find(t, p, "oci:gcr.io/distroless/static-debian12@"+dgDistroless)),
		[]string{"cluster prod/shop/pin-1", "repo repo-a/Dockerfile"}; !slices.Equal(got, want) {
		t.Errorf("distroless sources = %v", got)
	}
	if got, want := locations(find(t, p, "oci:ghcr.io/acme/app@"+dgApp)),
		[]string{"cluster prod/shop/web-1", "cluster prod/shop/web-2"}; !slices.Equal(got, want) {
		t.Errorf("app sources = %v", got)
	}
}

func TestFeedMapping(t *testing.T) {
	p := buildFixture(t)
	cases := map[string][]string{
		"npm:lodash@4.17.21":                                    {"sandbox", "staging"},
		"terraform:hashicorp/aws@5.62.0":                        {"staging"},
		"oci:ghcr.io/acme/app@" + dgApp:                         {"prod"},
		"oci:ghcr.io/acme/app@v1.2.3":                           {"sandbox", "staging"},
		"oci:gcr.io/distroless/static-debian12@" + dgDistroless: {"prod", "staging"},
		"oci:docker.io/library/redis@7":                         {"sandbox"},
	}
	for k, want := range cases {
		if got := find(t, p, k).Feeds; !slices.Equal(got, want) {
			t.Errorf("%s feeds = %v, want %v", k, got, want)
		}
	}
}

func TestWarnings(t *testing.T) {
	p := buildFixture(t)
	for _, k := range []string{"oci:docker.io/library/node@22", "oci:ghcr.io/acme/app@v1.2.3", "oci:docker.io/library/redis@7"} {
		if w := find(t, p, k).Warnings; len(w) != 1 || !strings.HasPrefix(w[0], "tag without digest") {
			t.Errorf("%s warnings = %v", k, w)
		}
	}
	if w := find(t, p, "npm:next@15.0.0-rc.1").Warnings; len(w) != 1 || w[0] != "pre-release version" {
		t.Errorf("pre-release warnings = %v", w)
	}
	if w := find(t, p, "oci:ghcr.io/acme/app@"+dgApp).Warnings; len(w) != 0 {
		t.Errorf("digest-pinned image warned: %v", w)
	}
	var arg bool
	for _, w := range p.Warnings {
		arg = arg || (w.Source == "repo-a/Dockerfile" && strings.Contains(w.Message, "ARG"))
	}
	if !arg {
		t.Errorf("unresolvable ARG warning missing: %v", p.Warnings)
	}
}

func TestExpiry(t *testing.T) {
	p := buildFixture(t)
	if want := now.Add(90 * 24 * time.Hour); !p.ExpiresAt.Equal(want) {
		t.Errorf("default expiry = %v, want %v", p.ExpiresAt, want)
	}
	p, err := Build(Options{Expiry: 24 * time.Hour, Now: now})
	if err != nil || !p.ExpiresAt.Equal(now.Add(24*time.Hour)) {
		t.Errorf("custom expiry = %v, %v", p.ExpiresAt, err)
	}
}

func TestBatchesSplitAt500(t *testing.T) {
	p := &Plan{ExpiresAt: now}
	for i := range 1203 {
		p.Entries = append(p.Entries, Entry{Format: core.FormatNPM, Package: fmt.Sprintf("pkg-%d", i), Version: "1.0.0", Feeds: []string{"prod"}})
	}
	p.Entries = append(p.Entries, Entry{Format: core.FormatNPM, Package: "other", Version: "1.0.0", Feeds: []string{"staging"}})
	batches, err := p.Batches("day-one seed")
	if err != nil {
		t.Fatal(err)
	}
	var sizes []int
	for _, b := range batches {
		sizes = append(sizes, len(b.Request.Items))
		if len(b.Request.Items) > lockfile.MaxItems {
			t.Errorf("batch of %d", len(b.Request.Items))
		}
		if b.Request.Reason != "day-one seed" || b.Request.Kind != "seed" || b.Request.ExpiresAt == nil || !b.Request.ExpiresAt.Equal(now) {
			t.Errorf("request = %+v", b.Request)
		}
	}
	if !slices.Equal(sizes, []int{500, 500, 203, 1}) {
		t.Errorf("sizes = %v", sizes)
	}
	if _, err := p.Batches(" "); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("empty justification: %v", err)
	}
}

func TestBatchesTarget(t *testing.T) {
	p := &Plan{ExpiresAt: now, Target: "staging", Entries: []Entry{
		{Format: core.FormatNPM, Package: "a", Version: "1.0.0", Feeds: []string{"prod"}},
		{Format: core.FormatNPM, Package: "b", Version: "1.0.0", Feeds: []string{"staging"}},
	}}
	batches, err := p.Batches("seed")
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 1 || batches[0].Request.Target != "staging" || !slices.Equal(batches[0].Request.Feeds, []string{"staging"}) {
		t.Fatalf("batches = %+v", batches)
	}
}

func TestBadClusterFile(t *testing.T) {
	f := t.TempDir() + "/pods.json"
	if err := os.WriteFile(f, []byte(`[1]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Build(Options{Clusters: []Cluster{{File: f}}}); err == nil {
		t.Error("want error")
	}
}

func TestReportGolden(t *testing.T) {
	p := buildFixture(t)
	var md bytes.Buffer
	if err := p.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	const golden = "testdata/report.golden.md"
	if *update {
		if err := os.WriteFile(golden, md.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(md.Bytes(), want) {
		t.Errorf("report differs from %s:\n%s", golden, md.String())
	}
	var js bytes.Buffer
	if err := p.WriteJSON(&js); err != nil || !strings.Contains(js.String(), `"format": "npm"`) {
		t.Errorf("json: %v %s", err, js.String())
	}
}
