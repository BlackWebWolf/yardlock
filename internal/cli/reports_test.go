package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// reportData backs the SBOM, usage and changes endpoints on the fake.
type reportData struct {
	inventory []catalog.InventoryEntry
	usage     []catalog.UsageRow
	changes   []catalog.Change
	lastUsage catalog.UsageQuery
}

func (f *fakeCatalog) FeedInventory(_ context.Context, feed string, _ time.Time) ([]catalog.InventoryEntry, error) {
	if f.feed(feed).Name == "" {
		return nil, core.ErrNotFound
	}
	return f.reports.inventory, nil
}

func (f *fakeCatalog) PackageUsage(_ context.Context, q catalog.UsageQuery) ([]catalog.UsageRow, error) {
	f.reports.lastUsage = q
	var out []catalog.UsageRow
	for _, u := range f.reports.usage {
		if (len(q.Versions) == 0 || slices.Contains(q.Versions, u.VersionID)) && (q.Feed == "" || q.Feed == u.Feed) {
			out = append(out, u)
		}
	}
	return out, nil
}

func (f *fakeCatalog) FeedChanges(_ context.Context, feed string, _, _ time.Time) ([]catalog.Change, error) {
	if f.feed(feed).Name == "" {
		return nil, core.ErrNotFound
	}
	return f.reports.changes, nil
}

func TestReports(t *testing.T) {
	h := newHarness(t)
	old := h.cat.add(core.FormatNPM, "lodash", "4.17.20", core.StateApproved)
	cur := h.cat.add(core.FormatNPM, "lodash", "4.17.21", core.StateApproved)
	policy := core.Principal{Subject: "system:policy", Display: "policy"}
	h.cat.reports.inventory = []catalog.InventoryEntry{{Version: *h.cat.version(cur), ApprovedAt: t0.Add(-time.Hour),
		Decision: core.Decision{Kind: core.DecisionApprove, Decider: policy}, RequestID: 7, Requester: "Alice"}}
	h.cat.reports.usage = []catalog.UsageRow{
		{VersionID: old, Version: "4.17.20", Feed: "prod", Client: "gitlab:project/1", ClientDisplay: "acme/api", FirstAt: t0.Add(-72 * time.Hour), LastAt: t0.Add(-time.Hour), Pulls: 12},
		{VersionID: cur, Version: "4.17.21", Feed: "prod", Client: "gitlab:project/2", ClientDisplay: "acme/web", FirstAt: t0.Add(-2 * time.Hour), LastAt: t0.Add(-2 * time.Hour), Pulls: 1},
		{VersionID: old, Version: "4.17.20", Feed: "staging", FirstAt: t0.Add(-3 * time.Hour), LastAt: t0.Add(-3 * time.Hour), Pulls: 4},
	}
	v := *h.cat.version(old)
	h.cat.reports.changes = []catalog.Change{
		{At: t0.Add(-5 * time.Hour), Kind: catalog.ChangeApproved, Version: *h.cat.version(cur), Actor: "system:policy", ActorLabel: "policy", RequestID: 7},
		{At: t0.Add(-4 * time.Hour), Kind: catalog.ChangePromoted, Version: v, Actor: "token:bob", ActorLabel: "Bob", SourceFeed: "staging", Reason: "soaked"},
		{At: t0.Add(-time.Hour), Kind: catalog.ChangeRevoked, Version: v, Actor: "token:bob", ActorLabel: "Bob", Reason: "CVE-2021-23337:\ncommand injection"},
	}

	var all strings.Builder
	for _, args := range [][]string{
		{"where-used", "npm", "lodash", "--range", "<4.17.21"},
		{"where-used", "npm", "lodash", "4.17.21", "--feed", "prod", "--since", "2w"},
		{"changes", "--feed", "prod", "--since", "7d"},
		{"changes", "--feed", "prod", "--format", "csv"},
	} {
		all.WriteString("$ yardlock " + strings.Join(args, " ") + "\n" + h.ok("alice", args...) + "\n")
	}
	golden(t, "reports.golden.txt", strings.ReplaceAll(all.String(), h.srv.URL, "http://SERVER"))
	if q := h.cat.reports.lastUsage; q.Feed != "prod" || len(q.Versions) != 1 || q.Versions[0] != cur || !q.Since.Equal(t0.Add(-14*24*time.Hour)) {
		t.Fatalf("usage query %+v", q)
	}

	var doc struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct{ PURL string }
	}
	if err := json.Unmarshal([]byte(h.ok("alice", "sbom", "--feed", "prod")), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BOMFormat != "CycloneDX" || len(doc.Components) != 1 || doc.Components[0].PURL != "pkg:npm/lodash@4.17.21" {
		t.Fatalf("sbom %+v", doc)
	}

	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"sbom"}, ExitUsage},
		{[]string{"sbom", "--feed", "nope"}, ExitNotFound},
		{[]string{"where-used", "npm"}, ExitUsage},
		{[]string{"where-used", "pypi", "x"}, ExitUsage},
		{[]string{"where-used", "npm", "lodash", "1.0.0", "--range", "<2"}, ExitUsage},
		{[]string{"where-used", "npm", "lodash", "--since", "soon"}, ExitInvalid},
		{[]string{"changes", "--feed", "prod", "--format", "xml"}, ExitUsage},
	} {
		if code, _, errw := h.run("alice", tc.args...); code != tc.code {
			t.Errorf("%v: exit %d, want %d (%s)", tc.args, code, tc.code, errw)
		}
	}
}
