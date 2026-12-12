package api

import (
	"context"
	"encoding/csv"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3filter"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

func init() {
	openapi3filter.RegisterBodyDecoder("application/vnd.cyclonedx+json", openapi3filter.JSONBodyDecoder)
	openapi3filter.RegisterBodyDecoder("text/csv", openapi3filter.PlainBodyDecoder)
}

// complianceCatalog adds canned report data to the fake catalog.
type complianceCatalog struct {
	*fakeCatalog
	inventory []catalog.InventoryEntry
	usage     []catalog.UsageRow
	changes   []catalog.Change
	lastUsage catalog.UsageQuery
	window    [2]time.Time
}

func (c *complianceCatalog) FeedInventory(_ context.Context, feed string, _ time.Time) ([]catalog.InventoryEntry, error) {
	if feed != "prod" {
		return nil, core.ErrNotFound
	}
	return c.inventory, nil
}

func (c *complianceCatalog) PackageUsage(_ context.Context, q catalog.UsageQuery) ([]catalog.UsageRow, error) {
	c.lastUsage = q
	return c.usage, nil
}

func (c *complianceCatalog) FeedChanges(_ context.Context, feed string, since, until time.Time) ([]catalog.Change, error) {
	if feed != "prod" {
		return nil, core.ErrNotFound
	}
	c.window = [2]time.Time{since, until}
	return c.changes, nil
}

var reportNow = time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)

func newComplianceEnv(t *testing.T) (*env, *complianceCatalog) {
	t.Helper()
	fc := newFakeCatalog()
	fc.addVersion("4.17.20", core.StateApproved)
	fc.addVersion("4.17.21", core.StateApproved)
	cc := &complianceCatalog{fakeCatalog: fc}
	v := *fc.versions[1]
	v.Digest = core.Digest("sha512:" + strings.Repeat("ab", 64))
	cc.inventory = []catalog.InventoryEntry{{Version: v, ApprovedAt: reportNow.Add(-time.Hour), RequestID: 7, Requester: "Alice",
		Decision: core.Decision{Kind: core.DecisionApprove, Decider: core.Principal{Subject: "system:policy", Display: "policy"}}}}
	cc.usage = []catalog.UsageRow{
		{VersionID: 1, Version: "4.17.20", Feed: "prod", Client: "gitlab:project/1", ClientDisplay: "acme/api", FirstAt: reportNow.Add(-48 * time.Hour), LastAt: reportNow.Add(-time.Hour), Pulls: 12},
		{VersionID: 2, Version: "4.17.21", Feed: "prod", Client: "gitlab:project/2", FirstAt: reportNow.Add(-2 * time.Hour), LastAt: reportNow.Add(-2 * time.Hour), Pulls: 1},
		{VersionID: 1, Version: "4.17.20", Feed: "staging", FirstAt: reportNow.Add(-3 * time.Hour), LastAt: reportNow.Add(-3 * time.Hour), Pulls: 4},
	}
	cc.changes = []catalog.Change{
		{At: reportNow.Add(-2 * time.Hour), Kind: catalog.ChangeApproved, Version: v, Actor: "system:policy", ActorLabel: "policy", RequestID: 7},
		{At: reportNow.Add(-time.Hour), Kind: catalog.ChangeRevoked, Version: v, Actor: "oidc:carol", ActorLabel: "Carol", Reason: "=HYPERLINK(\"x\")"},
	}
	e := newEnvWith(t, Options{Catalog: cc, Now: func() time.Time { return reportNow }, PublicURL: "https://yardlock.example.com/"})
	return e, cc
}

func TestFeedSBOM(t *testing.T) {
	e, _ := newComplianceEnv(t)
	res := e.do(asUser(bob), "GET", "/feeds/prod/sbom", nil)
	if res.status != 200 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	var doc struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			PURL       string `json:"purl"`
			Properties []struct{ Name, Value string }
		}
	}
	res.json(t, &doc)
	if doc.BOMFormat != "CycloneDX" || len(doc.Components) != 1 || doc.Components[0].PURL != "pkg:npm/pkg@4.17.20" {
		t.Fatalf("sbom %s", res.body)
	}
	if !strings.Contains(string(res.body), `"https://yardlock.example.com/requests/7"`) {
		t.Fatalf("request link missing: %s", res.body)
	}
	if res := e.do(asUser(bob), "GET", "/feeds/nope/sbom", nil); res.status != 404 {
		t.Fatalf("unknown feed %d", res.status)
	}
	if res := e.do(nil, "GET", "/feeds/prod/sbom", nil); res.status != 401 {
		t.Fatalf("anonymous %d", res.status)
	}
}

func TestPackageUsage(t *testing.T) {
	e, cc := newComplianceEnv(t)
	var out struct {
		Clients int
		Items   []struct {
			Version    string
			Feed       string
			Client     *string
			ClientName *string `json:"client_name"`
			Pulls      int
		}
	}
	res := e.do(asUser(bob), "GET", "/packages/npm/pkg/usage?since=7d", nil)
	res.json(t, &out)
	if res.status != 200 || len(out.Items) != 3 || out.Clients != 3 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if n := out.Items[0].ClientName; n == nil || *n != "acme/api" {
		t.Fatalf("display name not used: %s", res.body)
	}
	if n := out.Items[1].ClientName; n == nil || *n != "gitlab:project/2" {
		t.Fatalf("subject fallback: %s", res.body)
	}
	if out.Items[2].Client != nil {
		t.Fatalf("anonymous client should be null: %s", res.body)
	}
	if want := reportNow.Add(-7 * 24 * time.Hour); !cc.lastUsage.Since.Equal(want) {
		t.Fatalf("query %+v", cc.lastUsage)
	}

	res = e.do(asUser(bob), "GET", "/packages/npm/pkg/usage?range="+url.QueryEscape("<4.17.21"), nil)
	res.json(t, &out)
	if len(out.Items) != 2 || out.Items[0].Version != "4.17.20" || out.Items[1].Version != "4.17.20" {
		t.Fatalf("range %s", res.body)
	}

	_ = e.do(asUser(bob), "GET", "/packages/npm/pkg/usage?version=4.17.21&feed=prod", nil)
	if len(cc.lastUsage.Versions) != 1 || cc.lastUsage.Versions[0] != 2 || cc.lastUsage.Feed != "prod" {
		t.Fatalf("version filter %+v", cc.lastUsage)
	}
	for _, bad := range []string{"?range=" + url.QueryEscape("not a range"), "?since=yesterday"} {
		if res := e.do(asUser(bob), "GET", "/packages/npm/pkg/usage"+bad, nil, true); res.status != 400 {
			t.Fatalf("%s: %d", bad, res.status)
		}
	}
	if res := e.do(asUser(bob), "GET", "/packages/npm/pkg/usage?version=9.9.9", nil); res.status != 404 {
		t.Fatalf("unknown version %d", res.status)
	}
	if res := e.do(asUser(bob), "GET", "/packages/npm/nope/usage", nil); res.status != 404 {
		t.Fatalf("unknown package %d", res.status)
	}
}

func TestFeedChanges(t *testing.T) {
	e, cc := newComplianceEnv(t)
	var out struct {
		Items []struct {
			Change     string
			ActorName  *string `json:"actor_name"`
			RequestURL string  `json:"request_url"`
		}
	}
	res := e.do(asUser(bob), "GET", "/feeds/prod/changes", nil)
	res.json(t, &out)
	if res.status != 200 || len(out.Items) != 2 || out.Items[0].Change != "approved" ||
		out.Items[0].RequestURL != "https://yardlock.example.com/requests/7" || *out.Items[1].ActorName != "Carol" {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if want := reportNow.Add(-30 * 24 * time.Hour); !cc.window[0].Equal(want) || !cc.window[1].Equal(reportNow) {
		t.Fatalf("default window %v", cc.window)
	}

	res = e.do(asUser(bob), "GET", "/feeds/prod/changes?format=csv&since=2026-11-01&until=2026-12-01", nil)
	if res.status != 200 || !strings.HasPrefix(res.header.Get("Content-Type"), "text/csv") {
		t.Fatalf("%d %s", res.status, res.body)
	}
	rows, err := csv.NewReader(strings.NewReader(string(res.body))).ReadAll()
	noErr(t, err)
	if len(rows) != 3 || rows[0][0] != "at" || rows[1][6] != "policy" || rows[1][8] != "https://yardlock.example.com/requests/7" {
		t.Fatalf("csv %q", rows)
	}
	if rows[2][7] != `'=HYPERLINK("x")` {
		t.Fatalf("formula not neutralised: %q", rows[2][7])
	}
	if !cc.window[0].Equal(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("since date %v", cc.window[0])
	}
	if res := e.do(asUser(bob), "GET", "/feeds/prod/changes?since=1d&until=2d", nil); res.status != 400 {
		t.Fatalf("inverted window %d", res.status)
	}
	if res := e.do(asUser(bob), "GET", "/feeds/nope/changes", nil); res.status != 404 {
		t.Fatalf("unknown feed %d", res.status)
	}
}

func TestParseAge(t *testing.T) {
	for in, want := range map[string]time.Duration{"90d": 90 * 24 * time.Hour, "2w": 14 * 24 * time.Hour, "12h": 12 * time.Hour, "0d": 0} {
		if got, err := ParseAge(in); err != nil || got != want {
			t.Errorf("%s = %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "d", "-1d", "1y", "soon"} {
		if _, err := ParseAge(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}
