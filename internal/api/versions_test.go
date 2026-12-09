package api

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// The local stack's personas: alice only requests, bob approves sandbox and staging, carol prod.
var (
	devAlice     = core.Principal{Subject: "oidc:alice", Groups: []string{"developers"}}
	stagingBob   = core.Principal{Subject: "oidc:bob", Groups: []string{"sandbox-approvers", "staging-approvers"}}
	prodApprover = core.Principal{Subject: "oidc:carol", Groups: []string{"prod-approvers"}}
)

// structureCatalog adds OCI structure and scan runs to browseCatalog.
type structureCatalog struct {
	*browseCatalog
	meta map[core.ID]catalog.VersionMeta
	runs map[core.ID][]catalog.ScanRun
}

func (s *structureCatalog) VersionMeta(_ context.Context, ids []core.ID) (map[core.ID]catalog.VersionMeta, error) {
	out := map[core.ID]catalog.VersionMeta{}
	for _, id := range ids {
		if m, ok := s.meta[id]; ok {
			out[id] = m
		}
	}
	return out, nil
}

func (s *structureCatalog) ListScanRuns(_ context.Context, id core.ID) ([]catalog.ScanRun, error) {
	return s.runs[id], nil
}

func (s *structureCatalog) ListVersions(ctx context.Context, fl core.VersionFilter) ([]core.Version, string, error) {
	all, _, err := s.browseCatalog.ListVersions(ctx, core.VersionFilter{PackageID: fl.PackageID, States: fl.States, Feed: fl.Feed, Page: core.Page{Limit: 1000}})
	if fl.ExcludeChildren {
		all = slices.DeleteFunc(all, func(v core.Version) bool { return s.meta[v.ID].ParentID != 0 })
	}
	p, next, _ := page(all, fl.Page)
	return p, next, err
}

func newStructure(t *testing.T, o Options) (*env, *structureCatalog) {
	t.Helper()
	fc := newFakeCatalog()
	sc := &structureCatalog{browseCatalog: &browseCatalog{fakeCatalog: fc}, meta: map[core.ID]catalog.VersionMeta{}, runs: map[core.ID][]catalog.ScanRun{}}
	sc.pkgs = []core.Package{{ID: 1, Ref: core.PackageRef{Format: core.FormatOCI, Name: "docker.io/library/ruby"}, Upstream: "https://registry-1.docker.io", CreatedAt: t0}}
	o.Catalog = sc
	return newEnvWith(t, o), sc
}

func (s *structureCatalog) addOCI(seed int, state core.VersionState) core.ID {
	id := s.addVersion(fmt.Sprintf("sha256:%064x", seed), state)
	v := s.versions[id]
	v.Ref, v.PackageID, v.Digest = s.pkgs[0].Ref, 1, core.Digest(v.Name)
	return id
}

type versionOut struct {
	ID                int64      `json:"id"`
	Version           string     `json:"version"`
	DisplayVersion    string     `json:"display_version"`
	Tags              []string   `json:"tags"`
	ParentID          *int64     `json:"parent_id"`
	PublishedAt       *time.Time `json:"published_at"`
	PublishedAtSource *string    `json:"published_at_source"`
	Platforms         []struct {
		OS, Arch, Variant, Digest string
		VersionID                 int64 `json:"version_id"`
	} `json:"platforms"`
	Actions struct {
		PromoteTo  []string `json:"promote_to"`
		RequestFor []string `json:"request_for"`
	} `json:"actions"`
}

func listVersions(t *testing.T, e *env, who caller, query string) []versionOut {
	t.Helper()
	res := e.do(who, "GET", "/packages/oci/docker.io%2Flibrary%2Fruby/versions"+query, nil)
	if res.status != 200 {
		t.Fatalf("%s: %d %s", query, res.status, res.body)
	}
	var out struct{ Items []versionOut }
	res.json(t, &out)
	return out.Items
}

func TestListVersionsOCIStructure(t *testing.T) {
	e, sc := newStructure(t, Options{})
	idx := sc.addOCI(1, core.StateApproved)
	amd, arm, att := sc.addOCI(2, core.StateDiscovered), sc.addOCI(3, core.StateDiscovered), sc.addOCI(4, core.StateDiscovered)
	loose := sc.addOCI(5, core.StateNeedsReview)
	created := t0.Add(-48 * time.Hour)
	sc.meta[idx] = catalog.VersionMeta{ConfigCreated: &created, Platforms: []catalog.IndexChild{
		{VersionID: amd, Digest: sc.versions[amd].Digest, OS: "linux", Arch: "amd64"},
		{VersionID: arm, Digest: sc.versions[arm].Digest, OS: "linux", Arch: "arm64", Variant: "v8"},
		{VersionID: att, Digest: sc.versions[att].Digest, OS: "unknown", Arch: "unknown"},
	}}
	for _, c := range []core.ID{amd, arm, att} {
		sc.meta[c] = catalog.VersionMeta{ParentID: idx}
	}
	published := t0.Add(-time.Hour)
	sc.versions[loose].UpstreamPublishedAt = &published
	sc.aliases = []core.VersionAlias{{PackageID: 1, Alias: "4.1.0-preview2-slim-trixie", VersionID: idx}, {PackageID: 1, Alias: "4.1-slim", VersionID: idx}}

	items := listVersions(t, e, asUser(devAlice), "")
	if len(items) != 2 || items[0].ID != int64(idx) || items[1].ID != int64(loose) {
		t.Fatalf("children not hidden: %+v", items)
	}
	ix := items[0]
	if ix.DisplayVersion != "4.1-slim" || !slices.Equal(ix.Tags, []string{"4.1-slim", "4.1.0-preview2-slim-trixie"}) || ix.ParentID != nil {
		t.Fatalf("index tags %+v", ix)
	}
	if len(ix.Platforms) != 2 || ix.Platforms[1].Arch != "arm64" || ix.Platforms[1].Variant != "v8" || ix.Platforms[0].VersionID != int64(amd) {
		t.Fatalf("platforms %+v", ix.Platforms)
	}
	if ix.PublishedAt == nil || !ix.PublishedAt.Equal(created) || *ix.PublishedAtSource != "image_config" {
		t.Fatalf("index published %+v", ix)
	}
	lv := items[1]
	if lv.DisplayVersion != "sha256:"+fmt.Sprintf("%064x", 5)[:12] || len(lv.Tags) != 0 || *lv.PublishedAtSource != "registry" {
		t.Fatalf("untagged version %+v", lv)
	}

	all := listVersions(t, e, asUser(devAlice), "?include_children=true")
	if len(all) != 5 || all[1].ParentID == nil || *all[1].ParentID != int64(idx) || all[1].PublishedAtSource != nil {
		t.Fatalf("include_children %+v", all)
	}
	if res := e.do(asUser(devAlice), "GET", "/packages/oci/docker.io%2Flibrary%2Fruby/versions?include_children=maybe", nil, true); res.status != 400 {
		t.Fatalf("bad include_children %d", res.status)
	}
}

func TestVersionActions(t *testing.T) {
	e, sc := newStructure(t, Options{ProtectedRefFeeds: []string{"staging", "prod"}})
	inSandbox := sc.addOCI(1, core.StateApproved)
	inStaging := sc.addOCI(2, core.StateApproved)
	pending := sc.addOCI(3, core.StateNeedsReview)
	revoked := sc.addOCI(4, core.StateRevoked)
	sc.approvals[[2]core.ID{1, inSandbox}] = true
	sc.approvals[[2]core.ID{1, inStaging}] = true
	sc.approvals[[2]core.ID{2, inStaging}] = true

	type want struct{ promote, request []string }
	for name, c := range map[string]struct {
		who  caller
		want map[core.ID]want
	}{
		"alice requests only": {asUser(devAlice), map[core.ID]want{
			inSandbox: {nil, []string{"staging", "prod", "locked"}}, inStaging: {nil, []string{"prod", "locked"}},
			pending: {nil, []string{"sandbox", "staging", "prod", "locked"}}, revoked: {nil, nil}}},
		"bob promotes sandbox to staging": {asUser(stagingBob), map[core.ID]want{
			inSandbox: {[]string{"staging"}, []string{"staging", "prod", "locked"}}, inStaging: {nil, []string{"prod", "locked"}}}},
		"carol promotes staging to prod": {asUser(prodApprover), map[core.ID]want{
			inSandbox: {nil, []string{"staging", "prod", "locked"}}, inStaging: {[]string{"prod"}, []string{"prod", "locked"}}}},
		"unprotected pipeline": {asPipelineRef("feature/x", false), map[core.ID]want{
			inSandbox: {nil, []string{"staging", "prod", "locked"}}, inStaging: {nil, []string{"prod", "locked"}}}},
		"protected pipeline": {asPipelineRef("main", true), map[core.ID]want{
			inSandbox: {[]string{"staging"}, []string{"staging", "prod", "locked"}}, inStaging: {[]string{"prod"}, []string{"prod", "locked"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, v := range listVersions(t, e, c.who, "") {
				w, ok := c.want[core.ID(v.ID)]
				if !ok {
					continue
				}
				if !slices.Equal(v.Actions.PromoteTo, orEmpty(w.promote)) || !slices.Equal(v.Actions.RequestFor, orEmpty(w.request)) {
					t.Errorf("version %d: promote_to %v request_for %v, want %v %v", v.ID, v.Actions.PromoteTo, v.Actions.RequestFor, w.promote, w.request)
				}
			}
		})
	}

	expired := t0.Add(-time.Minute)
	sc.versions[inSandbox].ExpiresAt = &expired
	for _, v := range listVersions(t, e, asUser(stagingBob), "") {
		if core.ID(v.ID) == inSandbox && len(v.Actions.PromoteTo) != 0 {
			t.Fatalf("expired version promotable: %v", v.Actions.PromoteTo)
		}
		// Its sandbox row is unrevoked but serves nothing, so sandbox can be requested again.
		if core.ID(v.ID) == inSandbox && !slices.Equal(v.Actions.RequestFor, []string{"sandbox", "staging", "prod", "locked"}) {
			t.Fatalf("expired version request_for: %v", v.Actions.RequestFor)
		}
	}
}

func TestVersionScans(t *testing.T) {
	e, sc := newStructure(t, Options{VerifyScan: func(s core.ScanVerdict) bool { return s.KeyID == "ed25519:good" }})
	id := sc.addOCI(1, core.StateQuarantined)
	other := sc.addOCI(2, core.StateQuarantined)
	signed := func(v core.ScanVerdict, key string) core.ScanVerdict {
		v.VersionID, v.KeyID, v.SignedAt, v.Signature = id, key, t0, []byte("sig")
		v.StartedAt, v.FinishedAt = t0, t0.Add(time.Minute)
		return v
	}
	sc.runs[id] = []catalog.ScanRun{
		{ID: 10, Verdict: signed(core.ScanVerdict{Scanner: "combined", Status: core.VerdictError,
			Summary: "trivy: open /var/lib/yardlock/scan/run-123/db/trivy.db: permission denied (cmd=/usr/local/bin/trivy)"}, "ed25519:good")},
		{ID: 11, Verdict: signed(core.ScanVerdict{Scanner: "combined", Status: core.VerdictWarn, Findings: []core.Finding{
			{ID: "CVE-2026-0001", Severity: core.SeverityLow, Title: "zlib1g@1:1.3-3: small leak", FixedIn: "1:1.3-4"},
			{ID: "CVE-2026-0002", Severity: core.SeverityHigh, Title: "@scope/pkg@1.2.3: prototype pollution", URL: "https://osv.dev/CVE-2026-0002"},
			{ID: "npm-install-script", Severity: core.SeverityMedium, Title: "Install script in package.json"},
		}}, "ed25519:forged")},
	}
	sc.runs[other] = []catalog.ScanRun{{ID: 12, Verdict: core.ScanVerdict{VersionID: other, Scanner: "osv", Status: core.VerdictPass, StartedAt: t0, FinishedAt: t0}}}

	type finding struct {
		ID, Severity, Title, Package string
		Installed                    string `json:"installed_version"`
		Fixed                        string `json:"fixed_version"`
		URL                          string
	}
	var out struct {
		Items []struct {
			ID             int64          `json:"id"`
			Status         string         `json:"status"`
			SignatureValid bool           `json:"signature_valid"`
			KeyID          *string        `json:"key_id"`
			Counts         map[string]int `json:"severity_counts"`
			Total          int            `json:"findings_total"`
			Findings       []finding      `json:"findings"`
			Next           string         `json:"findings_next_cursor"`
			Error          *string        `json:"error"`
		}
		NextCursor string `json:"next_cursor"`
	}
	path := "/versions/" + itoa(int64(id)) + "/scans"
	res := e.do(asUser(bob), "GET", path+"?findings_limit=2", nil)
	if res.status != 200 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	res.json(t, &out)
	if len(out.Items) != 2 || out.Items[0].ID != 11 || out.Items[1].ID != 10 {
		t.Fatalf("not newest first: %s", res.body)
	}
	warn, failed := out.Items[0], out.Items[1]
	if warn.SignatureValid || !failed.SignatureValid || *warn.KeyID != "ed25519:forged" {
		t.Fatalf("signature_valid: %s", res.body)
	}
	if warn.Total != 3 || warn.Counts["high"] != 1 || warn.Counts["medium"] != 1 || warn.Counts["low"] != 1 || warn.Counts["critical"] != 0 ||
		len(warn.Findings) != 2 || warn.Next != "2" || warn.Error != nil {
		t.Fatalf("warn run: %s", res.body)
	}
	if f := warn.Findings[0]; f.ID != "CVE-2026-0002" || f.Package != "@scope/pkg" || f.Installed != "1.2.3" || f.Title != "prototype pollution" {
		t.Fatalf("first finding %+v", f)
	}
	if f := warn.Findings[1]; f.Package != "" || f.Title != "Install script in package.json" {
		t.Fatalf("heuristic finding %+v", f)
	}
	if failed.Error == nil || *failed.Error != "trivy: open …/trivy.db: permission denied (cmd=…/trivy)" {
		t.Fatalf("error not sanitised: %v", *failed.Error)
	}

	var fp struct {
		Items      []finding
		NextCursor string `json:"next_cursor"`
	}
	res = e.do(asUser(bob), "GET", path+"/11/findings?cursor="+warn.Next, nil)
	res.json(t, &fp)
	if res.status != 200 || len(fp.Items) != 1 || fp.Items[0].Package != "zlib1g" || fp.Items[0].Installed != "1:1.3-3" || fp.Items[0].Fixed != "1:1.3-4" || fp.NextCursor != "" {
		t.Fatalf("findings page: %d %s", res.status, res.body)
	}
	res = e.do(asUser(bob), "GET", path+"?limit=1", nil)
	res.json(t, &out)
	if len(out.Items) != 1 || out.NextCursor != "11" {
		t.Fatalf("run paging: %s", res.body)
	}
	res = e.do(asUser(bob), "GET", path+"?limit=1&cursor="+out.NextCursor, nil)
	out.NextCursor = ""
	res.json(t, &out)
	if len(out.Items) != 1 || out.Items[0].ID != 10 || out.NextCursor != "" {
		t.Fatalf("second run page: %s", res.body)
	}
	if res := e.do(asUser(bob), "GET", path+"/12/findings", nil); res.status != 404 {
		t.Fatalf("other version's run: %d", res.status)
	}
	if res := e.do(asUser(bob), "GET", "/versions/999/scans", nil); res.status != 404 {
		t.Fatalf("unknown version: %d", res.status)
	}
	if res := e.do(nil, "GET", path, nil); res.status != 401 {
		t.Fatalf("anonymous: %d", res.status)
	}
	if res := e.do(asUser(bob), "GET", path+"?findings_limit=501", nil, true); res.status != 400 {
		t.Fatalf("findings_limit: %d", res.status)
	}
}
