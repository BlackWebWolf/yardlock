package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var (
	auditor = core.Principal{Subject: "oidc:audrey", Groups: []string{"auditor"}}
	admin   = core.Principal{Subject: "oidc:root", Groups: []string{"admin"}}
)

func newBrowse(t *testing.T) (*env, *browseCatalog) {
	fc := newFakeCatalog()
	bc := &browseCatalog{fakeCatalog: fc}
	for i := 1; i <= 5; i++ {
		f := core.FormatNPM
		if i%2 == 0 {
			f = core.FormatTerraform
		}
		bc.pkgs = append(bc.pkgs, core.Package{ID: core.ID(i), Ref: core.PackageRef{Format: f, Name: fmt.Sprintf("pkg%d", i)},
			Upstream: "https://up.example", CreatedAt: t0})
	}
	bc.pkgs = append(bc.pkgs, core.Package{ID: 6, Ref: core.PackageRef{Format: core.FormatTerraform, Name: "hashicorp/aws"}, Upstream: "u", CreatedAt: t0})
	return newEnvWith(t, Options{Catalog: bc}), bc
}

type pageOut struct {
	Items      []map[string]any `json:"items"`
	NextCursor string           `json:"next_cursor"`
}

func TestSearchPackagesPagination(t *testing.T) {
	e, _ := newBrowse(t)
	var names []string
	cursor := ""
	for pages := 0; ; pages++ {
		if pages > 5 {
			t.Fatal("pagination does not terminate")
		}
		path := "/packages?limit=2"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		res := e.do(asUser(bob), "GET", path, nil)
		if res.status != 200 {
			t.Fatalf("%d %s", res.status, res.body)
		}
		var p pageOut
		res.json(t, &p)
		for _, it := range p.Items {
			names = append(names, it["name"].(string))
		}
		if cursor = p.NextCursor; cursor == "" {
			break
		}
	}
	if len(names) != 6 || names[0] != "pkg1" || names[5] != "hashicorp/aws" {
		t.Fatalf("names %v", names)
	}

	res := e.do(asUser(bob), "GET", "/packages?format=terraform&q=pkg", nil)
	var p pageOut
	res.json(t, &p)
	if len(p.Items) != 2 || p.NextCursor != "" {
		t.Fatalf("filtered %s", res.body)
	}
	if res := e.do(asUser(bob), "GET", "/packages?format=gem", nil, true); res.status != 400 {
		t.Fatalf("bad format %d", res.status)
	}
	if res := e.do(asUser(bob), "GET", "/packages?limit=0", nil, true); res.status != 400 {
		t.Fatalf("bad limit %d", res.status)
	}
	if res := e.do(nil, "GET", "/packages", nil); res.status != 401 {
		t.Fatalf("anonymous %d", res.status)
	}
}

func TestListPackageVersions(t *testing.T) {
	e, bc := newBrowse(t)
	cat := bc.fakeCatalog
	a := cat.addVersion("1.0.0", core.StateApproved)
	b := cat.addVersion("1.1.0", core.StateNeedsReview)
	c := cat.addVersion("1.2.0", core.StateApproved)
	for _, id := range []core.ID{a, b, c} {
		cat.versions[id].PackageID = 1
	}
	cat.approvals[[2]core.ID{3, a}] = true
	cat.approvals[[2]core.ID{2, a}] = true
	cat.approvals[[2]core.ID{2, c}] = true
	bc.aliases = []core.VersionAlias{{PackageID: 1, Alias: "latest", VersionID: c}, {PackageID: 1, Alias: "stable", VersionID: a}}

	type ver struct {
		Version string `json:"version"`
		State   string `json:"state"`
		Feeds   []struct {
			Feed         string  `json:"feed"`
			Active       bool    `json:"active"`
			PromotedFrom *string `json:"promoted_from"`
		} `json:"feeds"`
		Aliases []string       `json:"aliases"`
		Scan    map[string]any `json:"scan"`
	}
	var out struct {
		Items      []ver  `json:"items"`
		NextCursor string `json:"next_cursor"`
	}
	res := e.do(asUser(bob), "GET", "/packages/npm/pkg1/versions", nil)
	if res.status != 200 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	res.json(t, &out)
	if len(out.Items) != 3 || out.Items[0].Version != "1.0.0" || len(out.Items[0].Feeds) != 2 ||
		out.Items[0].Feeds[0].Feed != "staging" || out.Items[0].Feeds[1].PromotedFrom == nil ||
		*out.Items[0].Feeds[1].PromotedFrom != "staging" || out.Items[0].Aliases[0] != "stable" ||
		out.Items[1].Aliases == nil || len(out.Items[1].Feeds) != 0 || out.Items[0].Scan["status"] != "pass" ||
		out.Items[0].Scan["max_severity"] != "low" {
		t.Fatalf("versions %s", res.body)
	}

	for path, want := range map[string]int{
		"?state=approved":              2,
		"?state=approved,needs_review": 3,
		"?feed=prod":                   1,
		"?feed=staging&state=approved": 2,
	} {
		res := e.do(asUser(bob), "GET", "/packages/npm/pkg1/versions"+path, nil)
		var o struct{ Items []ver }
		res.json(t, &o)
		if res.status != 200 || len(o.Items) != want {
			t.Errorf("%s: %d items want %d (%s)", path, len(o.Items), want, res.body)
		}
	}

	res = e.do(asUser(bob), "GET", "/packages/npm/pkg1/versions?limit=2", nil)
	res.json(t, &out)
	if len(out.Items) != 2 || out.NextCursor == "" {
		t.Fatalf("page 1 %s", res.body)
	}
	res = e.do(asUser(bob), "GET", "/packages/npm/pkg1/versions?limit=2&cursor="+out.NextCursor, nil)
	var o2 pageOut
	res.json(t, &o2)
	if len(o2.Items) != 1 || o2.NextCursor != "" {
		t.Fatalf("page 2 %s", res.body)
	}

	if res := e.do(asUser(bob), "GET", "/packages/npm/nope/versions", nil); res.status != 404 {
		t.Fatalf("missing package %d", res.status)
	}
	if res := e.do(asUser(bob), "GET", "/packages/terraform/hashicorp%2Faws/versions", nil); res.status != 200 {
		t.Fatalf("encoded name %d %s", res.status, res.body)
	}
	if res := e.do(asUser(bob), "GET", "/packages/npm/pkg1/versions?feed=nope", nil); res.status != 404 {
		t.Fatalf("missing feed %d", res.status)
	}
	if res := e.do(asUser(bob), "GET", "/packages/npm/pkg1/versions?state=bogus", nil, true); res.status != 400 {
		t.Fatalf("bad state %d", res.status)
	}
}

func TestFeeds(t *testing.T) {
	f := newFixture(t)
	f.cat.feeds[2].PromotionMode = core.PromotionAuto
	res := f.env.do(asUser(bob), "GET", "/feeds", nil)
	var l struct{ Items []map[string]any }
	res.json(t, &l)
	if res.status != 200 || len(l.Items) != 4 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	res = f.env.do(asUser(bob), "GET", "/feeds/prod", nil)
	var prod map[string]any
	res.json(t, &prod)
	if prod["promotes_from"] != "staging" || prod["promotion_mode"] != "auto" ||
		fmt.Sprint(prod["approver_groups"]) != "[prod-approvers]" || prod["default_approval_ttl_seconds"] != float64(365*24*3600) {
		t.Fatalf("prod %v", prod)
	}
	res = f.env.do(asUser(bob), "GET", "/feeds/sandbox", nil)
	var sb map[string]any
	res.json(t, &sb)
	if sb["promotes_from"] != nil || sb["promotion_mode"] != "manual" {
		t.Fatalf("sandbox %v", sb)
	}
	if res := f.env.do(asUser(bob), "GET", "/feeds/nope", nil); res.status != 404 {
		t.Fatalf("missing %d", res.status)
	}
	if res := f.env.do(nil, "GET", "/feeds", nil); res.status != 401 {
		t.Fatalf("anonymous %d", res.status)
	}
}

func TestAuthErrorsAreJSON(t *testing.T) {
	f := newFixture(t)
	res := f.env.do(nil, "GET", "/feeds", nil)
	var e struct{ Code, Message string }
	res.json(t, &e)
	if res.status != 401 || e.Code != "unauthenticated" || e.Message == "" {
		t.Fatalf("%d %s", res.status, res.body)
	}
}

func TestRevokeAuthzMatrix(t *testing.T) {
	both := core.Principal{Subject: "oidc:both", Groups: []string{"prod-approvers", "staging-approvers"}}
	onlyProd := core.Principal{Subject: "oidc:onlyprod", Groups: []string{"prod-approvers"}}
	cases := []struct {
		name    string
		who     caller
		body    any
		invalid bool
		state   core.VersionState
		want    int
		code    string
	}{
		{"approver of all active feeds", asUser(both), map[string]string{"reason": "CVE-2026-1"}, false, core.StateApproved, 200, ""},
		{"approver via token", asToken(both), map[string]string{"reason": "CVE"}, false, core.StateApproved, 200, ""},
		{"approver of one of two feeds", asUser(onlyProd), map[string]string{"reason": "x"}, false, core.StateApproved, 403, "forbidden"},
		{"non-member", asUser(bob), map[string]string{"reason": "x"}, false, core.StateApproved, 403, "forbidden"},
		{"pipeline", asPipeline("77"), map[string]string{"reason": "x"}, false, core.StateApproved, 403, "forbidden"},
		{"anonymous", nil, map[string]string{"reason": "x"}, false, core.StateApproved, 401, "unauthenticated"},
		{"empty reason", asUser(both), map[string]string{"reason": ""}, true, core.StateApproved, 400, "invalid"},
		{"blank reason", asUser(both), map[string]string{"reason": "  "}, false, core.StateApproved, 400, "invalid"},
		{"missing reason", asUser(both), map[string]string{}, true, core.StateApproved, 400, "invalid"},
		{"already revoked", asUser(both), map[string]string{"reason": "x"}, false, core.StateRevoked, 409, "invalid_transition"},
		{"not approved", asUser(both), map[string]string{"reason": "x"}, false, core.StateNeedsReview, 409, "invalid_transition"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			id := f.cat.addVersion("1.0.0", core.StateApproved)
			f.cat.approvals[[2]core.ID{2, id}] = true
			f.cat.approvals[[2]core.ID{3, id}] = true
			f.cat.versions[id].State = c.state
			res := f.env.do(c.who, "POST", "/versions/1/revoke", c.body, c.invalid)
			if res.status != c.want {
				t.Fatalf("status %d want %d: %s", res.status, c.want, res.body)
			}
			if c.want != 200 {
				var e struct{ Code string }
				res.json(t, &e)
				if e.Code != c.code {
					t.Fatalf("code %q want %q", e.Code, c.code)
				}
				if f.cat.versions[id].State != c.state || len(f.hook.decisions) != 0 {
					t.Fatal("denied revoke changed state")
				}
				return
			}
			var v struct {
				State string
				Feeds []struct{ Active bool }
			}
			res.json(t, &v)
			if v.State != "revoked" || len(v.Feeds) != 2 || v.Feeds[0].Active || v.Feeds[1].Active {
				t.Fatalf("revoked %s", res.body)
			}
			if len(f.hook.decisions) != 1 || f.hook.decisions[0].Decision.Kind != core.DecisionRevoke ||
				strings.Join(f.hook.decisions[0].Decision.Feeds, ",") != "staging,prod" {
				t.Fatalf("hook %+v", f.hook.decisions)
			}
		})
	}
}

func TestRevokeUnknownVersionAndCSRF(t *testing.T) {
	f := newFixture(t)
	if res := f.env.do(asUser(carol), "POST", "/versions/9/revoke", map[string]string{"reason": "x"}); res.status != 404 {
		t.Fatalf("unknown %d", res.status)
	}
	id := f.cat.addVersion("1.0.0", core.StateApproved)
	f.cat.approvals[[2]core.ID{3, id}] = true
	noCSRF := func(e *env, r *http.Request) {
		asUser(carol)(e, r)
		r.Header.Del("X-Yardlock-CSRF")
	}
	if res := f.env.do(noCSRF, "POST", "/versions/1/revoke", map[string]string{"reason": "x"}, true); res.status != 403 {
		t.Fatalf("csrf %d", res.status)
	}
}

func TestAuditAuthzAndExport(t *testing.T) {
	log := &fakeAudit{n: 3}
	f := newFixture(t)
	e := newEnvWith(t, Options{Catalog: f.cat, Audit: log})
	cases := []struct {
		name string
		who  caller
		want int
	}{
		{"auditor", asUser(auditor), 200},
		{"admin token", asToken(admin), 200},
		{"approver", asUser(carol), 403},
		{"plain user", asUser(bob), 403},
		{"pipeline", asPipeline("77"), 403},
		{"anonymous", nil, 401},
	}
	for _, c := range cases {
		for _, path := range []string{"/audit/export", "/audit/verify"} {
			if res := e.do(c.who, "GET", path, nil); res.status != c.want {
				t.Errorf("%s %s: %d want %d (%s)", c.name, path, res.status, c.want, res.body)
			}
		}
	}

	res := e.do(asUser(auditor), "GET", "/audit/export?from_seq=2&to_seq=3", nil)
	lines := strings.Split(strings.TrimSpace(string(res.body)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"seq":2`) {
		t.Fatalf("export %q", res.body)
	}
	res = e.do(asUser(auditor), "GET", "/audit/export?from_seq=5", nil)
	if res.status != 200 || len(res.body) != 0 {
		t.Fatalf("empty export %d %q", res.status, res.body)
	}
	if res := e.do(asUser(auditor), "GET", "/audit/export?from_seq=3&to_seq=2", nil); res.status != 400 {
		t.Fatalf("inverted range %d", res.status)
	}
	if res := e.do(asUser(auditor), "GET", "/audit/export?from_seq=0", nil, true); res.status != 400 {
		t.Fatalf("zero seq %d", res.status)
	}

	var v struct {
		OK          bool   `json:"ok"`
		HeadSeq     int64  `json:"head_seq"`
		HeadHash    string `json:"head_hash"`
		FirstBadSeq int64  `json:"first_bad_seq"`
	}
	e.do(asUser(auditor), "GET", "/audit/verify", nil).json(t, &v)
	if !v.OK || v.HeadSeq != 3 || len(v.HeadHash) != 64 || v.FirstBadSeq != 0 {
		t.Fatalf("verify %+v", v)
	}
	log.broken = 2
	e.do(asUser(auditor), "GET", "/audit/verify", nil).json(t, &v)
	if v.OK || v.FirstBadSeq != 2 {
		t.Fatalf("broken %+v", v)
	}
}

func TestAuditGroupsConfigurable(t *testing.T) {
	f := newFixture(t)
	e := newEnvWith(t, Options{Catalog: f.cat, Audit: &fakeAudit{}, AuditGroups: []string{"compliance"}})
	if res := e.do(asUser(auditor), "GET", "/audit/verify", nil); res.status != 403 {
		t.Fatalf("default group still admitted: %d", res.status)
	}
	if res := e.do(asUser(core.Principal{Subject: "oidc:c", Groups: []string{"compliance"}}), "GET", "/audit/verify", nil); res.status != 200 {
		t.Fatalf("configured group: %d", res.status)
	}
	var v struct{ HeadSeq int64 }
	e.do(asUser(core.Principal{Subject: "oidc:c", Groups: []string{"compliance"}}), "GET", "/audit/verify", nil).json(t, &v)
	if v.HeadSeq != 0 {
		t.Fatalf("empty log head %d", v.HeadSeq)
	}
}
