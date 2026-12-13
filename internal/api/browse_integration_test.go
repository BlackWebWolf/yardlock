//go:build integration

package api

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

func TestBrowseAndRevokeWithCatalog(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	noErr(t, err)
	t.Cleanup(pool.Close)
	noErr(t, catalog.Migrate(ctx, pool))
	_, err = pool.Exec(ctx, `UPDATE feeds SET approver_groups = '{prod-approvers}', promotes_from = NULL WHERE name = 'prod'`)
	noErr(t, err)

	cat := catalog.New(pool, catalog.WithAudit(audit.AppendTx))
	ref := core.PackageRef{Format: core.FormatNPM, Name: "lodash"}
	pkg, err := cat.UpsertPackage(ctx, ref, "https://registry.npmjs.org")
	noErr(t, err)
	_, err = cat.UpsertPackage(ctx, core.PackageRef{Format: core.FormatTerraform, Name: "hashicorp/aws"}, "https://registry.terraform.io")
	noErr(t, err)
	var ids []core.ID
	for _, name := range []string{"4.17.20", "4.17.21", "4.17.22"} {
		v, err := cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: name})
		noErr(t, err)
		for _, to := range []core.VersionState{core.StateRequested, core.StateQuarantined, core.StateNeedsReview} {
			v, err = cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: v.State, To: to, Actor: core.SystemPrincipal})
			noErr(t, err)
		}
		ids = append(ids, v.ID)
	}
	noErr(t, cat.SetAlias(ctx, core.VersionAlias{PackageID: pkg.ID, Alias: "latest", VersionID: ids[1]}))

	e := newEnvWith(t, Options{Catalog: cat, Audit: audit.New(pool)})
	res := e.do(asUser(alice), "POST", "/requests", map[string]any{
		"items": []any{map[string]string{"format": "npm", "package": "lodash", "version": "4.17.21"}},
		"feeds": []string{"prod"}, "reason": "needed"})
	if res.status != 201 {
		t.Fatalf("create: %d %s", res.status, res.body)
	}
	var r reqOut
	res.json(t, &r)
	if res := decide2(e, asUser(carol), r.ID, map[string]any{"kind": "approve", "reason": "fine"}); res.status != 200 {
		t.Fatalf("approve: %d %s", res.status, res.body)
	}

	var pk pageOut
	e.do(asUser(bob), "GET", "/packages?limit=1", nil).json(t, &pk)
	if len(pk.Items) != 1 || pk.NextCursor == "" {
		t.Fatalf("packages %+v", pk)
	}
	first := pk.Items[0]["name"]
	e.do(asUser(bob), "GET", "/packages?limit=1&cursor="+pk.NextCursor, nil).json(t, &pk)
	if len(pk.Items) != 1 || pk.Items[0]["name"] == first {
		t.Fatalf("packages page 2 %+v", pk)
	}
	e.do(asUser(bob), "GET", "/packages?format=terraform", nil).json(t, &pk)
	if len(pk.Items) != 1 || pk.Items[0]["name"] != "hashicorp/aws" {
		t.Fatalf("terraform filter %+v", pk)
	}

	type ver struct {
		ID      int64    `json:"id"`
		Version string   `json:"version"`
		State   string   `json:"state"`
		Aliases []string `json:"aliases"`
		Feeds   []struct {
			Feed   string `json:"feed"`
			Active bool   `json:"active"`
		} `json:"feeds"`
	}
	var vs struct{ Items []ver }
	res = e.do(asUser(bob), "GET", "/packages/npm/lodash/versions", nil)
	res.json(t, &vs)
	if res.status != 200 || len(vs.Items) != 3 {
		t.Fatalf("versions %d %s", res.status, res.body)
	}
	var approved *ver
	for i, v := range vs.Items {
		if v.Version == "4.17.21" {
			approved = &vs.Items[i]
		}
	}
	if approved == nil || approved.State != "approved" || len(approved.Feeds) != 1 || approved.Feeds[0].Feed != "prod" ||
		!approved.Feeds[0].Active || len(approved.Aliases) != 1 || approved.Aliases[0] != "latest" {
		t.Fatalf("approved version %+v", approved)
	}
	res = e.do(asUser(bob), "GET", "/packages/npm/lodash/versions?feed=prod&state=approved", nil)
	res.json(t, &vs)
	if len(vs.Items) != 1 {
		t.Fatalf("feed filter %s", res.body)
	}

	revoke := "/versions/" + itoa(approved.ID) + "/revoke"
	if res := e.do(asUser(bob), "POST", revoke, map[string]string{"reason": "CVE"}); res.status != 403 {
		t.Fatalf("non-approver revoke %d", res.status)
	}
	res = e.do(asUser(carol), "POST", revoke, map[string]string{"reason": "CVE-2026-1"})
	if res.status != 200 {
		t.Fatalf("revoke %d %s", res.status, res.body)
	}
	var rv ver
	res.json(t, &rv)
	if rv.State != "revoked" || len(rv.Feeds) != 1 || rv.Feeds[0].Active {
		t.Fatalf("revoked %+v", rv)
	}
	if res := e.do(asUser(carol), "POST", revoke, map[string]string{"reason": "again"}); res.status != 409 {
		t.Fatalf("second revoke %d", res.status)
	}

	var f struct{ Items []map[string]any }
	e.do(asUser(bob), "GET", "/feeds", nil).json(t, &f)
	if len(f.Items) != 3 {
		t.Fatalf("feeds %v", f.Items)
	}
	if res := e.do(asUser(bob), "GET", "/audit/verify", nil); res.status != 403 {
		t.Fatalf("audit non-auditor %d", res.status)
	}
	var vr struct {
		OK      bool  `json:"ok"`
		HeadSeq int64 `json:"head_seq"`
	}
	e.do(asUser(auditor), "GET", "/audit/verify", nil).json(t, &vr)
	if !vr.OK || vr.HeadSeq < 5 {
		t.Fatalf("verify %+v", vr)
	}
	if res := e.do(asUser(auditor), "GET", "/audit/export?from_seq=1&to_seq=3", nil); res.status != 200 {
		t.Fatalf("export %d", res.status)
	}

	noErr(t, cat.LogPull(ctx, core.PullRecord{Feed: "prod", VersionID: ids[0], Client: "gitlab:project/1", Served: true}))
	noErr(t, cat.LogBlocked(ctx, core.BlockedRecord{Feed: "prod", Ref: ref, Version: "4.17.20", Client: "oidc:bob"}))
	noErr(t, cat.SaveScan(ctx, ids[0], core.ScanVerdict{Scanner: "osv", Status: core.VerdictFail,
		Findings: []core.Finding{{ID: "CVE-1", Severity: core.SeverityHigh}}}))
	if res := e.do(asUser(bob), "GET", "/packages/npm/lodash", nil); res.status != 200 {
		t.Fatalf("get package %d %s", res.status, res.body)
	}
	var pv pageOut
	e.do(asUser(bob), "GET", "/packages/npm/lodash/versions", nil).json(t, &pv)
	if lp, _ := pv.Items[0]["last_pulled"].(map[string]any); lp == nil || lp["principal"] != "gitlab:project/1" {
		t.Fatalf("last_pulled %+v", pv.Items[0])
	}
	for _, path := range []string{"/stats/blocked?feed=prod", "/stats/scans?status=fail,error", "/stats/expiring?within=3650d"} {
		var st struct{ Items []map[string]any }
		res := e.do(asUser(bob), "GET", path, nil)
		res.json(t, &st)
		if res.status != 200 || (path != "/stats/expiring?within=3650d" && len(st.Items) != 1) {
			t.Fatalf("%s: %d %s", path, res.status, res.body)
		}
	}
	e.do(asUser(auditor), "GET", "/audit/events?type=decision.revoke", nil).json(t, &pv)
	if len(pv.Items) != 1 {
		t.Fatalf("audit events %+v", pv)
	}
}
