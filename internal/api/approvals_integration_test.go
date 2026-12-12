//go:build integration

package api

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

func TestQueuePromotableFeedFilterRealCatalog(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	noErr(t, err)
	t.Cleanup(pool.Close)
	noErr(t, catalog.Migrate(ctx, pool))
	_, err = pool.Exec(ctx, `UPDATE feeds SET approver_groups = '{prod-approvers}' WHERE name = 'prod'`)
	noErr(t, err)
	_, err = pool.Exec(ctx, `UPDATE feeds SET approver_groups = '{staging-approvers}', promotes_from = NULL WHERE name = 'staging'`)
	noErr(t, err)

	cat := catalog.New(pool, catalog.WithAudit(audit.AppendTx))
	ref := core.PackageRef{Format: core.FormatNPM, Name: "lodash"}
	_, err = cat.UpsertPackage(ctx, ref, "https://registry.npmjs.org")
	noErr(t, err)
	for _, name := range []string{"4.17.20", "4.17.21"} {
		v, err := cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: name})
		noErr(t, err)
		for _, to := range []core.VersionState{core.StateRequested, core.StateQuarantined, core.StateNeedsReview} {
			v, err = cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: v.State, To: to, Actor: core.SystemPrincipal})
			noErr(t, err)
		}
	}
	e := newEnv(t, cat, nil)
	mk := func(who caller, version string, target string) reqOut {
		res := e.do(who, "POST", "/requests", map[string]any{
			"items":  []any{map[string]string{"format": "npm", "package": "lodash", "version": version}},
			"target": target, "reason": "needed"})
		if res.status != 201 {
			t.Fatalf("create: %d %s", res.status, res.body)
		}
		var r reqOut
		res.json(t, &r)
		return r
	}
	r := mk(asUser(alice), "4.17.20", "staging")
	noErr(t, cat.SetRequestStatus(ctx, core.ID(r.ID), core.RequestReview))
	mk(asUser(bob), "4.17.21", "prod")

	var q queueOut
	res := e.do(asUser(carol), "GET", "/approvals/queue", nil)
	res.json(t, &q)
	if res.status != 200 || len(q.Items) != 1 || q.Items[0].RequestID != r.ID || q.Items[0].Requester.Subject != alice.Subject {
		t.Fatalf("carol queue: %d %s", res.status, res.body)
	}
	if res := e.do(asUser(alice), "GET", "/approvals/queue", nil); res.status != 200 || strings.Contains(string(res.body), `"request_id"`) {
		t.Fatalf("alice sees her own request: %d %s", res.status, res.body)
	}
	if res := decide2(e, asUser(carol), r.ID, map[string]any{"kind": "approve", "reason": "ok"}); res.status != 200 {
		t.Fatalf("approve: %d %s", res.status, res.body)
	}
	res = e.do(asUser(carol), "GET", "/approvals/queue", nil)
	res.json(t, &q)
	if len(q.Items) != 0 {
		t.Fatalf("decided item still queued: %s", res.body)
	}

	var byFeed struct {
		Items []reqOut `json:"items"`
	}
	res = e.do(asUser(bob), "GET", "/requests?feed=prod", nil)
	res.json(t, &byFeed)
	if res.status != 200 || len(byFeed.Items) != 1 || byFeed.Items[0].Target == nil || *byFeed.Items[0].Target != "prod" {
		t.Fatalf("feed filter: %d %s", res.status, res.body)
	}
	// 4.17.20 is approved in staging only, so it can be promoted into prod.
	var pr promotableOut
	res = e.do(asUser(carol), "GET", "/approvals/promotable?feed=prod", nil)
	res.json(t, &pr)
	if res.status != 200 || len(pr.Items) != 1 || pr.Items[0].Version.Version != "4.17.20" || pr.Items[0].SourceFeed != "staging" {
		t.Fatalf("promotable: %d %s", res.status, res.body)
	}
}
