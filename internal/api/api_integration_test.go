//go:build integration

package api

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

func TestRequestDecisionAuditChain(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	noErr(t, err)
	t.Cleanup(pool.Close)
	noErr(t, catalog.Migrate(ctx, pool))
	_, err = pool.Exec(ctx, `UPDATE feeds SET approver_groups = '{prod-approvers}', promotes_from = NULL WHERE name = 'prod'`)
	noErr(t, err)

	log := audit.New(pool)
	cat := catalog.New(pool, catalog.WithAudit(audit.AppendTx))
	ref := core.PackageRef{Format: core.FormatNPM, Name: "lodash"}
	_, err = cat.UpsertPackage(ctx, ref, "https://registry.npmjs.org")
	noErr(t, err)
	var ids []core.ID
	for _, name := range []string{"4.17.20", "4.17.21"} {
		v, err := cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: name})
		noErr(t, err)
		for _, to := range []core.VersionState{core.StateRequested, core.StateQuarantined, core.StateNeedsReview} {
			v, err = cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: v.State, To: to, Actor: core.SystemPrincipal})
			noErr(t, err)
		}
		ids = append(ids, v.ID)
	}

	hook := &recorder{}
	e := newEnv(t, cat, hook)

	res := e.do(asUser(alice), "POST", "/requests", map[string]any{
		"items": []any{map[string]string{"format": "npm", "package": "lodash", "version": "4.17.20"},
			map[string]string{"format": "npm", "package": "lodash", "version": "4.17.21"}},
		"feeds": []string{"prod"}, "reason": "needed"})
	if res.status != 201 {
		t.Fatalf("create: %d %s", res.status, res.body)
	}
	var r reqOut
	res.json(t, &r)

	if res := decide2(e, asUser(alice), r.ID, map[string]any{"kind": "approve", "reason": "me"}); res.status != 403 {
		t.Fatalf("self approve: %d %s", res.status, res.body)
	}
	if res := decide2(e, asUser(bob), r.ID, map[string]any{"kind": "approve", "reason": "x"}); res.status != 403 {
		t.Fatalf("non-member: %d %s", res.status, res.body)
	}
	res = decide2(e, asUser(carol), r.ID, map[string]any{"kind": "reject", "item_ids": []int64{r.Items[0].ID}, "reason": "old and vulnerable"})
	if res.status != 200 {
		t.Fatalf("reject: %d %s", res.status, res.body)
	}
	res = decide2(e, asUser(carol), r.ID, map[string]any{"kind": "approve", "reason": "fine"})
	if res.status != 200 {
		t.Fatalf("approve: %d %s", res.status, res.body)
	}
	var out reqOut
	res.json(t, &out)
	if out.Status != "decided" || out.Items[0].Status != "rejected" || out.Items[1].Status != "approved" ||
		out.Items[0].Version.State != "rejected" || out.Items[1].Version.State != "approved" || len(out.Decisions) != 2 {
		t.Fatalf("final %+v", out)
	}
	approved, err := cat.ApprovedVersions(ctx, "prod", mustPkg(t, cat, ref), time.Now())
	noErr(t, err)
	if len(approved) != 1 || approved[0].ID != ids[1] || approved[0].ExpiresAt == nil {
		t.Fatalf("approved in prod: %+v", approved)
	}
	if res := decide2(e, asUser(carol), r.ID, map[string]any{"kind": "approve", "reason": "again"}); res.status != 409 {
		t.Fatalf("re-decide: %d", res.status)
	}
	if len(hook.decisions) != 2 {
		t.Fatalf("hook calls %d", len(hook.decisions))
	}

	noErr(t, log.Verify(ctx, 0, 0))
	var buf bytes.Buffer
	noErr(t, log.Export(ctx, 0, 0, &buf))
	for _, want := range []string{"request.create", "decision.reject", "decision.approve", "feed.approve", "version.transition"} {
		if !strings.Contains(buf.String(), `"`+want+`"`) {
			t.Errorf("audit log lacks %s", want)
		}
	}
	if strings.Contains(buf.String(), "oidc:bob") {
		t.Error("denied decision was audited as a state change")
	}

	noErr(t, cat.SaveScan(ctx, ids[1], core.ScanVerdict{Scanner: "osv", Status: core.VerdictWarn, StartedAt: t0, FinishedAt: t0,
		Findings: []core.Finding{{ID: "GHSA-1", Severity: core.SeverityHigh, Title: "lodash@4.17.21: prototype pollution"}}}))
	if res := e.do(asUser(bob), "GET", "/versions/"+itoa(int64(ids[1]))+"/scans", nil); res.status != 200 ||
		!strings.Contains(string(res.body), `"installed_version":"4.17.21"`) {
		t.Fatalf("scans: %d %s", res.status, res.body)
	}
	if res := e.do(asUser(carol), "GET", "/packages/npm/lodash/versions", nil); res.status != 200 ||
		!strings.Contains(string(res.body), `"display_version":"4.17.21"`) || !strings.Contains(string(res.body), `"request_for":["staging","sandbox"]`) {
		t.Fatalf("versions: %d %s", res.status, res.body)
	}
}

func decide2(e *env, who caller, id int64, body map[string]any) result {
	return e.do(who, "POST", "/requests/"+itoa(id)+"/decision", body)
}

func mustPkg(t *testing.T, cat *catalog.Catalog, ref core.PackageRef) core.ID {
	p, err := cat.GetPackage(context.Background(), ref)
	noErr(t, err)
	return p.ID
}
