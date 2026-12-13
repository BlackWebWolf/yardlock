package api

import (
	"bytes"
	"context"
	"encoding/csv"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/lockfile"
)

func TestSpecValid(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromData(specBytes(t))
	noErr(t, err)
	noErr(t, doc.Validate(context.Background()))
	for _, op := range []struct{ path, method string }{
		{"/requests", "POST"}, {"/requests/{id}/decision", "POST"}, {"/requests/{id}/comments", "POST"},
		{"/versions/{id}/revoke", "POST"}, {"/versions/{id}/promote", "POST"}, {"/versions/{id}/accepted-findings", "POST"}, {"/auth/logout", "POST"},
		{"/me/sessions/revoke-all", "POST"}, {"/admin/sessions/revoke", "POST"},
		{"/admin/users/groups/set", "POST"}, {"/admin/users/access-requests/grant", "POST"},
		{"/me/tokens", "POST"}, {"/me/tokens/revoke", "POST"}, {"/admin/tokens/revoke", "POST"},
	} {
		o := doc.Paths.Find(op.path).GetOperation(op.method)
		if o == nil || !slices.ContainsFunc(o.Parameters, func(p *openapi3.ParameterRef) bool {
			return p.Value != nil && p.Value.Name == "X-Yardlock-CSRF" && p.Value.In == "header"
		}) {
			t.Errorf("%s %s does not declare X-Yardlock-CSRF", op.method, op.path)
		}
	}
}

type notifyRecorder struct {
	recorder
	sent []core.Notification
}

func (n *notifyRecorder) Notify(_ context.Context, c core.Notification) error {
	n.sent = append(n.sent, c)
	return nil
}

func TestCreateRequestKinds(t *testing.T) {
	cat := newFakeCatalog()
	hook := &notifyRecorder{}
	e := newEnv(t, cat, hook)
	cat.addVersion("1.0.0", core.StateNeedsReview)
	cat.addVersion("2.0.0", core.StateNeedsReview)

	exp := t0.Add(48 * time.Hour)
	seed, err := lockfile.ToCreateRequest([]lockfile.Item{{Format: core.FormatNPM, Package: "pkg", Version: "1.0.0"}}, []string{"prod"}, "seed")
	noErr(t, err)
	seed.Kind, seed.ExpiresAt = "seed", &exp
	res := e.do(asUser(alice), "POST", "/requests", seed)
	if res.status != http.StatusCreated {
		t.Fatalf("seed: %d %s", res.status, res.body)
	}
	var out struct {
		ID        int64      `json:"id"`
		Kind      string     `json:"kind"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	res.json(t, &out)
	if out.Kind != "seed" || out.ExpiresAt == nil || !out.ExpiresAt.Equal(exp) {
		t.Fatalf("seed request %s", res.body)
	}
	if got := hook.created[0]; got.Kind != core.RequestSeed || got.ExpiresAt == nil || len(hook.sent) != 0 ||
		!slices.Equal(got.Requester.Groups, alice.Groups) {
		t.Fatalf("hook saw %+v, notifications %v", got, hook.sent)
	}

	for name, body := range map[string]map[string]any{
		"break_glass without reason":  {"items": []any{ref("2.0.0")}, "feeds": []string{"prod"}, "kind": "break_glass", "reason": "  "},
		"expiry in the past":          {"items": []any{ref("2.0.0")}, "feeds": []string{"prod"}, "expires_at": t0.Add(-time.Hour)},
		"renewal is filed by the job": {"items": []any{ref("2.0.0")}, "feeds": []string{"prod"}, "kind": "renewal"},
	} {
		if res := e.do(asUser(alice), "POST", "/requests", body); res.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, res.status, res.body)
		}
	}
	if res := e.do(asUser(alice), "POST", "/requests", map[string]any{"items": []any{ref("2.0.0")}, "feeds": []string{"prod"},
		"kind": "urgent"}, true); res.status != http.StatusBadRequest {
		t.Errorf("unknown kind: %d", res.status)
	}

	res = e.do(asUser(alice), "POST", "/requests", map[string]any{"items": []any{ref("2.0.0")}, "feeds": []string{"prod"},
		"kind": "break_glass", "reason": "prod outage INC-7"})
	if res.status != http.StatusCreated {
		t.Fatalf("break_glass: %d %s", res.status, res.body)
	}
	res.json(t, &out)
	if out.Kind != "break_glass" || len(hook.sent) != 1 || hook.sent[0].Kind != core.NotifyBreakGlass ||
		hook.sent[0].RequestID != core.ID(out.ID) || hook.sent[0].Body != "prod outage INC-7" {
		t.Fatalf("break_glass %s notifications %+v", res.body, hook.sent)
	}
	if res := e.do(asUser(alice), "POST", "/requests/"+itoa(out.ID)+"/decision", map[string]any{"kind": "approve", "reason": "me"}); res.status != http.StatusForbidden {
		t.Fatalf("break_glass self approval: %d", res.status)
	}
	if res := e.do(asUser(sam), "POST", "/requests/"+itoa(out.ID)+"/decision", map[string]any{"kind": "approve", "reason": "ok"}); res.status != http.StatusOK {
		t.Fatalf("break_glass approval: %d %s", res.status, res.body)
	}
}

func TestGetPackageAndLastPulled(t *testing.T) {
	e, bc := newBrowse(t)
	res := e.do(asUser(bob), "GET", "/packages/terraform/hashicorp%2Faws", nil)
	var p map[string]any
	res.json(t, &p)
	if res.status != 200 || p["name"] != "hashicorp/aws" || p["format"] != "terraform" {
		t.Fatalf("get package %d %s", res.status, res.body)
	}
	if res := e.do(asUser(bob), "GET", "/packages/npm/nope", nil); res.status != 404 {
		t.Fatalf("missing package %d", res.status)
	}
	if res := e.do(nil, "GET", "/packages/npm/pkg1", nil); res.status != 401 {
		t.Fatalf("anonymous %d", res.status)
	}

	pulled := bc.addVersion("1.0.0", core.StateApproved)
	never := bc.addVersion("2.0.0", core.StateApproved)
	for _, id := range []core.ID{pulled, never} {
		bc.versions[id].PackageID = 1
	}
	bc.stats.pulls = map[core.ID]core.PullSummary{pulled: {At: t0, Principal: "gitlab:project/1", Feed: "prod"}}
	var vs pageOut
	res = e.do(asUser(bob), "GET", "/packages/npm/pkg1/versions", nil)
	res.json(t, &vs)
	if len(vs.Items) != 2 {
		t.Fatalf("versions %s", res.body)
	}
	lp, ok := vs.Items[0]["last_pulled"].(map[string]any)
	if !ok || lp["principal"] != "gitlab:project/1" || lp["feed"] != "prod" || vs.Items[1]["last_pulled"] != nil {
		t.Fatalf("last_pulled %s", res.body)
	}
	if _, ok := vs.Items[0]["scan"]; !ok {
		t.Fatal("scan summary missing")
	}
}

func TestAuditEventsList(t *testing.T) {
	cat := newFakeCatalog()
	e := newEnv(t, cat, nil)
	for i := int64(1); i <= 5; i++ {
		action := "request.create"
		if i == 4 {
			action = "request.break_glass"
		}
		cat.stats.events = append(cat.stats.events, core.AuditEvent{Seq: i, At: t0, Actor: "oidc:alice", Action: action,
			Subject: "request:" + itoa(i), Data: map[string]any{"n": i}, PrevHash: make([]byte, 32), Hash: []byte{byte(i), 31: 0}})
	}
	if res := e.do(asUser(bob), "GET", "/audit/events", nil); res.status != 403 {
		t.Fatalf("non-auditor %d", res.status)
	}
	var pg pageOut
	res := e.do(asUser(auditor), "GET", "/audit/events?limit=2", nil)
	res.json(t, &pg)
	if len(pg.Items) != 2 || pg.Items[0]["seq"].(float64) != 5 || pg.NextCursor == "" {
		t.Fatalf("page 1 %s", res.body)
	}
	e.do(asUser(auditor), "GET", "/audit/events?limit=2&cursor="+pg.NextCursor, nil).json(t, &pg)
	if len(pg.Items) != 2 || pg.Items[0]["seq"].(float64) != 3 {
		t.Fatalf("page 2 %+v", pg)
	}
	res = e.do(asUser(admin), "GET", "/audit/events?type=request.break_glass&actor=oidc:alice&version_id=7&request_id=4"+
		"&from=2026-12-01T00:00:00Z&to=2026-12-09T00:00:00Z", nil)
	res.json(t, &pg)
	got := cat.stats.lastAudit
	if len(pg.Items) != 1 || got.Action != "request.break_glass" || got.Actor != "oidc:alice" || got.VersionID != 7 ||
		got.RequestID != 4 || !got.From.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) || got.To.IsZero() {
		t.Fatalf("filter %+v -> %s", got, res.body)
	}
	for _, q := range []string{"from=yesterday", "from=2026-12-09T00:00:00Z&to=2026-12-01T00:00:00Z", "version_id=0"} {
		if res := e.do(asUser(auditor), "GET", "/audit/events?"+q, nil, true); res.status != 400 {
			t.Errorf("%s: %d", q, res.status)
		}
	}
}

func TestStatsEndpoints(t *testing.T) {
	cat := newFakeCatalog()
	e := newEnv(t, cat, nil)
	cat.stats.blocked = []core.BlockedStat{{Feed: "prod", Ref: core.PackageRef{Format: core.FormatNPM, Name: "left-pad"}, Version: "1.3.0",
		Count: 12, Principals: 3, FirstAt: t0.Add(-time.Hour), LastAt: t0}}
	var out struct{ Items []map[string]any }
	res := e.do(asUser(bob), "GET", "/stats/blocked?feed=prod&since=2026-12-01T00:00:00Z&limit=10", nil)
	res.json(t, &out)
	if res.status != 200 || len(out.Items) != 1 || out.Items[0]["count"].(float64) != 12 || cat.stats.lastBlocked.Limit != 10 ||
		cat.stats.lastBlocked.Since.IsZero() {
		t.Fatalf("blocked %d %s", res.status, res.body)
	}
	if res := e.do(asUser(bob), "GET", "/stats/blocked?feed=nope", nil); res.status != 404 {
		t.Fatalf("unknown feed %d", res.status)
	}

	soon, later := t0.Add(3*24*time.Hour), t0.Add(30*24*time.Hour)
	a, b := cat.addVersion("1.0.0", core.StateApproved), cat.addVersion("2.0.0", core.StateApproved)
	cat.versions[a].ExpiresAt, cat.versions[b].ExpiresAt = &soon, &later
	cat.approvals[[2]core.ID{3, a}] = true
	res = e.do(asUser(bob), "GET", "/stats/expiring?within=14d&feed=prod", nil)
	res.json(t, &out)
	if len(out.Items) != 1 || out.Items[0]["version"] != "1.0.0" || !cat.stats.lastExpiring.Equal(t0.Add(14*24*time.Hour)) {
		t.Fatalf("expiring %s", res.body)
	}
	e.do(asUser(bob), "GET", "/stats/expiring?within=36h", nil)
	if !cat.stats.lastExpiring.Equal(t0.Add(36 * time.Hour)) {
		t.Fatalf("within 36h -> %v", cat.stats.lastExpiring)
	}
	e.do(asUser(bob), "GET", "/stats/expiring", nil).json(t, &out)
	if len(out.Items) != 1 {
		t.Fatalf("default within %+v", out)
	}
	for _, q := range []string{"within=0d", "within=soon", "within=-1h", "within=4000d"} {
		if res := e.do(asUser(bob), "GET", "/stats/expiring?"+q, nil); res.status != 400 {
			t.Errorf("%s: %d", q, res.status)
		}
	}

	cat.stats.scans = []core.ScanSummary{
		{VersionID: a, Key: core.VersionKey{Ref: core.PackageRef{Format: core.FormatNPM, Name: "pkg"}, Version: "1.0.0"},
			Scanner: "osv", Status: core.VerdictFail, Findings: 2, MaxSeverity: core.SeverityCritical, FinishedAt: t0},
		{VersionID: b, Key: core.VersionKey{Ref: core.PackageRef{Format: core.FormatNPM, Name: "pkg"}, Version: "2.0.0"},
			Scanner: "osv", Status: core.VerdictPass, FinishedAt: t0},
	}
	res = e.do(asUser(bob), "GET", "/stats/scans?status=fail,error&since=2026-12-01T00:00:00Z", nil)
	res.json(t, &out)
	if len(out.Items) != 1 || out.Items[0]["max_severity"] != "critical" || len(cat.stats.lastScans.Statuses) != 2 {
		t.Fatalf("scans %s", res.body)
	}
	if res := e.do(asUser(bob), "GET", "/stats/scans?status=bogus", nil, true); res.status != 400 {
		t.Fatalf("bad status %d", res.status)
	}
	if res := e.do(nil, "GET", "/stats/scans", nil); res.status != 401 {
		t.Fatalf("anonymous %d", res.status)
	}
}

func TestAuditEventsCSV(t *testing.T) {
	cat := newFakeCatalog()
	e := newEnv(t, cat, nil)
	const n = 1203 // more than two pages of maxLimit
	for i := int64(1); i <= n; i++ {
		action := "request.create"
		if i%100 == 0 {
			action = "request.break_glass"
		}
		cat.stats.events = append(cat.stats.events, core.AuditEvent{Seq: i, At: t0.Add(time.Duration(i) * time.Second), Actor: "oidc:alice",
			Action: action, Subject: "request:" + itoa(i), Data: map[string]any{"reason": "=SUM(A1)", "n": i},
			PrevHash: make([]byte, 32), Hash: []byte{byte(i), 31: 0}})
	}
	if res := e.do(asUser(bob), "GET", "/audit/events?format=csv", nil); res.status != 403 {
		t.Fatalf("non-auditor %d", res.status)
	}
	res := e.do(asUser(auditor), "GET", "/audit/events?format=csv&limit=2", nil)
	if res.status != 200 || !strings.HasPrefix(res.header.Get("Content-Type"), "text/csv") {
		t.Fatalf("%d %s", res.status, res.header)
	}
	rows, err := csv.NewReader(bytes.NewReader(res.body)).ReadAll()
	noErr(t, err)
	if len(rows) != n+1 || strings.Join(rows[0], ",") != "seq,at,actor,action,subject,data,prev_hash,hash" {
		t.Fatalf("%d rows, header %v", len(rows), rows[0])
	}
	if rows[1][0] != "1" || rows[n][0] != itoa(n) || rows[1][1] != "2026-12-08T10:00:01Z" {
		t.Fatalf("not oldest first, or not every page: first %v last %v", rows[1], rows[n])
	}
	if rows[1][5] != `{"n":1,"reason":"=SUM(A1)"}` {
		t.Fatalf("data %q", rows[1][5])
	}
	if len(rows[1][7]) != 64 || rows[1][6] != strings.Repeat("0", 64) {
		t.Fatalf("hashes %v", rows[1][6:])
	}

	res = e.do(asUser(auditor), "GET", "/audit/events?format=csv&type=request.break_glass&from=2026-12-01T00:00:00Z", nil)
	rows, err = csv.NewReader(bytes.NewReader(res.body)).ReadAll()
	noErr(t, err)
	if len(rows) != 13 || rows[1][0] != "100" || !cat.stats.lastAudit.Oldest {
		t.Fatalf("filtered: %d rows, first %v", len(rows), rows[1])
	}
	if cd := res.header.Get("Content-Disposition"); !strings.Contains(cd, "yardlock-audit-from-20261201.csv") {
		t.Fatalf("filename %q", cd)
	}
	if res := e.do(asUser(auditor), "GET", "/audit/events?format=xml", nil, true); res.status != 400 {
		t.Fatalf("bad format %d", res.status)
	}
}
