package api

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var (
	alice = core.Principal{Subject: "oidc:alice", Display: "Alice", Groups: []string{"prod-approvers"}}
	bob   = core.Principal{Subject: "oidc:bob", Display: "Bob"}
	carol = core.Principal{Subject: "oidc:carol", Display: "Carol", Groups: []string{"prod-approvers", "staging-approvers"}}
	sam   = core.Principal{Subject: "oidc:sam", Display: "Sam", Groups: []string{"sandbox-approvers"}}
)

type fixture struct {
	cat  *fakeCatalog
	hook *recorder
	env  *env
}

func newFixture(t *testing.T) *fixture {
	cat := newFakeCatalog()
	hook := &recorder{}
	return &fixture{cat: cat, hook: hook, env: newEnv(t, cat, hook)}
}

func ref(name string) map[string]string {
	return map[string]string{"format": "npm", "package": "pkg", "version": name}
}

type reqOut struct {
	ID             int64    `json:"id"`
	Status         string   `json:"status"`
	Feeds          []string `json:"feeds"`
	Target         *string  `json:"target"`
	OutcomeSummary struct {
		State    string `json:"state"`
		Total    int    `json:"total"`
		Approved int    `json:"approved"`
		Rejected int    `json:"rejected"`
		Pending  int    `json:"pending"`
	} `json:"outcome_summary"`
	Items []struct {
		ID      int64   `json:"id"`
		Status  string  `json:"status"`
		Feed    *string `json:"feed"`
		Version struct {
			ID    int64  `json:"id"`
			State string `json:"state"`
		} `json:"version"`
	} `json:"items"`
	Chains []struct {
		VersionID int64 `json:"version_id"`
		Steps     []struct {
			Feed  string `json:"feed"`
			State string `json:"state"`
		} `json:"steps"`
	} `json:"chains"`
	Decisions []struct {
		Kind string `json:"kind"`
	} `json:"decisions"`
}

// create makes a request by alice for the given version names, all in needs_review.
func (f *fixture) create(t *testing.T, feeds []string, names ...string) reqOut {
	t.Helper()
	var items []map[string]string
	for _, n := range names {
		f.cat.addVersion(n, core.StateNeedsReview)
		items = append(items, ref(n))
	}
	res := f.env.do(asUser(alice), "POST", "/requests", map[string]any{"items": items, "feeds": feeds, "reason": "need it"})
	if res.status != http.StatusCreated {
		t.Fatalf("create: %d %s", res.status, res.body)
	}
	var out reqOut
	res.json(t, &out)
	return out
}

// createLegacy stores a request decided in all its feeds at once, as filed before promotion chains.
func (f *fixture) createLegacy(t *testing.T, feeds []string, names ...string) reqOut {
	t.Helper()
	req := core.Request{Requester: alice, Reason: "need it", Feeds: feeds}
	for _, n := range names {
		id := f.cat.addVersion(n, core.StateNeedsReview)
		req.Items = append(req.Items, core.RequestItem{VersionID: id, Key: core.VersionKey{Ref: f.cat.versions[id].Ref, Version: n}})
	}
	created, err := f.cat.CreateRequest(t.Context(), req)
	noErr(t, err)
	var out reqOut
	f.env.do(asUser(bob), "GET", "/requests/"+itoa(int64(created.ID)), nil).json(t, &out)
	return out
}

func TestCreateGetListComment(t *testing.T) {
	f := newFixture(t)
	r := f.create(t, []string{"staging", "prod"}, "1.0.0", "1.1.0", "1.2.0")
	if len(r.Items) != 3 || r.Status != "open" || len(f.hook.created) != 1 {
		t.Fatalf("created %+v hooks=%d", r, len(f.hook.created))
	}

	res := f.env.do(asUser(bob), "GET", "/requests/"+itoa(r.ID), nil)
	if res.status != 200 {
		t.Fatalf("get: %d %s", res.status, res.body)
	}
	if res := f.env.do(asUser(bob), "GET", "/requests/9999", nil); res.status != 404 {
		t.Fatalf("missing request: %d", res.status)
	}

	c := f.env.do(asToken(bob), "POST", "/requests/"+itoa(r.ID)+"/comments", map[string]string{"body": "looks fine"})
	if c.status != 201 {
		t.Fatalf("comment: %d %s", c.status, c.body)
	}
	if res := f.env.do(asUser(bob), "POST", "/requests/"+itoa(r.ID)+"/comments", map[string]string{"body": ""}, true); res.status != 400 {
		t.Fatalf("empty comment: %d", res.status)
	}
	if res := f.env.do(asUser(bob), "POST", "/requests/9999/comments", map[string]string{"body": "x"}); res.status != 404 {
		t.Fatalf("comment on missing request: %d", res.status)
	}

	var list struct {
		Items      []reqOut `json:"items"`
		NextCursor string   `json:"next_cursor"`
	}
	f.create(t, []string{"staging"}, "2.0.0")
	f.env.do(asUser(alice), "GET", "/requests?requester=me&status=open,scanning&limit=1", nil).json(t, &list)
	if len(list.Items) != 1 || list.NextCursor == "" {
		t.Fatalf("list page: %+v", list)
	}
	f.env.do(asUser(bob), "GET", "/requests?requester=me", nil).json(t, &list)
	if len(list.Items) != 0 {
		t.Fatalf("bob has requests: %+v", list)
	}
}

func TestCreateValidation(t *testing.T) {
	f := newFixture(t)
	f.cat.addVersion("1.0.0", core.StateDiscovered)
	cases := []struct {
		name string
		body any
		want int
	}{
		{"no items", map[string]any{"items": []any{}, "feeds": []string{"prod"}}, 400},
		{"no feeds, several chains", map[string]any{"items": []any{ref("1.0.0")}, "feeds": []string{}}, 400},
		{"unknown feed", map[string]any{"items": []any{ref("1.0.0")}, "feeds": []string{"nope"}}, 400},
		{"unknown target", map[string]any{"items": []any{ref("1.0.0")}, "target": "nope"}, 400},
		{"feeds on two chains", map[string]any{"items": []any{ref("1.0.0")}, "feeds": []string{"prod", "locked"}}, 400},
		{"feed after the target", map[string]any{"items": []any{ref("1.0.0")}, "feeds": []string{"prod"}, "target": "staging"}, 400},
		{"bad format", map[string]any{"items": []any{map[string]string{"format": "cobol", "package": "p", "version": "1"}}, "feeds": []string{"prod"}}, 400},
		{"duplicate item", map[string]any{"items": []any{ref("1.0.0"), ref("1.0.0")}, "feeds": []string{"prod"}}, 400},
		{"unknown version", map[string]any{"items": []any{ref("9.9.9")}, "feeds": []string{"prod"}}, 404},
		{"not json", "{", 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if res := f.env.do(asUser(alice), "POST", "/requests", c.body, true); res.status != c.want {
				t.Fatalf("status %d want %d: %s", res.status, c.want, res.body)
			}
		})
	}
	if res := f.env.do(asUser(alice), "GET", "/requests?limit=0", nil, true); res.status != 400 {
		t.Fatalf("limit 0: %d", res.status)
	}
	if res := f.env.do(asUser(alice), "GET", "/requests?status=bogus", nil, true); res.status != 400 {
		t.Fatalf("bad status: %d", res.status)
	}
	rec := httptest.NewRecorder()
	f.env.h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/requests", nil))
	if rec.Code != 401 {
		t.Fatalf("anonymous: %d", rec.Code)
	}
}

func TestPipelineMayCreateRequest(t *testing.T) {
	f := newFixture(t)
	f.cat.addVersion("1.0.0", core.StateDiscovered)
	res := f.env.do(asPipeline("77"), "POST", "/requests", map[string]any{"items": []any{ref("1.0.0")}, "feeds": []string{"prod"}})
	if res.status != 201 {
		t.Fatalf("pipeline create: %d %s", res.status, res.body)
	}
}

// A request targets the end of the chain its feeds lie on and is decided feed by feed.
func TestCreateResolvesChainTarget(t *testing.T) {
	f := newFixture(t)
	for _, c := range []struct {
		body   map[string]any
		target string
		feeds  []string
		first  string
	}{
		{map[string]any{"feeds": []string{"prod"}}, "prod", []string{"sandbox", "staging", "prod"}, "sandbox"},
		{map[string]any{"feeds": []string{"sandbox"}}, "prod", []string{"sandbox", "staging", "prod"}, "sandbox"},
		{map[string]any{"feeds": []string{"staging", "prod"}}, "prod", []string{"sandbox", "staging", "prod"}, "sandbox"},
		{map[string]any{"target": "staging"}, "staging", []string{"sandbox", "staging"}, "sandbox"},
		{map[string]any{"feeds": []string{"sandbox"}, "target": "sandbox"}, "sandbox", []string{"sandbox"}, "sandbox"},
		{map[string]any{"feeds": []string{"locked"}}, "locked", []string{"locked"}, "locked"},
	} {
		name := "v" + itoa(int64(len(f.cat.versions)+1))
		f.cat.addVersion(name, core.StateDiscovered)
		body := map[string]any{"items": []any{ref(name)}, "reason": "r"}
		for k, v := range c.body {
			body[k] = v
		}
		res := f.env.do(asUser(alice), "POST", "/requests", body)
		var out reqOut
		res.json(t, &out)
		if res.status != 201 || out.Target == nil || *out.Target != c.target || !slices.Equal(out.Feeds, c.feeds) ||
			out.Items[0].Feed == nil || *out.Items[0].Feed != c.first {
			t.Fatalf("%v: %d %s", c.body, res.status, res.body)
		}
	}
	// A version already approved in sandbox starts in staging.
	id := f.cat.addVersion("in-sandbox", core.StateApproved)
	f.cat.approvals[[2]core.ID{1, id}] = true
	var out reqOut
	f.env.do(asUser(alice), "POST", "/requests", map[string]any{"items": []any{ref("in-sandbox")}, "feeds": []string{"prod"}}).json(t, &out)
	if *out.Items[0].Feed != "staging" || out.Chains[0].Steps[0].State != "approved" || out.Chains[0].Steps[1].State != "evaluating" ||
		out.Chains[0].Steps[2].State != "waiting" {
		t.Fatalf("already in sandbox: %+v", out)
	}
}

// Each step is decided by that feed's approvers, never by the requester or a pipeline, and only once the
// feed before it approved; the request completes after the target feed.
func TestChainDecidedFeedByFeed(t *testing.T) {
	f := newFixture(t)
	r := f.create(t, []string{"prod"}, "1.0.0")
	approve := map[string]any{"kind": "approve", "reason": "ok"}
	if res := decide(f, asUser(carol), r.ID, approve); res.status != 403 || errCode(t, res) != "forbidden" {
		t.Fatalf("staging/prod approver on the sandbox step: %d %s", res.status, res.body)
	}
	if res := decide(f, asUser(carol), r.ID, map[string]any{"kind": "approve", "reason": "ok", "feeds": []string{"prod"}}); res.status != 409 {
		t.Fatalf("prod before sandbox: %d %s", res.status, res.body)
	}
	if res := decide(f, asUser(carol), r.ID, map[string]any{"kind": "approve", "reason": "ok", "item_ids": []int64{r.Items[0].ID},
		"feeds": []string{"prod"}}); res.status != 403 {
		t.Fatalf("sandbox item named with prod scope: %d %s", res.status, res.body)
	}
	if res := decide(f, asPipeline("77"), r.ID, approve); res.status != 403 {
		t.Fatalf("pipeline: %d", res.status)
	}
	for i, step := range []struct {
		who  caller
		feed string
	}{{asUser(sam), "sandbox"}, {asUser(carol), "staging"}, {asUser(carol), "prod"}} {
		if res := decide(f, asUser(alice), r.ID, approve); res.status != 403 || errCode(t, res) != "self_approval" {
			t.Fatalf("requester on %s: %d %s", step.feed, res.status, res.body)
		}
		res := decide(f, step.who, r.ID, approve)
		var out reqOut
		res.json(t, &out)
		if res.status != 200 || len(out.Items) != min(i+2, 3) || *out.Items[i].Feed != step.feed || out.Items[i].Status != "approved" {
			t.Fatalf("%s step: %d %s", step.feed, res.status, res.body)
		}
		last := step.feed == "prod"
		if (out.Status == "decided") != last || (len(f.hook.completed) == 1) != last {
			t.Fatalf("after %s: status %s completed %d", step.feed, out.Status, len(f.hook.completed))
		}
		if !last && (out.OutcomeSummary.Pending != 1 || out.OutcomeSummary.Total != 1 || out.Chains[0].Steps[i+1].State != "evaluating") {
			t.Fatalf("after %s: %+v", step.feed, out)
		}
	}
	for _, d := range f.hook.decisions {
		if len(d.Decision.Feeds) != 1 {
			t.Fatalf("a step approved %v", d.Decision.Feeds)
		}
	}
}

func decide(f *fixture, who caller, id int64, body map[string]any) result {
	return f.env.do(who, "POST", "/requests/"+itoa(id)+"/decision", body)
}

func TestDecideAuthzMatrix(t *testing.T) {
	approve := map[string]any{"kind": "approve", "reason": "ok"}
	cases := []struct {
		name     string
		feeds    []string
		who      caller
		wantCode int
		wantErr  string
	}{
		{"requester self-approves", []string{"prod"}, asUser(alice), 403, "self_approval"},
		{"same subject via token", []string{"prod"}, asToken(core.Principal{Subject: alice.Subject, Groups: alice.Groups}), 403, "self_approval"},
		{"pipeline in approver group", []string{"prod"}, asPipeline("77"), 403, "forbidden"},
		{"non-member", []string{"prod"}, asUser(bob), 403, "forbidden"},
		{"member of one of two feeds", []string{"prod", "staging"}, asUser(core.Principal{Subject: "oidc:dan", Groups: []string{"prod-approvers"}}), 403, "forbidden"},
		{"empty approver groups", []string{"locked"}, asUser(core.Principal{Subject: "oidc:eve", Groups: []string{"prod-approvers", "staging-approvers", "sandbox-approvers", ""}}), 403, "forbidden"},
		{"member", []string{"prod"}, asUser(carol), 200, ""},
		{"member via token", []string{"prod"}, asToken(carol), 200, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			r := f.createLegacy(t, c.feeds, "1.0.0")
			res := decide(f, c.who, r.ID, approve)
			if res.status != c.wantCode {
				t.Fatalf("status %d want %d: %s", res.status, c.wantCode, res.body)
			}
			var e struct{ Code string }
			if c.wantCode != 200 {
				res.json(t, &e)
				if e.Code != c.wantErr {
					t.Fatalf("code %q want %q", e.Code, c.wantErr)
				}
				if len(f.hook.decisions) != 0 || len(f.hook.completed) != 0 || f.cat.versions[1].State != core.StateNeedsReview {
					t.Fatal("denied decision changed state")
				}
				return
			}
			if f.cat.versions[1].State != core.StateApproved || len(f.hook.decisions) != 1 {
				t.Fatalf("state %s hooks %d", f.cat.versions[1].State, len(f.hook.decisions))
			}
			if len(f.hook.completed) != 1 || int64(f.hook.completed[0].ID) != r.ID || f.hook.completed[0].Status != core.RequestDecided {
				t.Fatalf("completed hook: %+v", f.hook.completed)
			}
		})
	}
}

// A promotion review is filed by the system; whoever asked for the version upstream still cannot decide it.
func TestDecideRefusesOriginRequester(t *testing.T) {
	f := newFixture(t)
	r := f.createLegacy(t, []string{"prod"}, "1.0.0")
	f.cat.mu.Lock()
	req := f.cat.requests[core.ID(r.ID)]
	req.Requester = core.SystemPrincipal
	req.OriginRequesters = []string{carol.Subject}
	f.cat.mu.Unlock()
	approve := map[string]any{"kind": "approve", "reason": "ok"}
	res := decide(f, asUser(carol), r.ID, approve)
	var e struct{ Code string }
	res.json(t, &e)
	if res.status != 403 || e.Code != "self_approval" || len(f.hook.decisions) != 0 {
		t.Fatalf("origin requester decided: %d %s", res.status, res.body)
	}
	if res := decide(f, asUser(alice), r.ID, approve); res.status != 200 {
		t.Fatalf("other approver: %d %s", res.status, res.body)
	}
}

func TestDecideCSRF(t *testing.T) {
	f := newFixture(t)
	r := f.create(t, []string{"prod"}, "1.0.0")
	noHeader := func(e *env, req *http.Request) {
		asUser(carol)(e, req)
		req.Header.Del("X-Yardlock-CSRF")
	}
	res := f.env.do(noHeader, "POST", "/requests/"+itoa(r.ID)+"/decision", map[string]any{"kind": "approve", "reason": "ok"})
	if res.status != 403 {
		t.Fatalf("cookie without CSRF header: %d", res.status)
	}
}

func TestBatchRejectOneApproveOthers(t *testing.T) {
	f := newFixture(t)
	r := f.createLegacy(t, []string{"prod", "staging"}, "1.0.0", "1.1.0", "1.2.0")
	expiry := t0.Add(48 * time.Hour)

	res := decide(f, asUser(carol), r.ID, map[string]any{"kind": "reject", "item_ids": []int64{r.Items[1].ID}, "reason": "typosquat"})
	if res.status != 200 {
		t.Fatalf("reject: %d %s", res.status, res.body)
	}
	var out reqOut
	res.json(t, &out)
	if out.Status != "open" || out.Items[1].Status != "rejected" || out.Items[0].Status != "pending" {
		t.Fatalf("after reject: %+v", out)
	}
	if o := out.OutcomeSummary; o.State != "in_review" || o.Pending != 2 || o.Rejected != 1 || o.Total != 3 {
		t.Fatalf("summary after reject: %+v", o)
	}

	res = decide(f, asUser(carol), r.ID, map[string]any{"kind": "approve", "expires_at": expiry, "reason": "ok"})
	if res.status != 200 {
		t.Fatalf("approve rest: %d %s", res.status, res.body)
	}
	res.json(t, &out)
	got := []string{out.Items[0].Status, out.Items[1].Status, out.Items[2].Status}
	if got[0] != "approved" || got[1] != "rejected" || got[2] != "approved" || out.Status != "decided" || len(out.Decisions) != 3 {
		t.Fatalf("final: %+v", out)
	}
	if o := out.OutcomeSummary; o.State != "partly_approved" || o.Approved != 2 || o.Rejected != 1 {
		t.Fatalf("final summary: %+v", o)
	}
	if f.cat.versions[2].State != core.StateRejected || f.cat.versions[1].State != core.StateApproved {
		t.Fatal("version states")
	}
	if !f.cat.approvals[[2]core.ID{2, 1}] || !f.cat.approvals[[2]core.ID{3, 3}] || f.cat.approvals[[2]core.ID{2, 2}] {
		t.Fatalf("feed approvals %v", f.cat.approvals)
	}
	var approve core.Decision
	for _, e := range f.hook.decisions {
		if e.Decision.Kind == core.DecisionApprove {
			approve = e.Decision
		}
	}
	if approve.ExpiresAt == nil || !approve.ExpiresAt.Equal(expiry) || len(approve.Feeds) != 2 {
		t.Fatalf("approve decision %+v", approve)
	}

	if res := decide(f, asUser(carol), r.ID, map[string]any{"kind": "approve", "reason": "again"}); res.status != 409 {
		t.Fatalf("decide decided request: %d %s", res.status, res.body)
	}
}

func TestDecideConflictsAndValidation(t *testing.T) {
	f := newFixture(t)
	r := f.createLegacy(t, []string{"prod"}, "1.0.0", "1.1.0")
	f.cat.versions[2].State = core.StateQuarantined
	if res := decide(f, asUser(carol), r.ID, map[string]any{"kind": "approve", "reason": "ok"}); res.status != 409 {
		t.Fatalf("quarantined item: %d %s", res.status, res.body)
	}
	if f.cat.versions[1].State != core.StateNeedsReview || len(f.hook.decisions) != 0 {
		t.Fatal("conflict must not partially apply")
	}
	one := map[string]any{"item_ids": []int64{r.Items[0].ID}, "reason": "ok"}
	for _, c := range []struct {
		name string
		mut  map[string]any
		want int
	}{
		{"bad kind", map[string]any{"kind": "revoke"}, 400},
		{"foreign item", map[string]any{"kind": "approve", "item_ids": []int64{424242}}, 400},
		{"feed not in request", map[string]any{"kind": "approve", "feeds": []string{"staging"}}, 400},
		{"expiry in past", map[string]any{"kind": "approve", "expires_at": t0.Add(-time.Hour)}, 400},
		{"expiry on reject", map[string]any{"kind": "reject", "expires_at": t0.Add(time.Hour)}, 400},
		{"empty reason", map[string]any{"kind": "approve", "reason": ""}, 400},
	} {
		t.Run(c.name, func(t *testing.T) {
			body := map[string]any{}
			for k, v := range one {
				body[k] = v
			}
			for k, v := range c.mut {
				body[k] = v
			}
			if res := f.env.do(asUser(carol), "POST", "/requests/"+itoa(r.ID)+"/decision", body, true); res.status != c.want {
				t.Fatalf("status %d: %s", res.status, res.body)
			}
		})
	}
	if res := decide(f, asUser(carol), 9999, map[string]any{"kind": "approve", "reason": "ok"}); res.status != 404 {
		t.Fatalf("missing request: %d", res.status)
	}
}

func TestApproveAlreadyApprovedVersionAddsFeed(t *testing.T) {
	f := newFixture(t)
	r := f.createLegacy(t, []string{"prod"}, "1.0.0")
	f.cat.versions[1].State = core.StateApproved
	if res := decide(f, asUser(carol), r.ID, map[string]any{"kind": "approve", "reason": "ok"}); res.status != 200 {
		t.Fatalf("approve into extra feed: %d %s", res.status, res.body)
	}
	r2 := f.createLegacy(t, []string{"prod"}, "2.0.0")
	f.cat.versions[2].State = core.StateApproved
	if res := decide(f, asUser(carol), r2.ID, map[string]any{"kind": "reject", "reason": "no"}); res.status != 409 {
		t.Fatalf("reject approved version: %d", res.status)
	}
}

func TestPromote(t *testing.T) {
	f := newFixture(t)
	id := f.cat.addVersion("1.0.0", core.StateApproved)
	path := "/versions/" + itoa(int64(id)) + "/promote"
	body := map[string]any{"feed": "staging", "reason": "soaked"}

	if res := f.env.do(asUser(carol), "POST", path, body); res.status != 409 {
		t.Fatalf("no source approval: %d %s", res.status, res.body)
	}
	f.cat.approvals[[2]core.ID{1, id}] = true
	if res := f.env.do(asUser(bob), "POST", path, body); res.status != 403 {
		t.Fatalf("non-member: %d", res.status)
	}
	if res := f.env.do(asUser(core.Principal{Subject: "oidc:eve", Groups: []string{"prod-approvers", ""}}), "POST", path, map[string]any{"feed": "locked"}); res.status != 403 {
		t.Fatalf("empty approver groups: %d", res.status)
	}
	if res := f.env.do(asPipeline("77"), "POST", path, body); res.status != 403 || errCode(t, res) != "forbidden" {
		t.Fatalf("pipeline promote: %d %s", res.status, res.body)
	}
	if res := f.env.do(asUser(carol), "POST", path, map[string]any{"feed": "sandbox"}); res.status != 403 {
		t.Fatalf("sandbox approvers missing: %d", res.status)
	}
	if res := f.env.do(asUser(core.Principal{Subject: "oidc:sam", Groups: []string{"sandbox-approvers"}}), "POST", path, map[string]any{"feed": "sandbox"}); res.status != 400 {
		t.Fatalf("feed without promotes_from: %d", res.status)
	}
	if res := f.env.do(asUser(carol), "POST", path, map[string]any{"feed": "nope"}); res.status != 400 {
		t.Fatalf("unknown feed: %d", res.status)
	}
	if res := f.env.do(asUser(carol), "POST", "/versions/777/promote", body); res.status != 404 {
		t.Fatalf("unknown version: %d", res.status)
	}

	res := f.env.do(asUser(carol), "POST", path, body)
	if res.status != 200 {
		t.Fatalf("promote: %d %s", res.status, res.body)
	}
	var d struct {
		Kind       string   `json:"kind"`
		SourceFeed string   `json:"source_feed"`
		ItemID     *int64   `json:"request_item_id"`
		Feeds      []string `json:"feeds"`
	}
	res.json(t, &d)
	if d.Kind != "promotion" || d.SourceFeed != "sandbox" || d.ItemID != nil || len(d.Feeds) != 1 || !f.cat.approvals[[2]core.ID{2, id}] {
		t.Fatalf("decision %+v", d)
	}
	if len(f.hook.decisions) != 1 || f.hook.decisions[0].Request != nil {
		t.Fatalf("hook %+v", f.hook.decisions)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
