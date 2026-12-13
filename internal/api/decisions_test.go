package api

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/BlackWebWolf/yardlock/internal/approval"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

func asPipelineRef(ref string, protected bool) caller {
	return asPipelineUser(ref, protected, "")
}

// asPipelineUser is a pipeline whose job token names the GitLab user who triggered it.
func asPipelineUser(ref string, protected bool, email string) caller {
	return func(e *env, r *http.Request) {
		sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: e.key},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
		noErr(e.t, err)
		p := "false"
		if protected {
			p = "true"
		}
		claims := map[string]any{"iss": e.issuer, "sub": "job", "aud": "yardlock",
			"exp": time.Now().Add(time.Minute).Unix(), "project_id": "77", "project_path": "acme/app",
			"ref": ref, "ref_type": "branch", "ref_protected": p, "pipeline_id": "9", "job_id": "10"}
		if email != "" {
			claims["user_email"], claims["user_login"] = email, "dev"
		}
		raw, err := jwt.Signed(sig).Claims(claims).Serialize()
		noErr(e.t, err)
		r.Header.Set("Authorization", "Bearer "+raw)
	}
}

func errCode(t *testing.T, res result) string {
	t.Helper()
	var e struct{ Code string }
	res.json(t, &e)
	return e.Code
}

func TestPipelineProtectedRefFeeds(t *testing.T) {
	cat, hook := newFakeCatalog(), &recorder{}
	e := newEnvWith(t, Options{Catalog: cat, Hooks: hook, ProtectedRefFeeds: []string{"staging", "prod"}})
	cat.addVersion("1.0.0", core.StateDiscovered)
	create := func(who caller, feed, kind string) result {
		return e.do(who, "POST", "/requests", map[string]any{"items": []any{ref("1.0.0")}, "feeds": []string{feed}, "kind": kind, "reason": "r"})
	}
	createFor := func(who caller, target string) result {
		return e.do(who, "POST", "/requests", map[string]any{"items": []any{ref("1.0.0")}, "target": target, "reason": "r"})
	}

	if res := create(asPipelineRef("feature/x", false), "prod", "break_glass"); res.status != 403 || errCode(t, res) != "protected_ref_required" {
		t.Fatalf("unprotected break_glass into prod: %d %s", res.status, res.body)
	}
	if res := create(asPipeline("77"), "staging", "seed"); res.status != 403 || errCode(t, res) != "protected_ref_required" {
		t.Fatalf("token without ref_protected: %d %s", res.status, res.body)
	}
	if res := create(asPipelineRef("feature/x", false), "prod", "normal"); res.status != 403 || errCode(t, res) != "protected_ref_required" {
		t.Fatalf("unprotected normal request into prod: %d %s", res.status, res.body)
	}
	// sandbox leads to prod, so an MR pipeline has to name the sandbox-only target
	if res := create(asPipelineRef("feature/x", false), "sandbox", "normal"); res.status != 403 {
		t.Fatalf("unprotected ref, sandbox chain to prod: %d %s", res.status, res.body)
	}
	if res := createFor(asPipelineRef("feature/x", false), "staging"); res.status != 403 {
		t.Fatalf("unprotected ref, staging target: %d %s", res.status, res.body)
	}
	if res := createFor(asPipelineRef("feature/x", false), "sandbox"); res.status != 201 {
		t.Fatalf("unprotected ref into sandbox: %d %s", res.status, res.body)
	}
	if res := create(asPipelineRef("main", true), "prod", "seed"); res.status != 201 {
		t.Fatalf("protected ref into prod: %d %s", res.status, res.body)
	}
	if res := create(asUser(bob), "prod", "break_glass"); res.status != 201 {
		t.Fatalf("people are unaffected: %d %s", res.status, res.body)
	}

	id := cat.addVersion("2.0.0", core.StateApproved)
	cat.approvals[[2]core.ID{1, id}] = true
	path := "/versions/" + itoa(int64(id)) + "/promote"
	// CI only asks: no pipeline promotes or decides, protected ref or not.
	for _, who := range []caller{asPipelineRef("feature/x", false), asPipelineRef("main", true)} {
		if res := e.do(who, "POST", path, map[string]any{"feed": "staging"}); res.status != 403 || errCode(t, res) != "forbidden" ||
			cat.approvals[[2]core.ID{2, id}] {
			t.Fatalf("pipeline promote: %d %s", res.status, res.body)
		}
	}
	if res := e.do(asPipelineRef("main", true), "POST", "/requests/101/decision", map[string]any{"kind": "approve", "reason": "ok"}); res.status != 403 {
		t.Fatalf("pipeline decide: %d %s", res.status, res.body)
	}
	if len(hook.decisions) != 0 {
		t.Fatalf("pipeline decisions: %+v", hook.decisions)
	}

	// The user who triggered the pipeline becomes an origin requester of its request (four-eyes).
	res := createFor(asPipelineUser("main", true, "Dev@Example.com"), "prod")
	var out reqOut
	res.json(t, &out)
	got, err := cat.GetRequest(t.Context(), core.ID(out.ID))
	noErr(t, err)
	if res.status != 201 || !slices.Equal(got.OriginRequesters, []string{"email:dev@example.com"}) {
		t.Fatalf("pipeline user: %d %+v", res.status, got.OriginRequesters)
	}

	var feeds struct {
		Items []struct {
			Name                string `json:"name"`
			RequireProtectedRef bool   `json:"require_protected_ref"`
		} `json:"items"`
	}
	e.do(asUser(bob), "GET", "/feeds", nil).json(t, &feeds)
	for _, f := range feeds.Items {
		if want := f.Name == "staging" || f.Name == "prod"; f.RequireProtectedRef != want {
			t.Fatalf("feed %s require_protected_ref = %v", f.Name, f.RequireProtectedRef)
		}
	}
}

// asGitHub is a GitHub Actions workflow of acme/app run by actor on ref.
func asGitHub(ref, actor string) caller {
	return func(e *env, r *http.Request) {
		sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: e.key},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
		noErr(e.t, err)
		raw, err := jwt.Signed(sig).Claims(map[string]any{"iss": e.ghIssuer, "sub": "repo:acme/app:ref:" + ref, "aud": "yardlock",
			"exp": time.Now().Add(time.Minute).Unix(), "repository": "acme/app", "repository_id": "74", "repository_owner": "acme",
			"repository_owner_id": "65", "ref": ref, "ref_type": "branch", "actor": actor, "event_name": "push", "run_id": "5",
			"workflow_ref": "acme/app/.github/workflows/ci.yml@" + ref}).Serialize()
		noErr(e.t, err)
		r.Header.Set("Authorization", "Bearer "+raw)
	}
}

func TestGitHubActionsOnlyAsks(t *testing.T) {
	cat, hook := newFakeCatalog(), &recorder{}
	e := newEnvWith(t, Options{Catalog: cat, Hooks: hook, ProtectedRefFeeds: []string{"staging", "prod"}})
	cat.addVersion("1.0.0", core.StateDiscovered)
	createFor := func(who caller, target string) result {
		return e.do(who, "POST", "/requests", map[string]any{"items": []any{ref("1.0.0")}, "target": target, "reason": "r"})
	}
	if res := createFor(asGitHub("refs/heads/feature", "dev"), "prod"); res.status != 403 || errCode(t, res) != "protected_ref_required" {
		t.Fatalf("unprotected ref into prod: %d %s", res.status, res.body)
	}
	if res := createFor(asGitHub("refs/heads/feature", "dev"), "sandbox"); res.status != 201 {
		t.Fatalf("unprotected ref into sandbox: %d %s", res.status, res.body)
	}
	for actor, want := range map[string][]string{"Dev": {"email:dev@example.com", "github:dev"}, "stranger": {"github:stranger"}} {
		res := createFor(asGitHub("refs/heads/main", actor), "prod")
		var out reqOut
		res.json(t, &out)
		got, err := cat.GetRequest(t.Context(), core.ID(out.ID))
		noErr(t, err)
		if res.status != 201 || got.Requester.Subject != "github:repo/74" || !slices.Equal(got.OriginRequesters, want) {
			t.Fatalf("actor %s: %d %+v", actor, res.status, got)
		}
	}

	id := cat.addVersion("2.0.0", core.StateApproved)
	cat.approvals[[2]core.ID{1, id}] = true
	if res := e.do(asGitHub("refs/heads/main", "dev"), "POST", "/versions/"+itoa(int64(id))+"/promote", map[string]any{"feed": "staging"}); res.status != 403 {
		t.Fatalf("workflow promote: %d %s", res.status, res.body)
	}
	if res := e.do(asGitHub("refs/heads/main", "dev"), "POST", "/requests/101/decision", map[string]any{"kind": "approve", "reason": "ok"}); res.status != 403 {
		t.Fatalf("workflow decide: %d %s", res.status, res.body)
	}
	if len(hook.decisions) != 0 {
		t.Fatalf("workflow decisions: %+v", hook.decisions)
	}
}

type pendingPromoter struct {
	cat *fakeCatalog
	got []core.Decision
}

func (p *pendingPromoter) Promote(ctx context.Context, d core.Decision) (approval.PromotionResult, error) {
	p.got = append(p.got, d)
	req, err := p.cat.CreateRequest(ctx, core.Request{Requester: d.Decider, Feeds: d.Feeds, Reason: "promotion needs review",
		Items: []core.RequestItem{{VersionID: d.VersionID}}})
	if err != nil {
		return approval.PromotionResult{}, err
	}
	return approval.PromotionResult{Pending: &req}, nil
}

func TestPromotePendingReturnsRequest(t *testing.T) {
	cat, hook := newFakeCatalog(), &recorder{}
	pp := &pendingPromoter{cat: cat}
	e := newEnvWith(t, Options{Catalog: cat, Hooks: hook, Promoter: pp})
	id := cat.addVersion("1.0.0", core.StateApproved)
	cat.approvals[[2]core.ID{1, id}] = true
	res := e.do(asUser(carol), "POST", "/versions/"+itoa(int64(id))+"/promote", map[string]any{"feed": "staging", "reason": "soaked"})
	if res.status != http.StatusAccepted {
		t.Fatalf("pending promote: %d %s", res.status, res.body)
	}
	var out reqOut
	res.json(t, &out)
	if len(out.Feeds) != 1 || out.Feeds[0] != "staging" || len(out.Items) != 1 || cat.approvals[[2]core.ID{2, id}] {
		t.Fatalf("pending request %s", res.body)
	}
	if len(pp.got) != 1 || pp.got[0].SourceFeed != "sandbox" || pp.got[0].CI != nil || len(hook.decisions) != 0 {
		t.Fatalf("promoter got %+v hooks %+v", pp.got, hook.decisions)
	}
}

func TestRevokerGroup(t *testing.T) {
	revoker := core.Principal{Subject: "oidc:sec", Groups: []string{"incident"}}
	setup := func(t *testing.T) (*fakeCatalog, *env, core.ID) {
		cat := newFakeCatalog()
		e := newEnvWith(t, Options{Catalog: cat, Hooks: &recorder{}, RevokerGroups: []string{"incident"}})
		id := cat.addVersion("1.0.0", core.StateApproved)
		cat.approvals[[2]core.ID{1, id}] = true
		cat.approvals[[2]core.ID{3, id}] = true
		return cat, e, id
	}

	t.Run("revokes across feeds", func(t *testing.T) {
		cat, e, id := setup(t)
		path := "/versions/" + itoa(int64(id)) + "/revoke"
		if res := e.do(asUser(revoker), "POST", path, map[string]string{"reason": ""}, true); res.status != 400 {
			t.Fatalf("reason still required: %d", res.status)
		}
		if res := e.do(asUser(revoker), "POST", path, map[string]string{"reason": "CVE-2026-9 incident"}); res.status != 200 {
			t.Fatalf("revoker revoke: %d %s", res.status, res.body)
		}
		if cat.versions[id].State != core.StateRevoked {
			t.Fatal("not revoked")
		}
	})

	t.Run("cannot approve or promote", func(t *testing.T) {
		cat, e, _ := setup(t)
		cat.addVersion("2.0.0", core.StateNeedsReview)
		res := e.do(asUser(alice), "POST", "/requests", map[string]any{"items": []any{ref("2.0.0")}, "feeds": []string{"sandbox"}})
		var r reqOut
		res.json(t, &r)
		if res := e.do(asUser(revoker), "POST", "/requests/"+itoa(r.ID)+"/decision", map[string]any{"kind": "approve", "reason": "x"}); res.status != 403 {
			t.Fatalf("revoker approve: %d %s", res.status, res.body)
		}
		id := cat.addVersion("3.0.0", core.StateApproved)
		cat.approvals[[2]core.ID{1, id}] = true
		if res := e.do(asUser(revoker), "POST", "/versions/"+itoa(int64(id))+"/promote", map[string]any{"feed": "staging"}); res.status != 403 {
			t.Fatalf("revoker promote: %d %s", res.status, res.body)
		}
	})

	t.Run("non-revoker still needs every active feed", func(t *testing.T) {
		_, e, id := setup(t)
		if res := e.do(asUser(alice), "POST", "/versions/"+itoa(int64(id))+"/revoke", map[string]string{"reason": "x"}); res.status != 403 {
			t.Fatalf("prod-only approver: %d %s", res.status, res.body)
		}
	})
}

// An approval of a version no check reported on needs an explicit override.
func TestDecideScansMissing(t *testing.T) {
	f := newFixture(t)
	f.cat.scansMissing = true
	r := f.createLegacy(t, []string{"prod"}, "1.0.0")
	res := decide(f, asUser(carol), r.ID, map[string]any{"kind": "approve", "reason": "ok"})
	if res.status != 409 || errCode(t, res) != "scans_missing" || len(f.hook.decisions) != 0 {
		t.Fatalf("without override: %d %s", res.status, res.body)
	}
	if res := decide(f, asUser(carol), r.ID, map[string]any{"kind": "reject", "reason": "no", "override_scans": true}); res.status != 400 {
		t.Fatalf("override on reject: %d %s", res.status, res.body)
	}
	if res := decide(f, asUser(carol), r.ID, map[string]any{"kind": "approve", "reason": "checked by hand", "override_scans": true}); res.status != 200 {
		t.Fatalf("with override: %d %s", res.status, res.body)
	}
	if f.cat.versions[1].State != core.StateApproved || len(f.hook.completed) != 1 {
		t.Fatalf("state %s completed %d", f.cat.versions[1].State, len(f.hook.completed))
	}
}

// A promotion that settles the last step of a chain request completes it like any other decision.
func TestPromoteCompletesRequest(t *testing.T) {
	f := newFixture(t)
	r := f.create(t, []string{"prod"}, "1.0.0")
	id := f.cat.addVersion("2.0.0", core.StateApproved)
	f.cat.approvals[[2]core.ID{1, id}] = true
	f.cat.promoteCompletes = []core.ID{core.ID(r.ID)}
	res := f.env.do(asUser(carol), "POST", "/versions/"+itoa(int64(id))+"/promote", map[string]any{"feed": "staging", "reason": "soaked"})
	if res.status != 200 {
		t.Fatalf("promote: %d %s", res.status, res.body)
	}
	if len(f.hook.completed) != 1 || int64(f.hook.completed[0].ID) != r.ID {
		t.Fatalf("completed hook: %+v", f.hook.completed)
	}
}
