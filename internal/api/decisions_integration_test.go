//go:build integration

package api

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/approval"
	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/policy"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

func TestDecisionsF05F09F23RealCatalog(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	noErr(t, err)
	t.Cleanup(pool.Close)
	noErr(t, catalog.Migrate(ctx, pool))
	for feed, group := range map[string]string{"sandbox": "sandbox-approvers", "staging": "staging-approvers", "prod": "prod-approvers"} {
		_, err = pool.Exec(ctx, `UPDATE feeds SET approver_groups = ARRAY[$2] WHERE name = $1`, feed, group)
		noErr(t, err)
	}
	log := audit.New(pool)
	cat := catalog.New(pool, catalog.WithAudit(audit.AppendTx))
	rs, errs := policy.Compile([]byte("rules:\n  - {id: clean, when: {scan: {status: [pass]}}, action: auto-approve}\ndefault: {action: review}\n"))
	if errs != nil {
		t.Fatal(errs)
	}
	promos := &approval.Promotions{Store: cat, Policy: policy.NewEngine(rs, policy.Options{}),
		VerifyScan: func(v core.ScanVerdict) bool { return v.KeyID == "trusted" }}
	hook := &recorder{}
	e := newEnvWith(t, Options{Catalog: cat, Hooks: hook, Promoter: promos,
		ProtectedRefFeeds: []string{"staging", "prod"}, RevokerGroups: []string{"incident"}})

	sam := core.Principal{Subject: "oidc:sam", Groups: []string{"sandbox-approvers"}}
	dave := core.Principal{Subject: "oidc:dave", Groups: []string{"staging-approvers"}}
	revoker := core.Principal{Subject: "oidc:sec", Groups: []string{"incident"}}
	ref := core.PackageRef{Format: core.FormatNPM, Name: "lodash"}
	_, err = cat.UpsertPackage(ctx, ref, "https://registry.npmjs.org")
	noErr(t, err)
	item := func(name string) []any {
		return []any{map[string]string{"format": "npm", "package": "lodash", "version": name}}
	}
	// inSandbox discovers a version published age ago with a trusted pass verdict and approves it into sandbox.
	inSandbox := func(name string, age time.Duration) core.Version {
		t.Helper()
		pub := time.Now().UTC().Add(-age)
		v, err := cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: name, UpstreamPublishedAt: &pub})
		noErr(t, err)
		d := core.Digest("sha256:" + strings.Repeat(name[:1], 64))
		noErr(t, cat.PinDigest(ctx, v.ID, d, 1))
		for _, to := range []core.VersionState{core.StateRequested, core.StateQuarantined, core.StateNeedsReview} {
			v, err = cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: v.State, To: to, Actor: core.SystemPrincipal})
			noErr(t, err)
		}
		noErr(t, cat.SaveScan(ctx, v.ID, core.ScanVerdict{VersionID: v.ID, Digest: d, Scanner: "osv", Status: core.VerdictPass,
			StartedAt: time.Now(), FinishedAt: time.Now(), KeyID: "trusted", SignedAt: time.Now(), Signature: make([]byte, 64)}))
		res := e.do(asUser(alice), "POST", "/requests", map[string]any{"items": item(name), "target": "sandbox", "reason": "try"})
		var r reqOut
		res.json(t, &r)
		if res := decide2(e, asUser(sam), r.ID, map[string]any{"kind": "approve", "reason": "ok"}); res.status != 200 {
			t.Fatalf("sandbox approve: %d %s", res.status, res.body)
		}
		v, err = cat.GetVersionByID(ctx, v.ID)
		noErr(t, err)
		return v
	}
	active := func(v core.Version, feed string) bool {
		aps, err := cat.FeedApprovals(ctx, v.ID)
		noErr(t, err)
		for _, a := range aps {
			if a.FeedName == feed && a.Active() {
				return true
			}
		}
		return false
	}
	promote := func(who caller, v core.Version, feed string) result {
		return e.do(who, "POST", "/versions/"+itoa(int64(v.ID))+"/promote", map[string]any{"feed": feed, "reason": "soaked"})
	}

	young := inSandbox("1.0.0", 2*24*time.Hour)
	old := inSandbox("2.0.0", 30*24*time.Hour)

	t.Run("F05 pipeline from an unprotected ref", func(t *testing.T) {
		res := e.do(asPipelineRef("feature/x", false), "POST", "/requests", map[string]any{"items": item("2.0.0"), "feeds": []string{"prod"},
			"kind": "break_glass", "reason": "now"})
		if res.status != 403 || errCode(t, res) != "protected_ref_required" {
			t.Fatalf("prod break_glass request: %d %s", res.status, res.body)
		}
		for _, body := range []map[string]any{{"items": item("2.0.0"), "feeds": []string{"prod"}}, {"items": item("2.0.0"), "feeds": []string{"sandbox"}}} {
			if res := e.do(asPipelineRef("feature/x", false), "POST", "/requests", body); res.status != 403 || errCode(t, res) != "protected_ref_required" {
				t.Fatalf("unprotected request into a chain to prod: %d %s", res.status, res.body)
			}
		}
		if res := e.do(asPipelineRef("feature/x", false), "POST", "/requests", map[string]any{"items": item("2.0.0"), "target": "sandbox"}); res.status != 201 {
			t.Fatalf("sandbox-only request: %d %s", res.status, res.body)
		}
	})

	t.Run("F05 CI only asks: no pipeline promotes, the triggering user is audited", func(t *testing.T) {
		for _, protected := range []bool{false, true} {
			if res := promote(asPipelineRef("main", protected), old, "staging"); res.status != 403 || active(old, "staging") {
				t.Fatalf("pipeline promote (protected %v): %d %s", protected, res.status, res.body)
			}
		}
		if res := e.do(asPipelineUser("main", true, "Dev@Example.com"), "POST", "/requests", map[string]any{"items": item("2.0.0"), "reason": "ci"}); res.status != 201 {
			t.Fatalf("protected request: %d %s", res.status, res.body)
		}
		var buf bytes.Buffer
		noErr(t, log.Export(ctx, 0, 0, &buf))
		if !strings.Contains(buf.String(), `"origin_requesters":["email:dev@example.com"]`) {
			t.Fatal("request audit lacks the pipeline's user")
		}
		noErr(t, log.Verify(ctx, 0, 0))
		if res := promote(asUser(carol), old, "staging"); res.status != 200 || !active(old, "staging") {
			t.Fatalf("approver promote: %d %s", res.status, res.body)
		}
	})

	t.Run("F05 GitHub Actions only asks and its actor cannot approve", func(t *testing.T) {
		inSandbox("3.0.0", 2*24*time.Hour)
		if res := e.do(asGitHub("refs/heads/feature", "Dev"), "POST", "/requests", map[string]any{"items": item("3.0.0"), "target": "staging"}); res.status != 403 || errCode(t, res) != "protected_ref_required" {
			t.Fatalf("unprotected workflow: %d %s", res.status, res.body)
		}
		res := e.do(asGitHub("refs/heads/main", "Dev"), "POST", "/requests", map[string]any{"items": item("3.0.0"), "target": "staging", "reason": "gh"})
		if res.status != 201 {
			t.Fatalf("protected workflow: %d %s", res.status, res.body)
		}
		var r reqOut
		res.json(t, &r)
		var view struct {
			Requester struct{ Subject, Kind string } `json:"requester"`
		}
		e.do(asUser(dave), "GET", "/requests/"+itoa(r.ID), nil).json(t, &view)
		if view.Requester.Subject != "github:repo/74" || view.Requester.Kind != "pipeline" {
			t.Fatalf("requester %+v", view.Requester)
		}
		_, err := pool.Exec(ctx, `INSERT INTO user_identities (provider, subject, email, email_verified, first_seen_at, last_seen_at)
			VALUES ('oidc', 'oidc:dev', 'dev@example.com', true, now(), now())`)
		noErr(t, err)
		dev := core.Principal{Subject: "oidc:dev", Groups: []string{"staging-approvers"}}
		if res := decide2(e, asUser(dev), r.ID, map[string]any{"kind": "approve", "reason": "mine"}); res.status != 403 {
			t.Fatalf("actor approves the workflow's request: %d %s", res.status, res.body)
		}
		if res := decide2(e, asGitHub("refs/heads/main", "Dev"), r.ID, map[string]any{"kind": "approve", "reason": "ci"}); res.status != 403 {
			t.Fatalf("workflow approves: %d %s", res.status, res.body)
		}
		var buf bytes.Buffer
		noErr(t, log.Export(ctx, 0, 0, &buf))
		if !strings.Contains(buf.String(), `"origin_requesters":["email:dev@example.com","github:dev"]`) {
			t.Fatal("request audit lacks the workflow's actor")
		}
		if res := decide2(e, asUser(dave), r.ID, map[string]any{"kind": "approve", "reason": "reviewed"}); res.status != 200 {
			t.Fatalf("other approver: %d %s", res.status, res.body)
		}
	})

	t.Run("F09 stricter release-age gate makes the promotion pending", func(t *testing.T) {
		res := promote(asUser(carol), young, "staging")
		if res.status != 202 || active(young, "staging") {
			t.Fatalf("young promote: %d %s", res.status, res.body)
		}
		var r reqOut
		res.json(t, &r)
		if r.Status != "needs_review" || len(r.Feeds) != 1 || r.Feeds[0] != "staging" || len(r.Items) != 1 || r.Items[0].Status != "pending" {
			t.Fatalf("pending request %s", res.body)
		}
		if again := promote(asUser(carol), young, "staging"); again.status != 202 {
			t.Fatalf("repeat: %d %s", again.status, again.body)
		} else {
			var r2 reqOut
			again.json(t, &r2)
			if r2.ID != r.ID {
				t.Fatalf("repeat filed request %d, want %d", r2.ID, r.ID)
			}
		}
		if res := decide2(e, asUser(carol), r.ID, map[string]any{"kind": "approve", "reason": "mine"}); res.status != 403 {
			t.Fatalf("promoter approves own pending promotion: %d", res.status)
		}
		if res := decide2(e, asUser(revoker), r.ID, map[string]any{"kind": "approve", "reason": "x"}); res.status != 403 {
			t.Fatalf("revoker approves: %d", res.status)
		}
		if res := decide2(e, asUser(dave), r.ID, map[string]any{"kind": "approve", "reason": "reviewed early"}); res.status != 200 || !active(young, "staging") {
			t.Fatalf("second approver: %d %s", res.status, res.body)
		}
	})

	t.Run("F23 revoker revokes across feeds", func(t *testing.T) {
		if res := e.do(asUser(sam), "POST", "/versions/"+itoa(int64(old.ID))+"/revoke", map[string]string{"reason": "x"}); res.status != 403 {
			t.Fatalf("sandbox-only approver: %d", res.status)
		}
		res := e.do(asUser(revoker), "POST", "/versions/"+itoa(int64(old.ID))+"/revoke", map[string]string{"reason": "CVE-2026-1234 incident"})
		if res.status != 200 || active(old, "sandbox") || active(old, "staging") {
			t.Fatalf("revoke: %d %s", res.status, res.body)
		}
		ds, err := cat.ListDecisions(ctx, old.ID)
		noErr(t, err)
		last := ds[len(ds)-1]
		if last.Kind != core.DecisionRevoke || last.Decider.Subject != revoker.Subject || last.Reason != "CVE-2026-1234 incident" {
			t.Fatalf("revoke decision %+v", last)
		}
		noErr(t, log.Verify(ctx, 0, 0))
	})
}
