package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BlackWebWolf/yardlock/internal/api"
	"github.com/BlackWebWolf/yardlock/internal/approval"
	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/seed"
)

var update = flag.Bool("update", false, "rewrite golden files")

type harness struct {
	t      *testing.T
	cat    *fakeCatalog
	srv    *httptest.Server
	tokens map[string]string
	all    bytes.Buffer
}

func newHarness(t *testing.T, opts ...func(*api.Options)) *harness {
	t.Helper()
	cat := newFakeCatalog()
	store := auth.NewMemTokenStore()
	h := &harness{t: t, cat: cat, tokens: map[string]string{}}
	for name, p := range map[string]core.Principal{
		"alice": {Subject: "token:alice", Display: "Alice"},
		"bob":   {Subject: "token:bob", Display: "Bob", Groups: []string{"prod-approvers", "staging-approvers", "sandbox-approvers"}},
	} {
		tok, err := auth.GenerateToken()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Put(context.Background(), auth.TokenRecord{Hash: auth.HashToken(tok), Principal: p}); err != nil {
			t.Fatal(err)
		}
		h.tokens[name] = tok
	}
	a := &auth.Authenticator{Tokens: store}
	r := chi.NewRouter()
	r.Use(api.JSONErrors, a.Middleware)
	o := api.Options{Catalog: cat, Now: func() time.Time { return t0 }}
	for _, f := range opts {
		f(&o)
	}
	api.New(o).Mount(r)
	(&auth.Routes{Auth: a, ApproverFeeds: func(_ context.Context, p core.Principal) ([]string, error) {
		if len(p.Groups) > 0 {
			return []string{"prod", "staging"}, nil
		}
		return nil, nil
	}}).Mount(r)
	h.srv = httptest.NewServer(r)
	t.Cleanup(h.srv.Close)
	return h
}

func (h *harness) env(token string) Env {
	return Env{
		Getenv: func(k string) string {
			switch k {
			case "YARDLOCK_URL":
				return h.srv.URL
			case "YARDLOCK_TOKEN":
				return token
			}
			return ""
		},
		HTTP:         h.srv.Client(),
		Now:          func() time.Time { return t0 },
		PollInterval: 10 * time.Millisecond,
	}
}

// run executes `yardlock <args>` as user and returns exit code, stdout and stderr.
func (h *harness) run(user string, args ...string) (int, string, string) {
	h.t.Helper()
	var out, errw bytes.Buffer
	var code int
	for _, c := range h.env(h.tokens[user]).Commands() {
		if c.Name == args[0] {
			code = c.Run(context.Background(), args[1:], &out, &errw)
			h.all.WriteString(out.String() + errw.String())
			return code, out.String(), errw.String()
		}
	}
	h.t.Fatalf("no command %q", args[0])
	return 0, "", ""
}

func (h *harness) ok(user string, args ...string) string {
	h.t.Helper()
	code, out, errw := h.run(user, args...)
	if code != 0 {
		h.t.Fatalf("%v: exit %d\nstdout:\n%s\nstderr:\n%s", args, code, out, errw)
	}
	return out
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("%s mismatch:\n--- want\n%s\n--- got\n%s", name, want, got)
	}
}

func writeLock(t *testing.T, pkgs ...[2]string) string {
	t.Helper()
	m := map[string]any{"": map[string]any{"name": "app", "version": "1.0.0"}}
	for _, p := range pkgs {
		m["node_modules/"+p[0]] = map[string]any{"version": p[1], "resolved": "https://registry.npmjs.org/x.tgz", "integrity": "sha512-AAAA"}
	}
	b, _ := json.Marshal(map[string]any{"name": "app", "lockfileVersion": 3, "packages": m})
	p := filepath.Join(t.TempDir(), "package-lock.json")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRequestApproveDiffRevoke(t *testing.T) {
	h := newHarness(t)
	h.cat.add(core.FormatNPM, "left-pad", "1.3.0", core.StateNeedsReview)
	h.cat.add(core.FormatNPM, "@scope/util", "2.0.0", core.StateNeedsReview)
	lock := writeLock(t, [2]string{"left-pad", "1.3.0"}, [2]string{"@scope/util", "2.0.0"})
	bigger := writeLock(t, [2]string{"left-pad", "1.3.0"}, [2]string{"@scope/util", "2.0.0"}, [2]string{"ghost", "9.9.9"})

	out := h.ok("alice", "request", lock, "--feed", "prod", "--reason", "needed for shop")
	if !strings.Contains(out, "/requests/101") || !strings.Contains(out, h.srv.URL) {
		t.Fatalf("request output:\n%s", out)
	}
	golden(t, "request.golden.txt", strings.ReplaceAll(out, h.srv.URL, "http://SERVER"))

	if code, _, _ := h.run("alice", "diff", lock, "--feed", "prod"); code != 0 {
		t.Fatalf("diff with pending only: exit %d", code)
	}
	out = h.ok("alice", "status", "101", "--json")
	golden(t, "status.golden.json", out)
	out = h.ok("alice", "status", "101")
	if !strings.Contains(out, "left-pad") || !strings.Contains(out, "osv") {
		t.Fatalf("status table:\n%s", out)
	}

	if code, _, errw := h.run("alice", "approve", "101", "--reason", "mine"); code != ExitAuth || !strings.Contains(errw, "self_approval") {
		t.Fatalf("self approval: exit %d %s", code, errw)
	}
	if code, _, _ := h.run("bob", "approve", "101", "--reason", "ok", "--expires", "bogus"); code != ExitUsage {
		t.Fatalf("bad expiry exit %d", code)
	}
	h.cat.scansMissing = true
	if code, _, errw := h.run("bob", "approve", "101", "--item", "102", "--reason", "reviewed"); code != ExitConflict ||
		!strings.Contains(errw, "scans_missing") || !strings.Contains(errw, "--override-scans") {
		t.Fatalf("scans missing: exit %d %s", code, errw)
	}
	h.ok("bob", "approve", "101", "--item", "102", "--expires", "30d", "--reason", "reviewed", "--override-scans")
	h.cat.scansMissing = false
	if got := h.cat.version(2).ExpiresAt; got == nil || !got.Equal(t0.AddDate(0, 0, 30)) {
		t.Fatalf("expiry = %v", got)
	}
	h.ok("bob", "approve", "101", "--reason", "rest")
	if code, _, _ := h.run("bob", "reject", "101", "--reason", "late"); code != ExitConflict {
		t.Fatalf("reject decided: exit %d", code)
	}

	out = h.ok("alice", "diff", lock, "--feed", "prod", "--json")
	golden(t, "diff.golden.json", out)
	code, out, _ := h.run("alice", "diff", bigger, "--feed", "prod")
	if code != ExitFailure || !strings.Contains(out, "ghost") || !strings.Contains(out, "1 missing") {
		t.Fatalf("diff missing: exit %d\n%s", code, out)
	}

	h.cat.add(core.FormatNPM, "other", "1.0.0", core.StateNeedsReview)
	golden(t, "export.golden.json", h.ok("alice", "export", "--feed", "prod", "--format", "json"))
	golden(t, "export.golden.csv", h.ok("alice", "export", "--feed", "prod", "--format", "csv"))

	if code, _, _ := h.run("bob", "revoke", "1", "--reason", "advisory"); code != 0 {
		t.Fatalf("revoke exit %d", code)
	}
	if code, _, errw := h.run("bob", "revoke", "1", "--reason", "again"); code != ExitConflict {
		t.Fatalf("second revoke exit %d %s", code, errw)
	}
	if code, out, _ := h.run("alice", "diff", lock, "--feed", "prod"); code != ExitFailure || !strings.Contains(out, "revoked") {
		t.Fatalf("diff after revoke: exit %d\n%s", code, out)
	}

	for _, tok := range h.tokens {
		if strings.Contains(h.all.String(), tok) {
			t.Fatal("token leaked into CLI output")
		}
	}
}

type pendingPromoter struct{ cat *fakeCatalog }

func (p pendingPromoter) Promote(ctx context.Context, d core.Decision) (approval.PromotionResult, error) {
	req, err := p.cat.CreateRequest(ctx, core.Request{Requester: d.Decider, Feeds: d.Feeds, Reason: "needs review",
		Items: []core.RequestItem{{VersionID: d.VersionID}}})
	return approval.PromotionResult{Pending: &req}, err
}

func TestPromotePendingReview(t *testing.T) {
	h := newHarness(t, func(o *api.Options) { o.Promoter = pendingPromoter{cat: o.Catalog.(*fakeCatalog)} })
	h.cat.add(core.FormatNPM, "left-pad", "1.3.0", core.StateNeedsReview)
	h.ok("alice", "request", "pkg", "npm", "left-pad", "1.3.0", "--feed", "staging", "--reason", "x")
	h.ok("bob", "approve", "101", "--reason", "ok")
	if out := h.ok("bob", "promote", "1", "--to", "prod"); !strings.Contains(out, "needs review: filed request") {
		t.Fatalf("promote:\n%s", out)
	}
}

func TestPromoteAndMe(t *testing.T) {
	h := newHarness(t)
	h.cat.add(core.FormatNPM, "left-pad", "1.3.0", core.StateNeedsReview)
	h.ok("alice", "request", "pkg", "npm", "left-pad", "1.3.0", "--feed", "staging", "--reason", "x")
	if code, _, _ := h.run("bob", "promote", "1", "--to", "prod"); code != ExitConflict {
		t.Fatalf("promote unapproved: exit %d", code)
	}
	h.ok("bob", "approve", "101", "--reason", "ok")
	if code, _, _ := h.run("bob", "promote", "1", "--package", "left-pad", "--to", "prod"); code != ExitUsage {
		t.Fatalf("promote by id and name: exit %d", code)
	}
	if code, _, _ := h.run("bob", "promote", "--format", "npm", "--package", "left-pad", "--version", "9.9.9", "--to", "prod"); code != ExitNotFound {
		t.Fatalf("promote unknown version: exit %d", code)
	}
	h.ok("bob", "promote", "--format", "npm", "--package", "left-pad", "--version", "1.3.0", "--to", "prod", "--reason", "go")
	if code, _, _ := h.run("alice", "promote", "1", "--to", "prod"); code != ExitAuth {
		t.Fatalf("promote by non-approver: exit %d", code)
	}
	out := h.ok("alice", "diff", writeLock(t, [2]string{"left-pad", "1.3.0"}), "--feed", "prod", "--all")
	if !strings.Contains(out, "1 approved") {
		t.Fatalf("diff:\n%s", out)
	}
	if out := h.ok("bob", "me"); !strings.Contains(out, "token:bob") || !strings.Contains(out, "prod,staging") {
		t.Fatalf("me:\n%s", out)
	}
	if code, _, _ := h.run("alice", "status", "999"); code != ExitNotFound {
		t.Fatalf("missing request: exit %d", code)
	}
}

func TestErrorsNeverShowToken(t *testing.T) {
	h := newHarness(t)
	tok := h.tokens["alice"]
	run := func(env Env, args ...string) (int, string) {
		var out, errw bytes.Buffer
		for _, c := range env.Commands() {
			if c.Name == args[0] {
				code := c.Run(context.Background(), args[1:], &out, &errw)
				return code, out.String() + errw.String()
			}
		}
		return -1, ""
	}
	bad := h.env("ylk_wrongtoken")
	if code, out := run(bad, "me"); code != ExitAuth || !strings.Contains(out, "unauthenticated") {
		t.Fatalf("bad token: %d %s", code, out)
	}
	down := h.env(tok)
	h.srv.Close()
	code, out := run(down, "me")
	if code != ExitServer || strings.Contains(out, tok) {
		t.Fatalf("server down: %d %s", code, out)
	}
	plain := Env{Getenv: func(k string) string {
		return map[string]string{"YARDLOCK_URL": "http://yardlock.example.com", "YARDLOCK_TOKEN": tok}[k]
	}}
	if code, out := run(plain, "me"); code != ExitUsage || strings.Contains(out, tok) || !strings.Contains(out, "https") {
		t.Fatalf("plain http: %d %s", code, out)
	}
	flagTok := Env{Getenv: func(string) string { return "" }}
	if code, out := run(flagTok, "request", "x", "--url", "ftp://h", "--token", tok, "--feed", "a", "--reason", "b"); code == 0 || strings.Contains(out, tok) {
		t.Fatalf("flag token: %d %s", code, out)
	}
	if code, _ := run(Env{Getenv: func(string) string { return "" }}, "me"); code != ExitUsage {
		t.Fatalf("missing url: %d", code)
	}
}

func TestSeed(t *testing.T) {
	h := newHarness(t)
	repo := filepath.Join("..", "seed", "testdata", "repo-a")
	out := h.ok("alice", "seed", "--repo", repo)
	golden(t, "seed.golden.md", out)

	plan, err := seed.Build(seed.Options{Repos: []seed.Repo{{Dir: repo}}, Now: t0})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range plan.Entries {
		h.cat.add(e.Format, e.Package, e.Version, core.StateNeedsReview)
	}
	if code, _, _ := h.run("alice", "seed", "--repo", repo, "--dry-run=false"); code != ExitUsage {
		t.Fatalf("seed without reason: exit %d", code)
	}
	out = h.ok("alice", "seed", "--repo", repo, "--dry-run=false", "--reason", "initial seed")
	if !strings.Contains(out, "/requests/") {
		t.Fatalf("seed create output:\n%s", out)
	}
	if code, _, _ := h.run("alice", "seed"); code != ExitUsage {
		t.Fatalf("seed without inputs: exit %d", code)
	}
}

func TestBatchesAbove500(t *testing.T) {
	h := newHarness(t)
	var pk [][2]string
	for i := range 501 {
		name := "p" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676))
		pk = append(pk, [2]string{name, "1.0.0"})
		h.cat.add(core.FormatNPM, name, "1.0.0", core.StateNeedsReview)
	}
	out := h.ok("alice", "request", writeLock(t, pk...), "--feed", "staging", "--reason", "bulk")
	if n := strings.Count(out, "/requests/"); n != 2 {
		t.Fatalf("want 2 requests, got %d:\n%s", n, out)
	}
}

func TestRequestImageNamesAndReasons(t *testing.T) {
	var asked []string
	var h *harness
	h = newHarness(t, func(o *api.Options) {
		o.Discover = func(_ context.Context, k core.VersionKey) (core.Version, error) {
			if k.Version == "bad" {
				return core.Version{}, fmt.Errorf("%w: invalid reference %q", core.ErrInvalid, k.Version)
			}
			asked = append(asked, k.Ref.Name+"@"+k.Version)
			return *h.cat.version(h.cat.add(k.Ref.Format, k.Ref.Name, k.Version, core.StateDiscovered)), nil
		}
	})
	host := strings.TrimPrefix(h.srv.URL, "http://")
	digest := "sha256:" + strings.Repeat("ab", 32)
	df := filepath.Join(t.TempDir(), "Dockerfile")
	if err := os.WriteFile(df, []byte("ARG REGISTRY="+host+"\nARG FEED=staging\nFROM ${REGISTRY}/${FEED}/node@"+digest+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.ok("alice", "request", df, "--feed", "prod", "--reason", "x")
	h.ok("alice", "request", "pkg", "oci", "node", "22-alpine", "--feed", "prod", "--reason", "x")
	if want := []string{"docker.io/library/node@" + digest, "docker.io/library/node@22-alpine"}; !slices.Equal(asked, want) {
		t.Fatalf("asked = %v, want %v", asked, want)
	}
	code, _, errw := h.run("alice", "request", "pkg", "oci", "node", "bad", "--feed", "prod", "--reason", "x")
	if code == 0 || !strings.Contains(errw, `invalid request: invalid reference "bad"`) {
		t.Fatalf("exit %d, stderr %s", code, errw)
	}
}

func TestRequestOutcomeLabel(t *testing.T) {
	cases := map[string]request{
		"decided":                 {Status: "decided"},
		"rejected":                {Status: "decided", Outcome: &outcomeSummary{State: "rejected", Total: 1}},
		"partly approved: 1 of 3": {Status: "decided", Outcome: &outcomeSummary{State: "partly_approved", Total: 3, Approved: 1}},
		"in review":               {Status: "needs_review", Outcome: &outcomeSummary{State: "in_review", Total: 1}},
	}
	for want, rq := range cases {
		if got := rq.outcome(); got != want {
			t.Errorf("outcome() = %q, want %q", got, want)
		}
	}
}
