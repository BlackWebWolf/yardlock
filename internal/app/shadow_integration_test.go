//go:build integration

package app_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/app"
	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

func TestFeedModes(t *testing.T) {
	ctx := t.Context()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	dsn := testutil.StartPostgres(t)
	npmUp := fakeupstream.NewNPM(t)
	dir := t.TempDir()
	policyFile, err := filepath.Abs("../../examples/policy/standard.yaml")
	must(t, err)

	ts := httptest.NewUnstartedServer(nil)
	publicURL := "http://" + ts.Listener.Addr().String()
	env := map[string]string{
		"YARDLOCK_DATABASE_DSN_MIGRATE": dsn, "YARDLOCK_DATABASE_DSN_GATEWAY": withUser(t, dsn, "yardlock_gateway"),
		"YARDLOCK_DATABASE_DSN_JOBS": withUser(t, dsn, "yardlock_jobs"), "YARDLOCK_DATABASE_DSN_SCAN": withUser(t, dsn, "yardlock_scan"),
		"YARDLOCK_DATABASE_DSN_AUDIT": withUser(t, dsn, "yardlock_audit"),
		"YARDLOCK_PUBLIC_URL":         publicURL, "YARDLOCK_POLICY_FILE": policyFile,
		"YARDLOCK_BLOB_BACKEND": "fs", "YARDLOCK_BLOB_FS_ROOT": dir, "YARDLOCK_FORMATS": "npm",
		"YARDLOCK_NPM_UPSTREAM": npmUp.URL, "YARDLOCK_NPM_ALLOW_UNSIGNED": "true",
		"YARDLOCK_UPSTREAM_ALLOW_CIDRS": "127.0.0.0/8,::1", "YARDLOCK_UPSTREAM_ALLOW_HTTP_HOSTS": "127.0.0.1,localhost,::1",
		"YARDLOCK_LISTEN_ADDR": "127.0.0.1:0", "YARDLOCK_METRICS_ADDR": "127.0.0.1:1",
		"YARDLOCK_FEED_MODES": "sandbox=shadow,staging=enforce,prod=enforce",
	}
	load := func() config.Config {
		t.Helper()
		cfg, err := config.Load(func(k string) string { return env[k] })
		must(t, err)
		return cfg
	}
	cfg := load()
	must(t, app.Migrate(ctx, cfg))

	tokens := auth.NewMemTokenStore()
	tok := newToken(t, tokens, core.Principal{Subject: "token:dev", Groups: []string{"devs"}})

	env["YARDLOCK_FEED_MODES"] = "nosuchfeed=shadow"
	if _, err := app.NewGateway(ctx, load(), log, app.GatewayOptions{Tokens: tokens}); err == nil || !strings.Contains(err.Error(), "unknown feed") {
		t.Fatalf("unknown feed: err = %v", err)
	}
	env["YARDLOCK_FEED_MODES"] = "sandbox=shadow,staging=enforce,prod=enforce"
	cfg = load()

	g, err := app.NewGateway(ctx, cfg, log, app.GatewayOptions{Tokens: tokens})
	must(t, err)
	ts.Config.Handler = g.Handler()
	ts.Start()
	t.Cleanup(ts.Close)
	t.Cleanup(g.Close)

	get := func(path string) (int, []byte, http.Header) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", publicURL+path, nil)
		must(t, err)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		must(t, err)
		return resp.StatusCode, b, resp.Header
	}

	const tarball = "/npm/tiny-a/-/tiny-a-1.0.0.tgz"
	if code, b, _ := get("/sandbox" + "/npm/tiny-a"); code != 200 || !strings.Contains(string(b), `"1.0.0"`) {
		t.Fatalf("shadow packument = %d %s", code, b)
	}
	if code, b, _ := get("/sandbox" + tarball); code != 200 || len(b) == 0 {
		t.Fatalf("shadow tarball = %d (%d bytes)", code, len(b))
	}

	for _, p := range []string{"/staging/npm/tiny-a", "/staging" + tarball} {
		code, _, h := get(p)
		u, err := url.Parse(h.Get("X-Yardlock-Request-URL"))
		if code != 404 || err != nil || !strings.HasPrefix(u.String(), publicURL+"/requests/new?") ||
			u.Query().Get("feed") != "staging" || u.Query().Get("package") != "tiny-a" {
			t.Fatalf("enforce %s = %d, request url %q", p, code, h.Get("X-Yardlock-Request-URL"))
		}
	}

	would, err := g.Catalog.MostBlocked(ctx, core.BlockedFilter{Feed: "sandbox", WouldBlock: true, Limit: 10})
	must(t, err)
	if len(would) == 0 || would[0].Ref.Name != "tiny-a" || would[0].Version != "1.0.0" {
		t.Fatalf("sandbox would_block = %+v", would)
	}
	if staging, err := g.Catalog.MostBlocked(ctx, core.BlockedFilter{Feed: "staging", WouldBlock: true, Limit: 10}); err != nil || len(staging) != 0 {
		t.Fatalf("staging would_block = %+v, %v", staging, err)
	}

	rep, err := app.ShadowReport(ctx, cfg, "sandbox", time.Now().Add(-time.Hour), time.Now())
	must(t, err)
	if len(rep.Feeds) != 1 || rep.Feeds[0].Feed != "sandbox" || rep.Feeds[0].Entries[0].Package != "tiny-a" {
		t.Fatalf("report = %+v", rep)
	}
}
