//go:build integration

package app_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/app"
	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/feedconfig"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

// A mode applied with `yardlock feeds apply` takes effect on a running gateway, and a gateway whose feeds file
// lacks a feed added that way still starts.
func TestFeedModeLive(t *testing.T) {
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
		"YARDLOCK_FEED_WATCH_INTERVAL": "100ms",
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
	g, err := app.NewGateway(ctx, cfg, log, app.GatewayOptions{Tokens: tokens})
	must(t, err)
	g.Start(ctx)
	ts.Config.Handler = g.Handler()
	ts.Start()
	t.Cleanup(ts.Close)
	t.Cleanup(g.Close)

	status := func(path string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", publicURL+path, nil)
		must(t, err)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	waitFor := func(path string, want int) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for status(path) != want {
			if time.Now().After(deadline) {
				t.Fatalf("%s did not answer %d", path, want)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	const tarball = "/sandbox/npm/tiny-a/-/tiny-a-1.0.0.tgz"
	if code := status(tarball); code != http.StatusNotFound {
		t.Fatalf("enforced sandbox tarball = %d", code)
	}

	feeds, err := app.FeedsShow(ctx, cfg)
	must(t, err)
	shadow := blocked.Shadow
	file := feedconfig.File{}
	for _, f := range feeds {
		s := feedconfig.Spec{Name: f.Name, ApproverGroups: f.ApproverGroups, DefaultTTL: f.DefaultApprovalTTL,
			MinReleaseAge: f.MinReleaseAge, PromotionMode: string(f.PromotionMode), PromotionMinAge: f.PromotionMinAge}
		if s.PromotionMode == "" {
			s.PromotionMode = "manual"
		}
		for _, p := range feeds {
			if f.PromotesFrom != nil && p.ID == *f.PromotesFrom {
				s.PromotesFrom = p.Name
			}
		}
		if f.Name == "sandbox" {
			s.Mode = &shadow
		}
		file.Feeds = append(file.Feeds, s)
	}
	adopt := feedconfig.Spec{Name: "adopt", ApproverGroups: []string{"admins"}, PromotionMode: "manual", Mode: &shadow}
	file.Feeds = append(file.Feeds, adopt)
	plan, err := app.FeedsApply(ctx, cfg, file, catalog.ApplyFeedOptions{Source: "cli", Actor: "user:ops"})
	must(t, err)
	modeChanged := false
	for _, ch := range plan.Changes {
		modeChanged = modeChanged || (ch.Feed == "sandbox" && ch.Before["mode"] == catalog.ModeUnset && ch.After["mode"] == "shadow")
	}
	if !modeChanged {
		t.Fatalf("plan %+v has no sandbox mode change", plan.Changes)
	}
	waitFor(tarball, http.StatusOK)
	waitFor("/adopt/npm/tiny-a/-/tiny-a-1.0.0.tgz", http.StatusOK)

	ev, _, err := g.Catalog.ListAuditEvents(ctx, core.AuditFilter{Action: "feed.update", Page: core.Page{Limit: 10}})
	must(t, err)
	audited := false
	for _, e := range ev {
		audited = audited || (e.Subject == "feed:sandbox" && e.Actor == "user:ops")
	}
	if !audited {
		t.Fatalf("no feed.update audit event for sandbox by user:ops: %+v", ev)
	}

	staging := file.Feeds[:0:0]
	for _, s := range file.Feeds {
		if s.Name != "adopt" {
			staging = append(staging, s)
		}
	}
	staging[0].Mode = nil
	must(t, os.WriteFile(filepath.Join(dir, "feeds.yaml"), []byte(feedsYAML(staging)), 0o600))
	env["YARDLOCK_FEEDS_FILE"] = filepath.Join(dir, "feeds.yaml")
	g2, err := app.NewGateway(ctx, load(), log, app.GatewayOptions{Tokens: tokens})
	if err != nil {
		t.Fatalf("gateway with a feeds file missing a stored feed: %v", err)
	}
	g2.Close()
	if fs, err := app.FeedsShow(ctx, cfg); err != nil || len(fs) != len(file.Feeds) {
		t.Fatalf("feeds after restart = %d, %v; want adopt kept", len(fs), err)
	}
}

func feedsYAML(specs []feedconfig.Spec) string {
	out := "feeds:\n"
	for _, s := range specs {
		out += "  " + s.Name + ":\n    approver_groups: ["
		for i, g := range s.ApproverGroups {
			if i > 0 {
				out += ", "
			}
			out += g
		}
		ttl := "never"
		if s.DefaultTTL > 0 {
			ttl = feedconfig.FormatDuration(s.DefaultTTL)
		}
		out += "]\n    default_ttl: " + ttl + "\n    min_release_age: " + feedconfig.FormatDuration(s.MinReleaseAge) + "\n"
		if s.PromotesFrom != "" {
			out += "    promotes_from: " + s.PromotesFrom + "\n    promotion_mode: " + s.PromotionMode + "\n"
		}
		if s.Mode != nil {
			out += "    mode: " + string(*s.Mode) + "\n"
		}
	}
	return out
}
