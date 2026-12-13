//go:build integration

package app_test

import (
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/BlackWebWolf/yardlock/internal/app"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

// TestOCIFeedModes routes OCI requests by the feed in the repository name, including names that fall
// back to the default (registry-mirror) feed.
func TestOCIFeedModes(t *testing.T) {
	ctx := t.Context()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	dsn := testutil.StartPostgres(t)
	ociUp := fakeupstream.NewOCI(t)
	policyFile, err := filepath.Abs("../../examples/policy/standard.yaml")
	must(t, err)

	ts := httptest.NewUnstartedServer(nil)
	host := ts.Listener.Addr().String()
	env := map[string]string{
		"YARDLOCK_DATABASE_DSN_MIGRATE": dsn, "YARDLOCK_DATABASE_DSN_GATEWAY": withUser(t, dsn, "yardlock_gateway"),
		"YARDLOCK_DATABASE_DSN_JOBS": withUser(t, dsn, "yardlock_jobs"), "YARDLOCK_DATABASE_DSN_SCAN": withUser(t, dsn, "yardlock_scan"),
		"YARDLOCK_DATABASE_DSN_AUDIT": withUser(t, dsn, "yardlock_audit"),
		"YARDLOCK_PUBLIC_URL":         "http://" + host, "YARDLOCK_POLICY_FILE": policyFile,
		"YARDLOCK_BLOB_BACKEND": "fs", "YARDLOCK_BLOB_FS_ROOT": t.TempDir(), "YARDLOCK_FORMATS": "oci",
		"YARDLOCK_OCI_ANONYMOUS_PULL": "true", "YARDLOCK_OCI_ENDPOINTS": "docker.io=" + ociUp.Host,
		"YARDLOCK_UPSTREAM_ALLOW_CIDRS": "127.0.0.0/8,::1", "YARDLOCK_UPSTREAM_ALLOW_HTTP_HOSTS": "127.0.0.1,localhost,::1",
		"YARDLOCK_LISTEN_ADDR": "127.0.0.1:0", "YARDLOCK_METRICS_ADDR": "127.0.0.1:1",
		"YARDLOCK_FEED_MODES": "sandbox=shadow", "YARDLOCK_OCI_DEFAULT_FEED": "nosuchfeed",
	}
	load := func() config.Config {
		t.Helper()
		cfg, err := config.Load(func(k string) string { return env[k] })
		must(t, err)
		return cfg
	}
	must(t, app.Migrate(ctx, load()))
	if _, err := app.NewGateway(ctx, load(), log, app.GatewayOptions{}); err == nil || !strings.Contains(err.Error(), "OCI_DEFAULT_FEED") {
		t.Fatalf("unknown default feed: err = %v", err)
	}
	env["YARDLOCK_OCI_DEFAULT_FEED"] = "sandbox"
	cfg := load()
	g, err := app.NewGateway(ctx, cfg, log, app.GatewayOptions{})
	must(t, err)
	ts.Config.Handler = g.Handler()
	ts.Start()
	t.Cleanup(ts.Close)
	t.Cleanup(g.Close)

	pull := func(repo string) error {
		t.Helper()
		ref, err := name.ParseReference(host+"/"+repo, name.Insecure)
		must(t, err)
		desc, err := remote.Get(ref, remote.WithContext(ctx))
		if err != nil {
			return err
		}
		img, err := desc.Image()
		must(t, err)
		layers, err := img.Layers()
		must(t, err)
		for _, l := range layers {
			rc, err := l.Compressed()
			must(t, err)
			_ = rc.Close()
		}
		return nil
	}

	if err := pull("sandbox/" + fakeupstream.OCIRepo + ":v1"); err != nil {
		t.Fatalf("shadow feed pull: %v", err)
	}
	if err := pull(fakeupstream.OCIRepo + ":v2"); err != nil {
		t.Fatalf("mirror pull into the shadow default feed: %v", err)
	}
	err = pull("prod/" + fakeupstream.OCIRepo + ":v1")
	if err == nil || !strings.Contains(err.Error(), "feed=prod") {
		t.Fatalf("enforce feed pull: err = %v", err)
	}

	pkg := "docker.io/" + fakeupstream.OCIRepo
	would, err := g.Catalog.MostBlocked(ctx, core.BlockedFilter{Feed: "sandbox", WouldBlock: true, Limit: 10})
	must(t, err)
	versions := []string{}
	for _, s := range would {
		if s.Ref.Name != pkg {
			t.Fatalf("sandbox would_block = %+v", would)
		}
		versions = append(versions, s.Version)
	}
	if !slices.Contains(versions, "v1") || !slices.Contains(versions, "v2") {
		t.Fatalf("sandbox would_block versions = %v", versions)
	}
	prod, err := g.Catalog.MostBlocked(ctx, core.BlockedFilter{Feed: "prod", Limit: 10})
	must(t, err)
	if len(prod) != 1 || prod[0].WouldBlock || prod[0].Ref.Name != pkg {
		t.Fatalf("prod blocked = %+v", prod)
	}

	rep, err := app.ShadowReport(ctx, cfg, "sandbox", time.Now().Add(-time.Hour), time.Now())
	must(t, err)
	if len(rep.Feeds) != 1 || len(rep.Feeds[0].Entries) == 0 || rep.Feeds[0].Entries[0].Package != pkg {
		t.Fatalf("report = %+v", rep)
	}
}
