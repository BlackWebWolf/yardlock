//go:build integration

package app_test

import (
	"encoding/base64"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/BlackWebWolf/yardlock/internal/app"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

// A client from YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS pulls a listed feed without credentials and is logged by network.
func TestOCIAnonymousPullCIDRs(t *testing.T) {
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
		"YARDLOCK_OCI_TOKEN_KEY":            base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))),
		"YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS": "127.0.0.0/8", "YARDLOCK_OCI_ANONYMOUS_PULL_FEEDS": "nosuchfeed",
		"YARDLOCK_OCI_ENDPOINTS":            "docker.io=" + ociUp.Host,
		"YARDLOCK_UPSTREAM_ALLOW_CIDRS":     "127.0.0.0/8,::1", "YARDLOCK_UPSTREAM_ALLOW_HTTP_HOSTS": "127.0.0.1,localhost,::1",
		"YARDLOCK_LISTEN_ADDR": "127.0.0.1:0", "YARDLOCK_METRICS_ADDR": "127.0.0.1:1",
		"YARDLOCK_FEED_MODES": "sandbox=shadow",
	}
	load := func() config.Config {
		t.Helper()
		cfg, err := config.Load(func(k string) string { return env[k] })
		must(t, err)
		return cfg
	}
	must(t, app.Migrate(ctx, load()))
	if _, err := app.NewGateway(ctx, load(), log, app.GatewayOptions{}); err == nil || !strings.Contains(err.Error(), "OCI_ANONYMOUS_PULL_FEEDS") {
		t.Fatalf("unknown anonymous feed: err = %v", err)
	}
	env["YARDLOCK_OCI_ANONYMOUS_PULL_FEEDS"] = "sandbox"
	g, err := app.NewGateway(ctx, load(), log, app.GatewayOptions{})
	must(t, err)
	ts.Config.Handler = g.Handler()
	ts.Start()
	t.Cleanup(ts.Close)
	t.Cleanup(g.Close)

	pull := func(repo string) error {
		t.Helper()
		ref, err := name.ParseReference(host+"/"+repo, name.Insecure)
		must(t, err)
		_, err = remote.Get(ref, remote.WithContext(ctx))
		return err
	}
	if err := pull("sandbox/" + fakeupstream.OCIRepo + ":v1"); err != nil {
		t.Fatalf("anonymous node pull: %v", err)
	}
	if err := pull("prod/" + fakeupstream.OCIRepo + ":v1"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "unauthorized") {
		t.Fatalf("anonymous pull of a feed not listed: err = %v", err)
	}

	pkg, err := g.Catalog.GetPackage(ctx, core.PackageRef{Format: core.FormatOCI, Name: "docker.io/" + fakeupstream.OCIRepo})
	must(t, err)
	rows, err := g.Catalog.PackageUsage(ctx, catalog.UsageQuery{PackageID: pkg.ID, Since: time.Now().Add(-time.Hour)})
	must(t, err)
	if len(rows) == 0 || rows[0].Client != "anonymous:127.0.0.0/8" || rows[0].Feed != "sandbox" {
		t.Fatalf("usage = %+v", rows)
	}
}
