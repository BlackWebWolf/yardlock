//go:build integration

package npm_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

func TestProdFeedListsOnlyApproved(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := catalog.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	cat := catalog.New(pool)
	up := fakeupstream.NewNPM(t)
	ad := npm.New(core.AdapterDeps{Catalog: cat, Now: time.Now}, npm.Config{Upstream: up.URL, BaseURL: "https://yl.example"})
	mux := http.NewServeMux()
	ad.Mount(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	get := func(path string) (int, []byte) {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	if code, _ := get("/prod/npm/tiny-a"); code != 404 {
		t.Fatalf("before approval: %d", code)
	}
	ref := core.PackageRef{Format: core.FormatNPM, Name: "tiny-a"}
	pkg, err := cat.GetPackage(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	vs, _, err := cat.ListVersions(ctx, core.VersionFilter{PackageID: pkg.ID})
	if err != nil || len(vs) != 3 {
		t.Fatalf("discovered = %v (%v)", vs, err)
	}
	for _, v := range vs {
		if v.State != core.StateDiscovered {
			t.Fatalf("%s state %s, want discovered", v.Name, v.State)
		}
	}

	approve(t, cat, ref, "1.1.0", "prod")

	code, body := get("/prod/npm/tiny-a")
	if code != 200 {
		t.Fatalf("status %d: %s", code, body)
	}
	var p packument
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatal(err)
	}
	if got := keys(p.Versions); !slices.Equal(got, []string{"1.1.0"}) || p.Tags["latest"] != "1.1.0" {
		t.Fatalf("doc = %s", body)
	}
	if !strings.Contains(string(body), "https://yl.example/prod/npm/tiny-a/-/tiny-a-1.1.0.tgz") ||
		!strings.Contains(string(body), up.Integrity("tiny-a", "1.1.0")) {
		t.Fatalf("tarball/integrity: %s", body)
	}
	if code, _ := get("/staging/npm/tiny-a"); code != 404 {
		t.Fatalf("staging should see nothing, got %d", code)
	}
}
