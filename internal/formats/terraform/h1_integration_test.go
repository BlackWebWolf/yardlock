//go:build integration

package terraform_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform/upstream"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

type countingBlobs struct {
	core.BlobStore
	gets atomic.Int64
}

func (c *countingBlobs) Get(ctx context.Context, z core.Zone, d core.Digest) (io.ReadCloser, core.BlobInfo, error) {
	c.gets.Add(1)
	return c.BlobStore.Get(ctx, z, d)
}

// TestH1StoredAtIngest: a restarted gateway answers <version>.json from the catalog without reading archives;
// files stored before h1 was recorded are hashed once and written back.
func TestH1StoredAtIngest(t *testing.T) {
	f := newFixture(t)
	up := fakeupstream.NewTerraform(t)
	ingest := terraform.New(terraform.Config{Upstream: upstream.New(up.URL, upstream.NewMemoryKeyStore())},
		core.AdapterDeps{Catalog: f.cat, Blobs: f.blobs, Now: func() time.Time { return f.now }})
	ref := core.PackageRef{Format: core.FormatTerraform, Name: fakeupstream.TerraformNamespace + "/" + fakeupstream.TerraformType}
	uv, err := ingest.FetchUpstream(ctx, core.VersionKey{Ref: ref, Version: "1.0.0"})
	check(t, err)
	for _, file := range uv.Files {
		if !strings.HasPrefix(file.H1, "h1:") {
			t.Fatalf("ingested %s without h1: %+v", file.Path, file)
		}
		check(t, f.blobs.Promote(ctx, file.Digest))
	}
	v, err := f.cat.GetVersion(ctx, core.VersionKey{Ref: ref, Version: "1.0.0"})
	check(t, err)
	f.approve(v, "prod")

	path := "/prod/terraform/providers/registry.terraform.io/" + ref.Name + "/1.0.0.json"
	serve := func() (map[string][]string, int64) {
		t.Helper()
		blobs := &countingBlobs{BlobStore: f.blobs}
		srv := httptest.NewServer(f.handlerWith("https://yardlock.example", blobs))
		defer srv.Close()
		code, body, _ := get(t, srv, path)
		var doc struct {
			Archives map[string]struct {
				Hashes []string `json:"hashes"`
			} `json:"archives"`
		}
		check(t, json.Unmarshal(body, &doc))
		if code != 200 || len(doc.Archives) != len(uv.Files) {
			t.Fatalf("GET %s = %d %s", path, code, body)
		}
		out := map[string][]string{}
		for p, a := range doc.Archives {
			out[p] = a.Hashes
		}
		return out, blobs.gets.Load()
	}

	stored, gets := serve()
	if gets != 0 {
		t.Fatalf("blob GETs with stored h1 = %d", gets)
	}
	for p, hs := range stored {
		if len(hs) != 2 || !strings.HasPrefix(hs[1], "h1:") {
			t.Fatalf("%s hashes = %v", p, hs)
		}
	}

	_, err = f.pool.Exec(ctx, `UPDATE version_files SET h1 = ''`)
	check(t, err)
	lazy, gets := serve()
	if gets == 0 {
		t.Fatal("lazy fallback read no blobs")
	}
	for p, hs := range lazy {
		if hs[1] != stored[p][1] {
			t.Fatalf("%s lazy h1 %s, ingest h1 %s", p, hs[1], stored[p][1])
		}
	}
	if _, gets = serve(); gets != 0 {
		t.Fatalf("lazy h1 not written back: %d blob GETs", gets)
	}
}
