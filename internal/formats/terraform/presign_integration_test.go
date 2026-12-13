//go:build integration

package terraform_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform"
)

type presigningStore struct{ *fs.Store }

func (presigningStore) PresignGet(_ context.Context, d core.Digest, _ time.Duration) (string, error) {
	return "https://blobs.example/" + string(d) + "?sig=x", nil
}

// Terraform sends no credentials for archive downloads, so the metadata must carry a presigned URL.
func TestVersionJSONPresignsArchives(t *testing.T) {
	f := newFixture(t)
	f.seed("1.0.0", []string{"linux_amd64"}, "prod")
	a := terraform.New(terraform.Config{}, core.AdapterDeps{
		Catalog: f.cat, Blobs: presigningStore{f.blobs}, Now: func() time.Time { return f.now }})
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)

	code, body, _ := get(t, srv, mirror+"1.0.0.json")
	var ver struct {
		Archives map[string]struct {
			URL string `json:"url"`
		} `json:"archives"`
	}
	check(t, json.Unmarshal(body, &ver))
	if u := ver.Archives["linux_amd64"].URL; code != 200 || !strings.HasPrefix(u, "https://blobs.example/sha256:") {
		t.Fatalf("version = %d %s", code, body)
	}
}

// Without presigning (fs store, or YARDLOCK_BLOB_DOWNLOADS=stream) the metadata carries a signed gateway URL that
// works without credentials, expires, and is bound to its file.
func TestVersionJSONSignsStreamedArchives(t *testing.T) {
	f := newFixture(t)
	_, zips := f.seed("1.0.0", []string{"linux_amd64"}, "prod")
	r := chi.NewRouter()
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	a := terraform.New(terraform.Config{BaseURL: srv.URL, URLKey: []byte("0123456789abcdef0123456789abcdef")},
		core.AdapterDeps{Catalog: f.cat, Blobs: f.blobs, Now: func() time.Time { return f.now }})
	a.Mount(r)
	a.MountPublic(r)

	code, body, _ := get(t, srv, mirror+"1.0.0.json")
	var ver struct {
		Archives map[string]struct {
			URL string `json:"url"`
		} `json:"archives"`
	}
	check(t, json.Unmarshal(body, &ver))
	u := ver.Archives["linux_amd64"].URL
	if code != 200 || !strings.HasPrefix(u, srv.URL+mirror+"signed/") {
		t.Fatalf("version = %d %s", code, body)
	}
	path := strings.TrimPrefix(u, srv.URL)
	if code, got, _ := get(t, srv, path); code != 200 || string(got) != string(zips["linux_amd64"]) {
		t.Fatalf("signed archive = %d, %d bytes", code, len(got))
	}
	i := strings.LastIndex(path, "/")
	if code, _, _ := get(t, srv, path[:i]+"/terraform-provider-fake_1.0.0_darwin_arm64.zip"); code != 403 {
		t.Fatalf("other file under the same token = %d", code)
	}
	if code, _, _ := get(t, srv, strings.Replace(path, ".", "0.", 1)); code != 403 {
		t.Fatalf("tampered token = %d", code)
	}
	f.now = f.now.Add(terraform.SignedArchiveTTL + time.Second)
	if code, _, _ := get(t, srv, path); code != 403 {
		t.Fatalf("expired token = %d", code)
	}
}
