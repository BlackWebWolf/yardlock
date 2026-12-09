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
