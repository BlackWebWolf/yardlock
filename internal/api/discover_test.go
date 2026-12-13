package api

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func TestCreateRequestDiscoversUnknownVersion(t *testing.T) {
	cat := newFakeCatalog()
	var asked []core.VersionKey
	discover := func(_ context.Context, k core.VersionKey) (core.Version, error) {
		asked = append(asked, k)
		if k.Version != "2.0.0" {
			return core.Version{}, fmt.Errorf("%w: not upstream", core.ErrNotFound)
		}
		id := cat.addVersion("2.0.0", core.StateDiscovered)
		return cat.GetVersionByID(context.Background(), id)
	}
	e := newEnvWith(t, Options{Catalog: cat, Hooks: &recorder{}, Discover: discover})

	res := e.do(asUser(alice), "POST", "/requests", map[string]any{"items": []any{ref("2.0.0")}, "feeds": []string{"sandbox"}, "reason": "new"})
	if res.status != http.StatusCreated || len(asked) != 1 {
		t.Fatalf("create = %d %s asked=%v", res.status, res.body, asked)
	}
	res = e.do(asUser(alice), "POST", "/requests", map[string]any{"items": []any{ref("2.0.0")}, "feeds": []string{"sandbox"}, "reason": "again"})
	if res.status != http.StatusCreated || len(asked) != 1 {
		t.Fatalf("known version re-discovered: %d asked=%v", res.status, asked)
	}
	if res := e.do(asUser(alice), "POST", "/requests", map[string]any{"items": []any{ref("9.9.9")}, "feeds": []string{"sandbox"}}, true); res.status != http.StatusNotFound {
		t.Fatalf("unpublished = %d %s", res.status, res.body)
	}
}

func TestCreateRequestMapsImageNamesToUpstream(t *testing.T) {
	cat := newFakeCatalog()
	var asked []core.VersionKey
	discover := func(_ context.Context, k core.VersionKey) (core.Version, error) {
		asked = append(asked, k)
		id := cat.addVersion(k.Version, core.StateDiscovered)
		cat.versions[id].Ref = k.Ref
		return *cat.versions[id], nil
	}
	e := newEnvWith(t, Options{Catalog: cat, Hooks: &recorder{}, Discover: discover, PublicURL: "https://yardlock.example.com"})
	for i, name := range []string{"node", "yardlock.example.com/staging/node", "yardlock.example.com/prod/docker.io/library/node"} {
		item := map[string]string{"format": "oci", "package": name, "version": fmt.Sprintf("22-alpine-%d", i)}
		res := e.do(asUser(alice), "POST", "/requests", map[string]any{"items": []any{item}, "feeds": []string{"sandbox"}, "reason": "x"})
		if res.status != http.StatusCreated {
			t.Fatalf("%s: %d %s", name, res.status, res.body)
		}
	}
	for _, k := range asked {
		if k.Ref.Name != "docker.io/library/node" {
			t.Errorf("discovered %s, want docker.io/library/node", k)
		}
	}
	if len(asked) != 3 {
		t.Fatalf("asked = %v", asked)
	}
}
