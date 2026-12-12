package raw

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type discoverCatalog struct {
	core.Catalog
	pkgs     []string
	versions []string
}

func (c *discoverCatalog) UpsertPackage(_ context.Context, ref core.PackageRef, _ string) (core.Package, error) {
	if !slices.Contains(c.pkgs, ref.Name) {
		c.pkgs = append(c.pkgs, ref.Name)
	}
	return core.Package{ID: 1, Ref: ref}, nil
}

func (c *discoverCatalog) DiscoverVersion(_ context.Context, v core.Version) (core.Version, error) {
	c.versions = append(c.versions, v.Ref.Name+"@"+v.Name)
	return v, nil
}

func (c *discoverCatalog) GetVersion(_ context.Context, k core.VersionKey) (core.Version, error) {
	if slices.Contains(c.versions, k.Ref.Name+"@"+k.Version) {
		return core.Version{Ref: k.Ref, Name: k.Version, State: core.StateDiscovered}, nil
	}
	return core.Version{}, core.ErrNotFound
}

func TestDiscoverAndRegister(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kubectl/v1.33.0/SHA256SUMS":
			_, _ = w.Write([]byte(sum + "  kubectl-linux-amd64\n"))
		case "/kubectl/v1.34.0/SHA256SUMS":
			_, _ = w.Write([]byte(sum + "  something-else\n"))
		case "/jq/1.7.1/jq-linux-amd64":
			if r.Method != http.MethodHead {
				t.Errorf("artifact fetched with %s; Discover must not download it", r.Method)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(up.Close)
	cat := &discoverCatalog{}
	a, err := New(Config{Artifacts: []Artifact{
		{Package: "kubernetes/kubectl", URL: up.URL + "/kubectl/{version}/kubectl-{os}-{arch}", Checksum: up.URL + "/kubectl/{version}/SHA256SUMS",
			Platforms: []Platform{{"linux", "amd64"}}},
		{Package: "jqlang/jq", URL: up.URL + "/jq/{version}/jq-{os}-{arch}", Checksum: "", Signature: up.URL + "/sig",
			PublisherKey: testKey(t), Platforms: []Platform{{"linux", "amd64"}}},
	}}, core.AdapterDeps{Catalog: cat})
	if err != nil {
		t.Fatal(err)
	}

	if err := a.Register(t.Context()); err != nil || len(cat.pkgs) != 2 || len(cat.versions) != 0 {
		t.Fatalf("register: %v pkgs=%v versions=%v", err, cat.pkgs, cat.versions)
	}
	key := func(pkg, v string) core.VersionKey {
		return core.VersionKey{Ref: core.PackageRef{Format: core.FormatRaw, Name: pkg}, Version: v}
	}
	if v, err := a.Discover(t.Context(), key("kubernetes/kubectl", "v1.33.0")); err != nil || v.Name != "v1.33.0" {
		t.Fatalf("published version: %v %v", v, err)
	}
	if _, err := a.Discover(t.Context(), key("jqlang/jq", "1.7.1")); err != nil {
		t.Fatalf("HEAD-checked version: %v", err)
	}
	for name, tc := range map[string]struct {
		k    core.VersionKey
		want error
	}{
		"unpublished":          {key("kubernetes/kubectl", "v9.9.9"), core.ErrNotFound},
		"file not in checksum": {key("kubernetes/kubectl", "v1.34.0"), core.ErrNotFound},
		"artifact missing":     {key("jqlang/jq", "0.0.1"), core.ErrNotFound},
		"not configured":       {key("someone/else", "1.0.0"), core.ErrNotFound},
		"path in version":      {key("kubernetes/kubectl", "1.0/../x"), core.ErrInvalid},
	} {
		if _, err := a.Discover(t.Context(), tc.k); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	if len(cat.versions) != 2 {
		t.Fatalf("versions recorded: %v", cat.versions)
	}
}

func testKey(t *testing.T) string {
	t.Helper()
	ent, err := openpgp.NewEntity("publisher", "", "pub@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	w, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ent.Serialize(w); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	return b.String()
}
