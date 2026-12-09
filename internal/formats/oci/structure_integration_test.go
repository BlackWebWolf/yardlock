//go:build integration

package oci_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

// TestUpstreamTagsAndStructure follows the request path: the API discovers a tag (HEAD only), the
// fetch job pins the digest, and the tag must end up as the alias so that pulling by tag works.
func TestUpstreamTagsAndStructure(t *testing.T) {
	u := newUpEnv(t)
	older, newer := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC), time.Date(2026, 11, 27, 18, 4, 11, 0, time.UTC)
	idx := mutate.IndexMediaType(empty.Index, "application/vnd.oci.image.index.v1+json")
	for _, p := range []struct {
		plat    v1.Platform
		created time.Time
	}{{v1.Platform{OS: "linux", Architecture: "amd64"}, older}, {v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}, newer}} {
		img := must(mutate.CreatedAt(must(random.Image(256, 1)), v1.Time{Time: p.created}))
		idx = mutate.AppendManifests(idx, mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &p.plat}})
	}
	const tag = "4.1.0-preview2-slim-trixie"
	ok(t, remote.WriteIndex(u.fake.Ref(tag), idx))
	digest := must(idx.Digest()).String()
	pkgRef := u.key("").Ref

	discovered := must(u.ad.Discover(ctx, u.key(tag)))
	pkg := must(u.cat.GetPackage(ctx, pkgRef))
	run(t, "discover records the tag without making it current", func(t *testing.T) {
		if discovered.Name != digest || discovered.Digest != "" {
			t.Fatalf("discovered %+v", discovered)
		}
		if _, err := u.cat.ResolveAlias(ctx, pkg.ID, tag); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("alias before pin: %v", err)
		}
		h := must(u.cat.AliasHistory(ctx, pkg.ID, tag))
		if len(h) != 1 || h[0].VersionID != discovered.ID {
			t.Fatalf("history %+v", h)
		}
	})

	uv := must(u.ad.FetchUpstream(ctx, u.key(digest)))
	run(t, "fetch by digest applies the discovered tag", func(t *testing.T) {
		if !slices.Equal(uv.Aliases, []string{tag}) {
			t.Fatalf("aliases %v", uv.Aliases)
		}
		if a := must(u.cat.ResolveAlias(ctx, pkg.ID, tag)); a.ID != discovered.ID {
			t.Fatalf("alias -> %d", a.ID)
		}
		if h := must(u.cat.AliasHistory(ctx, pkg.ID, tag)); len(h) != 1 {
			t.Fatalf("history %+v", h)
		}
	})

	children := must(idx.IndexManifest()).Manifests
	run(t, "platforms, parents and image created time", func(t *testing.T) {
		amd := must(u.cat.GetVersion(ctx, u.key(children[0].Digest.String())))
		arm := must(u.cat.GetVersion(ctx, u.key(children[1].Digest.String())))
		meta := must(u.cat.VersionMeta(ctx, []core.ID{discovered.ID, amd.ID, arm.ID}))
		m := meta[discovered.ID]
		if len(m.Platforms) != 2 || m.Platforms[0].VersionID != amd.ID || m.Platforms[0].Arch != "amd64" ||
			m.Platforms[1].Arch != "arm64" || m.Platforms[1].Variant != "v8" || string(m.Platforms[1].Digest) != arm.Name || m.ParentID != 0 {
			t.Fatalf("index meta %+v", m)
		}
		if m.ConfigCreated == nil || !m.ConfigCreated.Equal(newer) {
			t.Fatalf("index created %v, want newest child %v", m.ConfigCreated, newer)
		}
		if meta[amd.ID].ParentID != discovered.ID || meta[amd.ID].ConfigCreated == nil || !meta[amd.ID].ConfigCreated.Equal(older) {
			t.Fatalf("child meta %+v", meta[amd.ID])
		}
		if v := must(u.cat.GetVersionByID(ctx, discovered.ID)); v.UpstreamPublishedAt != nil {
			t.Fatal("image config time must not feed the release-age gate")
		}
	})

	run(t, "children are hidden from the version list unless requested", func(t *testing.T) {
		list := func(exclude bool) []string {
			vs, _ := must2(u.cat.ListVersions(ctx, core.VersionFilter{PackageID: pkg.ID, ExcludeChildren: exclude, Page: core.Page{Limit: 50}}))
			var names []string
			for _, v := range vs {
				names = append(names, v.Name)
			}
			return names
		}
		if got := list(true); !slices.Equal(got, []string{digest}) {
			t.Fatalf("excluded %v", got)
		}
		if got := list(false); len(got) != 3 {
			t.Fatalf("all %v", got)
		}
		arm := must(u.cat.GetVersion(ctx, u.key(children[1].Digest.String())))
		must(u.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"sandbox"}, Items: []core.RequestItem{{VersionID: arm.ID}}}))
		if got := list(true); len(got) != 2 || !slices.Contains(got, arm.Name) {
			t.Fatalf("requested child hidden: %v", got)
		}
	})

	run(t, "approved digest pulls by tag", func(t *testing.T) {
		u.approve(must(u.cat.GetVersionByID(ctx, discovered.ID)), "prod")
		for _, f := range uv.Files {
			ok(t, u.blobs.Promote(ctx, f.Digest))
		}
		srvHost := strings.TrimPrefix(u.srv.URL, "http://")
		got := must(remote.Index(must(name.ParseReference(srvHost + "/prod/" + logicalHost + "/" + fakeupstream.OCIRepo + ":" + tag))))
		if d := must(got.Digest()).String(); d != digest {
			t.Fatalf("tag pulled %s, want %s", d, digest)
		}
		img := must(got.Image(children[1].Digest))
		if _, err := img.Layers(); err != nil {
			t.Fatal(err)
		}
		cf := must(img.ConfigFile())
		if !cf.Created.Equal(newer) {
			t.Fatalf("child config created %v", cf.Created)
		}
	})

	run(t, "discovering another tag of a pinned digest sets it at once", func(t *testing.T) {
		ok(t, remote.WriteIndex(u.fake.Ref("4.1-slim"), idx))
		must(u.ad.Discover(ctx, u.key("4.1-slim")))
		if a := must(u.cat.ResolveAlias(ctx, pkg.ID, "4.1-slim")); a.ID != discovered.ID {
			t.Fatalf("alias -> %d", a.ID)
		}
	})
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(err)
	}
	return a, b
}
