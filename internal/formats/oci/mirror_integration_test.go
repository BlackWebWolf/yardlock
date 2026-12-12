//go:build integration

package oci_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/oci"
)

// TestDefaultFeedMirror serves Docker Hub names without a feed prefix, as a Docker registry-mirror sends them.
func TestDefaultFeedMirror(t *testing.T) {
	e := newEnv(t)
	img := must(random.Image(64, 1))
	s := e.seed("docker.io/library/mirrored", img, []string{"1.0"}, true)
	e.seed("docker.io/library/unapproved", must(random.Image(64, 1)), []string{"1.0"}, false)
	srv := e.serveWith(core.AdapterDeps{Catalog: e.cat, Blobs: e.blobs, RequestURL: func(feed string, k core.VersionKey) string {
		return "https://yardlock.test/request?feed=" + feed + "&pkg=" + k.Ref.Name + "&version=" + k.Version
	}}, oci.WithDefaultFeed("prod"))
	host := strings.TrimPrefix(srv.URL, "http://")
	ref := func(repo string) name.Reference { return must(name.ParseReference(host+"/"+repo, name.Insecure)) }

	run(t, "approved image through the mirror", func(t *testing.T) {
		for _, repo := range []string{"library/mirrored:1.0", "mirrored:1.0", "prod/library/mirrored:1.0"} {
			desc, err := remote.Get(ref(repo))
			ok(t, err)
			if desc.Digest.String() != s.digest {
				t.Fatalf("%s digest %s, want %s", repo, desc.Digest, s.digest)
			}
			for _, l := range must(must(desc.Image()).Layers()) {
				rc := must(l.Compressed())
				_ = rc.Close()
			}
		}
		resp := must(http.Get(srv.URL + "/v2/library/mirrored/tags/list"))
		var tl struct {
			Name string   `json:"name"`
			Tags []string `json:"tags"`
		}
		ok(t, json.NewDecoder(resp.Body).Decode(&tl))
		_ = resp.Body.Close()
		if tl.Name != "library/mirrored" || len(tl.Tags) != 1 {
			t.Fatalf("tags = %+v", tl)
		}
	})

	run(t, "a known feed wins over the default", func(t *testing.T) {
		_, err := remote.Get(ref("staging/library/mirrored:1.0"))
		if err == nil || !strings.Contains(err.Error(), "feed=staging") {
			t.Fatalf("staging pull: err = %v", err)
		}
	})

	run(t, "unapproved image through the mirror is blocked and recorded", func(t *testing.T) {
		_, err := remote.Get(ref("library/unapproved:1.0"))
		if err == nil || !strings.Contains(err.Error(), "feed=prod&pkg=docker.io/library/unapproved") {
			t.Fatalf("unapproved pull: err = %v", err)
		}
		st := must(e.cat.MostBlocked(ctx, core.BlockedFilter{Feed: "prod"}))
		if !slices.ContainsFunc(st, func(b core.BlockedStat) bool {
			return b.Ref.Name == "docker.io/library/unapproved" && !b.WouldBlock && b.Count == 1
		}) {
			t.Fatalf("prod blocked = %+v", st)
		}
	})
}
