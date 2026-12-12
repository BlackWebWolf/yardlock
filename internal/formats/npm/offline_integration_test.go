//go:build integration

package npm_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
	"github.com/BlackWebWolf/yardlock/internal/provenance"
)

func TestPackumentServedWhenUpstreamDown(t *testing.T) {
	e := newEnv(t, func(e *env, c *npm.Config) {
		c.Provenance = provenance.New(e.cat, e.blobs)
		c.StoredProvenance = e.cat
	})
	const name = "tiny-a"
	e.fetchApprove(t, name, "1.0.0", "prod")
	e.fetchApprove(t, name, "1.1.0", "prod")
	if code, _, body := httpGet(t, e.srv.URL+"/prod/npm/"+name); code != http.StatusOK {
		t.Fatalf("packument with upstream up: %d %s", code, body)
	}
	e.proxy.Close()

	for _, accept := range []string{"application/json", "application/vnd.npm.install-v1+json"} {
		req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/prod/npm/"+name, nil)
		req.Header.Set("Accept", accept)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Versions map[string]struct {
				Dist struct {
					Tarball   string `json:"tarball"`
					Integrity string `json:"integrity"`
				} `json:"dist"`
			} `json:"versions"`
			DistTags map[string]string `json:"dist-tags"`
		}
		err = json.NewDecoder(resp.Body).Decode(&doc)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || err != nil {
			t.Fatalf("%s: status %d err %v", accept, resp.StatusCode, err)
		}
		var got []string
		for v := range doc.Versions {
			got = append(got, v)
		}
		slices.Sort(got)
		if !slices.Equal(got, []string{"1.0.0", "1.1.0"}) || doc.DistTags["latest"] != "1.1.0" {
			t.Fatalf("%s: versions %v dist-tags %v", accept, got, doc.DistTags)
		}
		for v, ent := range doc.Versions {
			if !strings.HasPrefix(ent.Dist.Tarball, e.srv.URL+"/prod/npm/") || ent.Dist.Integrity != e.up.Integrity(name, v) {
				t.Fatalf("%s: %s dist %+v", accept, v, ent.Dist)
			}
			code, _, body := httpGet(t, ent.Dist.Tarball)
			if code != http.StatusOK || body != string(fixtureTarball(t, name, v)) {
				t.Fatalf("%s: tarball %s: %d (%d bytes)", accept, v, code, len(body))
			}
		}
	}

	if code, _, _ := httpGet(t, e.srv.URL+"/prod/npm/tiny-b"); code != http.StatusBadGateway {
		t.Fatalf("never-seen package with upstream down: %d, want 502", code)
	}
}
