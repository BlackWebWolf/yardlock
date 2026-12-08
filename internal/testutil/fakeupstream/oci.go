package fakeupstream

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

const (
	OCIRepo  = "library/tiny"
	ociToken = "fake-bearer-token"
)

// OCI is an in-memory registry behind a Docker-Hub-style bearer token flow.
type OCI struct {
	Server *httptest.Server
	URL    string
	// Host is host:port, usable in image references.
	Host string
	// Digests maps tag to the manifest digest pushed at setup.
	Digests map[string]v1.Hash
	// TokenRequests counts hits on the token endpoint.
	TokenRequests int
	tb            testing.TB
}

// NewOCI pushes OCIRepo tags "v1" and "v2" (random images) and "multi"
// (index with linux/amd64 and linux/arm64).
func NewOCI(tb testing.TB) *OCI {
	tb.Helper()
	o := &OCI{Digests: map[string]v1.Hash{}, tb: tb}
	inner := registry.New()
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		o.TokenRequests++
		writeJSON(w, map[string]any{"token": ociToken, "access_token": ociToken, "expires_in": 300})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ociToken {
			ch := `Bearer realm="` + o.URL + `/token",service="fake-registry"`
			if strings.HasPrefix(r.URL.Path, "/v2/"+OCIRepo+"/") {
				ch += `,scope="repository:` + OCIRepo + `:pull,push"`
			}
			w.Header().Set("WWW-Authenticate", ch)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		inner.ServeHTTP(w, r)
	})
	o.Server = httptest.NewServer(mux)
	o.URL = o.Server.URL
	o.Host = strings.TrimPrefix(o.URL, "http://")
	tb.Cleanup(o.Server.Close)

	o.pushImage("v1")
	o.pushImage("v2")
	o.pushIndex("multi")
	return o
}

func (o *OCI) Ref(tag string) name.Reference {
	r, err := name.ParseReference(o.Host+"/"+OCIRepo+":"+tag, name.Insecure)
	if err != nil {
		o.tb.Fatal(err)
	}
	return r
}

func (o *OCI) opts() []remote.Option { return nil }

func (o *OCI) pushImage(tag string) {
	img, err := random.Image(256, 1)
	if err != nil {
		o.tb.Fatal(err)
	}
	if err := remote.Write(o.Ref(tag), img, o.opts()...); err != nil {
		o.tb.Fatal(err)
	}
	d, _ := img.Digest()
	o.Digests[tag] = d
}

func (o *OCI) pushIndex(tag string) {
	idx := mutate.IndexMediaType(empty.Index, "application/vnd.oci.image.index.v1+json")
	for _, arch := range []string{"amd64", "arm64"} {
		img, err := random.Image(256, 1)
		if err != nil {
			o.tb.Fatal(err)
		}
		idx = mutate.AppendManifests(idx, mutate.IndexAddendum{
			Add:        img,
			Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: arch}},
		})
	}
	if err := remote.WriteIndex(o.Ref(tag), idx, o.opts()...); err != nil {
		o.tb.Fatal(err)
	}
	d, _ := idx.Digest()
	o.Digests[tag] = d
}

// Tamper re-pushes the tag with different random content and returns the new digest.
func (o *OCI) Tamper(tag string) v1.Hash {
	o.pushImage(tag)
	return o.Digests[tag]
}
