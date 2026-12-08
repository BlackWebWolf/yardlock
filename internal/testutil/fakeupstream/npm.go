package fakeupstream

import (
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"testing"
)

// NPMPackages lists the fixture packages and their versions in publish order.
var NPMPackages = map[string][]string{
	"tiny-a":           {"1.0.0", "1.1.0", "2.0.0"},
	"tiny-b":           {"0.1.0", "0.2.0"},
	"@yardlock/tiny-c": {"1.0.0"},
}

// NPM is a fake npm registry. Tampered is keyed "name@version".
type NPM struct {
	Server   *httptest.Server
	URL      string
	Tampered switches
	dir      string
	tb       testing.TB
}

func NewNPM(tb testing.TB) *NPM {
	tb.Helper()
	n := &NPM{dir: fixtureDir("npm"), tb: tb}
	n.Server = httptest.NewServer(http.HandlerFunc(n.serve))
	n.URL = n.Server.URL
	tb.Cleanup(n.Server.Close)
	return n
}

func (n *NPM) SetTampered(name, version string, on bool) { n.Tampered.set(name+"@"+version, on) }

func (n *NPM) tarball(name, version string) []byte {
	return readFixture(n.tb, n.dir, name, version+".tgz")
}

// Integrity returns the sha512 SRI string the packument advertises.
func (n *NPM) Integrity(name, version string) string {
	sum := sha512.Sum512(n.tarball(name, version))
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func (n *NPM) serve(w http.ResponseWriter, r *http.Request) {
	p, err := url.PathUnescape(strings.TrimPrefix(r.URL.EscapedPath(), "/"))
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if name, file, ok := strings.Cut(p, "/-/"); ok {
		n.serveTarball(w, r, name, file)
		return
	}
	vers, ok := NPMPackages[p]
	if !ok {
		http.NotFound(w, r)
		return
	}
	versions := map[string]any{}
	times := map[string]string{"created": "2023-01-01T00:00:00.000Z"}
	for i, v := range vers {
		tb := n.tarball(p, v)
		s1 := sha1.Sum(tb)
		versions[v] = map[string]any{
			"name": p, "version": v,
			"dist": map[string]string{
				"tarball":   n.URL + "/" + p + "/-/" + path.Base(p) + "-" + v + ".tgz",
				"integrity": n.Integrity(p, v),
				"shasum":    hex.EncodeToString(s1[:]),
			},
		}
		times[v] = "2023-01-0" + string(rune('2'+i)) + "T00:00:00.000Z"
	}
	times["modified"] = times[vers[len(vers)-1]]
	writeJSON(w, map[string]any{
		"name":      p,
		"dist-tags": map[string]string{"latest": vers[len(vers)-1]},
		"versions":  versions,
		"time":      times,
	})
}

func (n *NPM) serveTarball(w http.ResponseWriter, r *http.Request, name, file string) {
	base := path.Base(name)
	for _, v := range NPMPackages[name] {
		if file == base+"-"+v+".tgz" {
			b := n.tarball(name, v)
			if n.Tampered.on(name + "@" + v) {
				b = tamper(b)
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(b)
			return
		}
	}
	http.NotFound(w, r)
}
