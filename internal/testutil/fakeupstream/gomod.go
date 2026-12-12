package fakeupstream

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"
	modzip "golang.org/x/mod/zip"
)

// GoModule is one module version served by GoProxy.
type GoModule struct {
	Path, Version string
	Time          time.Time
	// Files are the module's files by slash path; "go.mod" is required.
	Files map[string]string
}

type goVersion struct {
	info, mod, zip []byte
}

// GoProxy is an offline GOPROXY plus a checksum database signed with a fresh key. Proxy serves the GOPROXY
// protocol, SumDB the checksum database; Key is the verifier key and SumDBValue a YARDLOCK_GO_SUMDB value.
type GoProxy struct {
	Proxy, SumDB *httptest.Server
	Key          string
	Name         string

	mu       sync.Mutex
	versions map[string]goVersion
	hits     map[string]int
	tampered switches
}

// NewGoProxy serves mods. Every version is listed in the checksum database with the hashes of its real bytes.
func NewGoProxy(tb testing.TB, mods ...GoModule) *GoProxy {
	tb.Helper()
	g := &GoProxy{Name: "sum.fake.test", versions: map[string]goVersion{}, hits: map[string]int{}}
	skey, vkey, err := note.GenerateKey(rand.Reader, g.Name)
	if err != nil {
		tb.Fatal(err)
	}
	g.Key = vkey
	for _, m := range mods {
		g.Add(tb, m)
	}
	g.Proxy = httptest.NewServer(http.HandlerFunc(g.serveProxy))
	tb.Cleanup(g.Proxy.Close)
	ts := sumdb.NewTestServer(skey, g.gosum)
	g.SumDB = httptest.NewServer(sumdb.NewServer(ts))
	tb.Cleanup(g.SumDB.Close)
	return g
}

// SumDBValue is the "<key> <url>" setting pointing at the fake checksum database.
func (g *GoProxy) SumDBValue() string { return g.Key + " " + g.SumDB.URL }

// Add builds and serves one more module version.
func (g *GoProxy) Add(tb testing.TB, m GoModule) {
	tb.Helper()
	if m.Time.IsZero() {
		m.Time = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	}
	var files []modzip.File
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range m.Files {
			if !yield(k) {
				return
			}
		}
	}) {
		files = append(files, memFile{name: name, data: m.Files[name]})
	}
	var zb bytes.Buffer
	if err := modzip.Create(&zb, module.Version{Path: m.Path, Version: m.Version}, files); err != nil {
		tb.Fatal(err)
	}
	mod := m.Files["go.mod"]
	if mod == "" {
		mod = "module " + m.Path + "\n"
	}
	info, _ := json.Marshal(map[string]any{"Version": m.Version, "Time": m.Time.Format(time.RFC3339)})
	g.mu.Lock()
	defer g.mu.Unlock()
	g.versions[m.Path+"@"+m.Version] = goVersion{info: info, mod: []byte(mod), zip: zb.Bytes()}
}

// Zip returns the module zip of path@version as served (untampered).
func (g *GoProxy) Zip(path, version string) []byte { return g.get(path, version).zip }

// Mod returns the go.mod of path@version.
func (g *GoProxy) Mod(path, version string) []byte { return g.get(path, version).mod }

func (g *GoProxy) get(path, version string) goVersion {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.versions[path+"@"+version]
}

// Tamper makes the proxy serve different zip bytes for version than the checksum database lists.
func (g *GoProxy) Tamper(version string, on bool) { g.tampered.set(version, on) }

// Hits counts proxy requests whose path ends in suffix.
func (g *GoProxy) Hits(suffix string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for p, c := range g.hits {
		if strings.HasSuffix(p, suffix) {
			n += c
		}
	}
	return n
}

func (g *GoProxy) gosum(path, vers string) ([]byte, error) {
	v := g.get(path, vers)
	if v.zip == nil {
		return nil, os.ErrNotExist
	}
	zh, err := zipHash(v.zip)
	if err != nil {
		return nil, err
	}
	mh, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(v.mod)), nil })
	if err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", path, vers, zh, path, vers, mh), nil
}

func zipHash(b []byte) (string, error) {
	f, err := os.CreateTemp("", "fakegoproxy-*.zip")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.Write(b); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return dirhash.HashZip(f.Name(), dirhash.Hash1)
}

func (g *GoProxy) serveProxy(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.hits[r.URL.Path]++
	g.mu.Unlock()
	p := strings.TrimPrefix(r.URL.Path, "/")
	if esc, ok := strings.CutSuffix(p, "/@v/list"); ok {
		path, err := module.UnescapePath(esc)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		g.mu.Lock()
		var vs []string
		for k := range g.versions {
			if mp, v, _ := strings.Cut(k, "@"); mp == path && !module.IsPseudoVersion(v) {
				vs = append(vs, v)
			}
		}
		g.mu.Unlock()
		semver.Sort(vs)
		for _, v := range vs {
			_, _ = fmt.Fprintln(w, v)
		}
		return
	}
	esc, file, ok := strings.Cut(p, "/@v/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	path, err := module.UnescapePath(esc)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	for _, ext := range []string{".info", ".mod", ".zip"} {
		ev, ok := strings.CutSuffix(file, ext)
		if !ok {
			continue
		}
		vers, err := module.UnescapeVersion(ev)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		v := g.get(path, vers)
		if v.zip == nil {
			http.Error(w, "not found: "+path+"@"+vers, http.StatusNotFound)
			return
		}
		switch ext {
		case ".info":
			_, _ = w.Write(v.info)
		case ".mod":
			_, _ = w.Write(v.mod)
		case ".zip":
			b := v.zip
			if g.tampered.on(vers) {
				b = tamperZip(path, vers)
			}
			_, _ = w.Write(b)
		}
		return
	}
	http.NotFound(w, r)
}

func tamperZip(path, vers string) []byte {
	var zb bytes.Buffer
	_ = modzip.Create(&zb, module.Version{Path: path, Version: vers},
		[]modzip.File{memFile{name: "go.mod", data: "module " + path + "\n"}, memFile{name: "evil.go", data: "package evil\n"}})
	return zb.Bytes()
}

type memFile struct {
	name, data string
}

func (f memFile) Path() string { return f.name }

func (f memFile) Lstat() (os.FileInfo, error) { return memInfo(f), nil }

func (f memFile) Open() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(f.data)), nil }

type memInfo memFile

func (i memInfo) Name() string       { return i.name }
func (i memInfo) Size() int64        { return int64(len(i.data)) }
func (i memInfo) Mode() os.FileMode  { return 0o644 }
func (i memInfo) ModTime() time.Time { return time.Time{} }
func (i memInfo) IsDir() bool        { return false }
func (i memInfo) Sys() any           { return nil }
