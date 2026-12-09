package npm_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	blobfs "github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
)

type idCatalog struct {
	stubCatalog
	ids map[string]core.ID // version name -> id
}

func (c *idCatalog) ApprovedVersions(ctx context.Context, feed string, pkg core.ID, now time.Time) ([]core.Version, error) {
	vs, _ := c.stubCatalog.ApprovedVersions(ctx, feed, pkg, now)
	for i := range vs {
		vs[i].ID = c.ids[vs[i].Name]
	}
	return vs, nil
}

type lister struct{ rows map[core.ID][]core.Provenance }

func (l lister) ListProvenance(_ context.Context, id core.ID) ([]core.Provenance, error) {
	return l.rows[id], nil
}

type auditSink struct {
	core.AuditLog
	mu     sync.Mutex
	events []core.AuditEvent
}

func (a *auditSink) Append(_ context.Context, e core.AuditEvent) (core.AuditEvent, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return e, nil
}

type pinEnv struct {
	srv   *httptest.Server
	live  *sync.Map // path -> []byte
	audit *auditSink
}

// newPinEnv serves package name with versions; stored holds the ingest-time entries by version.
func newPinEnv(t *testing.T, name string, stored map[string]map[string]any, approved ...string) *pinEnv {
	t.Helper()
	blobs, err := blobfs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cat := &idCatalog{stubCatalog: stubCatalog{approved: map[string][]string{"prod": approved}}, ids: map[string]core.ID{}}
	rows := map[core.ID][]core.Provenance{}
	for i, v := range approved {
		id := core.ID(100 + i)
		cat.ids[v] = id
		entry, ok := stored[v]
		if !ok {
			continue
		}
		b, _ := json.Marshal(entry)
		info, err := blobs.Put(context.Background(), "", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		rows[id] = []core.Provenance{{VersionID: id, Kind: core.ProvNPMVersion, Digest: info.Digest, Size: info.Size}}
	}
	e := &pinEnv{live: &sync.Map{}, audit: &auditSink{}}
	path := "/" + strings.Replace(url.PathEscape(name), "%2F", "%2f", 1)
	e.live.Store(path, []byte(nil))
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		doc, _ := e.live.Load(r.URL.EscapedPath())
		if b, _ := doc.([]byte); len(b) > 0 {
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(up.Close)
	ad := npm.New(core.AdapterDeps{Catalog: cat, Blobs: blobs, Audit: e.audit, Now: time.Now},
		npm.Config{Upstream: up.URL, BaseURL: "https://yl.example", StoredProvenance: lister{rows}})
	mux := http.NewServeMux()
	ad.Mount(mux)
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	return e
}

func (e *pinEnv) setLive(name string, doc []byte) {
	e.live.Store("/"+strings.Replace(url.PathEscape(name), "%2F", "%2f", 1), doc)
}

func (e *pinEnv) get(t *testing.T, path string, accept string) map[string]any {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+path, nil)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != 200 {
		t.Fatalf("status %d, %v", resp.StatusCode, err)
	}
	return out
}

func entryOf(name, v, integrity string, deps map[string]string) map[string]any {
	return map[string]any{
		"name": name, "version": v, "dependencies": deps,
		"dist": map[string]any{
			"tarball": "https://registry.npmjs.org/" + name + "/-/" + name + "-" + v + ".tgz", "integrity": integrity,
			"signatures": []map[string]string{{"keyid": "k", "sig": "orig"}},
		},
	}
}

func liveDoc(name string, versions map[string]map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{
		"name": name, "dist-tags": map[string]string{"latest": "1.1.0"}, "versions": versions,
		"time": map[string]string{"1.1.0": "2023-01-02T00:00:00.000Z", "1.0.0": "2023-01-01T00:00:00.000Z"},
	})
	return b
}

func version(t *testing.T, doc map[string]any, v string) map[string]any {
	t.Helper()
	vs, _ := doc["versions"].(map[string]any)
	e, ok := vs[v].(map[string]any)
	if !ok {
		t.Fatalf("version %s missing in %v", v, vs)
	}
	return e
}

func TestUpstreamChangeOfApprovedVersionIsNotServed(t *testing.T) {
	for _, name := range []string{"tiny", "@yardlock/tiny"} {
		t.Run(name, func(t *testing.T) {
			stored := entryOf(name, "1.1.0", "sha512-GOOD", map[string]string{"left-pad": "1.0.0"})
			e := newPinEnv(t, name, map[string]map[string]any{"1.1.0": stored}, "1.1.0")

			tampered := entryOf(name, "1.1.0", "sha512-EVIL", map[string]string{"left-pad": "1.0.0", "evil": "6.6.6"})
			tampered["dist"].(map[string]any)["signatures"] = []map[string]string{{"keyid": "k", "sig": "forged"}}
			e.setLive(name, liveDoc(name, map[string]map[string]any{
				"1.1.0": tampered, "1.0.0": entryOf(name, "1.0.0", "sha512-OTHER", nil),
			}))

			path := "/prod/npm/" + name
			for _, accept := range []string{"", "application/vnd.npm.install-v1+json"} {
				doc := e.get(t, path, accept)
				v := version(t, doc, "1.1.0")
				dist := v["dist"].(map[string]any)
				if dist["integrity"] != "sha512-GOOD" {
					t.Fatalf("accept %q: integrity = %v", accept, dist["integrity"])
				}
				if sigs, _ := json.Marshal(dist["signatures"]); !strings.Contains(string(sigs), "orig") || strings.Contains(string(sigs), "forged") {
					t.Fatalf("signatures = %s", sigs)
				}
				if deps, _ := v["dependencies"].(map[string]any); len(deps) != 1 || deps["evil"] != nil {
					t.Fatalf("dependencies = %v", v["dependencies"])
				}
				if !strings.HasPrefix(dist["tarball"].(string), "https://yl.example/prod/npm/"+name+"/-/") {
					t.Fatalf("tarball = %v", dist["tarball"])
				}
				if len(doc["versions"].(map[string]any)) != 1 {
					t.Fatalf("unapproved version leaked: %v", doc["versions"])
				}
			}

			e.audit.mu.Lock()
			defer e.audit.mu.Unlock()
			if len(e.audit.events) != 1 || e.audit.events[0].Action != "version.metadata_changed" {
				t.Fatalf("audit = %+v", e.audit.events)
			}
			f, _ := json.Marshal(e.audit.events[0].Data["fields"])
			if !strings.Contains(string(f), "dist.integrity") || !strings.Contains(string(f), "dependencies") {
				t.Fatalf("fields = %s", f)
			}
		})
	}
}

func TestApprovedVersionRemovedUpstreamStillServed(t *testing.T) {
	stored := entryOf("tiny", "1.1.0", "sha512-GOOD", nil)
	e := newPinEnv(t, "tiny", map[string]map[string]any{"1.1.0": stored}, "1.1.0")
	e.setLive("tiny", liveDoc("tiny", map[string]map[string]any{"1.0.0": entryOf("tiny", "1.0.0", "sha512-X", nil)}))
	doc := e.get(t, "/prod/npm/tiny", "")
	if version(t, doc, "1.1.0")["dist"].(map[string]any)["integrity"] != "sha512-GOOD" {
		t.Fatalf("doc = %v", doc)
	}
}

func TestUnchangedUpstreamRaisesNoAlert(t *testing.T) {
	stored := entryOf("tiny", "1.1.0", "sha512-GOOD", nil)
	e := newPinEnv(t, "tiny", map[string]map[string]any{"1.1.0": stored}, "1.1.0")
	e.setLive("tiny", liveDoc("tiny", map[string]map[string]any{"1.1.0": stored}))
	e.get(t, "/prod/npm/tiny", "")
	if len(e.audit.events) != 0 {
		t.Fatalf("audit = %+v", e.audit.events)
	}
}

func TestVersionWithoutStoredEntryFallsBackToLive(t *testing.T) {
	e := newPinEnv(t, "tiny", nil, "1.1.0")
	e.setLive("tiny", liveDoc("tiny", map[string]map[string]any{"1.1.0": entryOf("tiny", "1.1.0", "sha512-LIVE", nil)}))
	doc := e.get(t, "/prod/npm/tiny", "")
	if version(t, doc, "1.1.0")["dist"].(map[string]any)["integrity"] != "sha512-LIVE" {
		t.Fatalf("doc = %v", doc)
	}
}
