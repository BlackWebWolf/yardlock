//go:build integration

package npm_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
	"github.com/BlackWebWolf/yardlock/internal/pipeline"
	"github.com/BlackWebWolf/yardlock/internal/provenance"
)

type nopQueue struct{}

func (nopQueue) Enqueue(context.Context, core.Job, core.EnqueueOpts) error        { return nil }
func (nopQueue) EnqueueTx(context.Context, any, core.Job, core.EnqueueOpts) error { return nil }

func servedEntry(t *testing.T, srv *httptest.Server, path, version string) map[string]any {
	t.Helper()
	code, _, body := httpGet(t, srv.URL+path)
	if code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, code, body)
	}
	var doc struct {
		Versions map[string]map[string]any `json:"versions"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	ent, ok := doc.Versions[version]
	if !ok {
		t.Fatalf("%s: version %s missing", path, version)
	}
	return ent
}

func (e *env) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// An upstream change to an approved version's metadata must never reach prod, whether the version is
// fetched again through a shadow feed or through a re-request.
func TestPinnedEntryImmutableAfterApproval(t *testing.T) {
	ctx := context.Background()
	var cfg npm.Config
	e := newEnv(t, func(e *env, c *npm.Config) {
		c.Provenance = provenance.New(e.cat, e.blobs)
		c.StoredProvenance = e.cat
		cfg = *c
	})
	deps := core.AdapterDeps{Catalog: e.cat, Blobs: e.blobs, Audit: audit.New(e.pool), Now: time.Now}
	worker := npm.New(deps, cfg) // the pipeline runs in its own process
	cfg.Mode = blocked.Shadow
	shadow := npm.New(deps, cfg)
	mux := http.NewServeMux()
	shadow.Mount(mux)
	shadowSrv := httptest.NewServer(mux)
	t.Cleanup(shadowSrv.Close)

	const name, ver = "tiny-a", "1.1.0"
	k := e.key(name, ver)
	e.fetchApprove(t, name, ver, "prod")
	v, err := e.cat.GetVersion(ctx, k)
	if err != nil {
		t.Fatal(err)
	}
	if got := servedEntry(t, e.srv, "/prod/npm/"+name, ver); got["dependencies"] != nil || got["scripts"] != nil {
		t.Fatalf("fixture already has dependencies or scripts: %v", got)
	}
	const pinnedRows = `SELECT count(*) FROM version_provenance WHERE version_id = $1 AND kind = $2`
	if n := e.count(t, pinnedRows, v.ID, string(core.ProvNPMVersion)); n != 1 {
		t.Fatalf("pinned entries after approval = %d", n)
	}

	e.proxy.SetEntry(name, ver, func(ent map[string]any) {
		ent["dependencies"] = map[string]any{"evil": "1.0.0"}
		ent["scripts"] = map[string]any{"postinstall": "node steal.js"}
	})
	assertPinned := func(step string) {
		t.Helper()
		got := servedEntry(t, e.srv, "/prod/npm/"+name, ver)
		if got["dependencies"] != nil || got["scripts"] != nil {
			t.Fatalf("%s: prod serves upstream-modified metadata: deps=%v scripts=%v", step, got["dependencies"], got["scripts"])
		}
		if n := e.count(t, pinnedRows, v.ID, string(core.ProvNPMVersion)); n != 1 {
			t.Fatalf("%s: pinned entries = %d, want 1", step, n)
		}
	}

	code, _, body := httpGet(t, shadowSrv.URL+"/staging/npm/"+name+"/-/"+name+"-"+ver+".tgz")
	if code != http.StatusOK || body != string(fixtureTarball(t, name, ver)) {
		t.Fatalf("shadow tarball: %d (%d bytes)", code, len(body))
	}
	assertPinned("shadow fetch")

	// Re-request after expiry: the pipeline fetches the version from upstream again.
	if _, err := e.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: core.StateApproved, To: core.StateExpired,
		Actor: core.SystemPrincipal}); err != nil {
		t.Fatal(err)
	}
	req, err := e.cat.CreateRequest(ctx, core.Request{Requester: core.Principal{Subject: "oidc:requester", Kind: core.PrincipalUser},
		Reason: "renew", Feeds: []string{"prod"}, Items: []core.RequestItem{{VersionID: v.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	const changed = `SELECT count(*) FROM audit_events WHERE action = 'version.metadata_changed' AND subject = $1
		AND data->'fields' ? 'dependencies' AND data->'fields' ? 'scripts'`
	subject := "version:npm:" + name + "@" + ver
	before := e.count(t, changed, subject)
	p := pipeline.New(pipeline.Config{Store: e.cat, Adapters: map[core.Format]core.FormatAdapter{core.FormatNPM: worker}, Queue: nopQueue{}})
	if err := p.HandleFetch(ctx, core.Job{Kind: core.JobFetch, VersionID: v.ID, RequestItemID: req.Items[0].ID}); err != nil {
		t.Fatalf("re-request fetch: %v", err)
	}
	if v, err = e.cat.GetVersion(ctx, k); err != nil || v.State != core.StateQuarantined {
		t.Fatalf("after re-request: %+v %v", v, err)
	}
	if n := e.count(t, changed, subject); n != before+1 {
		t.Fatalf("version.metadata_changed events: %d before re-request, %d after", before, n)
	}

	reviewer := core.Principal{Subject: "oidc:reviewer", Kind: core.PrincipalUser}
	d, err := e.cat.RecordDecision(ctx, core.Decision{RequestItemID: req.Items[0].ID, VersionID: v.ID,
		Kind: core.DecisionApprove, Decider: reviewer, Feeds: []string{"prod"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: core.StateQuarantined, To: core.StateApproved,
		Actor: reviewer}); err != nil {
		t.Fatal(err)
	}
	f, err := e.cat.GetFeed(ctx, "prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.cat.ApproveInFeed(ctx, core.FeedApproval{FeedID: f.ID, VersionID: v.ID, DecisionID: d.ID}); err != nil {
		t.Fatal(err)
	}
	assertPinned("re-request")
}
