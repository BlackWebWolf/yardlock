//go:build integration

package terraform_test

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform/upstream"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

const upMirror = "/prod/terraform/providers/registry.terraform.io/yardlock/fake/"

func (f *fixture) modeServer(mode blocked.Mode, up *fakeupstream.Terraform) *httptest.Server {
	cfg := terraform.Config{BaseURL: "https://yardlock.example", Mode: mode}
	if up != nil {
		cfg.Upstream = upstream.New(up.URL, upstream.NewMemoryKeyStore())
	}
	a := terraform.New(cfg, core.AdapterDeps{Catalog: f.cat, Blobs: f.blobs, Now: func() time.Time { return f.now }})
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	f.t.Cleanup(srv.Close)
	return srv
}

func TestEnforceBlockedResponseAndLog(t *testing.T) {
	f := newFixture(t)
	f.seed("2.0.0", []string{"linux_amd64"})
	srv := f.modeServer(blocked.Enforce, nil)
	code, body, hdr := get(t, srv, mirror+"2.0.0.json")
	want := "https://yardlock.example/requests/new?feed=prod&format=terraform&package=hashicorp%2Ffake&version=2.0.0"
	var nf struct {
		Error      string `json:"error"`
		RequestURL string `json:"request_url"`
	}
	check(t, json.Unmarshal(body, &nf))
	if code != 404 || nf.RequestURL != want || !strings.Contains(nf.Error, want) || hdr.Get("X-Yardlock-Request-URL") != want {
		t.Fatalf("unapproved = %d %s hdr=%q nf=%+v", code, body, hdr.Get("X-Yardlock-Request-URL"), nf)
	}
	st, err := f.cat.MostBlocked(ctx, core.BlockedFilter{})
	check(t, err)
	if len(st) != 1 || st[0].Version != "2.0.0" || st[0].Count != 1 || st[0].WouldBlock || st[0].Feed != "prod" {
		t.Fatalf("stats = %+v", st)
	}
}

func TestShadowServesAndLogsWouldBlock(t *testing.T) {
	f := newFixture(t)
	up := fakeupstream.NewTerraform(t)
	srv := f.modeServer(blocked.Shadow, up)

	code, body, _ := get(t, srv, upMirror+"index.json")
	if code != 200 || !strings.Contains(string(body), `"1.0.0"`) || !strings.Contains(string(body), `"2.0.0"`) {
		t.Fatalf("index = %d %s", code, body)
	}
	code, body, _ = get(t, srv, upMirror+"1.0.0.json")
	var ver struct {
		Archives map[string]struct {
			URL    string   `json:"url"`
			Hashes []string `json:"hashes"`
		} `json:"archives"`
	}
	check(t, json.Unmarshal(body, &ver))
	if code != 200 || len(ver.Archives) != 2 {
		t.Fatalf("version = %d %s", code, body)
	}
	a := ver.Archives["linux_amd64"]
	code, zip, _ := get(t, srv, upMirror+a.URL)
	if code != 200 || a.Hashes[0] != zh(zip) {
		t.Fatalf("archive = %d, hashes %v", code, a.Hashes)
	}
	st, err := f.cat.MostBlocked(ctx, core.BlockedFilter{WouldBlock: true})
	check(t, err)
	if len(st) != 1 || !st[0].WouldBlock || st[0].Count != 1 || st[0].Version != "1.0.0" {
		t.Fatalf("stats = %+v", st)
	}

	up.SetTampered("1.1.0", true)
	if code, _, _ := get(t, srv, upMirror+"1.1.0.json"); code == 200 {
		t.Fatal("tampered version served")
	}
}
