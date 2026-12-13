//go:build integration

package terraform_test

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func wantStatus(t *testing.T, srv *httptest.Server, path string, want int) {
	t.Helper()
	if code, body, _ := get(t, srv, path); code != want {
		t.Fatalf("GET %s = %d %s, want %d", path, code, body, want)
	}
}

func TestMirror(t *testing.T) {
	f := newFixture(t)
	approved, zips := f.seed("1.0.0", []string{"linux_amd64", "darwin_arm64"}, "prod")
	f.seed("2.0.0", []string{"linux_amd64"})
	srv := httptest.NewServer(f.handler("https://yardlock.example"))
	t.Cleanup(srv.Close)

	code, body, _ := get(t, srv, mirror+"index.json")
	var idx struct {
		Versions map[string]json.RawMessage `json:"versions"`
	}
	check(t, json.Unmarshal(body, &idx))
	if code != 200 || len(idx.Versions) != 1 || idx.Versions["1.0.0"] == nil {
		t.Fatalf("index = %d %s", code, body)
	}

	code, body, _ = get(t, srv, mirror+"1.0.0.json")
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
	for plat, z := range zips {
		a := ver.Archives[plat]
		if len(a.Hashes) != 2 || a.Hashes[0] != zh(z) || !strings.HasPrefix(a.Hashes[1], "h1:") {
			t.Fatalf("%s hashes = %v want %s", plat, a.Hashes, zh(z))
		}
		code, got, _ := get(t, srv, mirror+a.URL)
		if code != 200 || string(got) != string(z) {
			t.Fatalf("%s archive = %d, %d bytes want %d", plat, code, len(got), len(z))
		}
	}

	code, body, hdr := get(t, srv, mirror+"2.0.0.json")
	var nf struct {
		RequestURL string `json:"request_url"`
	}
	check(t, json.Unmarshal(body, &nf))
	if code != 404 || !strings.HasPrefix(nf.RequestURL, "https://yardlock.example/requests/new?") ||
		!strings.Contains(nf.RequestURL, "version=2.0.0") || hdr.Get("X-Yardlock-Request-URL") != nf.RequestURL {
		t.Fatalf("unapproved = %d %s", code, body)
	}
	wantStatus(t, srv, mirror+"archives/terraform-provider-fake_2.0.0_linux_amd64.zip", 404)
	wantStatus(t, srv, "/staging/terraform/providers/registry.terraform.io/hashicorp/fake/index.json", 404)
	wantStatus(t, srv, "/prod/terraform/providers/example.com/hashicorp/fake/index.json", 404)
	wantStatus(t, srv, "/prod/terraform/providers/registry.terraform.io/hashicorp/nope/index.json", 404)

	var pulls int
	check(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM pull_log WHERE served`).Scan(&pulls))
	if pulls != 2 {
		t.Fatalf("served pulls logged = %d", pulls)
	}

	check(t, f.cat.RevokeInFeed(ctx, f.feeds["prod"].ID, approved.ID, f.now))
	wantStatus(t, srv, mirror+"index.json", 404)
	wantStatus(t, srv, mirror+"1.0.0.json", 404)
	wantStatus(t, srv, mirror+ver.Archives["linux_amd64"].URL, 404)
}
