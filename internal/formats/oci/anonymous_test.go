package oci

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

type netEnv struct {
	h    http.Handler
	seen []core.Principal
}

func newNetEnv(t *testing.T, cfg AuthConfig) *netEnv {
	t.Helper()
	cfg.Verifier, cfg.Key, cfg.BaseURL = fakeVerifier{}, []byte(strings.Repeat("k", 32)), "https://reg.example"
	now := time.Unix(1_800_000_000, 0)
	a := New(core.AdapterDeps{Catalog: noFeeds{}, Now: func() time.Time { return now }}, nil, WithAuth(cfg))
	e := &netEnv{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/{feed}/probe", func(w http.ResponseWriter, r *http.Request) {
		r, ok := a.authorize(w, r, r.PathValue("feed")+"/library/nginx", false)
		if !ok {
			return
		}
		p, _ := auth.PrincipalFrom(r.Context())
		e.seen = append(e.seen, p)
		w.WriteHeader(http.StatusNoContent)
	})
	a.Mount(mux)
	e.h = mux
	return e
}

func (e *netEnv) do(path, remote string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	req.RemoteAddr = remote
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, req)
	return w
}

func (e *netEnv) token(t *testing.T, feed, remote string, hdr map[string]string) (int, string) {
	t.Helper()
	w := e.do("/v2/token?service=yardlock&scope="+url.QueryEscape("repository:"+feed+"/library/nginx:pull"), remote, hdr)
	var b struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &b)
	return w.Code, b.Token
}

func TestAnonymousCIDRs(t *testing.T) {
	nodes := netip.MustParsePrefix("10.0.0.0/16")
	e := newNetEnv(t, AuthConfig{AnonymousCIDRs: []netip.Prefix{nodes}, AnonymousFeeds: []string{"mirror"},
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")}})
	const node, outside, proxy = "10.0.3.4:5000", "203.0.113.9:5000", "192.168.0.7:443"

	if w := e.do("/v2/", node, nil); w.Code != 401 {
		t.Fatalf("version check from a node = %d, want the challenge", w.Code)
	}
	code, tok := e.token(t, "mirror", node, nil)
	if code != 200 || tok == "" {
		t.Fatalf("anonymous token for a node = %d", code)
	}
	bearer := map[string]string{"Authorization": "Bearer " + tok}
	if w := e.do("/v2/mirror/probe", node, bearer); w.Code != 204 {
		t.Fatalf("node pull = %d %s", w.Code, w.Body)
	}
	if len(e.seen) != 1 || e.seen[0].Subject != "anonymous:10.0.0.0/16" {
		t.Fatalf("principal %+v", e.seen)
	}
	if w := e.do("/v2/mirror/probe", outside, bearer); w.Code != 401 {
		t.Fatalf("node token used from outside = %d", w.Code)
	}

	if code, _ := e.token(t, "prod", node, nil); code != 401 {
		t.Fatalf("anonymous token for a feed not listed = %d", code)
	}
	if code, _ := e.token(t, "mirror", outside, nil); code != 401 {
		t.Fatalf("anonymous token from outside = %d", code)
	}
	if w := e.do("/v2/token?scope="+url.QueryEscape("registry:catalog:*"), node, nil); w.Code != 401 {
		t.Fatalf("anonymous catalog token = %d", w.Code)
	}

	for name, c := range map[string]struct {
		remote string
		hdr    map[string]string
		want   int
	}{
		"behind trusted proxy":        {proxy, map[string]string{"X-Forwarded-For": "10.0.9.9"}, 200},
		"spoofed hop before client":   {proxy, map[string]string{"X-Forwarded-For": "10.0.9.9, 203.0.113.9"}, 401},
		"proxy without forwarded-for": {proxy, nil, 401},
		"untrusted forwarder in CIDR": {node, map[string]string{"X-Forwarded-For": "203.0.113.9"}, 401},
		"untrusted Forwarded header":  {node, map[string]string{"Forwarded": "for=203.0.113.9"}, 401},
	} {
		if code, _ := e.token(t, "mirror", c.remote, c.hdr); code != c.want {
			t.Errorf("%s: token = %d, want %d", name, code, c.want)
		}
	}

	code, tok = e.token(t, "prod", "203.0.113.9:1", map[string]string{"Authorization": basic("ci", "ylk_good")})
	if code != 200 {
		t.Fatalf("credentials from outside = %d", code)
	}
	if w := e.do("/v2/prod/probe", outside, map[string]string{"Authorization": "Bearer " + tok}); w.Code != 204 {
		t.Fatalf("authenticated pull = %d", w.Code)
	}
	if last := e.seen[len(e.seen)-1]; last.Subject != "token:ci" {
		t.Fatalf("authenticated pull recorded as %+v", last)
	}
}

func TestAnonymousFeeds(t *testing.T) {
	e := newNetEnv(t, AuthConfig{AllowAnonymous: true, AnonymousFeeds: []string{"mirror"}})
	if w := e.do("/v2/mirror/probe", "203.0.113.9:1", nil); w.Code != 204 {
		t.Fatalf("anonymous pull of a listed feed = %d", w.Code)
	}
	if w := e.do("/v2/prod/probe", "203.0.113.9:1", nil); w.Code != 401 {
		t.Fatalf("anonymous pull of another feed = %d", w.Code)
	}
	if code, _ := e.token(t, "prod", "203.0.113.9:1", nil); code != 401 {
		t.Fatalf("anonymous token for another feed = %d", code)
	}
	if w := e.do("/v2/_catalog", "203.0.113.9:1", nil); w.Code != 401 {
		t.Fatalf("anonymous catalog with a feed list = %d", w.Code)
	}
}

func basic(user, pass string) string {
	r := httptest.NewRequest("GET", "/", nil)
	r.SetBasicAuth(user, pass)
	return r.Header.Get("Authorization")
}
