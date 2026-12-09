package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const publicOrigin = "https://yardlock.example"

type routesHarness struct {
	*oidcHarness
	mux   *http.ServeMux
	rt    *Routes
	store *MemTokenStore
}

func newRoutesHarness(t *testing.T) *routesHarness {
	t.Helper()
	h := newOIDCHarness(t)
	store := NewMemTokenStore()
	rt := &Routes{
		Logins: Logins{h.login}, Sessions: h.sm, Auth: &Authenticator{Tokens: store, Sessions: h.sm}, PublicOrigin: publicOrigin,
		ApproverFeeds: func(context.Context, core.Principal) ([]string, error) { return []string{"prod"}, nil },
		RevokerGroups: []string{"dev"},
	}
	mux := http.NewServeMux()
	rt.Mount(mux)
	return &routesHarness{oidcHarness: h, mux: mux, rt: rt, store: store}
}

func (h *routesHarness) do(method, path string, hdr map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, publicOrigin+path, nil)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.mux.ServeHTTP(w, r)
	return w
}

// login starts the flow with the raw (already encoded) return_to query value and completes it.
func (h *routesHarness) login(t *testing.T, rawReturnTo string) *httptest.ResponseRecorder {
	t.Helper()
	path := "/auth/login"
	if rawReturnTo != "" {
		path += "?return_to=" + rawReturnTo
	}
	w := h.do(http.MethodGet, path, nil)
	if w.Code != http.StatusFound {
		t.Fatalf("login %d", w.Code)
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	q := loc.Query()
	h.idp.mu.Lock()
	h.idp.codes["c1"] = pendingCode{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	h.idp.mu.Unlock()
	return h.do(http.MethodGet, "/auth/callback?code=c1&state="+q.Get("state"), nil, cookieNamed(w, "__Host-yardlock_oidc"))
}

func TestSafeReturnTo(t *testing.T) {
	tests := map[string]string{
		"":                              "/",
		"/":                             "/",
		"/requests/5?x=1#a":             "/requests/5?x=1#a",
		"//evil.example":                "/",
		"/\\evil.example":               "/",
		"/\\/evil":                      "/",
		"https://evil.example":          "/",
		"javascript:alert(1)":           "/",
		"evil.example/x":                "/",
		"/\t/evil.example":              "/",
		"/\n/evil.example":              "/",
		"/a\\b":                         "/",
		"/\x00":                         "/",
		"http://evil.example/":          "/",
		"/%2F/evil.example":             "/%2F/evil.example",
		"/" + strings.Repeat("a", 3000): "/",
	}
	for in, want := range tests {
		if got := SafeReturnTo(in); got != want {
			t.Errorf("SafeReturnTo(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoginReturnToEndToEnd(t *testing.T) {
	cases := map[string]string{
		"":                              "/",
		"%2Frequests%2F5%3Ftab%3Dscans": "/requests/5?tab=scans",
		"%2F%2Fevil.example":            "/",
		"%2f%2fevil.example":            "/",
		"%2F%5Cevil.example":            "/",
		"/%5Cevil":                      "/",
		"https%3A%2F%2Fevil.example":    "/",
		"javascript%3Aalert(1)":         "/",
		"%2F%09%2Fevil.example":         "/",
		"%252F%252Fevil.example":        "/",
	}
	for raw, want := range cases {
		t.Run(raw, func(t *testing.T) {
			h := newRoutesHarness(t)
			w := h.login(t, raw)
			if w.Code != http.StatusFound || w.Header().Get("Location") != want {
				t.Fatalf("callback %d -> %q, want %q", w.Code, w.Header().Get("Location"), want)
			}
		})
	}
}

func TestFlowReturnToTamperRejected(t *testing.T) {
	h := newRoutesHarness(t)
	w := h.do(http.MethodGet, "/auth/login?return_to=%2Fok", nil)
	flow := cookieNamed(w, "__Host-yardlock_oidc")
	loc, _ := url.Parse(w.Header().Get("Location"))
	h.idp.mu.Lock()
	h.idp.codes["c1"] = pendingCode{nonce: loc.Query().Get("nonce"), challenge: loc.Query().Get("code_challenge")}
	h.idp.mu.Unlock()
	p := strings.Split(flow.Value, ".")
	p[4] = b64([]byte("/other"))
	flow.Value = strings.Join(p, ".")
	cb := h.do(http.MethodGet, "/auth/callback?code=c1&state="+loc.Query().Get("state"), nil, flow)
	if !isLoginError(cb, LoginFailed) {
		t.Fatalf("tampered return_to accepted: %d %s", cb.Code, cb.Header().Get("Location"))
	}
}

func TestLoginMeLogoutFlow(t *testing.T) {
	h := newRoutesHarness(t)
	if w := h.do(http.MethodGet, "/api/v1/me", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous me: %d", w.Code)
	}
	cb := h.login(t, "%2Fapprovals")
	if cb.Header().Get("Location") != "/approvals" {
		t.Fatalf("location %q", cb.Header().Get("Location"))
	}
	sess := cookieNamed(cb, SessionCookie)
	if sess == nil {
		t.Fatal("no session cookie")
	}

	w := h.do(http.MethodGet, "/api/v1/me", nil, sess)
	if w.Code != http.StatusOK {
		t.Fatalf("me: %d", w.Code)
	}
	var me struct {
		Subject       string   `json:"subject"`
		Display       string   `json:"display"`
		Kind          string   `json:"kind"`
		Groups        []string `json:"groups"`
		ApproverFeeds []string `json:"approver_feeds"`
		Revoker       bool     `json:"revoker"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me.Subject != "oidc:alice-123" || me.Display != "alice@example.com" || me.Kind != "user" ||
		len(me.Groups) != 2 || len(me.ApproverFeeds) != 1 || me.ApproverFeeds[0] != "prod" || !me.Revoker {
		t.Fatalf("me %+v", me)
	}

	if w := h.do(http.MethodPost, "/auth/logout", nil, sess); w.Code != http.StatusForbidden {
		t.Fatalf("logout without header: %d", w.Code)
	}
	foreign := map[string]string{csrfHeader: "1", "Origin": "https://evil.example"}
	if w := h.do(http.MethodPost, "/auth/logout", foreign, sess); w.Code != http.StatusForbidden {
		t.Fatalf("logout from foreign origin: %d", w.Code)
	}
	w = h.do(http.MethodPost, "/auth/logout", map[string]string{csrfHeader: "1", "Origin": publicOrigin}, sess)
	if c := cookieNamed(w, SessionCookie); w.Code != http.StatusNoContent || c == nil || c.MaxAge >= 0 {
		t.Fatalf("logout: %d %+v", w.Code, c)
	}
	if w := h.do(http.MethodGet, "/auth/logout", nil); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET logout: %d", w.Code)
	}
	if w := h.do(http.MethodPost, "/auth/logout", nil); w.Code != http.StatusNoContent {
		t.Fatalf("anonymous logout: %d", w.Code)
	}
}

func TestCSRFHeaderRequirement(t *testing.T) {
	h := newRoutesHarness(t)
	tok, _ := GenerateToken()
	_ = h.store.Put(t.Context(), TokenRecord{Hash: HashToken(tok), Principal: core.Principal{Subject: "token:a"}})
	sess, _ := h.sm.Issue(t.Context(), core.Principal{Subject: "oidc:alice"}, "", "")
	cookie := &http.Cookie{Name: SessionCookie, Value: sess}

	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	prot := (&Routes{Sessions: h.sm, Auth: &Authenticator{Tokens: h.store, Sessions: h.sm}, PublicOrigin: publicOrigin}).Protect(ok)
	bearer := map[string]string{"Authorization": "Bearer " + tok}
	cases := []struct {
		name   string
		method string
		hdr    map[string]string
		cookie *http.Cookie
		want   int
	}{
		{"cookie POST no header", http.MethodPost, nil, cookie, http.StatusForbidden},
		{"cookie POST empty header", http.MethodPost, map[string]string{csrfHeader: ""}, cookie, http.StatusForbidden},
		{"cookie POST with header", http.MethodPost, map[string]string{csrfHeader: "1"}, cookie, http.StatusOK},
		{"cookie DELETE no header", http.MethodDelete, nil, cookie, http.StatusForbidden},
		{"cookie PATCH foreign origin", http.MethodPatch, map[string]string{csrfHeader: "1", "Origin": "https://evil.example"}, cookie, http.StatusForbidden},
		{"cookie POST foreign referer", http.MethodPost, map[string]string{csrfHeader: "1", "Referer": "https://evil.example/x"}, cookie, http.StatusForbidden},
		{"cookie POST same referer", http.MethodPost, map[string]string{csrfHeader: "1", "Referer": publicOrigin + "/x"}, cookie, http.StatusOK},
		{"cookie GET no header", http.MethodGet, nil, cookie, http.StatusOK},
		{"bearer POST no header", http.MethodPost, bearer, nil, http.StatusOK},
		{"bearer wins over cookie", http.MethodPost, bearer, cookie, http.StatusOK},
		{"bad bearer + cookie", http.MethodPost, map[string]string{"Authorization": "Bearer ylk_bogus"}, cookie, http.StatusUnauthorized},
		{"anonymous POST", http.MethodPost, nil, nil, http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, publicOrigin+"/api/v1/x", nil)
			for k, v := range tc.hdr {
				r.Header.Set(k, v)
			}
			if tc.cookie != nil {
				r.AddCookie(tc.cookie)
			}
			w := httptest.NewRecorder()
			prot.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d", w.Code, tc.want)
			}
		})
	}
}
