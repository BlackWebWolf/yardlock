package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/legacy"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// specRouter validates requests and responses against api/openapi.yaml; /auth/* paths are served at "/".
type specRouter struct {
	api, root routers.Router
}

func newSpecRouter(t *testing.T) *specRouter {
	t.Helper()
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	mk := func(server string) routers.Router {
		doc, err := openapi3.NewLoader().LoadFromData(b)
		if err != nil {
			t.Fatal(err)
		}
		doc.Servers = openapi3.Servers{{URL: server}}
		for _, p := range doc.Paths.Map() {
			p.Servers = nil
		}
		r, err := legacy.NewRouter(doc)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	return &specRouter{api: mk("/api/v1"), root: mk("/")}
}

// serve runs req through h and validates both sides; invalid skips request validation.
func (s *specRouter) serve(t *testing.T, h http.Handler, mk func() *http.Request, invalid bool) *httptest.ResponseRecorder {
	t.Helper()
	router := s.root
	if strings.HasPrefix(mk().URL.Path, "/api/v1/") {
		router = s.api
	}
	vreq := relative(mk())
	route, params, err := router.FindRoute(vreq)
	if err != nil {
		t.Fatalf("route %s: %v", vreq.URL.Path, err)
	}
	in := &openapi3filter.RequestValidationInput{Request: vreq, PathParams: params, Route: route,
		Options: &openapi3filter.Options{AuthenticationFunc: openapi3filter.NoopAuthenticationFunc}}
	if !invalid {
		if err := openapi3filter.ValidateRequest(context.Background(), in); err != nil {
			t.Fatalf("request %s: %v", vreq.URL, err)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, mk())
	in.Request = relative(mk())
	rin := &openapi3filter.ResponseValidationInput{RequestValidationInput: in, Status: w.Code, Header: w.Header(),
		Body: io.NopCloser(bytes.NewReader(w.Body.Bytes())), Options: &openapi3filter.Options{IncludeResponseStatus: true}}
	if err := openapi3filter.ValidateResponse(context.Background(), rin); err != nil {
		t.Fatalf("response %s -> %d: %v\n%s", vreq.URL, w.Code, err, w.Body)
	}
	return w
}

func relative(r *http.Request) *http.Request {
	r.URL = &url.URL{Path: r.URL.Path, RawQuery: r.URL.RawQuery}
	r.Host = ""
	return r
}

type usersHarness struct {
	g    *googleHarness
	rt   *Routes
	mux  *http.ServeMux
	spec *specRouter
}

func newUsersHarness(t *testing.T) *usersHarness {
	t.Helper()
	g := newGoogleHarness(t, nil)
	rt := &Routes{
		Logins: Logins{g.login}, Sessions: g.sm, Auth: &Authenticator{Sessions: g.sm}, PublicOrigin: publicOrigin,
		AdminGroups: []string{"admins"}, Directory: g.dir,
		KnownGroups: func(context.Context) ([]string, error) {
			return []string{"prod-approvers", "revokers", "admins", "ai-tooling", "prod-approvers"}, nil
		},
	}
	mux := http.NewServeMux()
	rt.Mount(mux)
	return &usersHarness{g: g, rt: rt, mux: mux, spec: newSpecRouter(t)}
}

// session issues a google session for subject/email with groups and records the identity.
func (h *usersHarness) session(t *testing.T, sub, email string, groups ...string) string {
	t.Helper()
	p := core.Principal{Subject: "idp:google:" + sub, Display: email, Kind: core.PrincipalUser, Groups: groups}
	v, err := h.g.sm.IssueFor(t.Context(), "google", p, "rt-x", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.g.dir.Seen(t.Context(), UserSeen{Provider: "google", Subject: p.Subject, Email: email, EmailVerified: true, At: h.g.clock.now()}); err != nil {
		t.Fatal(err)
	}
	return v
}

func (h *usersHarness) do(t *testing.T, cookie, method, path string, body any, invalid ...bool) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	mk := func() *http.Request {
		r := httptest.NewRequest(method, publicOrigin+path, bytes.NewReader(raw))
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
			r.Header.Set("X-Yardlock-CSRF", "1")
			r.Header.Set("Origin", publicOrigin)
		}
		return r
	}
	return h.spec.serve(t, h.mux, mk, len(invalid) > 0)
}

// anon skips spec validation: the auth middleware answers anonymous callers in plain text here (JSONErrors wraps it in the gateway).
func (h *usersHarness) anon(method, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.mux.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w
}

func errCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var e struct{ Code string }
	_ = json.Unmarshal(w.Body.Bytes(), &e)
	return e.Code
}

func change(email, group, reason string) map[string]string {
	return map[string]string{"provider": "google", "email": email, "group": group, "reason": reason}
}

func TestProvidersEndpoint(t *testing.T) {
	h := newUsersHarness(t)
	w := h.do(t, "", http.MethodGet, "/auth/providers", nil)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"providers":[{"id":"google","name":"Google","kind":"google"}]}` {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("providers response cacheable")
	}
}

func TestUsersAPIAdminOnly(t *testing.T) {
	h := newUsersHarness(t)
	alice := h.session(t, "alice", "alice@example.com", "prod-approvers")
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/admin/users"},
		{http.MethodGet, "/api/v1/admin/users/events?provider=google&email=bob@example.com"},
	} {
		if w := h.do(t, alice, c.method, c.path, nil); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", c.path, w.Code)
		}
	}
	if w := h.do(t, alice, http.MethodPost, "/api/v1/admin/users/groups/assign", change("bob@example.com", "prod-approvers", "r")); w.Code != http.StatusForbidden {
		t.Errorf("assign by non-admin: %d", w.Code)
	}
	if w := h.anon(http.MethodGet, "/api/v1/admin/users"); w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous: %d", w.Code)
	}
}

func TestUsersAPIAssignListAndEvents(t *testing.T) {
	h := newUsersHarness(t)
	eve := h.session(t, "eve", "eve@example.com", "admins")

	w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/assign", change("Bob@Example.com", "prod-approvers", "new on-call"))
	var res struct{ User userView }
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if w.Code != http.StatusOK || !res.User.Pending || res.User.Email != "bob@example.com" ||
		len(res.User.Groups) != 1 || !slices.Equal(res.User.Groups[0].Sources, []string{SourceAssigned}) || res.User.Groups[0].AssignedBy != "idp:google:eve" {
		t.Fatalf("assign: %d %s", w.Code, w.Body)
	}

	w = h.do(t, eve, http.MethodGet, "/api/v1/admin/users?q=bob", nil)
	var list struct {
		Users            []userView
		AssignableGroups []string `json:"assignable_groups"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if w.Code != http.StatusOK || len(list.Users) != 1 || !slices.Equal(list.AssignableGroups, []string{"ai-tooling", "prod-approvers", "revokers"}) {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}

	w = h.do(t, eve, http.MethodGet, "/api/v1/admin/users/events?provider=google&email=bob@example.com", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"action":"user.group_assign"`) || !strings.Contains(w.Body.String(), `"reason":"new on-call"`) {
		t.Fatalf("events: %d %s", w.Code, w.Body)
	}
}

func TestUsersAPIGuardrails(t *testing.T) {
	h := newUsersHarness(t)
	eve := h.session(t, "eve", "eve@example.com", "admins")
	cases := map[string]struct {
		body    map[string]string
		status  int
		code    string
		invalid bool
	}{
		"own groups":        {change("eve@example.com", "prod-approvers", "r"), http.StatusConflict, "self_assignment", false},
		"own groups, case":  {change("EVE@example.com", "prod-approvers", "r"), http.StatusConflict, "self_assignment", false},
		"admin group":       {change("bob@example.com", "admins", "r"), http.StatusForbidden, "group_not_assignable", false},
		"unknown group":     {change("bob@example.com", "root", "r"), http.StatusBadRequest, "invalid", false},
		"blank reason":      {change("bob@example.com", "prod-approvers", "  "), http.StatusBadRequest, "invalid", false},
		"missing reason":    {map[string]string{"provider": "google", "email": "bob@example.com", "group": "prod-approvers"}, http.StatusBadRequest, "invalid", true},
		"unknown provider":  {map[string]string{"provider": "github", "email": "bob@example.com", "group": "prod-approvers", "reason": "r"}, http.StatusBadRequest, "invalid", false},
		"not an email":      {change("bob", "prod-approvers", "r"), http.StatusBadRequest, "invalid", false},
		"remove unassigned": {change("bob@example.com", "prod-approvers", "r"), http.StatusNotFound, "not_found", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := "/api/v1/admin/users/groups/assign"
			if strings.HasPrefix(name, "remove") {
				path = "/api/v1/admin/users/groups/remove"
			}
			w := h.do(t, eve, http.MethodPost, path, tc.body, tc.invalid)
			if w.Code != tc.status || errCode(t, w) != tc.code {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
		})
	}
	if evs, _ := h.g.dir.Events(t.Context(), "google", "eve@example.com", "idp:google:eve", 10); len(evs) != 0 {
		t.Fatalf("refused change audited: %v", evs)
	}
}

func TestUsersAPIRemovalEndsAccessAtOnce(t *testing.T) {
	h := newUsersHarness(t)
	h.g.sm.Refreshers["google"] = &fakeRefresher{groups: []string{"dev"}}
	eve := h.session(t, "eve", "eve@example.com", "admins")
	if w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/assign", change("bob@example.com", "prod-approvers", "on-call")); w.Code != http.StatusOK {
		t.Fatalf("assign %d", w.Code)
	}
	bob := h.session(t, "bob", "bob@example.com", "dev", "prod-approvers")
	if p, err := h.g.sm.Resolve(t.Context(), bob); err != nil || !slices.Contains(p.Groups, "prod-approvers") {
		t.Fatalf("bob before: %v %v", err, p.Groups)
	}
	w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/remove", change("bob@example.com", "prod-approvers", "rotation over"))
	if w.Code != http.StatusOK {
		t.Fatalf("remove %d %s", w.Code, w.Body)
	}
	p, err := h.g.sm.Resolve(t.Context(), bob)
	if err != nil || slices.Contains(p.Groups, "prod-approvers") {
		t.Fatalf("bob after removal: %v %v", err, p.Groups)
	}
	evs, _ := h.g.dir.Events(t.Context(), "google", "bob@example.com", "idp:google:bob", 10)
	if len(evs) != 2 || evs[0].Action != AuditGroupRemove || evs[0].Data["sessions"] != int64(1) {
		t.Fatalf("events %+v", evs)
	}
}

func TestMeReportsExpiredSession(t *testing.T) {
	h := newUsersHarness(t)
	eve := h.session(t, "eve", "eve@example.com", "admins")
	w := h.do(t, eve, http.MethodGet, "/api/v1/me", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"admin":true`) {
		t.Fatalf("me: %d %s", w.Code, w.Body)
	}
	h.g.clock.advance(2 * time.Hour)
	w = h.do(t, eve, http.MethodGet, "/api/v1/me", nil)
	if w.Code != http.StatusUnauthorized || errCode(t, w) != "session_expired" {
		t.Fatalf("expired: %d %s", w.Code, w.Body)
	}
	if w := h.anon(http.MethodGet, "/api/v1/me"); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", w.Code)
	}
}
