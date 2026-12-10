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
		Groups: func(context.Context) ([]GroupInfo, error) {
			return []GroupInfo{
				{Name: "prod-approvers", Grants: []string{"approve requests into prod"}}, {Name: "revokers", Grants: []string{"revoke versions in any feed"}},
				{Name: "admins", Grants: []string{"manage users and groups, including admin"}}, {Name: "ai-tooling", Grants: []string{"approve requests into ai-tools"}},
				{Name: "prod-approvers", Grants: []string{"read the audit log"}}, {Name: "developers", Grants: []string{"sign in and request packages"}},
			}, nil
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

func set(email, reason string, groups ...string) map[string]any {
	return map[string]any{"provider": "google", "email": email, "groups": append([]string{}, groups...), "reason": reason}
}

type setResult struct {
	User           userView
	Added, Removed []string
}

func decodeSet(t *testing.T, w *httptest.ResponseRecorder) setResult {
	t.Helper()
	var res setResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	return res
}

func assignedGroups(u userView) []string {
	var out []string
	for _, g := range u.Groups {
		if slices.Contains(g.Sources, SourceAssigned) {
			out = append(out, g.Name)
		}
	}
	return out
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
	if w := h.do(t, alice, http.MethodPost, "/api/v1/admin/users/groups/set", set("bob@example.com", "r", "prod-approvers")); w.Code != http.StatusForbidden {
		t.Errorf("set by non-admin: %d", w.Code)
	}
	if w := h.anon(http.MethodGet, "/api/v1/admin/users"); w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous: %d", w.Code)
	}
}

func TestUsersAPISetListAndEvents(t *testing.T) {
	h := newUsersHarness(t)
	eve := h.session(t, "eve", "eve@example.com", "admins")

	w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", set("Bob@Example.com", "new on-call", "prod-approvers", "revokers"))
	res := decodeSet(t, w)
	if w.Code != http.StatusOK || !res.User.Pending || res.User.Email != "bob@example.com" || !slices.Equal(res.Added, []string{"prod-approvers", "revokers"}) ||
		len(res.User.Groups) != 2 || !slices.Equal(res.User.Groups[0].Sources, []string{SourceAssigned}) || res.User.Groups[0].AssignedBy != "idp:google:eve" {
		t.Fatalf("set: %d %s", w.Code, w.Body)
	}

	w = h.do(t, eve, http.MethodGet, "/api/v1/admin/users?q=bob", nil)
	var list struct {
		Users  []userView
		Groups []groupInfoView
	}
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if w.Code != http.StatusOK || len(list.Users) != 1 || len(list.Groups) != 5 {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	want := []groupInfoView{
		{Name: "admins", Grants: []string{"manage users and groups, including admin"}, Admin: true},
		{Name: "ai-tooling", Grants: []string{"approve requests into ai-tools"}},
		{Name: "developers", Grants: []string{"sign in and request packages"}},
		{Name: "prod-approvers", Grants: []string{"approve requests into prod", "read the audit log"}},
		{Name: "revokers", Grants: []string{"revoke versions in any feed"}},
	}
	for i, g := range want {
		if list.Groups[i].Name != g.Name || list.Groups[i].Admin != g.Admin || !slices.Equal(list.Groups[i].Grants, g.Grants) {
			t.Fatalf("groups[%d] = %+v, want %+v", i, list.Groups[i], g)
		}
	}

	w = h.do(t, eve, http.MethodGet, "/api/v1/admin/users/events?provider=google&email=bob@example.com", nil)
	if w.Code != http.StatusOK || strings.Count(w.Body.String(), `"action":"user.group_assign"`) != 2 || !strings.Contains(w.Body.String(), `"reason":"new on-call"`) {
		t.Fatalf("events: %d %s", w.Code, w.Body)
	}
}

func TestUsersAPISetIsAtomicDiff(t *testing.T) {
	h := newUsersHarness(t)
	eve := h.session(t, "eve", "eve@example.com", "admins")
	h.session(t, "bob", "bob@example.com", "dev")
	if w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", set("bob@example.com", "joined", "prod-approvers", "revokers")); w.Code != http.StatusOK {
		t.Fatalf("first set: %d %s", w.Code, w.Body)
	}
	w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", set("bob@example.com", "moved team", "revokers", "ai-tooling"))
	res := decodeSet(t, w)
	if w.Code != http.StatusOK || !slices.Equal(res.Added, []string{"ai-tooling"}) || !slices.Equal(res.Removed, []string{"prod-approvers"}) ||
		!slices.Equal(assignedGroups(res.User), []string{"ai-tooling", "revokers"}) || res.User.Subject != "idp:google:bob" {
		t.Fatalf("diff: %d %s", w.Code, w.Body)
	}
	evs, _ := h.g.dir.Events(t.Context(), "google", "bob@example.com", "idp:google:bob", 10)
	if len(evs) != 4 || evs[0].Action != AuditGroupRemove || evs[1].Action != AuditGroupAssign || evs[1].Data["group"] != "ai-tooling" || evs[0].Data["reason"] != "moved team" {
		t.Fatalf("events %+v", evs)
	}

	before := len(h.g.dir.events)
	w = h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", set("bob@example.com", "typo", "revokers", "ai-tooling", "root"))
	if w.Code != http.StatusBadRequest || errCode(t, w) != "group_not_assignable" {
		t.Fatalf("unknown group: %d %s", w.Code, w.Body)
	}
	if g, _ := h.g.dir.Assigned(t.Context(), "google", "idp:google:bob", "", false); !slices.Equal(g, []string{"ai-tooling", "revokers"}) || len(h.g.dir.events) != before {
		t.Fatalf("refused set changed something: %v", g)
	}

	w = h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", set("bob@example.com", "left"))
	if res := decodeSet(t, w); w.Code != http.StatusOK || len(res.Removed) != 2 || len(assignedGroups(res.User)) != 0 {
		t.Fatalf("clear: %d %s", w.Code, w.Body)
	}
}

func TestUsersAPIGuardrails(t *testing.T) {
	h := newUsersHarness(t)
	eve := h.session(t, "eve", "eve@example.com", "admins")
	cases := map[string]struct {
		body    map[string]any
		status  int
		code    string
		invalid bool
	}{
		"own groups":       {set("eve@example.com", "r", "prod-approvers"), http.StatusConflict, "self_assignment", false},
		"own groups, case": {set("EVE@example.com", "r", "prod-approvers"), http.StatusConflict, "self_assignment", false},
		"own admin":        {set("eve@example.com", "r"), http.StatusConflict, "self_assignment", false},
		"unknown group":    {set("bob@example.com", "r", "root"), http.StatusBadRequest, "group_not_assignable", false},
		"duplicate group":  {set("bob@example.com", "r", "revokers", "revokers"), http.StatusBadRequest, "invalid", true},
		"blank reason":     {set("bob@example.com", "  ", "prod-approvers"), http.StatusBadRequest, "invalid", false},
		"missing reason":   {map[string]any{"provider": "google", "email": "bob@example.com", "groups": []string{"prod-approvers"}}, http.StatusBadRequest, "invalid", true},
		"missing groups":   {map[string]any{"provider": "google", "email": "bob@example.com", "reason": "r"}, http.StatusBadRequest, "invalid", true},
		"unknown provider": {map[string]any{"provider": "github", "email": "bob@example.com", "groups": []string{}, "reason": "r"}, http.StatusBadRequest, "invalid", false},
		"not an email":     {set("bob", "r", "prod-approvers"), http.StatusBadRequest, "invalid", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", tc.body, tc.invalid)
			if w.Code != tc.status || errCode(t, w) != tc.code {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
		})
	}
	if len(h.g.dir.events) != 0 {
		t.Fatalf("refused change audited: %v", h.g.dir.events)
	}
}

func TestUsersAPIAdminGrantRevokeAndLastAdmin(t *testing.T) {
	h := newUsersHarness(t)
	h.g.sm.Refreshers["google"] = &fakeRefresher{groups: []string{"dev"}}
	eve := h.session(t, "eve", "eve@example.com", "admins")
	w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", set("bob@example.com", "second admin", "admins", "revokers"))
	if w.Code != http.StatusOK {
		t.Fatalf("grant admin: %d %s", w.Code, w.Body)
	}
	evs, _ := h.g.dir.Events(t.Context(), "google", "bob@example.com", "", 10)
	if len(evs) != 2 || evs[1].Action != AuditAdminGranted || evs[0].Action != AuditGroupAssign {
		t.Fatalf("grant events %+v", evs)
	}
	bob := h.session(t, "bob", "bob@example.com", "dev", "admins", "revokers")
	if w := h.do(t, bob, http.MethodGet, "/api/v1/admin/users", nil); w.Code != http.StatusOK {
		t.Fatalf("bob as admin: %d", w.Code)
	}
	if w := h.do(t, bob, http.MethodPost, "/api/v1/admin/users/groups/set", set("bob@example.com", "r", "revokers")); w.Code != http.StatusConflict || errCode(t, w) != "self_assignment" {
		t.Fatalf("bob drops own admin: %d %s", w.Code, w.Body)
	}

	// eve's admin comes from her session only (her recorded identity holds none), so bob is the last admin.
	before := len(h.g.dir.events)
	w = h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", set("bob@example.com", "demote", "ai-tooling"))
	if w.Code != http.StatusConflict || errCode(t, w) != "last_admin" {
		t.Fatalf("last admin: %d %s", w.Code, w.Body)
	}
	if g, _ := h.g.dir.Assigned(t.Context(), "google", "idp:google:bob", "", false); !slices.Equal(g, []string{"admins", "revokers"}) || len(h.g.dir.events) != before {
		t.Fatalf("refused removal changed something: %v", g)
	}

	if err := h.g.dir.Seen(t.Context(), UserSeen{Provider: "google", Subject: "idp:google:eve", Email: "eve@example.com", EmailVerified: true, IdPGroups: []string{"admins"}, At: h.g.clock.now()}); err != nil {
		t.Fatal(err)
	}
	w = h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", set("bob@example.com", "demote", "revokers"))
	if res := decodeSet(t, w); w.Code != http.StatusOK || !slices.Equal(res.Removed, []string{"admins"}) {
		t.Fatalf("revoke admin: %d %s", w.Code, w.Body)
	}
	if w := h.do(t, bob, http.MethodGet, "/api/v1/admin/users", nil); w.Code != http.StatusForbidden {
		t.Fatalf("bob still admin after revoke: %d", w.Code)
	}
	evs, _ = h.g.dir.Events(t.Context(), "google", "bob@example.com", "idp:google:bob", 10)
	if evs[0].Action != AuditAdminRevoked || evs[0].Data["sessions"] != int64(1) || evs[0].Data["reason"] != "demote" {
		t.Fatalf("revoke event %+v", evs[0])
	}
}

func TestUsersAPIRemovalEndsAccessAtOnce(t *testing.T) {
	h := newUsersHarness(t)
	h.g.sm.Refreshers["google"] = &fakeRefresher{groups: []string{"dev"}}
	eve := h.session(t, "eve", "eve@example.com", "admins")
	if w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", set("bob@example.com", "on-call", "prod-approvers", "revokers")); w.Code != http.StatusOK {
		t.Fatalf("assign %d", w.Code)
	}
	bob := h.session(t, "bob", "bob@example.com", "dev", "prod-approvers", "revokers")
	if p, err := h.g.sm.Resolve(t.Context(), bob); err != nil || !slices.Contains(p.Groups, "prod-approvers") {
		t.Fatalf("bob before: %v %v", err, p.Groups)
	}
	w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", set("bob@example.com", "rotation over"))
	if w.Code != http.StatusOK {
		t.Fatalf("remove %d %s", w.Code, w.Body)
	}
	p, err := h.g.sm.Resolve(t.Context(), bob)
	if err != nil || slices.Contains(p.Groups, "prod-approvers") || slices.Contains(p.Groups, "revokers") {
		t.Fatalf("bob after removal: %v %v", err, p.Groups)
	}
	evs, _ := h.g.dir.Events(t.Context(), "google", "bob@example.com", "idp:google:bob", 10)
	if len(evs) != 4 || evs[0].Action != AuditGroupRemove || evs[0].Data["sessions"] != int64(1) {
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
