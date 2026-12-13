package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newClockedManager(t *testing.T, ttl time.Duration) (*SessionManager, *MemorySessionStore, *clock) {
	t.Helper()
	store := NewMemorySessionStore()
	sm, err := NewSessionManager(store, make([]byte, 32), ttl)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Now()}
	sm.Now = c.now
	return sm, store, c
}

func TestSessionRevokedRejectedOnNextRequest(t *testing.T) {
	sm, store, c := newClockedManager(t, 12*time.Hour)
	v, err := sm.Issue(t.Context(), core.Principal{Subject: "oidc:a", Groups: []string{"g"}}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sm.Resolve(t.Context(), v); err != nil {
		t.Fatal(err)
	}
	n, err := store.RevokeSubject(t.Context(), "oidc:a", SessionEvent{Action: AuditSessionAdmin, Actor: "oidc:root", At: c.now()})
	if err != nil || n != 1 {
		t.Fatalf("revoked %d, %v", n, err)
	}
	if _, err := sm.Resolve(t.Context(), v); err != ErrInvalidToken {
		t.Fatalf("revoked session: %v", err)
	}
}

func TestSessionIdleAndAbsoluteExpiry(t *testing.T) {
	sm, _, c := newClockedManager(t, 3*time.Hour)
	sm.IdleTimeout = 30 * time.Minute
	v, _ := sm.Issue(t.Context(), core.Principal{Subject: "oidc:a"}, "", "")

	for range 5 { // activity every 20 minutes keeps it alive past the idle timeout
		c.advance(20 * time.Minute)
		if _, err := sm.Resolve(t.Context(), v); err != nil {
			t.Fatalf("active session rejected at %v: %v", c.now(), err)
		}
	}
	c.advance(31 * time.Minute)
	if _, err := sm.Resolve(t.Context(), v); err == nil {
		t.Fatal("idle session accepted")
	}

	v, _ = sm.Issue(t.Context(), core.Principal{Subject: "oidc:a"}, "", "")
	for range 8 {
		c.advance(20 * time.Minute)
		if _, err := sm.Resolve(t.Context(), v); err != nil {
			t.Fatalf("session rejected inside its absolute lifetime: %v", err)
		}
	}
	c.advance(25 * time.Minute)
	if _, err := sm.Resolve(t.Context(), v); err == nil {
		t.Fatal("session accepted past its absolute lifetime")
	}
}

func TestSessionCookieIsOpaqueAndStoredHashed(t *testing.T) {
	sm, store, _ := newClockedManager(t, time.Hour)
	v, _ := sm.Issue(t.Context(), core.Principal{Subject: "oidc:a"}, "refresh-secret", "ua")
	body, _, _ := strings.Cut(v, ".")
	id, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(id) < 32 {
		t.Fatalf("cookie id %d bytes, %v", len(id), err)
	}
	if strings.Contains(v, "oidc") {
		t.Fatal("cookie leaks the subject")
	}
	rows := store.Raw()
	if len(rows) != 1 {
		t.Fatalf("%d rows", len(rows))
	}
	r := rows[0]
	if string(r.IDHash) == string(id) || len(r.IDHash) != 32 {
		t.Fatal("store holds the raw id")
	}
	if strings.Contains(string(r.RefreshEnc), "refresh-secret") || len(r.RefreshEnc) == 0 {
		t.Fatal("refresh token stored in the clear")
	}

	// A database dump yields the hash; even signed with the real key it is not a session id.
	forged := base64.RawURLEncoding.EncodeToString(r.IDHash) + "." + base64.RawURLEncoding.EncodeToString(idMAC(sm.Key, r.IDHash))
	if _, err := sm.Resolve(t.Context(), forged); err == nil {
		t.Fatal("stored hash accepted as a cookie")
	}
	unsigned := base64.RawURLEncoding.EncodeToString(id) + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if _, err := sm.Resolve(t.Context(), unsigned); err == nil {
		t.Fatal("unsigned id accepted")
	}
}

type fakeRefresher struct {
	mu     sync.Mutex
	calls  int
	groups []string
	err    error
}

func (f *fakeRefresher) Refresh(_ context.Context, _, rt string) ([]string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.groups, rt, f.err
}

func TestGroupRecheckClaimedOnce(t *testing.T) {
	sm, _, c := newClockedManager(t, 12*time.Hour)
	fr := &fakeRefresher{groups: []string{"dev"}}
	sm.Refreshers = map[string]GroupRefresher{DefaultProvider: fr}
	v, _ := sm.Issue(t.Context(), core.Principal{Subject: "oidc:a", Groups: []string{"prod", "dev"}}, "rt", "")
	c.advance(sm.RecheckEvery + time.Second)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { _, _ = sm.Resolve(t.Context(), v) })
	}
	wg.Wait()
	if fr.calls != 1 {
		t.Fatalf("idp called %d times", fr.calls)
	}
	p, err := sm.Resolve(t.Context(), v)
	if err != nil || !slices.Equal(p.Groups, []string{"dev"}) {
		t.Fatalf("groups %v, %v", p.Groups, err)
	}
}

func TestIdPOutageKeepsGroupsOnlyBriefly(t *testing.T) {
	sm, _, c := newClockedManager(t, 12*time.Hour)
	sm.IdleTimeout = 12 * time.Hour
	fr := &fakeRefresher{err: errIdPUnavailable}
	sm.Refreshers = map[string]GroupRefresher{DefaultProvider: fr}
	v, _ := sm.Issue(t.Context(), core.Principal{Subject: "oidc:a", Groups: []string{"prod"}}, "rt", "")
	c.advance(sm.RecheckEvery + time.Second)
	if p, err := sm.Resolve(t.Context(), v); err != nil || len(p.Groups) != 1 {
		t.Fatalf("outage within the staleness bound: %v %v", p, err)
	}
	c.advance(sm.MaxGroupStaleness)
	if _, err := sm.Resolve(t.Context(), v); err == nil {
		t.Fatal("stale groups accepted after the bound")
	}
}

func TestIdPRefusalEndsSession(t *testing.T) {
	sm, store, c := newClockedManager(t, 12*time.Hour)
	fr := &fakeRefresher{err: ErrIdPRefused}
	sm.Refreshers = map[string]GroupRefresher{DefaultProvider: fr}
	v, _ := sm.Issue(t.Context(), core.Principal{Subject: "oidc:a"}, "rt", "")
	c.advance(sm.RecheckEvery + time.Second)
	if _, err := sm.Resolve(t.Context(), v); err != ErrInvalidToken {
		t.Fatalf("refused refresh: %v", err)
	}
	fr.err = nil
	if _, err := sm.Resolve(t.Context(), v); err == nil {
		t.Fatal("ended session came back")
	}
	if ev := store.Events[len(store.Events)-1]; ev.Action != AuditSessionIdPEnd {
		t.Fatalf("last audit event %+v", ev)
	}
}

func TestSessionWithoutRefreshTokenEndsAtRecheck(t *testing.T) {
	sm, _, c := newClockedManager(t, 12*time.Hour)
	sm.Refreshers = map[string]GroupRefresher{DefaultProvider: &fakeRefresher{}}
	v, _ := sm.Issue(t.Context(), core.Principal{Subject: "oidc:a"}, "", "")
	c.advance(sm.RecheckEvery + time.Second)
	if _, err := sm.Resolve(t.Context(), v); err == nil {
		t.Fatal("session without a refresh token survived the re-check")
	}
}

func TestRefreshTokenSurvivesKeyRotation(t *testing.T) {
	store := NewMemorySessionStore()
	oldKey, newKey := make([]byte, 32), make([]byte, 32)
	newKey[0] = 9
	old, _ := NewSessionManager(store, oldKey, time.Hour)
	v, _ := old.Issue(t.Context(), core.Principal{Subject: "oidc:a"}, "rt", "")
	rotated, _ := NewSessionManager(store, newKey, time.Hour, oldKey)
	rotated.Refreshers = map[string]GroupRefresher{DefaultProvider: &fakeRefresher{groups: []string{"x"}}}
	rotated.RecheckEvery = time.Nanosecond
	time.Sleep(time.Millisecond)
	p, err := rotated.Resolve(t.Context(), v)
	if err != nil || !slices.Equal(p.Groups, []string{"x"}) {
		t.Fatalf("%v %v", p, err)
	}
}

func (h *routesHarness) memStore() *MemorySessionStore { return h.sm.Store.(*MemorySessionStore) }

func (h *routesHarness) loginAs(t *testing.T, groups ...string) *http.Cookie {
	t.Helper()
	h.idp.mu.Lock()
	h.idp.groups = groups
	h.idp.mu.Unlock()
	sess := cookieNamed(h.login(t, ""), SessionCookie)
	if sess == nil {
		t.Fatal("no session")
	}
	return sess
}

var csrfHdr = map[string]string{csrfHeader: "1", "Origin": publicOrigin}

func meGroups(t *testing.T, h *routesHarness, sess *http.Cookie) (int, []string) {
	t.Helper()
	w := h.do(http.MethodGet, "/api/v1/me", nil, sess)
	var me struct {
		Groups []string `json:"groups"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &me)
	return w.Code, me.Groups
}

func TestGroupRemovalAtIdPAppliesWithinRecheckInterval(t *testing.T) {
	h := newRoutesHarness(t)
	c := &clock{t: time.Now()}
	h.sm.Now = c.now
	sess := h.loginAs(t, "prod-approvers", "dev")
	if code, g := meGroups(t, h, sess); code != 200 || len(g) != 2 {
		t.Fatalf("%d %v", code, g)
	}
	h.idp.mu.Lock()
	h.idp.groups = []string{"dev"}
	h.idp.mu.Unlock()

	c.advance(h.sm.RecheckEvery - time.Minute)
	if _, g := meGroups(t, h, sess); len(g) != 2 {
		t.Fatalf("groups changed before the interval: %v", g)
	}
	h.idp.mu.Lock()
	calls := h.idp.refreshCalls
	h.idp.mu.Unlock()
	if calls != 0 {
		t.Fatalf("idp contacted %d times before the interval", calls)
	}
	c.advance(2 * time.Minute)
	if code, g := meGroups(t, h, sess); code != 200 || !slices.Equal(g, []string{"dev"}) {
		t.Fatalf("after recheck: %d %v", code, g)
	}
	// Rotated refresh token keeps working on the next interval, now via userinfo.
	h.idp.mu.Lock()
	h.idp.noRefreshIDToken, h.idp.groups = true, []string{}
	h.idp.mu.Unlock()
	c.advance(h.sm.RecheckEvery + time.Second)
	if code, g := meGroups(t, h, sess); code != 200 || len(g) != 0 {
		t.Fatalf("userinfo recheck: %d %v", code, g)
	}
}

func TestIdPRefusesRefreshEndsBrowserSession(t *testing.T) {
	h := newRoutesHarness(t)
	c := &clock{t: time.Now()}
	h.sm.Now = c.now
	sess := h.loginAs(t, "dev")
	h.idp.mu.Lock()
	h.idp.refresh = map[string]bool{} // the IdP revoked the grant
	h.idp.mu.Unlock()
	c.advance(h.sm.RecheckEvery + time.Second)
	if code, _ := meGroups(t, h, sess); code != http.StatusUnauthorized {
		t.Fatalf("me after IdP refusal: %d", code)
	}
	if code, _ := meGroups(t, h, sess); code != http.StatusUnauthorized {
		t.Fatalf("session came back: %d", code)
	}
}

func TestLogoutRevokesServerSide(t *testing.T) {
	h := newRoutesHarness(t)
	sess := h.loginAs(t, "dev")
	if w := h.do(http.MethodPost, "/auth/logout", csrfHdr, sess); w.Code != http.StatusNoContent {
		t.Fatalf("logout %d", w.Code)
	}
	if code, _ := meGroups(t, h, sess); code != http.StatusUnauthorized {
		t.Fatalf("replayed cookie after logout: %d", code)
	}
	last := h.memStore().Events[len(h.memStore().Events)-1]
	if last.Action != AuditSessionLogout || last.Actor != "oidc:alice-123" {
		t.Fatalf("audit %+v", last)
	}
}

func TestRevokeAllAndListSessions(t *testing.T) {
	h := newRoutesHarness(t)
	s1, s2 := h.loginAs(t, "dev"), h.loginAs(t, "dev")

	w := h.do(http.MethodGet, "/api/v1/me/sessions", nil, s1)
	var list struct {
		Sessions []struct {
			Current bool `json:"current"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != 200 || len(list.Sessions) != 2 {
		t.Fatalf("list %d %s", w.Code, w.Body)
	}
	cur := 0
	for _, s := range list.Sessions {
		if s.Current {
			cur++
		}
	}
	if cur != 1 {
		t.Fatalf("%d current sessions", cur)
	}

	if w := h.do(http.MethodPost, "/api/v1/me/sessions/revoke-all", nil, s1); w.Code != http.StatusForbidden {
		t.Fatalf("revoke-all without CSRF header: %d", w.Code)
	}
	if code, _ := meGroups(t, h, s2); code != 200 {
		t.Fatal("session lost to a rejected request")
	}
	w = h.do(http.MethodPost, "/api/v1/me/sessions/revoke-all", csrfHdr, s1)
	if c := cookieNamed(w, SessionCookie); w.Code != http.StatusNoContent || c == nil || c.MaxAge >= 0 {
		t.Fatalf("revoke-all %d", w.Code)
	}
	for i, s := range []*http.Cookie{s1, s2} {
		if code, _ := meGroups(t, h, s); code != http.StatusUnauthorized {
			t.Fatalf("session %d survived revoke-all: %d", i, code)
		}
	}
	if last := h.memStore().Events[len(h.memStore().Events)-1]; last.Action != AuditSessionRevokeAll {
		t.Fatalf("audit %+v", last)
	}
}

func TestAdminRevokeBySubject(t *testing.T) {
	h := newRoutesHarness(t)
	h.rt.AdminGroups = []string{"admin"}
	victim := h.loginAs(t, "dev")
	plain := h.loginAs(t, "dev")
	admin := h.loginAs(t, "admin")
	// All three share the IdP's single subject; revoke it from the admin session.
	body := `{"subject":"oidc:alice-123","reason":"offboarding"}`
	post := func(sess *http.Cookie, hdr map[string]string, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, publicOrigin+"/api/v1/admin/sessions/revoke", strings.NewReader(body))
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		r.AddCookie(sess)
		w := httptest.NewRecorder()
		h.mux.ServeHTTP(w, r)
		return w
	}
	if w := post(plain, csrfHdr, body); w.Code != http.StatusForbidden {
		t.Fatalf("non-admin revoke: %d", w.Code)
	}
	if w := post(admin, nil, body); w.Code != http.StatusForbidden {
		t.Fatalf("admin revoke without CSRF: %d", w.Code)
	}
	if w := post(admin, csrfHdr, `{"subject":""}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty subject: %d", w.Code)
	}
	w := post(admin, csrfHdr, body)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"revoked":3`) {
		t.Fatalf("admin revoke %d %s", w.Code, w.Body)
	}
	for i, s := range []*http.Cookie{victim, plain, admin} {
		if code, _ := meGroups(t, h, s); code != http.StatusUnauthorized {
			t.Fatalf("session %d survived: %d", i, code)
		}
	}
	last := h.memStore().Events[len(h.memStore().Events)-1]
	if last.Action != AuditSessionAdmin || last.Reason != "offboarding" {
		t.Fatalf("audit %+v", last)
	}
}

func TestAdminRevokeDisabledWithoutAdminGroups(t *testing.T) {
	h := newRoutesHarness(t)
	sess := h.loginAs(t, "admin")
	r := httptest.NewRequest(http.MethodPost, publicOrigin+"/api/v1/admin/sessions/revoke", strings.NewReader(`{"subject":"x"}`))
	r.Header.Set(csrfHeader, "1")
	r.AddCookie(sess)
	w := httptest.NewRecorder()
	h.mux.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("%d", w.Code)
	}
}

func TestSessionsNeedUserPrincipal(t *testing.T) {
	h := newRoutesHarness(t)
	tok, _ := GenerateToken()
	_ = h.store.Put(t.Context(), TokenRecord{Hash: HashToken(tok), Principal: core.Principal{Subject: "token:a", Kind: core.PrincipalToken}})
	hdr := map[string]string{"Authorization": "Bearer " + tok}
	if w := h.do(http.MethodPost, "/api/v1/me/sessions/revoke-all", hdr); w.Code != http.StatusForbidden {
		t.Fatalf("token revoke-all: %d", w.Code)
	}
}

func TestLoginWithoutRefreshTokenFails(t *testing.T) {
	h := newRoutesHarness(t)
	h.idp.mu.Lock()
	h.idp.noRefreshOnLogin = true
	h.idp.mu.Unlock()
	w := h.login(t, "")
	if !isLoginError(w, LoginFailed) || cookieNamed(w, SessionCookie) != nil || len(h.memStore().Raw()) != 0 {
		t.Fatalf("login without refresh token: %d", w.Code)
	}
}
