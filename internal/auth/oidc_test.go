package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	oidcClientID = "yardlock-web"
	oidcSecret   = "s3cret"
)

type pendingCode struct {
	nonce, challenge string
}

// fakeIdP is an in-process OIDC provider issuing RS256 ID tokens.
type fakeIdP struct {
	srv *httptest.Server
	key *rsa.PrivateKey

	mu    sync.Mutex
	codes map[string]pendingCode
	// refresh holds the live refresh tokens; groups, when set, replaces the groups claim from the next
	// issuance on; refreshStatus, when non-zero, makes the refresh grant fail with that status;
	// noRefreshIDToken makes refresh answers omit the ID token so groups come from userinfo.
	refresh          map[string]bool
	refreshSeq       int
	refreshCalls     int
	groups           []string
	refreshStatus    int
	noRefreshIDToken bool
	noRefreshOnLogin bool
	// claimMut edits every issued claim set (e.g. Google's hd/email_verified); noRotate answers refresh
	// grants like Google: no new refresh token, the old one stays valid.
	claimMut func(map[string]any)
	noRotate bool
	// idToken builds the ID token returned for a code; defaults to a valid token.
	idToken func(nonce string) string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	f := &fakeIdP{key: rsaKey(t, 2048), codes: map[string]pendingCode{}, refresh: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.srv.URL,
			"authorization_endpoint":                f.srv.URL + "/authorize",
			"token_endpoint":                        f.srv.URL + "/token",
			"userinfo_endpoint":                     f.srv.URL + "/userinfo",
			"jwks_uri":                              f.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256", "HS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &f.key.PublicKey, KeyID: "idp1", Algorithm: "RS256", Use: "sig"},
		}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		id, secret, ok := r.BasicAuth()
		if !ok {
			id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
		}
		if r.PostForm.Get("grant_type") == "refresh_token" {
			f.refreshGrant(w, r, id == oidcClientID && secret == oidcSecret)
			return
		}
		f.mu.Lock()
		pc, found := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if id != oidcClientID || secret != oidcSecret || !found || base64.RawURLEncoding.EncodeToString(sum[:]) != pc.challenge {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		out := map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": f.idToken(pc.nonce)}
		f.mu.Lock()
		skip := f.noRefreshOnLogin
		f.mu.Unlock()
		if !skip {
			out["refresh_token"] = f.newRefresh()
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": "alice-123", "groups": f.currentGroups()})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	f.idToken = func(nonce string) string { return f.sign(jose.RS256, f.key, f.claims(nonce)) }
	return f
}

func (f *fakeIdP) newRefresh() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshSeq++
	tok := "rt-" + strconv.Itoa(f.refreshSeq)
	f.refresh[tok] = true
	return tok
}

func (f *fakeIdP) currentGroups() []string {
	if f.groups != nil {
		return f.groups
	}
	return []string{"prod-approvers", "dev"}
}

func (f *fakeIdP) refreshGrant(w http.ResponseWriter, r *http.Request, clientOK bool) {
	f.mu.Lock()
	f.refreshCalls++
	rt := r.PostForm.Get("refresh_token")
	known, status, noID, noRotate := f.refresh[rt], f.refreshStatus, f.noRefreshIDToken, f.noRotate
	if !noRotate {
		delete(f.refresh, rt)
	}
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if status != 0 {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"server_error"}`))
		return
	}
	if !clientOK || !known {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	out := map[string]any{"access_token": "at2", "token_type": "Bearer", "expires_in": 300}
	if !noRotate {
		out["refresh_token"] = f.newRefresh()
	}
	if !noID {
		out["id_token"] = f.idToken("")
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (f *fakeIdP) claims(nonce string) map[string]any {
	now := time.Now()
	f.mu.Lock()
	groups, mut := f.currentGroups(), f.claimMut
	f.mu.Unlock()
	c := map[string]any{
		"iss": f.srv.URL, "sub": "alice-123", "aud": oidcClientID, "nonce": nonce,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"email": "alice@example.com", "groups": groups,
	}
	if mut != nil {
		mut(c)
	}
	return c
}

// sign runs inside the fake token endpoint, so it panics instead of using t.
func (f *fakeIdP) sign(alg jose.SignatureAlgorithm, key any, c map[string]any) string {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "idp1"))
	if err != nil {
		panic(err)
	}
	raw, err := jwt.Signed(s).Claims(c).Serialize()
	if err != nil {
		panic(err)
	}
	return raw
}

type oidcHarness struct {
	idp   *fakeIdP
	login *OIDCLogin
	sm    *SessionManager
}

func newOIDCHarness(t *testing.T) *oidcHarness {
	t.Helper()
	idp := newFakeIdP(t)
	sm, err := NewSessionManager(NewMemorySessionStore(), make([]byte, 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewOIDCLogin(t.Context(), OIDCConfig{
		Issuer: idp.srv.URL, ClientID: oidcClientID, ClientSecret: oidcSecret,
		RedirectURL: "https://yardlock.example/auth/callback", Sessions: sm,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &oidcHarness{idp: idp, login: l, sm: sm}
}

// start runs Login and lets the fake IdP issue code "c1" for the resulting authorization request.
func (h *oidcHarness) start(t *testing.T) (flow *http.Cookie, state string) {
	t.Helper()
	w := httptest.NewRecorder()
	h.login.Login(w, httptest.NewRequest(http.MethodGet, "https://yardlock.example/auth/login", nil))
	if w.Code != http.StatusFound {
		t.Fatalf("login status %d", w.Code)
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	h.idp.mu.Lock()
	h.idp.codes["c1"] = pendingCode{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	h.idp.mu.Unlock()
	cs := w.Result().Cookies()
	if len(cs) != 1 {
		t.Fatalf("login cookies %v", cs)
	}
	return cs[0], q.Get("state")
}

func (h *oidcHarness) callback(query string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "https://yardlock.example/auth/callback?"+query, nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.login.Callback(w, r)
	return w
}

func cookieNamed(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestOIDCLoginRedirect(t *testing.T) {
	h := newOIDCHarness(t)
	w := httptest.NewRecorder()
	h.login.Login(w, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	loc, _ := url.Parse(w.Header().Get("Location"))
	q := loc.Query()
	if !strings.HasPrefix(loc.String(), h.idp.srv.URL+"/authorize?") || q.Get("client_id") != oidcClientID ||
		q.Get("redirect_uri") != "https://yardlock.example/auth/callback" || q.Get("response_type") != "code" ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || len(q.Get("state")) < 43 ||
		len(q.Get("nonce")) < 43 || !strings.Contains(q.Get("scope"), "openid") {
		t.Fatalf("bad authorization URL %s", loc)
	}
	c := cookieNamed(w, "__Host-yardlock_oidc")
	if c == nil || !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" || c.MaxAge != 600 || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("bad flow cookie %+v", c)
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 4 || parts[0] != q.Get("state") || parts[1] != q.Get("nonce") || parts[3] != DefaultProvider {
		t.Fatalf("flow cookie does not bind state/nonce: %q", c.Value)
	}
	sum := sha256.Sum256([]byte(parts[2]))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != q.Get("code_challenge") {
		t.Fatal("code_challenge is not S256 of the stored verifier")
	}
}

func TestOIDCCallbackSuccess(t *testing.T) {
	h := newOIDCHarness(t)
	flow, state := h.start(t)
	w := h.callback("code=c1&state="+state+"&next=//evil.example", flow)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/" {
		t.Fatalf("callback %d %q: %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	if c := cookieNamed(w, flow.Name); c == nil || c.MaxAge >= 0 {
		t.Fatal("flow cookie not cleared")
	}
	sc := cookieNamed(w, SessionCookie)
	if sc == nil {
		t.Fatal("no session cookie")
	}
	p, err := h.sm.Resolve(t.Context(), sc.Value)
	if err != nil {
		t.Fatal(err)
	}
	if p.Subject != "oidc:alice-123" || p.Display != "alice@example.com" || len(p.Groups) != 2 || p.Groups[0] != "prod-approvers" {
		t.Fatalf("principal %+v", p)
	}
	if w2 := h.callback("code=c1&state="+state, flow); !isLoginError(w2, LoginFailed) {
		t.Fatalf("code replay: %d", w2.Code)
	}
}

func TestOIDCCallbackRejects(t *testing.T) {
	cases := map[string]struct {
		idToken func(h *oidcHarness, nonce string) string
		query   func(state string) string
		cookie  func(c *http.Cookie) *http.Cookie
	}{
		"state mismatch":   {query: func(string) string { return "code=c1&state=forged" }},
		"missing state":    {query: func(string) string { return "code=c1" }},
		"missing code":     {query: func(s string) string { return "state=" + s }},
		"idp error":        {query: func(s string) string { return "error=access_denied&state=" + s }},
		"missing flow":     {cookie: func(*http.Cookie) *http.Cookie { return nil }},
		"empty flow parts": {cookie: func(c *http.Cookie) *http.Cookie { c.Value = ".."; return c }},
		"wrong pkce": {cookie: func(c *http.Cookie) *http.Cookie {
			p := strings.Split(c.Value, ".")
			c.Value = p[0] + "." + p[1] + ".wrongverifierwrongverifierwrongverifier12345"
			return c
		}},
		"nonce mismatch":   {idToken: func(h *oidcHarness, _ string) string { return h.idp.sign(jose.RS256, h.idp.key, h.idp.claims("other")) }},
		"wrong audience":   {idToken: claimsMut(func(c map[string]any) { c["aud"] = "someone-else" })},
		"wrong issuer":     {idToken: claimsMut(func(c map[string]any) { c["iss"] = "https://evil.example" })},
		"expired":          {idToken: claimsMut(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() })},
		"azp mismatch":     {idToken: claimsMut(func(c map[string]any) { c["aud"] = []string{oidcClientID, "other"}; c["azp"] = "other" })},
		"multi aud no azp": {idToken: claimsMut(func(c map[string]any) { c["aud"] = []string{oidcClientID, "other"} })},
		"missing sub":      {idToken: claimsMut(func(c map[string]any) { delete(c, "sub") })},
		"untrusted key":    {idToken: func(h *oidcHarness, n string) string { return h.idp.sign(jose.RS256, rsaKeyNoT(), h.idp.claims(n)) }},
		"hs256 client secret": {idToken: func(h *oidcHarness, n string) string {
			return h.idp.sign(jose.HS256, []byte(oidcSecret+strings.Repeat("x", 32)), h.idp.claims(n))
		}},
		"alg none": {idToken: func(h *oidcHarness, n string) string {
			hdr, _ := json.Marshal(map[string]string{"alg": "none", "kid": "idp1"})
			body, _ := json.Marshal(h.idp.claims(n))
			return b64(hdr) + "." + b64(body) + "."
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newOIDCHarness(t)
			if tc.idToken != nil {
				h.idp.idToken = func(nonce string) string { return tc.idToken(h, nonce) }
			}
			flow, state := h.start(t)
			q := "code=c1&state=" + state
			if tc.query != nil {
				q = tc.query(state)
			}
			var cookies []*http.Cookie
			if tc.cookie != nil {
				flow = tc.cookie(flow)
			}
			if flow != nil {
				cookies = append(cookies, flow)
			}
			w := h.callback(q, cookies...)
			if !isLoginError(w, LoginFailed) || cookieNamed(w, SessionCookie) != nil {
				t.Fatalf("got %d %q, session=%v", w.Code, w.Header().Get("Location"), cookieNamed(w, SessionCookie) != nil)
			}
		})
	}
}

// isLoginError: the callback sends the browser back to the login page with only a stable code.
func isLoginError(w *httptest.ResponseRecorder, code string) bool {
	return w.Code == http.StatusFound && w.Header().Get("Location") == "/?login_error="+code
}

func claimsMut(mut func(map[string]any)) func(*oidcHarness, string) string {
	return func(h *oidcHarness, nonce string) string {
		c := h.idp.claims(nonce)
		mut(c)
		return h.idp.sign(jose.RS256, h.idp.key, c)
	}
}

var (
	spareKeyOnce sync.Once
	spareKey     *rsa.PrivateKey
)

func rsaKeyNoT() *rsa.PrivateKey {
	spareKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		spareKey = k
	})
	return spareKey
}

func TestOIDCDiscoveryRetriedOnUse(t *testing.T) {
	idp := newFakeIdP(t)
	up := idp.srv.Config.Handler
	idp.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", http.StatusBadGateway) })
	sm, err := NewSessionManager(NewMemorySessionStore(), make([]byte, 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewOIDCLogin(t.Context(), OIDCConfig{
		Issuer: idp.srv.URL, ClientID: oidcClientID, ClientSecret: oidcSecret,
		RedirectURL: "https://yardlock.example/auth/callback", Sessions: sm,
	})
	if err != nil {
		t.Fatalf("an unreachable IdP stopped startup: %v", err)
	}
	login := func() int {
		w := httptest.NewRecorder()
		l.Login(w, httptest.NewRequest(http.MethodGet, "https://yardlock.example/auth/login", nil))
		return w.Code
	}
	if c := login(); c != http.StatusServiceUnavailable {
		t.Fatalf("login with the IdP down = %d", c)
	}
	idp.srv.Config.Handler = up
	if c := login(); c != http.StatusServiceUnavailable {
		t.Fatalf("retried before discoveryRetryAfter: %d", c)
	}
	l.mu.Lock()
	l.lastTry = time.Now().Add(-discoveryRetryAfter)
	l.mu.Unlock()
	if c := login(); c != http.StatusFound {
		t.Fatalf("login once the IdP is up = %d", c)
	}
}
