//go:build devidp

// Package devidp is a minimal OpenID Connect provider for the local development stack only: fixed users with
// password login, authorization code + PKCE (S256), rotating refresh tokens and a groups claim. State is in
// memory. It is built only with the devidp build tag and is never linked into yardlock.
package devidp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// User is a fixed account; PasswordSHA256 is the hex SHA-256 of the password.
type User struct {
	Username       string   `json:"username"`
	Name           string   `json:"name"`
	Email          string   `json:"email"`
	Groups         []string `json:"groups"`
	PasswordSHA256 string   `json:"password_sha256"`
}

// Config is the provider's JSON configuration; ClientSecretSHA256 is the hex SHA-256 of the client secret.
type Config struct {
	Issuer             string   `json:"issuer"`
	ClientID           string   `json:"client_id"`
	ClientSecretSHA256 string   `json:"client_secret_sha256"`
	RedirectURIs       []string `json:"redirect_uris"`
	Users              []User   `json:"users"`
}

const (
	codeTTL    = time.Minute
	accessTTL  = 10 * time.Minute
	idTokenTTL = 10 * time.Minute
	refreshTTL = 24 * time.Hour
	keyID      = "devidp-1"
)

type grant struct {
	user      string
	nonce     string
	challenge string
	redirect  string
	scope     []string
	expires   time.Time
}

// Provider serves the OIDC endpoints relative to its root (a reverse proxy may mount it under the issuer path).
type Provider struct {
	cfg Config
	key *ecdsa.PrivateKey
	sig jose.Signer
	now func() time.Time

	mu      sync.Mutex
	codes   map[string]grant
	access  map[string]grant
	refresh map[string]grant
}

func New(cfg Config) (*Provider, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || len(cfg.ClientSecretSHA256) != 64 || len(cfg.RedirectURIs) == 0 || len(cfg.Users) == 0 {
		return nil, errors.New("devidp: issuer, client_id, client_secret_sha256, redirect_uris and users are required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", keyID))
	if err != nil {
		return nil, err
	}
	return &Provider{cfg: cfg, key: key, sig: sig, now: time.Now,
		codes: map[string]grant{}, access: map[string]grant{}, refresh: map[string]grant{}}, nil
}

func (p *Provider) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	m.HandleFunc("GET /jwks", p.jwks)
	m.HandleFunc("GET /authorize", p.authorize)
	m.HandleFunc("POST /authorize", p.authorize)
	m.HandleFunc("POST /token", p.token)
	m.HandleFunc("GET /userinfo", p.userinfo)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	return securityHeaders(m)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
		h.ServeHTTP(w, r)
	})
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	iss := p.cfg.Issuer
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
		"userinfo_endpoint": iss + "/userinfo", "jwks_uri": iss + "/jwks",
		"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		"id_token_signing_alg_values_supported": []string{"ES256"}, "code_challenge_methods_supported": []string{"S256"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"scopes_supported":                      []string{"openid", "profile", "email", "offline_access", "groups"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"claims_supported":                      []string{"sub", "name", "email", "groups", "preferred_username"},
	})
}

func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: keyID, Algorithm: "ES256", Use: "sig"}}})
}

var loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><title>Yardlock dev login</title></head>
<body style="font-family:sans-serif;max-width:24rem;margin:4rem auto">
<h1>Yardlock dev login</h1>
<p>Local development identity provider. Passwords are in <code>deploy/local/.state/passwords</code>.</p>
{{if .Error}}<p style="color:#b00">{{.Error}}</p>{{end}}
<form method="post" action="authorize">
{{range $k, $v := .Params}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}
<p><label>User <input name="username" autocomplete="username" value="{{.Username}}" autofocus></label></p>
<p><label>Password <input name="password" type="password" autocomplete="current-password"></label></p>
<p><button type="submit">Sign in</button></p>
</form>
<p>Users: {{range .Users}}{{.}} {{end}}</p>
</body></html>`))

var authParams = []string{"response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method"}

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	q := r.Form
	if q.Get("client_id") != p.cfg.ClientID || !slices.Contains(p.cfg.RedirectURIs, q.Get("redirect_uri")) {
		http.Error(w, "unknown client or redirect_uri", http.StatusBadRequest)
		return
	}
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
		!slices.Contains(strings.Fields(q.Get("scope")), "openid") {
		redirectError(w, r, q, "invalid_request")
		return
	}
	params := map[string]string{}
	for _, k := range authParams {
		params[k] = q.Get(k)
	}
	users := make([]string, len(p.cfg.Users))
	for i, u := range p.cfg.Users {
		users[i] = u.Username
	}
	page := struct {
		Params          map[string]string
		Users           []string
		Username, Error string
	}{Params: params, Users: users}
	if r.Method == http.MethodGet {
		_ = loginPage.Execute(w, page)
		return
	}
	u, ok := p.check(q.Get("username"), q.Get("password"))
	if !ok {
		page.Username, page.Error = q.Get("username"), "Unknown user or wrong password."
		w.WriteHeader(http.StatusUnauthorized)
		_ = loginPage.Execute(w, page)
		return
	}
	code := randToken()
	p.mu.Lock()
	p.codes[code] = grant{user: u.Username, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"),
		scope: strings.Fields(q.Get("scope")), expires: p.now().Add(codeTTL)}
	p.mu.Unlock()
	to, _ := url.Parse(q.Get("redirect_uri"))
	v := to.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	to.RawQuery = v.Encode()
	http.Redirect(w, r, to.String(), http.StatusFound)
}

func redirectError(w http.ResponseWriter, r *http.Request, q url.Values, code string) {
	to, _ := url.Parse(q.Get("redirect_uri"))
	v := to.Query()
	v.Set("error", code)
	v.Set("state", q.Get("state"))
	to.RawQuery = v.Encode()
	http.Redirect(w, r, to.String(), http.StatusFound)
}

func (p *Provider) check(username, password string) (User, bool) {
	sum := sha256.Sum256([]byte(password))
	got := hex.EncodeToString(sum[:])
	for _, u := range p.cfg.Users {
		if u.Username == username && subtle.ConstantTimeCompare([]byte(got), []byte(u.PasswordSHA256)) == 1 {
			return u, true
		}
	}
	return User{}, false
}

func (p *Provider) user(name string) (User, bool) {
	for _, u := range p.cfg.Users {
		if u.Username == name {
			return u, true
		}
	}
	return User{}, false
}

func (p *Provider) clientOK(r *http.Request) bool {
	id, secret, ok := r.BasicAuth()
	if ok {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	sum := sha256.Sum256([]byte(secret))
	return id == p.cfg.ClientID && subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(p.cfg.ClientSecretSHA256)) == 1
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if !p.clientOK(r) {
		tokenError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	now := p.now()
	var g grant
	var found bool
	p.mu.Lock()
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		c := r.PostForm.Get("code")
		g, found = p.codes[c]
		delete(p.codes, c)
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		found = found && g.redirect == r.PostForm.Get("redirect_uri") &&
			subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(g.challenge)) == 1
	case "refresh_token":
		rt := r.PostForm.Get("refresh_token")
		g, found = p.refresh[rt]
		delete(p.refresh, rt)
		g.nonce = ""
	default:
		p.mu.Unlock()
		tokenError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	p.mu.Unlock()
	u, known := p.user(g.user)
	if !found || !known || now.After(g.expires) {
		tokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	idt, err := p.idToken(u, g.nonce, now)
	if err != nil {
		tokenError(w, http.StatusInternalServerError, "server_error")
		return
	}
	at := randToken()
	out := map[string]any{"access_token": at, "token_type": "Bearer", "expires_in": int(accessTTL.Seconds()), "id_token": idt,
		"scope": strings.Join(g.scope, " ")}
	p.mu.Lock()
	p.access[at] = grant{user: u.Username, expires: now.Add(accessTTL)}
	if slices.Contains(g.scope, "offline_access") {
		rt := randToken()
		p.refresh[rt] = grant{user: u.Username, scope: g.scope, expires: now.Add(refreshTTL)}
		out["refresh_token"] = rt
	}
	p.sweep(now)
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

func (p *Provider) sweep(now time.Time) {
	for _, m := range []map[string]grant{p.codes, p.access, p.refresh} {
		for k, g := range m {
			if now.After(g.expires) {
				delete(m, k)
			}
		}
	}
}

func (p *Provider) claims(u User) map[string]any {
	groups := u.Groups
	if groups == nil {
		groups = []string{}
	}
	return map[string]any{"sub": u.Username, "name": u.Name, "email": u.Email, "email_verified": true,
		"preferred_username": u.Username, "groups": groups}
}

func (p *Provider) idToken(u User, nonce string, now time.Time) (string, error) {
	c := p.claims(u)
	c["iss"], c["aud"], c["iat"], c["exp"] = p.cfg.Issuer, p.cfg.ClientID, now.Unix(), now.Add(idTokenTTL).Unix()
	if nonce != "" {
		c["nonce"] = nonce
	}
	return jwt.Signed(p.sig).Claims(c).Serialize()
}

func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	p.mu.Lock()
	g, found := p.access[tok]
	p.mu.Unlock()
	u, known := p.user(g.user)
	if !ok || !found || !known || p.now().After(g.expires) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, p.claims(u))
}

func tokenError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
