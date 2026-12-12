package oci

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const (
	tokenService = "yardlock"
	tokenTTL     = 5 * time.Minute
	minKeyLen    = 32
	catalogScope = "registry:catalog:*"
)

// AuthConfig enables the Docker token handshake. Verifier receives a synthetic request carrying
// the Basic password as "Authorization: Bearer <secret>", so *auth.Authenticator satisfies it.
type AuthConfig struct {
	Verifier core.Authenticator
	// Key signs bearer tokens (HMAC-SHA256, at least 32 bytes).
	Key []byte
	// BaseURL is the public origin used in the challenge realm; derived from the request when empty.
	BaseURL string
	// AllowAnonymous serves pulls without credentials.
	AllowAnonymous bool
}

// WithAuth enforces authentication on every registry request. Without it the adapter is open.
func WithAuth(c AuthConfig) Option {
	if c.Verifier == nil || len(c.Key) < minKeyLen {
		panic("oci: WithAuth needs a Verifier and a key of at least 32 bytes")
	}
	return func(a *Adapter) { a.auth = &c }
}

type bearerClaims struct {
	Sub     string   `json:"sub"`
	Exp     int64    `json:"exp"`
	Access  []string `json:"access"`
	Catalog bool     `json:"catalog,omitempty"`
}

var (
	errBadToken     = errors.New("invalid token")
	errExpiredToken = errors.New("token expired")
)

func (c *AuthConfig) sign(cl bearerClaims) string {
	b, _ := json.Marshal(cl)
	body := base64.RawURLEncoding.EncodeToString(b)
	return body + "." + base64.RawURLEncoding.EncodeToString(c.mac(body))
}

func (c *AuthConfig) mac(body string) []byte {
	m := hmac.New(sha256.New, c.Key)
	m.Write([]byte(body))
	return m.Sum(nil)
}

func (c *AuthConfig) verify(tok string, now time.Time) (bearerClaims, error) {
	body, sig, ok := strings.Cut(tok, ".")
	if !ok {
		return bearerClaims{}, errBadToken
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, c.mac(body)) {
		return bearerClaims{}, errBadToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	var cl bearerClaims
	if err != nil || json.Unmarshal(raw, &cl) != nil {
		return bearerClaims{}, errBadToken
	}
	if !now.Before(time.Unix(cl.Exp, 0)) {
		return bearerClaims{}, errExpiredToken
	}
	return cl, nil
}

func (a *Adapter) realm(r *http.Request) string {
	base := a.auth.BaseURL
	if base == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	return strings.TrimRight(base, "/") + "/v2/token"
}

func (a *Adapter) challenge(w http.ResponseWriter, r *http.Request, name, scope, errCode string) {
	h := `Bearer realm="` + a.realm(r) + `",service="` + tokenService + `"`
	if scope != "" {
		h += `,scope="` + scope + `"`
	}
	if errCode != "" {
		h += `,error="` + errCode + `"`
	}
	w.Header().Set("WWW-Authenticate", h)
	msg := "authentication required"
	if errCode == "" && name != "" {
		msg = fmt.Sprintf("pulling %q needs a Yardlock token: %s", name, a.pullHint(r))
	}
	writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", msg, "")
}

// pullHint names the pull convention for clients that arrive without credentials, typically a node or a
// Docker Hub mirror that has no login for this host.
func (a *Adapter) pullHint(r *http.Request) string {
	host := r.Host
	if u, err := url.Parse(a.realm(r)); err == nil && u.Host != "" {
		host = u.Host
	}
	return "pull images as " + host + "/<feed>/<repository> (e.g. " + host + "/prod/library/nginx) and log in with " +
		"`docker login " + host + "` (password: an API token or CI job JWT), or give the pod an imagePullSecret"
}

// authorize gates one registry request; it answers the challenge and returns false when denied.
// name is the full "{feed}/{repo}" path name, empty for /v2/; catalog marks /v2/_catalog.
func (a *Adapter) authorize(w http.ResponseWriter, r *http.Request, name string, catalog bool) bool {
	if a.auth == nil || a.auth.AllowAnonymous {
		return true
	}
	scope := ""
	switch {
	case catalog:
		scope = catalogScope
	case name != "":
		scope = "repository:" + name + ":pull"
	}
	scheme, tok, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		a.challenge(w, r, name, scope, "")
		return false
	}
	cl, err := a.auth.verify(strings.TrimSpace(tok), a.deps.Now())
	if err != nil {
		a.challenge(w, r, name, scope, "invalid_token")
		return false
	}
	if (catalog && !cl.Catalog) || (name != "" && !slices.Contains(cl.Access, name)) {
		a.challenge(w, r, name, scope, "insufficient_scope")
		return false
	}
	return true
}

// requestedScopes parses repeated, space-separated "repository:name:actions" scope parameters.
func requestedScopes(r *http.Request) (repos []string, catalog, push bool, ok bool) {
	for _, s := range r.URL.Query()["scope"] {
		for _, sc := range strings.Fields(s) {
			if sc == catalogScope {
				catalog = true
				continue
			}
			rest, found := strings.CutPrefix(sc, "repository:")
			i := strings.LastIndexByte(rest, ':')
			if !found || i <= 0 {
				return nil, false, false, false
			}
			name, actions := rest[:i], strings.Split(rest[i+1:], ",")
			if slices.ContainsFunc(actions, func(x string) bool { return x != "pull" }) {
				push = true
			}
			if slices.Contains(actions, "pull") {
				repos = append(repos, name)
			}
		}
	}
	return repos, catalog, push, true
}

func (a *Adapter) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed", "")
		return
	}
	if a.auth == nil {
		writeError(w, http.StatusNotFound, "UNSUPPORTED", "token service not enabled", "")
		return
	}
	if s := r.URL.Query().Get("service"); s != "" && s != tokenService {
		writeError(w, http.StatusBadRequest, "UNSUPPORTED", "unknown service", "")
		return
	}
	repos, catalog, push, ok := requestedScopes(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "UNSUPPORTED", "invalid scope", "")
		return
	}
	if push {
		writeError(w, http.StatusForbidden, "DENIED", "registry is read-only", "")
		return
	}
	sub := ""
	if _, secret, hasBasic := r.BasicAuth(); hasBasic && secret != "" {
		p, err := a.verifySecret(r, secret)
		if err != nil {
			a.basicChallenge(w, "invalid credentials")
			return
		}
		sub = p.Subject
	} else if !a.auth.AllowAnonymous {
		a.basicChallenge(w, "credentials required: anonymous pull is disabled; "+a.pullHint(r))
		return
	}
	exp := a.deps.Now().Add(tokenTTL)
	tok := a.auth.sign(bearerClaims{Sub: sub, Exp: exp.Unix(), Access: repos, Catalog: catalog})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{
		"token":        tok,
		"access_token": tok,
		"expires_in":   int(tokenTTL.Seconds()),
		"issued_at":    a.deps.Now().UTC().Format(time.RFC3339),
	})
}

func (a *Adapter) verifySecret(r *http.Request, secret string) (core.Principal, error) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "/", nil)
	if err != nil {
		return core.Principal{}, err
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	return a.auth.Verifier.Authenticate(req)
}

func (a *Adapter) basicChallenge(w http.ResponseWriter, msg string) {
	w.Header().Set("WWW-Authenticate", `Basic realm="`+tokenService+`"`)
	writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", msg, "")
}
