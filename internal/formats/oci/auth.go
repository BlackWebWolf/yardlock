package oci

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/auth"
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
	// AnonymousCIDRs issue anonymous pull tokens to clients from these networks only (cluster nodes, whose
	// containerd cannot send credentials); the token works only from the network it was issued to.
	AnonymousCIDRs []netip.Prefix
	// AnonymousFeeds limits anonymous pulls (either kind) to these feeds; empty = every feed.
	AnonymousFeeds []string
	// TrustedProxies may name the client in X-Forwarded-For; a forwarded request from any other peer is never
	// anonymous, since its real client is unknown.
	TrustedProxies []netip.Prefix
}

// AnonymousSubjectPrefix starts the subject of a pull made with a network-scoped anonymous token
// ("anonymous:10.0.0.0/16"), so the pull log names the network.
const AnonymousSubjectPrefix = "anonymous:"

// WithAuth enforces authentication on every registry request. Without it the adapter is open.
func WithAuth(c AuthConfig) Option {
	if c.Verifier == nil || len(c.Key) < minKeyLen {
		panic("oci: WithAuth needs a Verifier and a key of at least 32 bytes")
	}
	return func(a *Adapter) { a.auth = &c }
}

type bearerClaims struct {
	Sub     string   `json:"sub"`
	Display string   `json:"dsp,omitempty"`
	Exp     int64    `json:"exp"`
	Access  []string `json:"access"`
	Catalog bool     `json:"catalog,omitempty"`
	// Net is the source network of an anonymous token; requests from elsewhere are refused.
	Net string `json:"net,omitempty"`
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

// authorize gates one registry request; it answers the challenge and returns false when denied. The returned
// request carries the token's principal. name is the full "{feed}/{repo}" path name, empty for /v2/; catalog
// marks /v2/_catalog.
func (a *Adapter) authorize(w http.ResponseWriter, r *http.Request, name string, catalog bool) (*http.Request, bool) {
	if a.auth == nil {
		return r, true
	}
	scope := ""
	switch {
	case catalog:
		scope = catalogScope
	case name != "":
		scope = "repository:" + name + ":pull"
	}
	code := ""
	if scheme, tok, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok && strings.EqualFold(scheme, "Bearer") {
		cl, err := a.auth.verify(strings.TrimSpace(tok), a.deps.Now())
		if err == nil && cl.Net != "" && !a.fromNetwork(r, cl.Net) {
			err = errBadToken
		}
		switch {
		case err != nil:
			code = "invalid_token"
		case (catalog && !cl.Catalog) || (name != "" && !slices.Contains(cl.Access, name)),
			cl.Net != "" && !a.anonymousFeed(r.Context(), name, catalog):
			code = "insufficient_scope"
		default:
			if cl.Sub != "" {
				r = r.WithContext(auth.WithPrincipal(r.Context(), core.Principal{Subject: cl.Sub, Display: cl.Display}))
			}
			return r, true
		}
	}
	if a.auth.AllowAnonymous && a.anonymousFeed(r.Context(), name, catalog) {
		return r, true
	}
	a.challenge(w, r, name, scope, code)
	return r, false
}

// anonymousFeed reports whether an anonymous pull may read name (or the catalog) under AnonymousFeeds.
func (a *Adapter) anonymousFeed(ctx context.Context, name string, catalog bool) bool {
	feeds := a.auth.AnonymousFeeds
	switch {
	case len(feeds) == 0:
		return true
	case catalog:
		return false
	case name == "":
		return true
	}
	if a.defaultFeed == "" {
		feed, _, _ := splitName(name)
		return slices.Contains(feeds, feed)
	}
	feed, _, err := a.resolveFeed(ctx, name)
	return err == nil && slices.Contains(feeds, feed.Name)
}

// clientAddr is the client's address: the TCP peer, or behind a trusted proxy its X-Forwarded-For hop. A request
// forwarded by an untrusted peer has no known client.
func (a *Adapter) clientAddr(r *http.Request) (netip.Addr, bool) {
	trusted := a.auth.TrustedProxies
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	viaTrusted := slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(peer.Addr().Unmap()) })
	if !viaTrusted && (r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Forwarded") != "" || r.Header.Get("X-Real-Ip") != "") {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(auth.ClientIP(r, trusted))
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// anonymousNetwork is the AnonymousCIDRs entry the client comes from.
func (a *Adapter) anonymousNetwork(r *http.Request) (string, bool) {
	if len(a.auth.AnonymousCIDRs) == 0 {
		return "", false
	}
	ip, ok := a.clientAddr(r)
	if !ok {
		return "", false
	}
	for _, p := range a.auth.AnonymousCIDRs {
		if p.Contains(ip) {
			return p.String(), true
		}
	}
	return "", false
}

func (a *Adapter) fromNetwork(r *http.Request, network string) bool {
	n, ok := a.anonymousNetwork(r)
	return ok && n == network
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
	cl := bearerClaims{Access: repos, Catalog: catalog}
	if _, secret, hasBasic := r.BasicAuth(); hasBasic && secret != "" {
		p, err := a.verifySecret(r, secret)
		if err != nil {
			a.basicChallenge(w, "invalid credentials")
			return
		}
		cl.Sub, cl.Display = p.Subject, p.Display
	} else {
		network, fromNetwork := a.anonymousNetwork(r)
		if !a.auth.AllowAnonymous && !fromNetwork {
			a.basicChallenge(w, "credentials required: anonymous pull is disabled; "+a.pullHint(r))
			return
		}
		cl.Access = slices.DeleteFunc(slices.Clone(repos), func(n string) bool { return !a.anonymousFeed(r.Context(), n, false) })
		cl.Catalog = catalog && a.auth.AllowAnonymous && a.anonymousFeed(r.Context(), "", true)
		if (len(repos) > 0 && len(cl.Access) == 0) || (catalog && !cl.Catalog && len(repos) == 0) {
			a.basicChallenge(w, "credentials required: anonymous pull is not allowed for this repository; "+a.pullHint(r))
			return
		}
		if !a.auth.AllowAnonymous {
			cl.Sub, cl.Display, cl.Net = AnonymousSubjectPrefix+network, AnonymousSubjectPrefix+network, network
		}
	}
	exp := a.deps.Now().Add(tokenTTL)
	cl.Exp = exp.Unix()
	tok := a.auth.sign(cl)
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
