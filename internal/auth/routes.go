package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const csrfHeader = "X-Yardlock-CSRF"

// SafeReturnTo returns s when it is a same-origin relative path ("/x"), otherwise "/".
func SafeReturnTo(s string) string {
	if len(s) < 1 || len(s) > 2048 || s[0] != '/' {
		return "/"
	}
	if len(s) > 1 && (s[1] == '/' || s[1] == '\\') {
		return "/"
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return "/"
		}
	}
	if u, err := url.Parse(s); err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	return s
}

func isUnsafe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return false
	}
	return true
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": msg})
}

// CSRF enforces ADR 0008: cookie-authenticated unsafe requests need X-Yardlock-CSRF and, when
// publicOrigin is set, a matching Origin/Referer. Requests with an Authorization header are exempt.
func (m *SessionManager) CSRF(publicOrigin string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isUnsafe(r.Method) && r.Header.Get("Authorization") == "" {
				if _, err := r.Cookie(m.CookieName()); err == nil && !csrfOK(r, publicOrigin) {
					writeError(w, http.StatusForbidden, "forbidden", "missing or invalid CSRF protection")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func csrfOK(r *http.Request, publicOrigin string) bool {
	if r.Header.Get(csrfHeader) == "" {
		return false
	}
	if publicOrigin == "" {
		return true
	}
	if o := r.Header.Get("Origin"); o != "" {
		return o == publicOrigin
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		u, err := url.Parse(ref)
		return err == nil && u.Scheme+"://"+u.Host == publicOrigin
	}
	return true
}

// Routes serves the UI session endpoints. Logins may be empty and Sessions nil when no sign-in is configured.
type Routes struct {
	Logins       Logins
	Sessions     *SessionManager
	Auth         *Authenticator
	PublicOrigin string
	// AdminGroups may end any subject's sessions and assign groups, admin groups included (/api/v1/admin/...);
	// empty disables it.
	AdminGroups []string
	// Directory backs the admin users API; nil disables it.
	Directory Directory
	// Groups lists the groups the configuration uses (member, approver, revoker, CI, audit, admin) and what
	// each grants; only these may be assigned.
	Groups func(ctx context.Context) ([]GroupInfo, error)
	// ApproverFeeds lists feeds the principal may approve into; nil means none.
	ApproverFeeds func(ctx context.Context, p core.Principal) ([]string, error)
	// Tokens backs the personal API token endpoints; nil disables them.
	Tokens *PersonalTokens
	// RevokerGroups may revoke in any feed (F23); /me reports membership as "revoker".
	RevokerGroups []string
	// CallbackLimit bounds /auth/callback per client IP (default 20 per minute); TrustedProxies are the
	// proxies whose X-Forwarded-For names the client.
	CallbackLimit  *RateLimiter
	TrustedProxies []netip.Prefix
}

func method(m string, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != m {
			w.Header().Set("Allow", m)
			writeError(w, http.StatusMethodNotAllowed, "invalid", "method not allowed")
			return
		}
		h(w, r)
	})
}

// Protect wraps h with CSRF checks and authentication for management API routes.
func (rt *Routes) Protect(h http.Handler) http.Handler {
	h = rt.Auth.Middleware(h)
	if rt.Sessions != nil {
		h = rt.Sessions.CSRF(rt.PublicOrigin)(h)
	}
	return h
}

func (rt *Routes) Mount(r core.Router) {
	r.Handle("/auth/providers", method(http.MethodGet, rt.Logins.Providers))
	if len(rt.Logins) > 0 {
		r.Handle("/auth/login", method(http.MethodGet, rt.Logins.Login))
		limit := rt.CallbackLimit
		if limit == nil {
			limit = NewRateLimiter(20, time.Minute)
		}
		r.Handle("/auth/callback", CallbackLimit(limit, rt.TrustedProxies, method(http.MethodGet, rt.Logins.Callback)))
		r.Handle("/auth/pending", method(http.MethodGet, rt.pending))
	}
	logout := method(http.MethodPost, rt.logout)
	if rt.Sessions != nil {
		logout = rt.Sessions.CSRF(rt.PublicOrigin)(logout)
	}
	r.Handle("/auth/logout", logout)
	r.Handle("/api/v1/me", rt.expiredSession(rt.Protect(method(http.MethodGet, rt.me))))
	rt.mountSessions(r)
	rt.mountUsers(r)
	rt.mountTokens(r)
}

// expiredSession answers 401 session_expired (and clears the cookie) when the request's only credential is
// a session cookie that no longer resolves, so the UI can say why it shows the login page again.
func (rt *Routes) expiredSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rt.Sessions != nil && r.Header.Get("Authorization") == "" {
			if _, ok := rt.Sessions.cookieValue(r); ok {
				if _, err := rt.Sessions.FromRequest(r); errors.Is(err, ErrInvalidToken) {
					rt.Sessions.ClearCookie(w)
					writeError(w, http.StatusUnauthorized, "session_expired", "session expired")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (rt *Routes) isAdmin(p core.Principal) bool {
	return p.Kind == core.PrincipalUser && slices.ContainsFunc(p.Groups, func(g string) bool { return slices.Contains(rt.AdminGroups, g) })
}

func (rt *Routes) logout(w http.ResponseWriter, r *http.Request) {
	if rt.Sessions != nil {
		if err := rt.Sessions.Logout(w, r); err != nil {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "session store unavailable")
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (rt *Routes) me(w http.ResponseWriter, r *http.Request) {
	p, ok := PrincipalFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "unauthenticated")
		return
	}
	_, viaToken := PersonalTokenFrom(r.Context())
	feeds := []string{}
	if rt.ApproverFeeds != nil {
		f, err := rt.ApproverFeeds(r.Context(), p)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal", "internal error")
			return
		}
		feeds = append(feeds, f...)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"subject": p.Subject, "display": p.Display, "kind": string(p.Kind),
		"groups": append([]string{}, p.Groups...), "approver_feeds": feeds,
		"admin":   rt.isAdmin(p) && rt.Directory != nil && !viaToken,
		"revoker": p.Kind != core.PrincipalPipeline && slices.ContainsFunc(rt.RevokerGroups, func(g string) bool { return slices.Contains(p.Groups, g) }),
	})
}
