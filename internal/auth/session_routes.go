package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const maxRevokeBody = 4 << 10

func (rt *Routes) mountSessions(r core.Router) {
	if rt.Sessions == nil {
		return
	}
	r.Handle("/api/v1/me/sessions", rt.Protect(method(http.MethodGet, rt.listSessions)))
	r.Handle("/api/v1/me/sessions/revoke-all", rt.Protect(method(http.MethodPost, rt.revokeAll)))
	r.Handle("/api/v1/admin/sessions/revoke", rt.Protect(method(http.MethodPost, rt.adminRevoke)))
}

type sessionView struct {
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	UserAgent  string    `json:"user_agent"`
	Current    bool      `json:"current"`
}

// userPrincipal returns the signed-in browser user; pipelines and tokens, personal ones included, have no sessions.
func userPrincipal(w http.ResponseWriter, r *http.Request) (core.Principal, bool) {
	p, ok := tokenUser(w, r)
	if !ok {
		return p, false
	}
	if _, viaToken := PersonalTokenFrom(r.Context()); viaToken {
		writeError(w, http.StatusForbidden, "forbidden", "this needs a signed-in browser session, not an API token")
		return p, false
	}
	return p, true
}

// tokenUser returns the user behind a browser session or a personal API token.
func tokenUser(w http.ResponseWriter, r *http.Request) (core.Principal, bool) {
	p, ok := PrincipalFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "unauthenticated")
		return p, false
	}
	if p.Kind != core.PrincipalUser {
		writeError(w, http.StatusForbidden, "forbidden", "only signed-in users have sessions and personal tokens")
		return p, false
	}
	return p, true
}

func (rt *Routes) storeError(w http.ResponseWriter, err error) {
	status, code := http.StatusInternalServerError, "internal"
	if errors.Is(err, ErrSessionStore) {
		status, code = http.StatusServiceUnavailable, "unavailable"
	}
	writeError(w, status, code, "session store error")
}

func (rt *Routes) listSessions(w http.ResponseWriter, r *http.Request) {
	p, ok := userPrincipal(w, r)
	if !ok {
		return
	}
	m := rt.Sessions
	recs, err := m.Store.ListActive(r.Context(), p.Subject, m.Now().UTC(), m.IdleTimeout)
	if err != nil {
		rt.storeError(w, err)
		return
	}
	cur, _ := m.currentHash(r)
	out := make([]sessionView, 0, len(recs))
	for _, s := range recs {
		out = append(out, sessionView{
			CreatedAt: s.CreatedAt, LastSeenAt: s.LastSeenAt, ExpiresAt: s.ExpiresAt, UserAgent: s.UserAgent,
			Current: cur != nil && string(cur) == string(s.IDHash),
		})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"sessions": out})
}

func (rt *Routes) revokeAll(w http.ResponseWriter, r *http.Request) {
	p, ok := userPrincipal(w, r)
	if !ok {
		return
	}
	m := rt.Sessions
	if _, err := m.Store.RevokeSubject(r.Context(), p.Subject, SessionEvent{
		Action: AuditSessionRevokeAll, Actor: p.Subject, Reason: "self", At: m.Now().UTC(),
	}); err != nil {
		rt.storeError(w, err)
		return
	}
	m.ClearCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (rt *Routes) adminRevoke(w http.ResponseWriter, r *http.Request) {
	p, ok := userPrincipal(w, r)
	if !ok {
		return
	}
	if !slices.ContainsFunc(p.Groups, func(g string) bool { return slices.Contains(rt.AdminGroups, g) }) {
		writeError(w, http.StatusForbidden, "forbidden", "revoking sessions requires one of the admin groups")
		return
	}
	var body struct {
		Subject string `json:"subject"`
		Reason  string `json:"reason"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRevokeBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || strings.TrimSpace(body.Subject) == "" || len(body.Subject) > 512 || len(body.Reason) > 512 {
		writeError(w, http.StatusBadRequest, "invalid", "body needs a subject (and optionally a short reason)")
		return
	}
	m := rt.Sessions
	reason := body.Reason
	if reason == "" {
		reason = "admin"
	}
	n, err := m.Store.RevokeSubject(r.Context(), body.Subject, SessionEvent{
		Action: AuditSessionAdmin, Actor: p.Subject, Reason: reason, At: m.Now().UTC(),
	})
	if err != nil {
		rt.storeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]int{"revoked": n})
}
