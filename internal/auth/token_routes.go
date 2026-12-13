package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const (
	maxTokenNameRunes = 100
	maxTokensListed   = 500
	day               = 24 * time.Hour
)

func (rt *Routes) mountTokens(r core.Router) {
	if rt.Tokens == nil || rt.Sessions == nil {
		return
	}
	r.Handle("/api/v1/me/tokens", rt.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			rt.listMyTokens(w, r)
		case http.MethodPost:
			rt.createToken(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			writeError(w, http.StatusMethodNotAllowed, "invalid", "method not allowed")
		}
	})))
	r.Handle("/api/v1/me/tokens/revoke", rt.Protect(method(http.MethodPost, rt.revokeMyToken)))
	r.Handle("/api/v1/admin/tokens", rt.Protect(method(http.MethodGet, rt.adminListTokens)))
	r.Handle("/api/v1/admin/tokens/revoke", rt.Protect(method(http.MethodPost, rt.adminRevokeToken)))
}

type tokenView struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Subject    string     `json:"subject"`
	Display    string     `json:"display,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	Current    bool       `json:"current"`
}

func viewToken(t PersonalToken, current int64) tokenView {
	return tokenView{
		ID: t.ID, Name: t.Name, Prefix: t.Prefix, Subject: t.Subject, Display: t.Display, CreatedAt: t.CreatedAt,
		ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt, RevokedAt: t.RevokedAt, Current: current != 0 && t.ID == current,
	}
}

func (rt *Routes) tokenError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrTokenNotFound):
		writeError(w, http.StatusNotFound, "not_found", "no such active token")
	case errors.Is(err, ErrTooManyTokens):
		writeError(w, http.StatusConflict, "too_many_tokens", "you have the maximum number of active tokens; revoke one first")
	default:
		writeError(w, http.StatusServiceUnavailable, "unavailable", "token store unavailable")
	}
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (rt *Routes) writeTokens(w http.ResponseWriter, r *http.Request, ts []PersonalToken) {
	cur, _ := PersonalTokenFrom(r.Context())
	out := make([]tokenView, 0, len(ts))
	for _, t := range ts {
		out = append(out, viewToken(t, cur))
	}
	writeJSON(w, map[string]any{"tokens": out})
}

func (rt *Routes) listMyTokens(w http.ResponseWriter, r *http.Request) {
	p, ok := tokenUser(w, r)
	if !ok {
		return
	}
	ts, err := rt.Tokens.Store.List(r.Context(), p.Subject, rt.Tokens.now(), maxTokensListed)
	if err != nil {
		rt.tokenError(w, err)
		return
	}
	rt.writeTokens(w, r, ts)
}

func validTokenName(s string) bool {
	n := 0
	for _, c := range s {
		if !unicode.IsPrint(c) {
			return false
		}
		n++
	}
	return n > 0 && n <= maxTokenNameRunes
}

func (rt *Routes) createToken(w http.ResponseWriter, r *http.Request) {
	p, ok := userPrincipal(w, r)
	if !ok {
		return
	}
	rec, ok := rt.Sessions.current(r)
	if !ok {
		writeError(w, http.StatusForbidden, "forbidden", "this needs a signed-in browser session")
		return
	}
	var body struct {
		Name          string `json:"name"`
		ExpiresInDays *int   `json:"expires_in_days"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRevokeBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid", "body needs a name and optionally expires_in_days")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if !validTokenName(body.Name) {
		writeError(w, http.StatusBadRequest, "invalid", "name must be 1 to 100 printable characters")
		return
	}
	ttl := rt.Tokens.DefaultTTL()
	if body.ExpiresInDays != nil {
		ttl = time.Duration(*body.ExpiresInDays) * day
		if *body.ExpiresInDays < 1 || ttl > rt.Tokens.maxTTL() {
			writeError(w, http.StatusBadRequest, "invalid", "expires_in_days must be between 1 and "+strconv.Itoa(int(rt.Tokens.maxTTL()/day)))
			return
		}
	}
	t, secret, err := rt.Tokens.Create(r.Context(), rec.Provider, p, body.Name, ttl)
	if err != nil {
		rt.tokenError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, map[string]any{"token": viewToken(t, 0), "secret": secret})
}

type revokeTokenBody struct {
	ID     int64  `json:"id"`
	Reason string `json:"reason"`
}

func decodeRevokeToken(w http.ResponseWriter, r *http.Request) (revokeTokenBody, bool) {
	var body revokeTokenBody
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRevokeBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || body.ID < 1 || len(body.Reason) > maxReasonBytes {
		writeError(w, http.StatusBadRequest, "invalid", "body needs a token id (and optionally a short reason)")
		return body, false
	}
	return body, true
}

func (rt *Routes) revokeMyToken(w http.ResponseWriter, r *http.Request) {
	p, ok := tokenUser(w, r)
	if !ok {
		return
	}
	body, ok := decodeRevokeToken(w, r)
	if !ok {
		return
	}
	t, err := rt.Tokens.Store.Revoke(r.Context(), body.ID, p.Subject, TokenEvent{
		Action: AuditTokenRevoke, Actor: p.Subject, Reason: body.Reason, At: rt.Tokens.now(),
	})
	if err != nil {
		rt.tokenError(w, err)
		return
	}
	writeJSON(w, map[string]any{"token": viewToken(t, 0)})
}

// tokenAdmin returns the caller when it is a member of an admin group signed in through a browser session.
func (rt *Routes) tokenAdmin(w http.ResponseWriter, r *http.Request) (core.Principal, bool) {
	p, ok := userPrincipal(w, r)
	if !ok {
		return p, false
	}
	if !rt.isAdmin(p) {
		writeError(w, http.StatusForbidden, "forbidden", "managing other users' tokens requires one of the admin groups")
		return p, false
	}
	return p, true
}

func (rt *Routes) adminListTokens(w http.ResponseWriter, r *http.Request) {
	if _, ok := rt.tokenAdmin(w, r); !ok {
		return
	}
	subject := r.URL.Query().Get("subject")
	if len(subject) > maxSubjectBytes {
		writeError(w, http.StatusBadRequest, "invalid", "subject too long")
		return
	}
	now := rt.Tokens.now()
	ts, err := rt.Tokens.Store.List(r.Context(), subject, now, maxTokensListed)
	if err != nil {
		rt.tokenError(w, err)
		return
	}
	if subject != "" {
		live := ts[:0]
		for _, t := range ts {
			if now.Before(t.ExpiresAt) {
				live = append(live, t)
			}
		}
		ts = live
	}
	rt.writeTokens(w, r, ts)
}

func (rt *Routes) adminRevokeToken(w http.ResponseWriter, r *http.Request) {
	p, ok := rt.tokenAdmin(w, r)
	if !ok {
		return
	}
	body, ok := decodeRevokeToken(w, r)
	if !ok {
		return
	}
	reason := body.Reason
	if reason == "" {
		reason = "admin"
	}
	t, err := rt.Tokens.Store.Revoke(r.Context(), body.ID, "", TokenEvent{
		Action: AuditTokenAdminRevoke, Actor: p.Subject, Reason: reason, At: rt.Tokens.now(),
	})
	if err != nil {
		rt.tokenError(w, err)
		return
	}
	writeJSON(w, map[string]any{"token": viewToken(t, 0)})
}
