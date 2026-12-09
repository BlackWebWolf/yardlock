package auth

import (
	"encoding/json"
	"errors"
	"net/http"
)

// Logins is the ordered set of sign-in providers behind /auth/login, /auth/callback and /auth/providers.
type Logins []*OIDCLogin

// Get returns the provider with id; "" picks `default`, else the first one.
func (ls Logins) Get(id string) *OIDCLogin {
	for _, l := range ls {
		if l.ID() == id || (id == "" && l.ID() == DefaultProvider) {
			return l
		}
	}
	if id == "" && len(ls) > 0 {
		return ls[0]
	}
	return nil
}

func (ls Logins) Login(w http.ResponseWriter, r *http.Request) {
	l := ls.Get(r.URL.Query().Get("provider"))
	if l == nil {
		writeError(w, http.StatusBadRequest, "invalid", "unknown sign-in provider")
		return
	}
	l.Login(w, r)
}

func (ls Logins) Callback(w http.ResponseWriter, r *http.Request) {
	if len(ls) == 0 {
		redirectLoginError(w, r, errors.New("auth: no providers"))
		return
	}
	l := ls.Get(flowProvider(r, ls[0].flowCookieName()))
	if l == nil || flowProvider(r, ls[0].flowCookieName()) == "" {
		l = ls[0]
	}
	l.Callback(w, r)
}

type providerView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// Providers lists id, display name and kind: nothing about issuers, clients or domains.
func (ls Logins) Providers(w http.ResponseWriter, _ *http.Request) {
	out := make([]providerView, 0, len(ls))
	for _, l := range ls {
		out = append(out, providerView{ID: l.ID(), Name: l.Name(), Kind: l.Kind()})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"providers": out})
}
