package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const flowCookie = "yardlock_oidc"

type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	GroupsClaim  string
	Sessions     *SessionManager
}

type OIDCLogin struct {
	cfg      OIDCConfig
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

func NewOIDCLogin(ctx context.Context, cfg OIDCConfig) (*OIDCLogin, error) {
	if cfg.Sessions == nil {
		return nil, errors.New("auth: sessions required")
	}
	prov, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("auth: oidc discovery: %w", err)
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	return &OIDCLogin{
		cfg: cfg,
		oauth: oauth2.Config{
			ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: cfg.RedirectURL,
			Endpoint: prov.Endpoint(), Scopes: []string{oidc.ScopeOpenID, "profile", "email"},
		},
		verifier: prov.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
	}, nil
}

func randString() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: rand: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Login redirects to the IdP; state, nonce and the PKCE verifier live in a short-lived cookie.
func (l *OIDCLogin) Login(w http.ResponseWriter, r *http.Request) {
	state, e1 := randString()
	nonce, e2 := randString()
	if e1 != nil || e2 != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()
	http.SetCookie(w, &http.Cookie{
		Name: flowCookie, Value: state + "." + nonce + "." + verifier, Path: "/", MaxAge: 600,
		HttpOnly: true, Secure: l.cfg.Sessions.Secure, SameSite: http.SameSiteLaxMode,
	})
	url := l.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, url, http.StatusFound)
}

func (l *OIDCLogin) Callback(w http.ResponseWriter, r *http.Request) {
	p, err := l.complete(r)
	http.SetCookie(w, &http.Cookie{
		Name: flowCookie, Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: l.cfg.Sessions.Secure, SameSite: http.SameSiteLaxMode,
	})
	if err != nil {
		http.Error(w, "login failed", http.StatusUnauthorized)
		return
	}
	if err := l.cfg.Sessions.SetCookie(w, p); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

func (l *OIDCLogin) complete(r *http.Request) (core.Principal, error) {
	c, err := r.Cookie(flowCookie)
	if err != nil {
		return core.Principal{}, ErrInvalidToken
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 {
		return core.Principal{}, ErrInvalidToken
	}
	state, nonce, verifier := parts[0], parts[1], parts[2]
	if subtle.ConstantTimeCompare([]byte(state), []byte(r.URL.Query().Get("state"))) != 1 {
		return core.Principal{}, errors.New("auth: state mismatch")
	}
	tok, err := l.oauth.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		return core.Principal{}, fmt.Errorf("auth: code exchange: %w", err)
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := l.verifier.Verify(r.Context(), rawID)
	if err != nil {
		return core.Principal{}, fmt.Errorf("auth: id token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(nonce)) != 1 {
		return core.Principal{}, errors.New("auth: nonce mismatch")
	}
	claims := map[string]any{}
	if err := idt.Claims(&claims); err != nil {
		return core.Principal{}, fmt.Errorf("auth: claims: %w", err)
	}
	var groups []string
	if raw, ok := claims[l.cfg.GroupsClaim].([]any); ok {
		for _, g := range raw {
			if s, ok := g.(string); ok {
				groups = append(groups, s)
			}
		}
	}
	display, _ := claims["email"].(string)
	if display == "" {
		display = idt.Subject
	}
	return core.Principal{Subject: "oidc:" + idt.Subject, Display: display, Kind: core.PrincipalUser, Groups: groups}, nil
}
