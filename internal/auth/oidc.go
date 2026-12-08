package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const (
	flowCookie         = "__Host-yardlock_oidc"
	insecureFlowCookie = "yardlock_oidc"
)

type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	GroupsClaim  string
	Sessions     *SessionManager
	Client       *http.Client
	Logger       *slog.Logger
}

type OIDCLogin struct {
	cfg      OIDCConfig
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

func (l *OIDCLogin) flowCookieName() string {
	if l.cfg.Sessions.Secure {
		return flowCookie
	}
	return insecureFlowCookie
}

func NewOIDCLogin(ctx context.Context, cfg OIDCConfig) (*OIDCLogin, error) {
	if cfg.Sessions == nil || cfg.ClientID == "" {
		return nil, errors.New("auth: sessions and client id required")
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	// The provider keeps this client for JWKS fetches.
	ctx = oidc.ClientContext(ctx, cfg.Client)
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
		verifier: prov.Verifier(&oidc.Config{
			ClientID:             cfg.ClientID,
			SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256},
			Now:                  func() time.Time { return cfg.Sessions.Now() },
		}),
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
	flow := state + "." + nonce + "." + verifier
	if rt := SafeReturnTo(r.URL.Query().Get("return_to")); rt != "/" {
		enc := base64.RawURLEncoding
		flow += "." + enc.EncodeToString([]byte(rt)) + "." + enc.EncodeToString(macSign(l.cfg.Sessions.Key, []byte(state+"\x00"+rt)))
	}
	http.SetCookie(w, &http.Cookie{
		Name: l.flowCookieName(), Value: flow, Path: "/", MaxAge: 600,
		HttpOnly: true, Secure: l.cfg.Sessions.Secure, SameSite: http.SameSiteLaxMode,
	})
	url := l.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, url, http.StatusFound)
}

func (l *OIDCLogin) Callback(w http.ResponseWriter, r *http.Request) {
	p, returnTo, err := l.complete(r)
	http.SetCookie(w, &http.Cookie{
		Name: l.flowCookieName(), Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: l.cfg.Sessions.Secure, SameSite: http.SameSiteLaxMode,
	})
	if err != nil {
		l.cfg.Logger.WarnContext(r.Context(), "oidc login failed", "err", err)
		http.Error(w, "login failed", http.StatusUnauthorized)
		return
	}
	if err := l.cfg.Sessions.SetCookie(w, p); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, returnTo, http.StatusFound)
}

// complete returns the principal and the return_to stored in the flow cookie.
func (l *OIDCLogin) complete(r *http.Request) (core.Principal, string, error) {
	c, err := r.Cookie(l.flowCookieName())
	if err != nil {
		return core.Principal{}, "", errors.New("auth: missing flow cookie")
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 && len(parts) != 5 {
		return core.Principal{}, "", ErrInvalidToken
	}
	state, nonce, verifier := parts[0], parts[1], parts[2]
	returnTo := "/"
	if len(parts) == 5 {
		var ok bool
		if returnTo, ok = l.flowReturnTo(state, parts[3], parts[4]); !ok {
			return core.Principal{}, "", ErrInvalidToken
		}
	}
	p, err := l.verifyCallback(r, state, nonce, verifier)
	return p, returnTo, err
}

func (l *OIDCLogin) flowReturnTo(state, rtEnc, macEnc string) (string, bool) {
	enc := base64.RawURLEncoding
	rt, err1 := enc.DecodeString(rtEnc)
	mac, err2 := enc.DecodeString(macEnc)
	if err1 != nil || err2 != nil || !hmac.Equal(mac, macSign(l.cfg.Sessions.Key, []byte(state+"\x00"+string(rt)))) {
		return "", false
	}
	return SafeReturnTo(string(rt)), true
}

func (l *OIDCLogin) verifyCallback(r *http.Request, state, nonce, verifier string) (core.Principal, error) {
	q := r.URL.Query()
	if state == "" || nonce == "" || verifier == "" || subtle.ConstantTimeCompare([]byte(state), []byte(q.Get("state"))) != 1 {
		return core.Principal{}, errors.New("auth: state mismatch")
	}
	if q.Get("code") == "" {
		return core.Principal{}, errors.New("auth: missing code")
	}
	ctx := oidc.ClientContext(r.Context(), l.cfg.Client)
	tok, err := l.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		return core.Principal{}, fmt.Errorf("auth: code exchange: %w", err)
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := l.verifier.Verify(ctx, rawID)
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
	azp, _ := claims["azp"].(string)
	if (len(idt.Audience) > 1 || azp != "") && azp != l.cfg.ClientID {
		return core.Principal{}, errors.New("auth: azp mismatch")
	}
	if idt.Subject == "" {
		return core.Principal{}, errors.New("auth: missing sub")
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
