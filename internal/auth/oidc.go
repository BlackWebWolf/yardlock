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
	// Scopes default to openid, profile, email and offline_access (the refresh token drives group re-checks).
	Scopes   []string
	Sessions *SessionManager
	Client   *http.Client
	Logger   *slog.Logger
}

type OIDCLogin struct {
	cfg      OIDCConfig
	oauth    oauth2.Config
	prov     *oidc.Provider
	verifier *oidc.IDTokenVerifier
}

var _ GroupRefresher = (*OIDCLogin)(nil)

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
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "profile", "email", oidc.ScopeOfflineAccess}
	}
	l := &OIDCLogin{
		cfg: cfg,
		oauth: oauth2.Config{
			ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: cfg.RedirectURL,
			Endpoint: prov.Endpoint(), Scopes: cfg.Scopes,
		},
		prov: prov,
		verifier: prov.Verifier(&oidc.Config{
			ClientID:             cfg.ClientID,
			SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256},
			Now:                  func() time.Time { return cfg.Sessions.Now() },
		}),
	}
	cfg.Sessions.Refresher = l
	return l, nil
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
	p, refresh, returnTo, err := l.complete(r)
	http.SetCookie(w, &http.Cookie{
		Name: l.flowCookieName(), Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: l.cfg.Sessions.Secure, SameSite: http.SameSiteLaxMode,
	})
	if err != nil {
		l.cfg.Logger.WarnContext(r.Context(), "oidc login failed", "err", err)
		http.Error(w, "login failed", http.StatusUnauthorized)
		return
	}
	if err := l.cfg.Sessions.Start(w, r, p, refresh); err != nil {
		l.cfg.Logger.ErrorContext(r.Context(), "start session", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, returnTo, http.StatusFound)
}

// complete returns the principal, its refresh token and the return_to stored in the flow cookie.
func (l *OIDCLogin) complete(r *http.Request) (core.Principal, string, string, error) {
	c, err := r.Cookie(l.flowCookieName())
	if err != nil {
		return core.Principal{}, "", "", errors.New("auth: missing flow cookie")
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 && len(parts) != 5 {
		return core.Principal{}, "", "", ErrInvalidToken
	}
	state, nonce, verifier := parts[0], parts[1], parts[2]
	returnTo := "/"
	if len(parts) == 5 {
		var ok bool
		if returnTo, ok = l.flowReturnTo(state, parts[3], parts[4]); !ok {
			return core.Principal{}, "", "", ErrInvalidToken
		}
	}
	p, refresh, err := l.verifyCallback(r, state, nonce, verifier)
	return p, refresh, returnTo, err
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

func (l *OIDCLogin) verifyCallback(r *http.Request, state, nonce, verifier string) (core.Principal, string, error) {
	q := r.URL.Query()
	if state == "" || nonce == "" || verifier == "" || subtle.ConstantTimeCompare([]byte(state), []byte(q.Get("state"))) != 1 {
		return core.Principal{}, "", errors.New("auth: state mismatch")
	}
	if q.Get("code") == "" {
		return core.Principal{}, "", errors.New("auth: missing code")
	}
	ctx := oidc.ClientContext(r.Context(), l.cfg.Client)
	tok, err := l.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		return core.Principal{}, "", fmt.Errorf("auth: code exchange: %w", err)
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := l.verifier.Verify(ctx, rawID)
	if err != nil {
		return core.Principal{}, "", fmt.Errorf("auth: id token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(nonce)) != 1 {
		return core.Principal{}, "", errors.New("auth: nonce mismatch")
	}
	claims := map[string]any{}
	if err := idt.Claims(&claims); err != nil {
		return core.Principal{}, "", fmt.Errorf("auth: claims: %w", err)
	}
	azp, _ := claims["azp"].(string)
	if (len(idt.Audience) > 1 || azp != "") && azp != l.cfg.ClientID {
		return core.Principal{}, "", errors.New("auth: azp mismatch")
	}
	if idt.Subject == "" {
		return core.Principal{}, "", errors.New("auth: missing sub")
	}
	if tok.RefreshToken == "" {
		return core.Principal{}, "", errors.New("auth: idp returned no refresh token (needs the offline_access scope)")
	}
	display, _ := claims["email"].(string)
	if display == "" {
		display = idt.Subject
	}
	p := core.Principal{
		Subject: "oidc:" + idt.Subject, Display: display, Kind: core.PrincipalUser, Groups: groupsFrom(claims, l.cfg.GroupsClaim),
	}
	return p, tok.RefreshToken, nil
}

func groupsFrom(claims map[string]any, claim string) []string {
	var groups []string
	if raw, ok := claims[claim].([]any); ok {
		for _, g := range raw {
			if s, ok := g.(string); ok {
				groups = append(groups, s)
			}
		}
	}
	return groups
}

// Refresh exchanges the refresh token and reads the subject's groups from the new ID token, or from
// userinfo when the IdP returns none. A 4xx from the IdP (except 408/429), or a subject change, is ErrIdPRefused.
func (l *OIDCLogin) Refresh(ctx context.Context, subject, refreshToken string) ([]string, string, error) {
	ctx = oidc.ClientContext(ctx, l.cfg.Client)
	tok, err := l.oauth.TokenSource(ctx, &oauth2.Token{RefreshToken: refreshToken}).Token()
	if err != nil {
		return nil, "", classifyIdP(err, "token")
	}
	claims := map[string]any{}
	sub := ""
	if raw, _ := tok.Extra("id_token").(string); raw != "" {
		idt, err := l.verifier.Verify(ctx, raw)
		if err != nil {
			return nil, "", fmt.Errorf("%w: id token: %w", ErrIdPRefused, err)
		}
		if err := idt.Claims(&claims); err != nil {
			return nil, "", fmt.Errorf("%w: claims: %w", ErrIdPRefused, err)
		}
		sub = idt.Subject
	}
	if _, ok := claims[l.cfg.GroupsClaim]; !ok {
		ui, err := l.prov.UserInfo(ctx, oauth2.StaticTokenSource(tok))
		if err != nil {
			return nil, "", classifyIdP(err, "userinfo")
		}
		if err := ui.Claims(&claims); err != nil {
			return nil, "", fmt.Errorf("%w: userinfo claims: %w", ErrIdPRefused, err)
		}
		sub = ui.Subject
	}
	if "oidc:"+sub != subject {
		return nil, "", fmt.Errorf("%w: subject changed", ErrIdPRefused)
	}
	return groupsFrom(claims, l.cfg.GroupsClaim), tok.RefreshToken, nil
}

func classifyIdP(err error, what string) error {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) && re.Response != nil {
		if c := re.Response.StatusCode; c >= 400 && c < 500 && c != http.StatusRequestTimeout && c != http.StatusTooManyRequests {
			return fmt.Errorf("%w: %s: %w", ErrIdPRefused, what, err)
		}
	}
	if msg := err.Error(); strings.Contains(msg, "401 Unauthorized") || strings.Contains(msg, "403 Forbidden") {
		return fmt.Errorf("%w: %s: %w", ErrIdPRefused, what, err)
	}
	return fmt.Errorf("%w: %s: %w", errIdPUnavailable, what, err)
}
