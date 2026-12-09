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
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const (
	flowCookie         = "__Host-yardlock_oidc"
	insecureFlowCookie = "yardlock_oidc"

	DefaultProvider = "default"
	KindOIDC        = "oidc"
	KindGoogle      = "google"
)

// Login error codes the callback hands to the UI as /?login_error=<code>.
const (
	LoginFailed          = "login_failed"
	LoginDomain          = "domain_not_allowed"
	LoginEmailUnverified = "email_not_verified"
	LoginNoGroups        = "no_groups"
	LoginIdPUnavailable  = "idp_unavailable"
)

// LoginError refuses a sign-in (or, at re-check, ends the session) for a reason the user can act on.
type LoginError struct {
	Code string
	Err  error
}

func (e *LoginError) Error() string { return "auth: " + e.Code + ": " + e.Err.Error() }
func (e *LoginError) Unwrap() error { return e.Err }

func refuse(code, format string, a ...any) error {
	return &LoginError{Code: code, Err: fmt.Errorf(format, a...)}
}

type OIDCConfig struct {
	// ID names the provider (default "default"); Name is shown on the login page; Kind is oidc or google.
	ID, Name, Kind string
	Issuer         string
	ClientID       string
	ClientSecret   string
	RedirectURL    string
	// GroupsClaim is read from the ID token or userinfo (oidc only); empty with kind google.
	GroupsClaim string
	// Scopes default to openid, profile, email and offline_access (oidc) or openid, profile, email (google,
	// which issues refresh tokens for access_type=offline instead).
	Scopes []string
	// AllowedHostedDomains are required for google: the ID token's hd claim must be one of them.
	AllowedHostedDomains []string
	// RequireGroup refuses users without any effective group.
	RequireGroup bool
	// Static and External add groups from a mapping file and a directory API; Directory adds admin
	// assignments and records the user. All optional.
	Static    GroupResolver
	External  GroupResolver
	Directory Directory
	Sessions  *SessionManager
	Client    *http.Client
	Logger    *slog.Logger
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
	if cfg.ID == "" {
		cfg.ID = DefaultProvider
	}
	if strings.ContainsAny(cfg.ID, ".:") {
		return nil, fmt.Errorf("auth: invalid provider id %q", cfg.ID)
	}
	if cfg.Kind == "" {
		cfg.Kind = KindOIDC
	}
	if cfg.Name == "" {
		cfg.Name = "Single sign-on"
	}
	switch cfg.Kind {
	case KindOIDC:
		if cfg.GroupsClaim == "" {
			cfg.GroupsClaim = "groups"
		}
		if len(cfg.Scopes) == 0 {
			cfg.Scopes = []string{oidc.ScopeOpenID, "profile", "email", oidc.ScopeOfflineAccess}
		}
	case KindGoogle:
		if len(cfg.AllowedHostedDomains) == 0 {
			return nil, errors.New("auth: a google provider needs allowed hosted domains")
		}
		if cfg.GroupsClaim != "" || slices.Contains(cfg.Scopes, oidc.ScopeOfflineAccess) {
			return nil, errors.New("auth: a google provider has no groups claim and no offline_access scope")
		}
		if len(cfg.Scopes) == 0 {
			cfg.Scopes = []string{oidc.ScopeOpenID, "profile", "email"}
		}
	default:
		return nil, fmt.Errorf("auth: unknown provider kind %q", cfg.Kind)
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
	if cfg.Sessions.Refreshers == nil {
		cfg.Sessions.Refreshers = map[string]GroupRefresher{}
	}
	cfg.Sessions.Refreshers[cfg.ID] = l
	return l, nil
}

// ID, Name and Kind describe the provider for GET /auth/providers.
func (l *OIDCLogin) ID() string   { return l.cfg.ID }
func (l *OIDCLogin) Name() string { return l.cfg.Name }
func (l *OIDCLogin) Kind() string { return l.cfg.Kind }

// subject keeps the pre-multi-provider form for the default provider; others are namespaced by id.
func (l *OIDCLogin) subject(sub string) string {
	if l.cfg.ID == DefaultProvider {
		return "oidc:" + sub
	}
	return "idp:" + l.cfg.ID + ":" + sub
}

func randString() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: rand: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Login redirects to the IdP; state, nonce, the PKCE verifier and the provider live in a short-lived cookie.
func (l *OIDCLogin) Login(w http.ResponseWriter, r *http.Request) {
	state, e1 := randString()
	nonce, e2 := randString()
	if e1 != nil || e2 != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()
	flow := state + "." + nonce + "." + verifier + "." + l.cfg.ID
	if rt := SafeReturnTo(r.URL.Query().Get("return_to")); rt != "/" {
		enc := base64.RawURLEncoding
		flow += "." + enc.EncodeToString([]byte(rt)) + "." + enc.EncodeToString(macSign(l.cfg.Sessions.Key, []byte(state+"\x00"+rt)))
	}
	http.SetCookie(w, &http.Cookie{
		Name: l.flowCookieName(), Value: flow, Path: "/", MaxAge: 600,
		HttpOnly: true, Secure: l.cfg.Sessions.Secure, SameSite: http.SameSiteLaxMode,
	})
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if l.cfg.Kind == KindGoogle {
		opts = append(opts, oauth2.AccessTypeOffline, oauth2.SetAuthURLParam("prompt", "consent"))
		if len(l.cfg.AllowedHostedDomains) == 1 {
			// A hint for the account chooser only; the hd claim is what we verify.
			opts = append(opts, oauth2.SetAuthURLParam("hd", l.cfg.AllowedHostedDomains[0]))
		}
	}
	http.Redirect(w, r, l.oauth.AuthCodeURL(state, opts...), http.StatusFound)
}

// flowProvider returns the provider id recorded in the flow cookie of r.
func flowProvider(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 4 && len(parts) != 6 {
		return ""
	}
	return parts[3]
}

func (l *OIDCLogin) Callback(w http.ResponseWriter, r *http.Request) {
	p, refresh, returnTo, err := l.complete(r)
	http.SetCookie(w, &http.Cookie{
		Name: l.flowCookieName(), Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: l.cfg.Sessions.Secure, SameSite: http.SameSiteLaxMode,
	})
	if err != nil {
		l.cfg.Logger.WarnContext(r.Context(), "oidc login failed", "provider", l.cfg.ID, "err", err)
		redirectLoginError(w, r, err)
		return
	}
	if err := l.cfg.Sessions.Start(w, r, l.cfg.ID, p, refresh); err != nil {
		l.cfg.Logger.ErrorContext(r.Context(), "start session", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, returnTo, http.StatusFound)
}

func redirectLoginError(w http.ResponseWriter, r *http.Request, err error) {
	code := LoginFailed
	var le *LoginError
	switch {
	case errors.As(err, &le):
		code = le.Code
	case errors.Is(err, errIdPUnavailable):
		code = LoginIdPUnavailable
	}
	http.Redirect(w, r, "/?login_error="+url.QueryEscape(code), http.StatusFound)
}

// complete returns the principal, its refresh token and the return_to stored in the flow cookie.
func (l *OIDCLogin) complete(r *http.Request) (core.Principal, string, string, error) {
	c, err := r.Cookie(l.flowCookieName())
	if err != nil {
		return core.Principal{}, "", "", errors.New("auth: missing flow cookie")
	}
	parts := strings.Split(c.Value, ".")
	if (len(parts) != 4 && len(parts) != 6) || parts[3] != l.cfg.ID {
		return core.Principal{}, "", "", ErrInvalidToken
	}
	state, nonce, verifier := parts[0], parts[1], parts[2]
	returnTo := "/"
	if len(parts) == 6 {
		var ok bool
		if returnTo, ok = l.flowReturnTo(state, parts[4], parts[5]); !ok {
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
		return core.Principal{}, "", classifyIdP(err, "code exchange")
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
		return core.Principal{}, "", errors.New("auth: idp returned no refresh token (oidc needs the offline_access scope, google access_type=offline)")
	}
	groups, err := l.groups(ctx, idt.Subject, claims)
	if err != nil {
		return core.Principal{}, "", err
	}
	display, _ := claims["email"].(string)
	if display == "" {
		display = idt.Subject
	}
	p := core.Principal{Subject: l.subject(idt.Subject), Display: display, Kind: core.PrincipalUser, Groups: groups}
	return p, tok.RefreshToken, nil
}

func emailVerified(claims map[string]any) bool {
	switch v := claims["email_verified"].(type) {
	case bool:
		return v
	case string:
		return v == "true"
	}
	return false
}

// checkGoogle enforces the hosted domain and a verified email: consumer accounts carry no hd claim.
func (l *OIDCLogin) checkGoogle(claims map[string]any) error {
	hd, _ := claims["hd"].(string)
	if hd == "" {
		return refuse(LoginDomain, "no hosted domain (consumer account)")
	}
	if !slices.Contains(l.cfg.AllowedHostedDomains, strings.ToLower(hd)) {
		return refuse(LoginDomain, "hosted domain %q is not allowed", hd)
	}
	if !emailVerified(claims) {
		return refuse(LoginEmailUnverified, "email not verified")
	}
	return nil
}

// groups returns the effective groups: IdP (claim or External) ∪ static mapping ∪ admin assignments.
// The last two key on the email and apply only when the IdP says it is verified.
func (l *OIDCLogin) groups(ctx context.Context, sub string, claims map[string]any) ([]string, error) {
	if l.cfg.Kind == KindGoogle {
		if err := l.checkGoogle(claims); err != nil {
			return nil, err
		}
	}
	email, _ := claims["email"].(string)
	email = NormalizeEmail(email)
	verified := email != "" && emailVerified(claims)
	var idp, static, assigned []string
	if l.cfg.GroupsClaim != "" {
		idp = groupsFrom(claims, l.cfg.GroupsClaim)
	}
	var err error
	if l.cfg.External != nil && verified {
		ext, err := l.cfg.External.Groups(ctx, email)
		if err != nil {
			return nil, fmt.Errorf("%w: groups: %w", errIdPUnavailable, err)
		}
		idp = union(idp, ext)
	}
	if l.cfg.Static != nil && verified {
		if static, err = l.cfg.Static.Groups(ctx, email); err != nil {
			return nil, fmt.Errorf("%w: static groups: %w", errIdPUnavailable, err)
		}
	}
	if l.cfg.Directory != nil {
		display, _ := claims["name"].(string)
		assigned, err = l.cfg.Directory.Seen(ctx, UserSeen{
			Provider: l.cfg.ID, Subject: l.subject(sub), Email: email, Display: display, EmailVerified: verified,
			IdPGroups: idp, StaticGroups: static, At: l.cfg.Sessions.Now().UTC(),
		})
		if err != nil {
			return nil, fmt.Errorf("%w: directory: %w", errIdPUnavailable, err)
		}
	}
	all := union(idp, static, assigned)
	if l.cfg.RequireGroup && len(all) == 0 {
		return nil, refuse(LoginNoGroups, "no group for %s", l.subject(sub))
	}
	return all, nil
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

// Refresh exchanges the refresh token and re-resolves the subject's groups from the new ID token, or
// from userinfo when the IdP returns none (or no groups claim). A 4xx from the IdP (except 408/429), a
// subject change, a refused domain or no group left is ErrIdPRefused.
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
	_, hasGroups := claims[l.cfg.GroupsClaim]
	if sub == "" || (l.cfg.GroupsClaim != "" && !hasGroups) {
		ui, err := l.prov.UserInfo(ctx, oauth2.StaticTokenSource(tok))
		if err != nil {
			return nil, "", classifyIdP(err, "userinfo")
		}
		if err := ui.Claims(&claims); err != nil {
			return nil, "", fmt.Errorf("%w: userinfo claims: %w", ErrIdPRefused, err)
		}
		sub = ui.Subject
	}
	if l.subject(sub) != subject {
		return nil, "", fmt.Errorf("%w: subject changed", ErrIdPRefused)
	}
	groups, err := l.groups(ctx, sub, claims)
	var le *LoginError
	if errors.As(err, &le) {
		return nil, "", fmt.Errorf("%w: %w", ErrIdPRefused, err)
	}
	if err != nil {
		return nil, "", err
	}
	return groups, tok.RefreshToken, nil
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
