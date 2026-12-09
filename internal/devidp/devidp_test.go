//go:build devidp

package devidp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestLoginRefreshUserinfo(t *testing.T) {
	ctx := context.Background()
	var p *Provider
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.Handler().ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	redirect := "https://app.test/auth/callback"
	var err error
	p, err = New(Config{Issuer: srv.URL, ClientID: "app", ClientSecretSHA256: sum("s3cret"), RedirectURIs: []string{redirect},
		Users: []User{{Username: "bob", Email: "bob@test", Groups: []string{"sandbox-approvers"}, PasswordSHA256: sum("pw")}}})
	if err != nil {
		t.Fatal(err)
	}
	prov, err := oidc.NewProvider(ctx, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	conf := oauth2.Config{ClientID: "app", ClientSecret: "s3cret", RedirectURL: redirect, Endpoint: prov.Endpoint(),
		Scopes: []string{oidc.ScopeOpenID, "email", oidc.ScopeOfflineAccess}}
	verifier := oauth2.GenerateVerifier()
	authURL, _ := url.Parse(conf.AuthCodeURL("st", oidc.Nonce("n1"), oauth2.S256ChallengeOption(verifier)))

	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	login := func(password string) *http.Response {
		form := authURL.Query()
		form.Set("username", "bob")
		form.Set("password", password)
		resp, err := noRedirect.PostForm(srv.URL+"/authorize", form)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp
	}
	if resp := login("wrong"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d", resp.StatusCode)
	}
	resp := login("pw")
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || loc.Query().Get("state") != "st" || !strings.HasPrefix(loc.String(), redirect) {
		t.Fatalf("login = %d %s", resp.StatusCode, loc)
	}
	code := loc.Query().Get("code")
	if _, err := conf.Exchange(ctx, code, oauth2.VerifierOption("not-the-verifier")); err == nil {
		t.Fatal("exchange with a wrong verifier succeeded")
	}
	resp = login("pw")
	loc, _ = url.Parse(resp.Header.Get("Location"))
	tok, err := conf.Exchange(ctx, loc.Query().Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conf.Exchange(ctx, loc.Query().Get("code"), oauth2.VerifierOption(verifier)); err == nil {
		t.Fatal("code reused")
	}
	idv := prov.Verifier(&oidc.Config{ClientID: "app", SupportedSigningAlgs: []string{oidc.ES256}})
	idt, err := idv.Verify(ctx, tok.Extra("id_token").(string))
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Groups []string `json:"groups"`
		Email  string   `json:"email"`
	}
	if err := idt.Claims(&claims); err != nil || idt.Subject != "bob" || idt.Nonce != "n1" || claims.Email != "bob@test" ||
		!slices.Equal(claims.Groups, []string{"sandbox-approvers"}) {
		t.Fatalf("id token = %+v %+v %v", idt, claims, err)
	}
	if tok.RefreshToken == "" {
		t.Fatal("no refresh token with offline_access")
	}

	refreshed, err := conf.TokenSource(ctx, &oauth2.Token{RefreshToken: tok.RefreshToken}).Token()
	if err != nil || refreshed.RefreshToken == "" || refreshed.RefreshToken == tok.RefreshToken {
		t.Fatalf("refresh = %+v %v", refreshed, err)
	}
	if _, err := idv.Verify(ctx, refreshed.Extra("id_token").(string)); err != nil {
		t.Fatalf("refreshed id token: %v", err)
	}
	if _, err := conf.TokenSource(ctx, &oauth2.Token{RefreshToken: tok.RefreshToken}).Token(); err == nil {
		t.Fatal("rotated refresh token accepted again")
	}
	ui, err := prov.UserInfo(ctx, oauth2.StaticTokenSource(refreshed))
	if err != nil || ui.Subject != "bob" {
		t.Fatalf("userinfo = %+v %v", ui, err)
	}

	bad := oauth2.Config{ClientID: "app", ClientSecret: "nope", RedirectURL: redirect, Endpoint: prov.Endpoint()}
	if _, err := bad.TokenSource(ctx, &oauth2.Token{RefreshToken: refreshed.RefreshToken}).Token(); err == nil {
		t.Fatal("wrong client secret accepted")
	}
	r, err := http.Get(srv.URL + "/authorize?client_id=app&redirect_uri=" + url.QueryEscape("https://evil.test/cb"))
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("foreign redirect_uri = %d", r.StatusCode)
	}
}
