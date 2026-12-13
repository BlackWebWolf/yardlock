//go:build integration

package pgsession_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/auth/pgsession"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// The token's owner is resolved from the directory at each use: assignments as they are now, IdP groups of the
// last sign-in; creates and revocations are audited without the secret.
func TestPersonalTokensStore(t *testing.T) {
	e := setup(t)
	dir := &pgsession.Directory{Pool: e.gw, Audit: audit.AppendTx}
	store := &pgsession.Tokens{Pool: e.gw, Audit: audit.AppendTx}
	now := e.clock.now()
	pt := &auth.PersonalTokens{Store: store, MaxActive: 2, Now: e.clock.now}

	if err := dir.Seen(ctx, auth.UserSeen{Provider: "google", Subject: "idp:google:bob", Email: "bob@example.com", EmailVerified: true,
		IdPGroups: []string{"developers"}, At: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.ChangeGroups(ctx, auth.GroupChange{Provider: "google", Email: "bob@example.com", Add: []string{"prod-approvers"}, By: "oidc:eve", Reason: "r", At: now}); err != nil {
		t.Fatal(err)
	}

	bob := core.Principal{Subject: "idp:google:bob", Display: "bob@example.com", Kind: core.PrincipalUser}
	tok, secret, err := pt.Create(ctx, "google", bob, "laptop", 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pt.Create(ctx, "google", bob, "ci", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pt.Create(ctx, "google", bob, "third", time.Hour); !errors.Is(err, auth.ErrTooManyTokens) {
		t.Fatalf("over the limit: %v", err)
	}

	o, err := store.Owner(ctx, auth.HashToken(secret))
	if err != nil {
		t.Fatal(err)
	}
	if o.Token.ID != tok.ID || o.Token.Prefix != secret[:10] || !o.Known || o.Email != "bob@example.com" || !o.EmailVerified ||
		!slices.Equal(o.IdPGroups, []string{"developers"}) || !slices.Equal(o.Assigned, []string{"prod-approvers"}) {
		t.Fatalf("owner %+v", o)
	}
	if _, err := store.Owner(ctx, auth.HashToken(secret+"x")); !errors.Is(err, auth.ErrTokenNotFound) {
		t.Fatalf("unknown hash: %v", err)
	}

	p, id, err := pt.Verify(ctx, secret)
	if err != nil || id != tok.ID || p.Subject != bob.Subject || p.Kind != core.PrincipalUser {
		t.Fatalf("verify %+v %d %v", p, id, err)
	}
	ts, err := store.List(ctx, bob.Subject, now, 10)
	if err != nil || len(ts) != 2 || ts[0].LastUsedAt != nil == (ts[1].LastUsedAt != nil) {
		t.Fatalf("list %+v %v", ts, err)
	}

	if _, err := store.Revoke(ctx, tok.ID, "idp:google:mallory", auth.TokenEvent{Action: auth.AuditTokenRevoke, Actor: "idp:google:mallory", At: now}); !errors.Is(err, auth.ErrTokenNotFound) {
		t.Fatalf("revoke someone else's: %v", err)
	}
	if _, err := store.Revoke(ctx, tok.ID, "", auth.TokenEvent{Action: auth.AuditTokenAdminRevoke, Actor: "oidc:eve", Reason: "lost", At: now}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pt.Verify(ctx, secret); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("revoked token: %v", err)
	}
	if all, _ := store.List(ctx, "", now, 10); len(all) != 1 {
		t.Fatalf("live tokens %d", len(all))
	}

	var data string
	if err := e.owner.QueryRow(ctx, `SELECT string_agg(action || ' ' || data::text, ' | ' ORDER BY seq) FROM audit_events WHERE subject LIKE 'api_token:%'`).Scan(&data); err != nil {
		t.Fatal(err)
	}
	if strings.Count(data, "token.create") != 2 || !strings.Contains(data, "token.admin_revoke") || strings.Contains(data, secret[10:]) {
		t.Fatalf("audit %s", data)
	}
}
