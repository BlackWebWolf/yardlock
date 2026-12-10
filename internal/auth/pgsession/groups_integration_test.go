//go:build integration

package pgsession_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/auth/pgsession"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// TestChangeGroupsAdminsAtomically: several groups change in one transaction, admin groups audit as
// admin.granted/admin.revoked, removing the last admin who can sign in rolls the whole change back, and a
// removal strips the groups from live sessions, all with the gateway role.
func TestChangeGroupsAdminsAtomically(t *testing.T) {
	e := setup(t)
	dir := &pgsession.Directory{Pool: e.gw, Audit: audit.AppendTx}
	seen := func(provider, sub, email string, idp, static []string) {
		t.Helper()
		if err := dir.Seen(ctx, auth.UserSeen{Provider: provider, Subject: sub, Email: email, EmailVerified: true, IdPGroups: idp, StaticGroups: static, At: e.clock.now()}); err != nil {
			t.Fatal(err)
		}
	}
	seen("google", "idp:google:eve", "eve@example.com", nil, nil)
	seen("google", "idp:google:bob", "bob@example.com", []string{"dev"}, nil)
	seen("gone", "idp:gone:old", "old@example.com", []string{"admins"}, nil)
	if _, err := e.sm.IssueFor(ctx, "google", core.Principal{Subject: "idp:google:bob", Kind: core.PrincipalUser, Groups: []string{"dev", "admins", "revokers"}}, "rt", ""); err != nil {
		t.Fatal(err)
	}
	change := func(reason string, add, remove []string) (auth.GroupChangeResult, error) {
		return dir.ChangeGroups(ctx, auth.GroupChange{Provider: "google", Subject: "idp:google:bob", Email: "bob@example.com", Add: add, Remove: remove,
			By: "idp:google:eve", Reason: reason, At: e.clock.now(), AdminGroups: []string{"admins"}, AdminProviders: []string{"google"}})
	}

	if res, err := change("second admin", []string{"admins", "revokers"}, nil); err != nil || !slices.Equal(res.Added, []string{"admins", "revokers"}) {
		t.Fatalf("grant: %+v %v", res, err)
	}
	before := len(e.actions(t))
	if _, err := change("demote", []string{"ai-tooling"}, []string{"admins"}); !errors.Is(err, auth.ErrLastAdmin) {
		t.Fatalf("last admin: %v", err)
	}
	if g, _ := dir.Assigned(ctx, "google", "idp:google:bob", "", false); !slices.Equal(g, []string{"admins", "revokers"}) || len(e.actions(t)) != before {
		t.Fatalf("refused change left traces: %v", g)
	}

	seen("google", "idp:google:eve", "eve@example.com", nil, []string{"admins"})
	res, err := change("demote", []string{"ai-tooling"}, []string{"admins", "revokers", "never-held"})
	if err != nil || !slices.Equal(res.Added, []string{"ai-tooling"}) || !slices.Equal(res.Removed, []string{"admins", "revokers"}) || res.Sessions != 1 {
		t.Fatalf("demote: %+v %v", res, err)
	}
	var groups []string
	if err := e.owner.QueryRow(ctx, `SELECT groups FROM sessions WHERE subject = 'idp:google:bob'`).Scan(&groups); err != nil || !slices.Equal(groups, []string{"dev"}) {
		t.Fatalf("session groups %v %v", groups, err)
	}
	got := strings.Join(e.actions(t), ",")
	if !strings.HasSuffix(got, "admin.granted,user.group_assign,user.group_assign,admin.revoked,user.group_remove") {
		t.Fatalf("audit actions %s", got)
	}
	evs, err := dir.Events(ctx, "google", "bob@example.com", "idp:google:bob", 10)
	if err != nil || len(evs) != 5 || evs[1].Data["reason"] != "demote" || evs[1].Data["group"] != "admins" {
		t.Fatalf("events %+v %v", evs, err)
	}
	if err := audit.New(e.gw).Verify(ctx, 1, 0); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}
