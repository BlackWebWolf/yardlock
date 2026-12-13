//go:build integration

package catalog_test

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/queue"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

// F20: the gateway creates and revokes sessions, the jobs role only sweeps them, nobody else touches them.
func TestSessionTableGrants(t *testing.T) {
	dsn := testutil.StartPostgres(t)
	owner, err := pgxpool.New(ctx, dsn)
	ok(t, err)
	t.Cleanup(owner.Close)
	ok(t, catalog.Migrate(ctx, owner))
	ok(t, queue.Migrate(ctx, owner))
	ok(t, catalog.EnsureRoles(ctx, owner, testRoles))
	ok(t, catalog.EnsureRoles(ctx, owner, testRoles)) // converges

	const insert = `INSERT INTO sessions (id_hash, subject, created_at, last_seen_at, expires_at, groups_checked_at, groups_verified_at)
		VALUES (decode(repeat('ab', 32), 'hex'), 'oidc:a', now(), now(), now() + interval '1 hour', now(), now())`

	gw := rolePool(t, dsn, testRoles.Gateway)
	ok(t, exec(gw, insert))
	var n int
	ok(t, gw.QueryRow(ctx, `SELECT count(*) FROM sessions`).Scan(&n))
	for what, sql := range map[string]string{
		"touch":   `UPDATE sessions SET last_seen_at = now()`,
		"groups":  `UPDATE sessions SET groups = '{x}', groups_checked_at = now(), groups_verified_at = now()`,
		"refresh": `UPDATE sessions SET refresh_token_enc = '\x01'`,
		"revoke":  `UPDATE sessions SET revoked_at = now(), revoked_by = 'x', revoke_reason = 'y'`,
	} {
		if err := exec(gw, sql); err != nil {
			t.Errorf("gateway %s: %v", what, err)
		}
	}
	denied(t, gw, "delete", `DELETE FROM sessions`)
	denied(t, gw, "truncate", `TRUNCATE sessions`)
	denied(t, gw, "rewrite subject", `UPDATE sessions SET subject = 'oidc:root'`)
	denied(t, gw, "extend lifetime", `UPDATE sessions SET expires_at = now() + interval '10 years'`)
	denied(t, gw, "rewrite id", `UPDATE sessions SET id_hash = decode(repeat('cd', 32), 'hex')`)
	denied(t, gw, "rewrite creation", `UPDATE sessions SET created_at = now()`)

	jobs := rolePool(t, dsn, testRoles.Jobs)
	denied(t, jobs, "read refresh token", `SELECT refresh_token_enc FROM sessions`)
	denied(t, jobs, "read subject", `SELECT subject FROM sessions`)
	denied(t, jobs, "read all", `SELECT * FROM sessions`)
	denied(t, jobs, "insert", insert)
	denied(t, jobs, "update", `UPDATE sessions SET revoked_at = now()`)
	denied(t, jobs, "truncate", `TRUNCATE sessions`)
	ok(t, exec(jobs, `DELETE FROM sessions WHERE revoked_at IS NOT NULL OR expires_at <= now() OR last_seen_at <= now() - interval '1 hour'`))
	ok(t, gw.QueryRow(ctx, `SELECT count(*) FROM sessions`).Scan(&n))
	if n != 0 {
		t.Fatalf("revoked session not swept: %d", n)
	}

	for _, role := range []string{testRoles.Scan, testRoles.Audit} {
		p := rolePool(t, dsn, role)
		denied(t, p, role+" read", `SELECT 1 FROM sessions`)
		denied(t, p, role+" insert", insert)
		denied(t, p, role+" delete", `DELETE FROM sessions`)
	}
}

// The gateway issues, uses and revokes personal API tokens; it cannot rewrite owner, hash or lifetime.
func TestAPITokenTableGrants(t *testing.T) {
	dsn := testutil.StartPostgres(t)
	owner, err := pgxpool.New(ctx, dsn)
	ok(t, err)
	t.Cleanup(owner.Close)
	ok(t, catalog.Migrate(ctx, owner))
	ok(t, queue.Migrate(ctx, owner))
	ok(t, catalog.EnsureRoles(ctx, owner, testRoles))

	const insert = `INSERT INTO api_tokens (token_hash, prefix, provider, subject, name, created_at, expires_at)
		VALUES (decode(repeat('ab', 32), 'hex'), 'ylk_abcdef', 'default', 'oidc:a', 'laptop', now(), now() + interval '1 day')`
	gw := rolePool(t, dsn, testRoles.Gateway)
	ok(t, exec(gw, insert))
	ok(t, exec(gw, `UPDATE api_tokens SET last_used_at = now()`))
	ok(t, exec(gw, `UPDATE api_tokens SET revoked_at = now(), revoked_by = 'oidc:a', revoke_reason = 'x'`))
	denied(t, gw, "delete", `DELETE FROM api_tokens`)
	denied(t, gw, "rewrite owner", `UPDATE api_tokens SET subject = 'oidc:root'`)
	denied(t, gw, "extend lifetime", `UPDATE api_tokens SET expires_at = now() + interval '10 years'`)
	denied(t, gw, "rewrite hash", `UPDATE api_tokens SET token_hash = decode(repeat('cd', 32), 'hex')`)

	for _, role := range []string{testRoles.Jobs, testRoles.Scan, testRoles.Audit} {
		p := rolePool(t, dsn, role)
		denied(t, p, role+" read", `SELECT 1 FROM api_tokens`)
		denied(t, p, role+" insert", insert)
	}
}
