package catalog

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Roles are the restricted runtime roles `yardlock migrate` manages (F04/F14, ADR 0005/0006).
// The migrating role owns the schema; none of these may own a table or be a member of the owner.
type Roles struct {
	Gateway, Jobs, Scan, Audit string
	// Passwords maps a role name to the password to set; absent = leave the role's password alone.
	Passwords map[string]string
}

var roleRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func (r Roles) names() []string { return []string{r.Gateway, r.Jobs, r.Scan, r.Audit} }

func (r Roles) validate() error {
	seen := map[string]bool{}
	for _, n := range r.names() {
		if !roleRe.MatchString(n) {
			return invalid("role name %q", n)
		}
		if seen[n] {
			return invalid("role %q used twice", n)
		}
		seen[n] = true
	}
	for n, pw := range r.Passwords {
		if !seen[n] {
			return invalid("password for unmanaged role %q", n)
		}
		for _, c := range pw {
			if c < 0x21 || c > 0x7e {
				return invalid("password of role %q must be printable ASCII", n)
			}
		}
	}
	return nil
}

// Tables the scan role reads: what scan.Runner and the integrity scanner load (catalog.ScanStore).
var scanReadTables = []string{"packages", "versions", "version_files", "version_provenance", "terraform_signing_keys"}

// scanRunInsertCols excludes id and notified_at: the scan role cannot suppress failure notifications.
const scanRunInsertCols = "version_id, scanner, status, summary, started_at, finished_at, digest, key_id, signed_at, signature"

// RoleStatements returns the idempotent SQL that creates and grants the roles in schema. It holds no
// passwords and is what `yardlock migrate --print-roles` prints; EnsureRoles runs it plus checks.
func RoleStatements(r Roles, schema string) ([]string, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	s := pgx.Identifier{schema}.Sanitize()
	q := func(n string) string { return pgx.Identifier{n}.Sanitize() }
	all := strings.Join(mapStr(r.names(), q), ", ")
	app := q(r.Gateway) + ", " + q(r.Jobs)
	scan := q(r.Scan)
	var out []string
	for _, n := range r.names() {
		// NOINHERIT: a later GRANT of another role to this one does not silently widen it.
		out = append(out, fmt.Sprintf(`DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '%s') THEN
	CREATE ROLE %s LOGIN NOINHERIT; END IF; END $$`, n, q(n)))
	}
	out = append(out,
		// No DDL for anyone but the owner; PostgreSQL < 15 grants CREATE on public to PUBLIC.
		"REVOKE CREATE ON SCHEMA "+s+" FROM PUBLIC",
		"GRANT USAGE ON SCHEMA "+s+" TO "+all,
		// Start from nothing so renamed tables or narrowed grants converge.
		"REVOKE ALL ON ALL TABLES IN SCHEMA "+s+" FROM "+all,
		"REVOKE ALL ON ALL SEQUENCES IN SCHEMA "+s+" FROM "+all,

		// Gateway and jobs: DML only (no TRUNCATE, TRIGGER, REFERENCES, no ownership); the audit log is append-only.
		"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA "+s+" TO "+app,
		"GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA "+s+" TO "+app,
		"REVOKE UPDATE, DELETE ON audit_events FROM "+app,
		"REVOKE INSERT, UPDATE, DELETE ON schema_migrations, river_migration FROM "+app,

		// Sessions (F20): the gateway creates and revokes and may change only the mutable columns; the jobs
		// role only sweeps. Neither can rewrite subject, id_hash or lifetimes, and the jobs role reads no secrets.
		"REVOKE ALL ON sessions FROM "+app,
		"GRANT SELECT, INSERT ON sessions TO "+q(r.Gateway),
		"GRANT UPDATE (last_seen_at, groups, refresh_token_enc, groups_checked_at, groups_verified_at, revoked_at, revoked_by, revoke_reason) ON sessions TO "+q(r.Gateway),
		"GRANT SELECT (revoked_at, expires_at, last_seen_at) ON sessions TO "+q(r.Jobs),
		"GRANT DELETE ON sessions TO "+q(r.Jobs),
		// Personal API tokens: the gateway issues, uses and revokes them but cannot rewrite owner, hash or lifetime;
		// the jobs role has no use for them.
		"REVOKE ALL ON api_tokens FROM "+app,
		"GRANT SELECT, INSERT ON api_tokens TO "+q(r.Gateway),
		"GRANT UPDATE (last_used_at, revoked_at, revoked_by, revoke_reason) ON api_tokens TO "+q(r.Gateway),
		// Users and group assignments are the gateway's (sign-in, admin API); the jobs role has no use for them.
		"REVOKE ALL ON user_identities, group_assignments, access_requests FROM "+q(r.Jobs),

		// Scan: read what a scan needs, insert verdicts, work its own River queue (RLS below).
		"GRANT SELECT ON "+strings.Join(scanReadTables, ", ")+" TO "+scan,
		"GRANT SELECT (id), INSERT ("+scanRunInsertCols+") ON scan_runs TO "+scan,
		"GRANT INSERT ON findings TO "+scan,
		"GRANT SELECT, INSERT, UPDATE ON river_job, river_queue TO "+scan,
		"GRANT USAGE ON SEQUENCE river_job_id_seq TO "+scan,

		// Audit: read the chain for verify and anchoring.
		"GRANT SELECT ON audit_events TO "+q(r.Audit),

		// River tables are shared by every queue: the scan role sees and writes only its lanes 'scan' and 'scan_large'.
		// The owner bypasses RLS; roles without a policy see no rows.
		"ALTER TABLE river_job ENABLE ROW LEVEL SECURITY",
		"DROP POLICY IF EXISTS yardlock_app ON river_job",
		"CREATE POLICY yardlock_app ON river_job TO "+app+" USING (true) WITH CHECK (true)",
		"DROP POLICY IF EXISTS yardlock_scan ON river_job",
		"CREATE POLICY yardlock_scan ON river_job TO "+scan+" USING (queue IN ('scan', 'scan_large')) WITH CHECK (queue IN ('scan', 'scan_large'))",
		"ALTER TABLE river_queue ENABLE ROW LEVEL SECURITY",
		"DROP POLICY IF EXISTS yardlock_app ON river_queue",
		"CREATE POLICY yardlock_app ON river_queue TO "+app+" USING (true) WITH CHECK (true)",
		"DROP POLICY IF EXISTS yardlock_scan ON river_queue",
		"CREATE POLICY yardlock_scan ON river_queue TO "+scan+" USING (name IN ('scan', 'scan_large')) WITH CHECK (name IN ('scan', 'scan_large'))",
	)
	return out, nil
}

func mapStr(in []string, f func(string) string) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = f(v)
	}
	return out
}

// EnsureRoles creates the roles, sets passwords given in r.Passwords and converges their grants, in
// one transaction. It runs after Migrate and the River migrations as the schema owner, needs
// CREATEROLE, and fails closed when a role could bypass the restrictions (superuser, BYPASSRLS,
// CREATEROLE, CREATEDB, owner of or member of the owner of a table, member of another managed role,
// CREATE on the schema).
func EnsureRoles(ctx context.Context, pool *pgxpool.Pool, r Roles) error {
	if err := r.validate(); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationLockKey); err != nil {
			return err
		}
		var schema, me string
		if err := tx.QueryRow(ctx, `SELECT current_schema(), current_user`).Scan(&schema, &me); err != nil {
			return err
		}
		for _, n := range r.names() {
			if n == me {
				return invalid("runtime role %q is the migrating role: use a separate owner DSN (YARDLOCK_DATABASE_DSN_MIGRATE)", n)
			}
		}
		stmts, err := RoleStatements(r, schema)
		if err != nil {
			return err
		}
		for _, st := range stmts {
			if _, err := tx.Exec(ctx, st); err != nil {
				return fmt.Errorf("%s: %w", firstLine(st), err)
			}
		}
		for _, n := range r.names() {
			if pw, ok := r.Passwords[n]; ok {
				// A client-side SCRAM verifier keeps the plaintext out of server logs (log_statement).
				v, err := scramVerifier(pw)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, "ALTER ROLE "+pgx.Identifier{n}.Sanitize()+" PASSWORD '"+v+"'"); err != nil {
					return fmt.Errorf("set password of role %s: %w", n, err)
				}
			}
		}
		return checkRoles(ctx, tx, r, schema)
	})
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

func checkRoles(ctx context.Context, tx pgx.Tx, r Roles, schema string) error {
	var errs []error
	for _, n := range r.names() {
		var super, bypass, createRole, createDB, schemaCreate bool
		var owners []string
		err := tx.QueryRow(ctx, `
			SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, has_schema_privilege($1, $2, 'CREATE'),
				ARRAY(SELECT DISTINCT o.rolname FROM pg_class c JOIN pg_namespace ns ON ns.oid = c.relnamespace
					JOIN pg_roles o ON o.oid = c.relowner
					WHERE ns.nspname = $2 AND c.relkind IN ('r', 'p', 'S') AND pg_has_role($1, c.relowner, 'MEMBER'))
			FROM pg_roles WHERE rolname = $1`, n, schema).
			Scan(&super, &bypass, &createRole, &createDB, &schemaCreate, &owners)
		if err != nil {
			return fmt.Errorf("inspect role %s: %w", n, err)
		}
		bad := func(cond bool, what string) {
			if cond {
				errs = append(errs, fmt.Errorf("%w: role %s %s", ErrUnsafeRole, n, what))
			}
		}
		bad(super, "is SUPERUSER")
		bad(bypass, "has BYPASSRLS")
		bad(createRole, "has CREATEROLE")
		bad(createDB, "has CREATEDB")
		bad(schemaCreate, "can CREATE in schema "+schema+" (revoke it as the schema owner)")
		bad(len(owners) > 0, "owns or is a member of the owner of tables (owners: "+strings.Join(owners, ", ")+"); REASSIGN OWNED BY it to the migrating role")
		for _, other := range append(r.names(), "pg_write_all_data", "pg_read_all_data") {
			if other == n {
				continue
			}
			var member bool
			if err := tx.QueryRow(ctx, `SELECT CASE WHEN to_regrole($2) IS NULL THEN false ELSE pg_has_role($1, $2, 'MEMBER') END`, n, other).Scan(&member); err != nil {
				return err
			}
			bad(member, "is a member of "+other)
		}
	}
	return errors.Join(errs...)
}

// ErrUnsafeRole marks a role that could bypass the grants EnsureRoles sets.
var ErrUnsafeRole = errors.New("unsafe database role")

const scramIterations = 4096

// scramVerifier returns a PostgreSQL SCRAM-SHA-256 verifier (RFC 7677) for password.
func scramVerifier(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return scramVerifierSalt(password, salt, scramIterations)
}

func scramVerifierSalt(password string, salt []byte, iter int) (string, error) {
	salted, err := pbkdf2.Key(sha256.New, password, salt, iter, sha256.Size)
	if err != nil {
		return "", err
	}
	mac := func(msg string) []byte {
		h := hmac.New(sha256.New, salted)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	stored := sha256.Sum256(mac("Client Key"))
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iter, b64(salt), b64(stored[:]), b64(mac("Server Key"))), nil
}

// CheckScanRole fails when the connected role can write approvals or read requests: the scan worker
// must run with the restricted role (ADR 0006).
func CheckScanRole(ctx context.Context, pool *pgxpool.Pool) error {
	var user string
	var bad []string
	err := pool.QueryRow(ctx, `SELECT current_user, ARRAY(SELECT t || ':' || p FROM
		(VALUES ('feed_versions', 'INSERT'), ('versions', 'UPDATE'), ('decisions', 'INSERT'),
		        ('requests', 'SELECT'), ('audit_events', 'INSERT')) AS x(t, p)
		WHERE CASE WHEN to_regclass(t) IS NULL THEN false ELSE has_table_privilege(t, p) END)`).Scan(&user, &bad)
	if err != nil {
		return fmt.Errorf("inspect scan role: %w", err)
	}
	if len(bad) > 0 {
		return fmt.Errorf("%w: scan worker role %s has %s; use the restricted scan role (YARDLOCK_DATABASE_DSN_SCAN)",
			ErrUnsafeRole, user, strings.Join(bad, ", "))
	}
	var lanes bool
	err = pool.QueryRow(ctx, `SELECT NOT COALESCE((SELECT relrowsecurity FROM pg_class WHERE oid = to_regclass('river_job')), false)
		OR EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'river_job' AND current_user = ANY(roles) AND qual LIKE '%scan_large%')`).Scan(&lanes)
	if err != nil {
		return fmt.Errorf("inspect scan role: %w", err)
	}
	if !lanes {
		return fmt.Errorf("scan worker role %s cannot see the scan_large queue: run yardlock migrate (or the SQL of migrate --print-roles)", user)
	}
	return nil
}

// OwnsAuditLog reports whether the connected role owns audit_events (or is a member of its owner):
// the append-only triggers then do not bind it (F14).
func OwnsAuditLog(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	var owns bool
	err := pool.QueryRow(ctx, `SELECT pg_has_role(c.relowner, 'MEMBER') FROM pg_class c
		WHERE c.oid = to_regclass('audit_events')`).Scan(&owns)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return owns, err
}
