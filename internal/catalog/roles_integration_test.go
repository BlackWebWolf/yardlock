//go:build integration

package catalog_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/queue"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

var testRoles = catalog.Roles{Gateway: "t_gateway", Jobs: "t_jobs", Scan: "t_scan", Audit: "t_audit",
	Passwords: map[string]string{"t_gateway": "gw-pw", "t_jobs": "jobs-pw", "t_scan": "scan-pw", "t_audit": "audit-pw"}}

func roleDSN(t *testing.T, dsn, role string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, testRoles.Passwords[role])
	return u.String()
}

func rolePool(t *testing.T, dsn, role string) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.New(ctx, roleDSN(t, dsn, role))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	if err := p.Ping(ctx); err != nil {
		t.Fatalf("login as %s: %v", role, err)
	}
	return p
}

func denied(t *testing.T, p *pgxpool.Pool, what, sql string, args ...any) {
	t.Helper()
	_, err := p.Exec(ctx, sql, args...)
	if err == nil {
		t.Errorf("%s: allowed", what)
		return
	}
	if msg := err.Error(); !strings.Contains(msg, "permission denied") && !strings.Contains(msg, "must be owner") &&
		!strings.Contains(msg, "row-level security") && !strings.Contains(msg, "append-only") {
		t.Errorf("%s: unexpected error %v", what, err)
	}
}

func TestDatabaseRoles(t *testing.T) {
	dsn := testutil.StartPostgres(t)
	owner, err := pgxpool.New(ctx, dsn)
	ok(t, err)
	t.Cleanup(owner.Close)
	for range 2 { // migrate is idempotent, roles included
		ok(t, catalog.Migrate(ctx, owner))
		ok(t, queue.Migrate(ctx, owner))
		ok(t, catalog.EnsureRoles(ctx, owner, testRoles))
	}

	cat := catalog.New(owner, catalog.WithAudit(audit.AppendTx))
	ref := core.PackageRef{Format: core.FormatNPM, Name: "left-pad"}
	must(cat.UpsertPackage(ctx, ref, ""))
	v := must(cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: "1.0.0"}))
	ok(t, cat.PinDigest(ctx, v.ID, core.Digest("sha256:"+strings.Repeat("a", 64)), 3))
	if owns := must(catalog.OwnsAuditLog(ctx, owner)); !owns {
		t.Fatal("owner must own audit_events")
	}
	if err := catalog.CheckScanRole(ctx, owner); !errors.Is(err, catalog.ErrUnsafeRole) {
		t.Fatalf("owner passes the scan-role check: %v", err)
	}

	for _, role := range []string{testRoles.Gateway, testRoles.Jobs} {
		t.Run(role, func(t *testing.T) {
			p := rolePool(t, dsn, role)
			if owns := must(catalog.OwnsAuditLog(ctx, p)); owns {
				t.Fatal("runtime role owns audit_events")
			}
			rc := catalog.New(p, catalog.WithAudit(audit.AppendTx))
			ok(t, rc.SetAlias(ctx, core.VersionAlias{PackageID: v.PackageID, Alias: "r-" + role, VersionID: v.ID}))
			if err := audit.New(p).Verify(ctx, 1, 0); err != nil {
				t.Fatal(err)
			}
			denied(t, p, "update audit", `UPDATE audit_events SET actor = 'x'`)
			denied(t, p, "delete audit", `DELETE FROM audit_events`)
			denied(t, p, "truncate audit", `TRUNCATE audit_events`)
			denied(t, p, "disable trigger", `ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update`)
			denied(t, p, "disable all triggers", `ALTER TABLE audit_events DISABLE TRIGGER ALL`)
			denied(t, p, "drop trigger", `DROP TRIGGER audit_events_no_update ON audit_events`)
			denied(t, p, "replica mode", `SET session_replication_role = replica`)
			denied(t, p, "create table", `CREATE TABLE evil (id int)`)
			denied(t, p, "create trigger", `CREATE TRIGGER x BEFORE INSERT ON versions FOR EACH ROW EXECUTE FUNCTION audit_events_append_only()`)
			denied(t, p, "truncate versions", `TRUNCATE versions CASCADE`)
			denied(t, p, "forge migration", `DELETE FROM schema_migrations`)
		})
	}

	t.Run("scan", func(t *testing.T) {
		p := rolePool(t, dsn, testRoles.Scan)
		ok(t, catalog.CheckScanRole(ctx, p))
		s := catalog.NewScanStore(p)
		got := must(s.GetVersionByID(ctx, v.ID))
		if got.Digest == "" {
			t.Fatal("scan role cannot read the version")
		}
		must(s.ListFiles(ctx, v.ID))
		if vs := must(s.ApprovedVersions(ctx, v.PackageID, 10)); len(vs) != 0 {
			t.Fatalf("unapproved version listed: %v", vs)
		}
		must(owner.Exec(ctx, `UPDATE versions SET state = 'approved' WHERE id = $1`, v.ID))
		if vs := must(s.ApprovedVersions(ctx, v.PackageID, 10)); len(vs) != 1 || vs[0].ID != v.ID {
			t.Fatalf("approved versions %v", vs)
		}
		must(owner.Exec(ctx, `UPDATE versions SET state = 'discovered' WHERE id = $1`, v.ID))
		must(s.ListProvenance(ctx, v.ID))
		must(s.SigningKeys(ctx, "hashicorp"))
		now := time.Now().UTC()
		ok(t, s.SaveScan(ctx, v.ID, core.ScanVerdict{Scanner: "noop", Status: core.VerdictFail, StartedAt: now, FinishedAt: now,
			Findings: []core.Finding{{ID: "x", Severity: core.SeverityHigh, Title: "t"}}}))

		denied(t, p, "read requests", `SELECT * FROM requests`)
		denied(t, p, "read comments", `SELECT * FROM request_comments`)
		denied(t, p, "read decisions", `SELECT * FROM decisions`)
		denied(t, p, "read audit", `SELECT * FROM audit_events`)
		denied(t, p, "read scan history", `SELECT status FROM scan_runs`)
		denied(t, p, "write approval", `INSERT INTO feed_versions (feed_id, version_id, approved_at, decision_id) VALUES (1, $1, now(), 1)`, v.ID)
		denied(t, p, "write decision", `INSERT INTO decisions (version_id) VALUES ($1)`, v.ID)
		denied(t, p, "flip state", `UPDATE versions SET state = 'approved' WHERE id = $1`, v.ID)
		denied(t, p, "suppress notification", `INSERT INTO scan_runs (version_id, scanner, status, started_at, finished_at, notified_at)
			VALUES ($1, 'x', 'fail', now(), now(), now())`, v.ID)
		denied(t, p, "skip evaluation", `INSERT INTO scan_runs (version_id, scanner, status, started_at, finished_at, evaluation_enqueued_at)
			VALUES ($1, 'x', 'pass', now(), now(), now())`, v.ID)
		denied(t, p, "evaluate job", `INSERT INTO river_job (args, kind, max_attempts, queue, state) VALUES ('{}', 'evaluate', 1, 'default', 'available')`)
		denied(t, p, "append audit", `INSERT INTO audit_events (seq, at, actor, action, prev_hash, hash) VALUES (999, now(), 'a', 'b', '\x00', '\x00')`)
		denied(t, p, "default-queue job", `INSERT INTO river_job (args, kind, max_attempts, queue, state) VALUES ('{}', 'promote', 1, 'default', 'available')`)
		denied(t, p, "pause default queue", `INSERT INTO river_queue (name, created_at, updated_at, paused_at) VALUES ('default', now(), now(), now())
			ON CONFLICT (name) DO UPDATE SET paused_at = now()`)

		// Its own queue works; other queues are invisible.
		_, err := owner.Exec(ctx, `INSERT INTO river_job (args, kind, max_attempts, queue, state) VALUES
			('{}', 'notify', 1, 'default', 'available'), ('{}', 'scan', 1, 'scan', 'available'), ('{}', 'scan', 1, 'scan_large', 'available')`)
		ok(t, err)
		var n int
		ok(t, p.QueryRow(ctx, `SELECT count(*) FROM river_job`).Scan(&n))
		if n != 2 {
			t.Fatalf("scan role sees %d river jobs, want only the two scan lanes", n)
		}
		ok(t, exec(p, `UPDATE river_job SET state = 'completed', finalized_at = now() WHERE queue IN ('scan', 'scan_large')`))
		ok(t, exec(p, `INSERT INTO river_job (args, kind, max_attempts, queue, state) VALUES ('{}', 'scan', 1, 'scan', 'available')`))
		denied(t, p, "move job to default queue", `UPDATE river_job SET queue = 'default'`)
	})

	t.Run("audit", func(t *testing.T) {
		p := rolePool(t, dsn, testRoles.Audit)
		if err := audit.New(p).Verify(ctx, 1, 0); err != nil {
			t.Fatal(err)
		}
		denied(t, p, "append", `INSERT INTO audit_events (seq, at, actor, action, prev_hash, hash) VALUES (999, now(), 'a', 'b', '\x00', '\x00')`)
		denied(t, p, "read versions", `SELECT * FROM versions`)
	})

	t.Run("scan failures notified by jobs", func(t *testing.T) {
		jc := catalog.New(rolePool(t, dsn, testRoles.Jobs))
		var seen []core.VerdictStatus
		fn := func(_ context.Context, got core.Version, sv core.ScanVerdict) error {
			if got.ID != v.ID {
				t.Errorf("version %d", got.ID)
			}
			seen = append(seen, sv.Status)
			return nil
		}
		if n := must(jc.NotifyScanFailures(ctx, 10, fn)); n != 1 || len(seen) != 1 || seen[0] != core.VerdictFail {
			t.Fatalf("n=%d seen=%v", n, seen)
		}
		if n := must(jc.NotifyScanFailures(ctx, 10, fn)); n != 0 {
			t.Fatalf("notified twice: %d", n)
		}
	})

	t.Run("evaluations enqueued by jobs", func(t *testing.T) {
		req := must(cat.CreateRequest(ctx, core.Request{Requester: core.Principal{Subject: "dev"}, Feeds: []string{"prod"},
			Items: []core.RequestItem{{VersionID: v.ID}}}))
		for _, to := range []core.VersionState{core.StateRequested, core.StateQuarantined} {
			cur := must(cat.GetVersionByID(ctx, v.ID))
			must(cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: cur.State, To: to, Actor: core.Principal{Subject: "t"}}))
		}
		jp := rolePool(t, dsn, testRoles.Jobs)
		q := must(queue.New(jp))
		jc := catalog.New(jp)
		enqueue := func(ctx context.Context, tx pgx.Tx, it core.RequestItem) error {
			if it.ID != req.Items[0].ID {
				t.Errorf("item %d", it.ID)
			}
			return q.EnqueueTx(ctx, tx, core.Job{Kind: core.JobEvaluate, VersionID: it.VersionID, RequestItemID: it.ID}, core.EnqueueOpts{})
		}
		failing := func(context.Context, pgx.Tx, core.RequestItem) error { return errors.New("boom") }
		if _, err := jc.EnqueueEvaluations(ctx, 10, failing); err == nil {
			t.Fatal("enqueue error swallowed")
		}
		if n := must(jc.EnqueueEvaluations(ctx, 10, enqueue)); n != 1 {
			t.Fatalf("claimed %d runs", n)
		}
		if n := must(jc.EnqueueEvaluations(ctx, 10, enqueue)); n != 0 {
			t.Fatalf("claimed twice: %d", n)
		}
		var jobs int
		ok(t, owner.QueryRow(ctx, `SELECT count(*) FROM river_job WHERE kind = 'evaluate' AND queue = 'default'`).Scan(&jobs))
		if jobs != 1 {
			t.Fatalf("%d evaluate jobs", jobs)
		}
	})

	t.Run("unsafe roles refused", func(t *testing.T) {
		ok(t, exec(owner, `GRANT t_gateway TO t_scan`))
		err := catalog.EnsureRoles(ctx, owner, testRoles)
		if !errors.Is(err, catalog.ErrUnsafeRole) || !strings.Contains(err.Error(), "t_scan is a member of t_gateway") {
			t.Fatalf("err = %v", err)
		}
		ok(t, exec(owner, `REVOKE t_gateway FROM t_scan`))
		ok(t, exec(owner, `ALTER ROLE t_audit BYPASSRLS`))
		if err := catalog.EnsureRoles(ctx, owner, testRoles); !errors.Is(err, catalog.ErrUnsafeRole) {
			t.Fatalf("err = %v", err)
		}
		ok(t, exec(owner, `ALTER ROLE t_audit NOBYPASSRLS`))
		ok(t, catalog.EnsureRoles(ctx, owner, testRoles))
		self := testRoles
		self.Gateway = "yardlock" // the migrating user of testutil.StartPostgres
		if err := catalog.EnsureRoles(ctx, owner, self); !errors.Is(err, core.ErrInvalid) {
			t.Fatalf("owner as runtime role: %v", err)
		}
	})
}

func exec(p *pgxpool.Pool, sql string, args ...any) error {
	_, err := p.Exec(ctx, sql, args...)
	return err
}
