//go:build integration

package catalog_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/migrations"
)

var t0 = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

type harness struct {
	t     *testing.T
	pool  *pgxpool.Pool
	cat   *catalog.Catalog
	audit *fakeAudit
	now   time.Time
	feeds map[string]core.Feed
}

type fakeAudit struct {
	mu     sync.Mutex
	calls  []core.AuditEvent
	failOn string // action to fail after writing its row
}

// Append writes a real row through tx, so a rollback removes it and the tests can tell.
func (f *fakeAudit) Append(ctx context.Context, tx pgx.Tx, e core.AuditEvent) (core.AuditEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	hash := make([]byte, 32)
	if _, err := rand.Read(hash); err != nil {
		return e, err
	}
	var seq int64
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(seq), 0) + 1 FROM audit_events`).Scan(&seq); err != nil {
		return e, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_events (seq, at, actor, action, subject, prev_hash, hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`, seq, e.At, e.Actor, e.Action, e.Subject, make([]byte, 32), hash); err != nil {
		return e, err
	}
	f.calls = append(f.calls, e)
	if f.failOn == e.Action {
		return e, errors.New("audit failure injected")
	}
	return e, nil
}

func (f *fakeAudit) actions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.calls))
	for i, c := range f.calls {
		out[i] = c.Action
	}
	return out
}

func (f *fakeAudit) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

var (
	adminDSN string
	dbSeq    int
)

func TestCatalog(t *testing.T) {
	dsn := testutil.StartPostgres(t)
	adminDSN = dsn
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	if _, err := admin.Exec(ctx, `CREATE DATABASE tpl`); err != nil {
		t.Fatal(err)
	}
	tplPool, err := pgxpool.New(ctx, replaceDB(dsn, "tpl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := catalog.Migrate(ctx, tplPool); err != nil {
		t.Fatal(err)
	}
	tplPool.Close()

	newHarness := func(t *testing.T) *harness {
		t.Helper()
		dbSeq++
		name := fmt.Sprintf("t%d", dbSeq)
		if _, err := admin.Exec(ctx, `CREATE DATABASE `+name+` TEMPLATE tpl`); err != nil {
			t.Fatal(err)
		}
		pool, err := pgxpool.New(ctx, replaceDB(adminDSN, name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		h := &harness{t: t, pool: pool, audit: &fakeAudit{}, now: t0, feeds: map[string]core.Feed{}}
		h.cat = catalog.New(pool, catalog.WithAudit(h.audit.Append), catalog.WithClock(func() time.Time { return h.now }))
		feeds, err := h.cat.ListFeeds(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range feeds {
			h.feeds[f.Name] = f
		}
		return h
	}

	tests := map[string]func(*testing.T, *harness){
		"migrate idempotent":          testMigrateIdempotent,
		"transitions":                 testTransitions,
		"transition conflict":         testTransitionConflict,
		"pin immutable":               testPinImmutable,
		"files and aliases":           testFilesAliases,
		"promotion":                   testPromotion,
		"expiry":                      testExpiry,
		"approval flow and servable":  testApprovalFlow,
		"batch items":                 testBatchItems,
		"audit rollback":              testAuditRollback,
		"pagination":                  testPagination,
		"scans pulls comments":        testScansPullsComments,
		"re-request does not revive":  testReRequestDoesNotRevive,
		"revoked version is terminal": testRevokedTerminal,
		"signed scan roundtrip":       testSignedScanRoundtrip,
		"feed approver groups":        testFeedApproverGroups,
		"outcome rule ids and expiry": testOutcomeRuleIDsExpiry,
		"alias list and history":      testAliasHistory,
		"feed approvals":              testFeedApprovals,
		"request by item":             testRequestByItem,
		"file and pin audit":          testFileAndPinAudit,
		"request kinds":               testRequestKinds,
		"telemetry snapshot":          testSnapshot,
		"last pulled":                 testLastPulled,
		"blocked fetches":             testBlockedFetches,
		"list audit events":           testListAuditEvents,
		"expiring and recent scans":   testExpiringAndRecentScans,
		"approval queue":              testApprovalQueue,
		"promotable versions":         testPromotable,
		"requests by feed":            testListRequestsByFeed,
		"open requests for version":   testOpenRequestsForVersion,
		"oci structure":               testOCIStructure,
		"format and kind constraints": testFormatKindConstraints,
		"feed inventory":              testFeedInventory,
		"package usage":               testPackageUsage,
		"feed changes":                testFeedChanges,
		"request chain":               testRequestChain,
		"scan gate":                   testScanGate,
		"held step":                   testHeldStep,
		"approved-version monitor":    testMonitor,
	}
	for name, fn := range tests {
		run(t, name, func(t *testing.T) { fn(t, newHarness(t)) })
	}
}

func replaceDB(dsn, db string) string {
	i := strings.LastIndex(dsn, "/yardlock?")
	if i < 0 {
		panic("unexpected dsn " + dsn)
	}
	return dsn[:i] + "/" + db + dsn[i+len("/yardlock"):]
}

var (
	ctx       = context.Background()
	reviewer  = core.Principal{Subject: "oidc:reviewer", Kind: core.PrincipalUser}
	requester = core.Principal{Subject: "oidc:requester", Kind: core.PrincipalUser}
)

// must panics on error; run() turns the panic into a test failure.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func run(t *testing.T, name string, fn func(t *testing.T)) {
	t.Run(name, func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("%v", r)
			}
		}()
		fn(t)
	})
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (h *harness) exec(sql string, args ...any) {
	h.t.Helper()
	if _, err := h.pool.Exec(ctx, sql, args...); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) count(sql string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.pool.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func (h *harness) version(name string) core.Version {
	h.t.Helper()
	ref := core.PackageRef{Format: core.FormatNPM, Name: "lodash"}
	must(h.cat.UpsertPackage(ctx, ref, "https://registry.npmjs.org"))
	return must(h.cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: name}))
}

func (h *harness) setState(v core.Version, s core.VersionState) {
	h.t.Helper()
	h.exec(`UPDATE versions SET state = $2 WHERE id = $1`, v.ID, string(s))
}

func (h *harness) served(v core.Version, feed string) bool {
	h.t.Helper()
	return containsVersion(must(h.cat.ApprovedVersions(ctx, feed, v.PackageID, h.now)), v.ID)
}

func (h *harness) state(v core.Version) core.VersionState {
	h.t.Helper()
	return must(h.cat.GetVersionByID(ctx, v.ID)).State
}

func (h *harness) step(v core.Version, from, to core.VersionState) core.Version {
	h.t.Helper()
	return must(h.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: from, To: to, Actor: reviewer}))
}

// approve drives a fresh version through the full path into feeds and returns it as approved.
func (h *harness) approve(name string, feeds ...string) core.Version {
	h.t.Helper()
	v := h.version(name)
	v = h.step(v, core.StateDiscovered, core.StateRequested)
	req := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: feeds,
		Items: []core.RequestItem{{VersionID: v.ID}}}))
	v = h.step(v, core.StateRequested, core.StateQuarantined)
	d := must(h.cat.RecordDecision(ctx, core.Decision{RequestItemID: req.Items[0].ID, VersionID: v.ID,
		Kind: core.DecisionApprove, Decider: reviewer, Feeds: feeds}))
	v = h.step(v, core.StateQuarantined, core.StateApproved)
	for _, f := range feeds {
		ok(h.t, h.cat.ApproveInFeed(ctx, core.FeedApproval{FeedID: h.feeds[f].ID, VersionID: v.ID, DecisionID: d.ID}))
	}
	return must(h.cat.GetVersionByID(ctx, v.ID))
}

func testMigrateIdempotent(t *testing.T, h *harness) {
	ok(t, catalog.Migrate(ctx, h.pool))
	ok(t, catalog.Migrate(ctx, h.pool))
	files, err := fs.Glob(migrations.FS, "*.sql")
	ok(t, err)
	if n := h.count(`SELECT count(*) FROM schema_migrations`); n != len(files) {
		t.Fatalf("schema_migrations rows = %d, want %d", n, len(files))
	}
	if len(h.feeds) != 3 || h.feeds["prod"].PromotesFrom == nil || h.feeds["sandbox"].DefaultApprovalTTL != 30*24*time.Hour {
		t.Fatalf("seed feeds = %+v", h.feeds)
	}
}

// Each format migration rewrites the same CHECK constraints; after all of them every format and
// provenance kind the code knows must still be accepted.
func testFormatKindConstraints(t *testing.T, h *harness) {
	def := func(table, con string) string {
		var d string
		ok(t, h.pool.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint
			WHERE conrelid = $1::regclass AND conname = $2`, table, con).Scan(&d))
		return d
	}
	for _, c := range [][2]string{{"packages", "packages_format_check"}, {"blocked_fetches", "blocked_fetches_format_check"}} {
		d := def(c[0], c[1])
		for _, f := range config.AllFormats {
			if !core.Format(f).Valid() {
				t.Fatalf("config.AllFormats has invalid format %q", f)
			}
			if !strings.Contains(d, "'"+f+"'") {
				t.Errorf("%s does not allow format %q: %s", c[1], f, d)
			}
		}
	}
	kinds := []core.ProvenanceKind{core.ProvTFShasums, core.ProvTFShasumsSig, core.ProvTFSigningKey, core.ProvNPMVersion,
		core.ProvNPMRegistryKeys, core.ProvRawChecksum, core.ProvRawSignature, core.ProvRawPublisherKey,
		core.ProvGoSumDBLookup, core.ProvGoSumDBKey, core.ProvTFModuleSource, core.ProvHelmIndexEntry, core.ProvHelmKeyring}
	d := def("version_provenance", "version_provenance_kind_check")
	for _, k := range kinds {
		if !k.Valid() {
			t.Errorf("provenance kind %q is not Valid()", k)
		}
		if !strings.Contains(d, "'"+string(k)+"'") {
			t.Errorf("version_provenance_kind_check does not allow %q: %s", k, d)
		}
	}
}

func testTransitions(t *testing.T, h *harness) {
	for _, from := range core.AllStates() {
		for _, to := range core.AllStates() {
			run(t, string(from)+"->"+string(to), func(t *testing.T) {
				v := h.version(fmt.Sprintf("1.%s.%s", from, to))
				h.setState(v, from)
				h.audit.reset()
				before := h.count(`SELECT count(*) FROM audit_events`)
				got, err := h.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: from, To: to, Actor: reviewer, Reason: "r"})
				if core.AllowedTransition(from, to) {
					if err != nil {
						t.Fatal(err)
					}
					if got.State != to || h.state(v) != to {
						t.Fatalf("state = %s, want %s", got.State, to)
					}
					if a := h.audit.actions(); len(a) != 1 || a[0] != "version.transition" {
						t.Fatalf("audit = %v", a)
					}
					return
				}
				if !errors.Is(err, core.ErrInvalidTransition) {
					t.Fatalf("err = %v, want ErrInvalidTransition", err)
				}
				if h.state(v) != from {
					t.Fatalf("state changed to %s", h.state(v))
				}
				if len(h.audit.actions()) != 0 || h.count(`SELECT count(*) FROM audit_events`) != before {
					t.Fatal("refused transition wrote audit")
				}
			})
		}
	}
}

func testTransitionConflict(t *testing.T, h *harness) {
	v := h.version("1.0.0")
	_, err := h.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: core.StateRequested, To: core.StateQuarantined, Actor: reviewer})
	if !errors.Is(err, core.ErrConflict) {
		t.Fatalf("err = %v", err)
	}
	_, err = h.cat.Transition(ctx, core.TransitionInput{VersionID: 9999, From: core.StateDiscovered, To: core.StateRequested, Actor: reviewer})
	if !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func testPinImmutable(t *testing.T, h *harness) {
	v := h.version("1.0.0")
	d1 := core.Digest("sha256:" + strings.Repeat("a", 64))
	d2 := core.Digest("sha256:" + strings.Repeat("b", 64))
	ok(t, h.cat.PinDigest(ctx, v.ID, d1, 10))
	ok(t, h.cat.PinDigest(ctx, v.ID, d1, 10))
	if err := h.cat.PinDigest(ctx, v.ID, d2, 10); !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("err = %v", err)
	}
	got := must(h.cat.GetVersionByID(ctx, v.ID))
	if got.Digest != d1 || got.Size != 10 {
		t.Fatalf("version = %+v", got)
	}
	// the DB trigger is the backstop when the Go check is bypassed
	_, err := h.pool.Exec(ctx, `UPDATE versions SET digest = $2 WHERE id = $1`, v.ID, string(d2))
	if err == nil {
		t.Fatal("trigger did not fire")
	}
	if !errors.Is(catalog.MapErr(err), core.ErrDigestMismatch) {
		t.Fatalf("mapped = %v", catalog.MapErr(err))
	}
	want := []string{"version.pin", "version.digest_mismatch"}
	if a := h.audit.actions(); fmt.Sprint(a) != fmt.Sprint(want) {
		t.Fatalf("audit = %v, want %v", a, want)
	}
}

func testFilesAliases(t *testing.T, h *harness) {
	v := h.version("1.0.0")
	f := core.VersionFile{VersionID: v.ID, Path: "a.tgz", Digest: core.Digest("sha256:" + strings.Repeat("c", 64)), Size: 5}
	ok(t, h.cat.PutFiles(ctx, v.ID, []core.VersionFile{f}))
	ok(t, h.cat.PutFiles(ctx, v.ID, []core.VersionFile{f}))
	f.Digest = core.Digest("sha256:" + strings.Repeat("d", 64))
	if err := h.cat.PutFiles(ctx, v.ID, []core.VersionFile{f}); !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("err = %v", err)
	}
	if files := must(h.cat.ListFiles(ctx, v.ID)); len(files) != 1 {
		t.Fatalf("files = %v", files)
	}
	ok(t, h.cat.SetAlias(ctx, core.VersionAlias{PackageID: v.PackageID, Alias: "latest", VersionID: v.ID}))
	if got := must(h.cat.ResolveAlias(ctx, v.PackageID, "latest")); got.ID != v.ID {
		t.Fatalf("alias -> %d", got.ID)
	}
	if err := h.cat.SetAlias(ctx, core.VersionAlias{PackageID: v.PackageID + 1, Alias: "x", VersionID: v.ID}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	if _, err := h.cat.ResolveAlias(ctx, v.PackageID, "nope"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func (h *harness) promote(v core.Version, source, target string) (core.Decision, error) {
	return h.cat.Promote(ctx, core.Decision{VersionID: v.ID, Kind: core.DecisionPromotion, Decider: reviewer,
		Feeds: []string{target}, SourceFeed: source, Reason: "soaked"})
}

func testPromotion(t *testing.T, h *harness) {
	h.now = t0.Add(48 * time.Hour)
	cases := []struct {
		name          string
		setup         func(v core.Version)
		source, final string
		feeds         []string
		wantErr       error
	}{
		{name: "sandbox to staging", feeds: []string{"sandbox"}, source: "sandbox", final: "staging"},
		{name: "two hops via staging", feeds: []string{"staging"}, source: "staging", final: "prod"},
		{name: "wrong source feed (prod from sandbox)", feeds: []string{"sandbox"}, source: "sandbox", final: "prod", wantErr: core.ErrInvalid},
		{name: "source not in target chain", feeds: []string{"prod"}, source: "prod", final: "staging", wantErr: core.ErrInvalid},
		{name: "source approval revoked", feeds: []string{"sandbox"}, source: "sandbox", final: "staging", wantErr: core.ErrNotApproved,
			setup: func(v core.Version) {
				ok(t, h.cat.RevokeInFeed(ctx, h.feeds["sandbox"].ID, v.ID, h.now))
			}},
		{name: "no approval in source", feeds: []string{"staging"}, source: "sandbox", final: "staging", wantErr: core.ErrNotApproved},
		{name: "expires_at passed", feeds: []string{"sandbox"}, source: "sandbox", final: "staging", wantErr: core.ErrNotApproved,
			setup: func(v core.Version) {
				h.exec(`UPDATE versions SET expires_at = $2 WHERE id = $1`, v.ID, h.now.Add(-time.Minute))
			}},
		{name: "state expired", feeds: []string{"sandbox"}, source: "sandbox", final: "staging", wantErr: core.ErrNotApproved,
			setup: func(v core.Version) { h.setState(v, core.StateExpired) }},
		{name: "state revoked", feeds: []string{"sandbox"}, source: "sandbox", final: "staging", wantErr: core.ErrNotApproved,
			setup: func(v core.Version) { h.setState(v, core.StateRevoked) }},
		{name: "already in target", feeds: []string{"sandbox", "staging"}, source: "sandbox", final: "staging", wantErr: core.ErrAlreadyExists},
		{name: "unknown feed", feeds: []string{"sandbox"}, source: "sandbox", final: "nope", wantErr: core.ErrNotFound},
	}
	for i, tc := range cases {
		run(t, tc.name, func(t *testing.T) {
			v := h.approve(fmt.Sprintf("2.0.%d", i), tc.feeds...)
			if tc.setup != nil {
				tc.setup(v)
			}
			h.audit.reset()
			d, err := h.promote(v, tc.source, tc.final)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if len(h.audit.actions()) != 0 {
					t.Fatalf("audit on refusal: %v", h.audit.actions())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if d.ID == 0 || d.Kind != core.DecisionPromotion || d.RequestItemID != 0 {
				t.Fatalf("decision = %+v", d)
			}
			got := must(h.cat.GetVersionByID(ctx, v.ID))
			want := h.now.Add(365 * 24 * time.Hour)
			if got.ExpiresAt == nil || !got.ExpiresAt.Equal(want) {
				t.Fatalf("expires_at = %v, want %v", got.ExpiresAt, want)
			}
			if a := h.audit.actions(); len(a) != 1 || a[0] != "version.promote" {
				t.Fatalf("audit = %v", a)
			}
			if !h.served(v, tc.final) {
				t.Fatal("not servable in target")
			}
			ds := must(h.cat.ListDecisions(ctx, v.ID))
			last := ds[len(ds)-1]
			if last.Kind != core.DecisionPromotion || last.SourceFeed != tc.source || fmt.Sprint(last.Feeds) != "["+tc.final+"]" {
				t.Fatalf("stored decision = %+v", last)
			}
		})
	}
}

func testExpiry(t *testing.T, h *harness) {
	// sandbox+prod together -> shortest default (30d); explicit expiry wins over defaults.
	both := h.approve("1.0.0", "sandbox", "prod")
	if want := t0.Add(30 * 24 * time.Hour); both.ExpiresAt == nil || !both.ExpiresAt.Equal(want) {
		t.Fatalf("expires_at = %v, want %v", both.ExpiresAt, want)
	}
	prodOnly := h.approve("1.1.0", "prod")
	if want := t0.Add(365 * 24 * time.Hour); !prodOnly.ExpiresAt.Equal(want) {
		t.Fatalf("expires_at = %v, want %v", prodOnly.ExpiresAt, want)
	}

	// a later approval into another feed never extends expiry
	req := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"},
		Items: []core.RequestItem{{VersionID: both.ID}}}))
	h.now = t0.Add(time.Hour)
	_ = must(h.cat.RecordDecision(ctx, core.Decision{RequestItemID: req.Items[0].ID, VersionID: both.ID,
		Kind: core.DecisionApprove, Decider: reviewer, Feeds: []string{"prod"}}))
	if got := must(h.cat.GetVersionByID(ctx, both.ID)); !got.ExpiresAt.Equal(*both.ExpiresAt) {
		t.Fatalf("expiry extended to %v", got.ExpiresAt)
	}

	explicit := h.version("1.2.0")
	h.step(explicit, core.StateDiscovered, core.StateRequested)
	req = must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"},
		Items: []core.RequestItem{{VersionID: explicit.ID}}}))
	exp := t0.Add(3 * time.Hour)
	must(h.cat.RecordDecision(ctx, core.Decision{RequestItemID: req.Items[0].ID, VersionID: explicit.ID,
		Kind: core.DecisionApprove, Decider: reviewer, Feeds: []string{"prod"}, ExpiresAt: &exp}))
	if got := must(h.cat.GetVersionByID(ctx, explicit.ID)); got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) {
		t.Fatalf("explicit expiry = %v", got.ExpiresAt)
	}

	// F28: an explicit expiry is clamped to the feed default, also when the version is already approved
	over := h.now.Add(400 * 24 * time.Hour)
	again := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"},
		Items: []core.RequestItem{{VersionID: both.ID}}}))
	d := must(h.cat.RecordDecision(ctx, core.Decision{RequestItemID: again.Items[0].ID, VersionID: both.ID,
		Kind: core.DecisionApprove, Decider: reviewer, Feeds: []string{"prod"}, ExpiresAt: &over}))
	if want := h.now.Add(365 * 24 * time.Hour); d.ExpiresAt == nil || !d.ExpiresAt.Equal(want) {
		t.Fatalf("already-approved explicit expiry = %v, want clamp to %v", d.ExpiresAt, want)
	}
	capped := h.version("1.4.0")
	h.setState(capped, core.StateNeedsReview)
	cap := h.now.Add(200 * 24 * time.Hour)
	capReq := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"}, ExpiresAt: &cap,
		Items: []core.RequestItem{{VersionID: capped.ID}}}))
	long := h.now.Add(300 * 24 * time.Hour)
	res := must(h.cat.Decide(ctx, core.DecideInput{RequestID: capReq.ID, Kind: core.DecisionApprove, Decider: reviewer,
		Feeds: []string{"prod"}, ExpiresAt: &long, Reason: "ok", At: h.now}))
	if got := res.Items[0].Decision.ExpiresAt; got == nil || !got.Equal(cap) {
		t.Fatalf("request cap not applied to explicit expiry: %v", got)
	}
	if got := must(h.cat.GetVersionByID(ctx, capped.ID)); got.ExpiresAt == nil || !got.ExpiresAt.Equal(cap) {
		t.Fatalf("version expiry = %v, want %v", got.ExpiresAt, cap)
	}

	// version with no expiry never lapses
	forever := h.approve("1.3.0", "prod")
	h.exec(`UPDATE versions SET expires_at = NULL WHERE id = $1`, forever.ID)

	h.audit.reset()
	ids := must(h.cat.ExpireApprovals(ctx, both.ExpiresAt.Add(-time.Second)))
	if len(ids) != 0 {
		t.Fatalf("expired early: %v", ids)
	}
	ids = must(h.cat.ExpireApprovals(ctx, both.ExpiresAt.Add(time.Second)))
	if len(ids) != 1 || ids[0] != both.ID {
		t.Fatalf("expired = %v", ids)
	}
	if h.state(both) != core.StateExpired || h.state(prodOnly) != core.StateApproved || h.state(forever) != core.StateApproved {
		t.Fatal("wrong states after expiry")
	}
	if a := h.audit.actions(); fmt.Sprint(a) != "[version.expire]" {
		t.Fatalf("audit = %v", a)
	}
	for _, f := range []string{"sandbox", "prod"} {
		if vs := must(h.cat.ApprovedVersions(ctx, f, both.PackageID, both.ExpiresAt.Add(time.Second))); containsVersion(vs, both.ID) {
			t.Fatalf("expired version still served in %s", f)
		}
	}
	// ExpireApprovals is idempotent, and expiry leaves the version re-requestable
	if ids := must(h.cat.ExpireApprovals(ctx, both.ExpiresAt.Add(time.Hour))); len(ids) != 0 {
		t.Fatalf("second run expired %v", ids)
	}
	re := h.step(both, core.StateExpired, core.StateRequested)
	if re.ExpiresAt != nil {
		t.Fatalf("expiry kept on re-request: %v", re.ExpiresAt)
	}

	// served check also enforces expiry before the job runs
	if vs := must(h.cat.ApprovedVersions(ctx, "prod", prodOnly.PackageID, prodOnly.ExpiresAt.Add(time.Second))); containsVersion(vs, prodOnly.ID) {
		t.Fatal("past-expiry version served before job ran")
	}
}

func containsVersion(vs []core.Version, id core.ID) bool {
	for _, v := range vs {
		if v.ID == id {
			return true
		}
	}
	return false
}

func testReRequestDoesNotRevive(t *testing.T, h *harness) {
	v := h.approve("1.0.0", "prod", "staging")
	h.step(v, core.StateApproved, core.StateExpired)
	h.step(v, core.StateExpired, core.StateRequested)
	h.step(v, core.StateRequested, core.StateQuarantined)
	h.step(v, core.StateQuarantined, core.StateApproved)
	if vs := must(h.cat.ApprovedVersions(ctx, "prod", v.PackageID, t0)); len(vs) != 0 {
		t.Fatalf("old feed approval revived: %v", vs)
	}
}

func testRevokedTerminal(t *testing.T, h *harness) {
	v := h.approve("1.0.0", "prod")
	h.step(v, core.StateApproved, core.StateRevoked)
	if h.served(v, "prod") {
		t.Fatal("revoked version served")
	}
	for _, to := range core.AllStates() {
		_, err := h.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: core.StateRevoked, To: to, Actor: reviewer})
		if !errors.Is(err, core.ErrInvalidTransition) {
			t.Fatalf("revoked -> %s: %v", to, err)
		}
	}
	req := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"sandbox"},
		Items: []core.RequestItem{{VersionID: v.ID}}}))
	d := must(h.cat.RecordDecision(ctx, core.Decision{RequestItemID: req.Items[0].ID, VersionID: v.ID,
		Kind: core.DecisionApprove, Decider: reviewer, Feeds: []string{"sandbox"}}))
	err := h.cat.ApproveInFeed(ctx, core.FeedApproval{FeedID: h.feeds["sandbox"].ID, VersionID: v.ID, DecisionID: d.ID})
	if !errors.Is(err, core.ErrNotApproved) {
		t.Fatalf("err = %v", err)
	}
}

func testApprovalFlow(t *testing.T, h *harness) {
	v := h.approve("1.0.0", "prod")
	dg := core.Digest("sha256:" + strings.Repeat("e", 64))
	fd := core.Digest("sha256:" + strings.Repeat("f", 64))
	ok(t, h.cat.PinDigest(ctx, v.ID, dg, 1))
	ok(t, h.cat.PutFiles(ctx, v.ID, []core.VersionFile{{Path: "x", Digest: fd, Size: 1}}))
	for _, d := range []core.Digest{dg, fd} {
		if got := must(h.cat.IsServable(ctx, "prod", d, t0)); !got {
			t.Fatalf("%s not servable in prod", d)
		}
		if got := must(h.cat.IsServable(ctx, "staging", d, t0)); got {
			t.Fatalf("%s servable in staging", d)
		}
	}
	if got := must(h.cat.ApprovedVersions(ctx, "prod", v.PackageID, t0)); len(got) != 1 {
		t.Fatalf("approved = %v", got)
	}
	vs, _, err := h.cat.ListVersions(ctx, core.VersionFilter{PackageID: v.PackageID, Feed: "prod"})
	ok(t, err)
	if len(vs) != 1 {
		t.Fatalf("feed filter = %v", vs)
	}
	prod := h.feeds["prod"].ID
	ok(t, h.cat.RevokeInFeed(ctx, prod, v.ID, t0))
	if got := must(h.cat.IsServable(ctx, "prod", dg, t0)); got {
		t.Fatal("servable after feed revoke")
	}
	if err = h.cat.RevokeInFeed(ctx, prod, v.ID, t0); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("second revoke err = %v", err)
	}
	if vs := must(h.cat.GetVersionByID(ctx, v.ID)); vs.State != core.StateApproved {
		t.Fatalf("feed revoke changed global state: %s", vs.State)
	}
	want := "[version.transition request.create version.transition decision.approve version.transition feed.approve version.pin version.files feed.revoke]"
	if a := fmt.Sprint(h.audit.actions()); a != want {
		t.Fatalf("audit = %s\nwant %s", a, want)
	}
}

func testBatchItems(t *testing.T, h *harness) {
	a, b := h.version("1.0.0"), h.version("1.0.1")
	h.step(a, core.StateDiscovered, core.StateRequested)
	h.step(b, core.StateDiscovered, core.StateRequested)
	req := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Reason: "need it", Feeds: []string{"staging", "prod"},
		Items: []core.RequestItem{{VersionID: a.ID}, {Key: core.VersionKey{Ref: b.Ref, Version: "1.0.1"}}}}))
	if len(req.Items) != 2 || req.Status != core.RequestOpen || req.Items[1].VersionID != b.ID {
		t.Fatalf("request = %+v", req)
	}
	if _, err := h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"nope"},
		Items: []core.RequestItem{{VersionID: a.ID}}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("unknown feed err = %v", err)
	}
	if _, err := h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"},
		Items: []core.RequestItem{{VersionID: a.ID}, {VersionID: a.ID}}}); !errors.Is(err, core.ErrAlreadyExists) {
		t.Fatalf("duplicate item err = %v", err)
	}
	if h.count(`SELECT count(*) FROM requests`) != 1 {
		t.Fatal("failed CreateRequest left a request behind")
	}

	until := t0.Add(time.Hour)
	if err := h.cat.SetItemOutcome(ctx, req.Items[0].ID, core.Outcome{Kind: core.OutcomeHold}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("hold without until: %v", err)
	}
	ok(t, h.cat.SetItemOutcome(ctx, req.Items[0].ID, core.Outcome{Kind: core.OutcomeHold, Until: &until, Reasons: []string{"too young"}}))
	ok(t, h.cat.SetItemOutcome(ctx, req.Items[1].ID, core.Outcome{Kind: core.OutcomeNeedsReview}))
	if err := h.cat.SetItemOutcome(ctx, 9999, core.Outcome{Kind: core.OutcomeReject}); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}

	self := core.Decision{RequestItemID: req.Items[0].ID, VersionID: a.ID, Kind: core.DecisionApprove, Decider: requester, Feeds: []string{"prod"}}
	if _, err := h.cat.RecordDecision(ctx, self); !errors.Is(err, core.ErrSelfApproval) {
		t.Fatalf("self approval err = %v", err)
	}
	notInReq := core.Decision{RequestItemID: req.Items[0].ID, VersionID: a.ID, Kind: core.DecisionApprove, Decider: reviewer, Feeds: []string{"sandbox"}}
	if _, err := h.cat.RecordDecision(ctx, notInReq); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("feed outside request err = %v", err)
	}
	if _, err := h.cat.RecordDecision(ctx, core.Decision{VersionID: a.ID, Kind: core.DecisionPromotion, Decider: reviewer}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("promotion via RecordDecision err = %v", err)
	}
	if got := must(h.cat.GetRequest(ctx, req.ID)); got.Items[0].Status != core.ItemPending {
		t.Fatal("refused decisions changed item status")
	}

	// reject one item, approve the other: items decide independently
	ok2 := core.Decision{RequestItemID: req.Items[1].ID, VersionID: b.ID, Kind: core.DecisionApprove, Decider: reviewer, Feeds: []string{"staging", "prod"}}
	must(h.cat.RecordDecision(ctx, ok2))
	rej := core.Decision{RequestItemID: req.Items[0].ID, VersionID: a.ID, Kind: core.DecisionReject, Decider: reviewer, Reason: "no"}
	must(h.cat.RecordDecision(ctx, rej))
	got := must(h.cat.GetRequest(ctx, req.ID))
	if got.Items[0].Status != core.ItemRejected || got.Items[1].Status != core.ItemApproved {
		t.Fatalf("items = %+v", got.Items)
	}
	// a decided item is final: a late (e.g. policy) decision neither overwrites it nor is recorded
	late := core.Decision{RequestItemID: req.Items[0].ID, VersionID: a.ID, Kind: core.DecisionApprove, Decider: core.SystemPrincipal, Feeds: []string{"prod"}}
	if _, err := h.cat.RecordDecision(ctx, late); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("decision on a decided item: err = %v", err)
	}
	if _, err := h.cat.RecordDecision(ctx, core.Decision{RequestItemID: req.Items[1].ID, VersionID: b.ID, Kind: core.DecisionReject,
		Decider: reviewer, Reason: "changed my mind"}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("reject of an approved item: err = %v", err)
	}
	if got := must(h.cat.GetRequest(ctx, req.ID)); got.Items[0].Status != core.ItemRejected || got.Items[1].Status != core.ItemApproved {
		t.Fatalf("late decisions changed items: %+v", got.Items)
	}
	if o := got.Items[0].Outcome; o == nil || o.Kind != core.OutcomeHold || o.Until == nil || !o.Until.Equal(until) || o.Reasons[0] != "too young" {
		t.Fatalf("outcome = %+v", o)
	}
	ok(t, h.cat.SetRequestStatus(ctx, req.ID, core.RequestDecided))
	if err := h.cat.SetRequestStatus(ctx, 9999, core.RequestDecided); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if got := must(h.cat.GetRequest(ctx, req.ID)); got.Status != core.RequestDecided {
		t.Fatalf("status = %s", got.Status)
	}
	rev := must(h.cat.RecordDecision(ctx, core.Decision{VersionID: b.ID, Kind: core.DecisionRevoke, Decider: reviewer, Reason: "advisory"}))
	ds := must(h.cat.ListDecisions(ctx, b.ID))
	if len(ds) != 2 || ds[1].ID != rev.ID || ds[1].Kind != core.DecisionRevoke {
		t.Fatalf("decisions = %+v", ds)
	}
	want := "[version.transition version.transition request.create decision.approve decision.reject request.status decision.revoke]"
	if a := fmt.Sprint(h.audit.actions()); a != want {
		t.Fatalf("audit = %s\nwant %s", a, want)
	}
}

func testAuditRollback(t *testing.T, h *harness) {
	v := h.version("1.0.0")
	h.audit.failOn = "version.transition"
	before := h.count(`SELECT count(*) FROM audit_events`)
	_, err := h.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: core.StateDiscovered, To: core.StateRequested, Actor: reviewer})
	if err == nil {
		t.Fatal("expected audit failure to fail the transition")
	}
	if h.state(v) != core.StateDiscovered {
		t.Fatalf("state = %s after audit failure", h.state(v))
	}
	if n := h.count(`SELECT count(*) FROM audit_events`); n != before {
		t.Fatalf("audit row survived rollback: %d -> %d", before, n)
	}
	if len(h.audit.actions()) != 1 {
		t.Fatalf("appender should have been called once inside the tx: %v", h.audit.actions())
	}

	h.audit.failOn = ""
	h.step(v, core.StateDiscovered, core.StateRequested)
	h.audit.failOn = "request.create"
	_, err = h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"}, Items: []core.RequestItem{{VersionID: v.ID}}})
	if err == nil || h.count(`SELECT count(*) FROM requests`) != 0 || h.count(`SELECT count(*) FROM request_items`) != 0 {
		t.Fatalf("request survived audit failure (err=%v)", err)
	}

	h.audit.failOn = ""
	req := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"}, Items: []core.RequestItem{{VersionID: v.ID}}}))
	h.audit.failOn = "request.comment"
	if _, err := h.cat.AddComment(ctx, core.Comment{RequestID: req.ID, Author: reviewer, Body: "hi"}); err == nil {
		t.Fatal("comment survived audit failure")
	}
	if h.count(`SELECT count(*) FROM request_comments`) != 0 {
		t.Fatal("comment row left behind")
	}
	h.audit.failOn = ""
	c := must(h.cat.AddComment(ctx, core.Comment{RequestID: req.ID, Author: reviewer, Body: "hi"}))
	if c.ID == 0 || len(must(h.cat.ListComments(ctx, req.ID))) != 1 {
		t.Fatal("comment not stored")
	}
}

func testPagination(t *testing.T, h *harness) {
	for i := range 7 {
		ref := core.PackageRef{Format: core.FormatNPM, Name: fmt.Sprintf("pkg-%d", i)}
		must(h.cat.UpsertPackage(ctx, ref, "u"))
	}
	must(h.cat.UpsertPackage(ctx, core.PackageRef{Format: core.FormatTerraform, Name: "hashicorp/aws"}, "u"))

	var seen []string
	cursor := ""
	pages := 0
	for {
		got, next, err := h.cat.SearchPackages(ctx, core.PackageFilter{Format: core.FormatNPM, Query: "pkg", Page: core.Page{Limit: 3, Cursor: cursor}})
		ok(t, err)
		pages++
		for _, p := range got {
			seen = append(seen, p.Ref.Name)
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if len(seen) != 7 || pages != 3 {
		t.Fatalf("seen %v in %d pages", seen, pages)
	}
	if got, _, _ := h.cat.SearchPackages(ctx, core.PackageFilter{Query: "100%_"}); len(got) != 0 {
		t.Fatalf("wildcards not escaped: %v", got)
	}
	if _, _, err := h.cat.SearchPackages(ctx, core.PackageFilter{Page: core.Page{Cursor: "garbage!"}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("bad cursor err = %v", err)
	}

	p := must(h.cat.UpsertPackage(ctx, core.PackageRef{Format: core.FormatNPM, Name: "many"}, "u"))
	for i := range 5 {
		must(h.cat.DiscoverVersion(ctx, core.Version{Ref: p.Ref, Name: fmt.Sprintf("1.0.%d", i)}))
	}
	h.setState(must(h.cat.GetVersion(ctx, core.VersionKey{Ref: p.Ref, Version: "1.0.4"})), core.StateRejected)
	var names []string
	cursor = ""
	for {
		vs, next, err := h.cat.ListVersions(ctx, core.VersionFilter{PackageID: p.ID, States: []core.VersionState{core.StateDiscovered}, Page: core.Page{Limit: 2, Cursor: cursor}})
		ok(t, err)
		for _, v := range vs {
			names = append(names, v.Name)
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if fmt.Sprint(names) != "[1.0.0 1.0.1 1.0.2 1.0.3]" {
		t.Fatalf("versions = %v", names)
	}

	for range 5 {
		v := h.version("9.9.9")
		must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"}, Items: []core.RequestItem{{VersionID: v.ID}}}))
	}
	other := core.Principal{Subject: "oidc:other"}
	must(h.cat.CreateRequest(ctx, core.Request{Requester: other, Feeds: []string{"prod"}, Items: []core.RequestItem{{VersionID: h.version("9.9.9").ID}}}))
	var ids []core.ID
	cursor = ""
	for {
		rs, next, err := h.cat.ListRequests(ctx, core.RequestFilter{Requester: requester.Subject, Statuses: []core.RequestStatus{core.RequestOpen}, Page: core.Page{Limit: 2, Cursor: cursor}})
		ok(t, err)
		for _, r := range rs {
			ids = append(ids, r.ID)
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if len(ids) != 5 || ids[0] < ids[4] {
		t.Fatalf("request ids = %v (want 5, newest first)", ids)
	}
}

func testScansPullsComments(t *testing.T, h *harness) {
	v := h.version("1.0.0")
	sv := core.ScanVerdict{Scanner: "osv", Status: core.VerdictWarn, Summary: "1 finding", StartedAt: t0, FinishedAt: t0.Add(time.Second),
		Findings: []core.Finding{{ID: "CVE-1", Severity: core.SeverityHigh, Title: "t", FixedIn: "1.0.1"}}}
	ok(t, h.cat.SaveScan(ctx, v.ID, sv))
	got := must(h.cat.ListScans(ctx, v.ID))
	if len(got) != 1 || got[0].Findings[0].Severity != core.SeverityHigh || got[0].Findings[0].FixedIn != "1.0.1" || got[0].Status != core.VerdictWarn {
		t.Fatalf("scans = %+v", got)
	}
	ok(t, h.cat.LogPull(ctx, core.PullRecord{Feed: "prod", VersionID: v.ID, Digest: "sha256:" + core.Digest(strings.Repeat("a", 64)), Served: true}))
	ok(t, h.cat.LogPull(ctx, core.PullRecord{Feed: "prod", Served: false}))
	if h.count(`SELECT count(*) FROM pull_log WHERE served`) != 1 || h.count(`SELECT count(*) FROM pull_log`) != 2 {
		t.Fatal("pull log rows wrong")
	}
	if _, err := h.cat.GetPackage(ctx, core.PackageRef{Format: core.FormatNPM, Name: "missing"}); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if _, err := h.cat.UpsertPackage(ctx, core.PackageRef{Format: "bogus", Name: "x"}, ""); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}

func testSignedScanRoundtrip(t *testing.T, h *harness) {
	v := h.version("1.0.0")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	ok(t, err)
	digest := core.Digest("sha256:" + strings.Repeat("ab", 32))
	in := core.ScanVerdict{Scanner: "osv", Status: core.VerdictWarn, Summary: "s", StartedAt: t0, FinishedAt: t0.Add(time.Second),
		Findings: []core.Finding{{ID: "B", Severity: core.SeverityLow}, {ID: "A", Severity: core.SeverityHigh, Title: "t", URL: "u"}}}
	sv, err := scan.SignVerdict(priv, v.ID, digest, in, t0.Add(2*time.Second))
	ok(t, err)
	ok(t, h.cat.SaveScan(ctx, v.ID, sv))
	got := must(h.cat.ListScans(ctx, v.ID))
	if len(got) != 1 || got[0].VersionID != v.ID || got[0].Digest != digest || got[0].KeyID != scan.KeyID(pub) {
		t.Fatalf("scans = %+v", got)
	}
	ok(t, scan.VerifyVerdict(pub, got[0]))

	for col, val := range map[string]any{"scanner": "other", "status": "pass", "summary": "x",
		"digest": "sha256:" + strings.Repeat("cd", 32), "signed_at": t0.Add(time.Hour)} {
		h.exec(`UPDATE scan_runs SET `+col+` = $1`, val)
		if err := scan.VerifyVerdict(pub, must(h.cat.ListScans(ctx, v.ID))[0]); !errors.Is(err, scan.ErrBadSignature) {
			t.Fatalf("tampered %s verified: %v", col, err)
		}
		h.exec(`DELETE FROM scan_runs`)
		ok(t, h.cat.SaveScan(ctx, v.ID, sv))
	}
	h.exec(`UPDATE findings SET severity = 'critical' WHERE rule_id = 'A'`)
	if err := scan.VerifyVerdict(pub, must(h.cat.ListScans(ctx, v.ID))[0]); !errors.Is(err, scan.ErrBadSignature) {
		t.Fatalf("tampered finding verified: %v", err)
	}

	h.exec(`DELETE FROM scan_runs`)
	ok(t, h.cat.SaveScan(ctx, v.ID, core.ScanVerdict{Scanner: "osv", Status: core.VerdictPass}))
	un := must(h.cat.ListScans(ctx, v.ID))[0]
	if un.Signature != nil || un.KeyID != "" || !un.SignedAt.IsZero() || un.Digest != "" {
		t.Fatalf("unsigned = %+v", un)
	}
}

func testFeedApproverGroups(t *testing.T, h *harness) {
	if g := must(h.cat.GetFeed(ctx, "prod")).ApproverGroups; len(g) != 0 {
		t.Fatalf("default groups = %v", g)
	}
	h.exec(`UPDATE feeds SET approver_groups = '{prod-approvers,sec}' WHERE name = 'prod'`)
	want := []string{"prod-approvers", "sec"}
	if g := must(h.cat.GetFeed(ctx, "prod")).ApproverGroups; fmt.Sprint(g) != fmt.Sprint(want) {
		t.Fatalf("GetFeed groups = %v", g)
	}
	for _, f := range must(h.cat.ListFeeds(ctx)) {
		if (f.Name == "prod") != (len(f.ApproverGroups) == 2) {
			t.Fatalf("ListFeeds %s groups = %v", f.Name, f.ApproverGroups)
		}
	}
}

func testOutcomeRuleIDsExpiry(t *testing.T, h *harness) {
	a := h.version("1.0.0")
	req := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"},
		Items: []core.RequestItem{{VersionID: a.ID}}}))
	exp := t0.Add(24 * time.Hour)
	ok(t, h.cat.SetItemOutcome(ctx, req.Items[0].ID, core.Outcome{Kind: core.OutcomeAutoApprove, ExpiresAt: &exp,
		RuleIDs: []string{"r1", "r2"}, Reasons: []string{"ok"}}))
	o := must(h.cat.GetRequest(ctx, req.ID)).Items[0].Outcome
	if o == nil || o.ExpiresAt == nil || !o.ExpiresAt.Equal(exp) || fmt.Sprint(o.RuleIDs) != "[r1 r2]" {
		t.Fatalf("outcome = %+v", o)
	}
	ok(t, h.cat.SetItemOutcome(ctx, req.Items[0].ID, core.Outcome{Kind: core.OutcomeNeedsReview}))
	o = must(h.cat.GetRequest(ctx, req.ID)).Items[0].Outcome
	if o.ExpiresAt != nil || len(o.RuleIDs) != 0 {
		t.Fatalf("outcome not overwritten: %+v", o)
	}
}

func (f *fakeAudit) last(action string) core.AuditEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.calls) - 1; i >= 0; i-- {
		if f.calls[i].Action == action {
			return f.calls[i]
		}
	}
	return core.AuditEvent{}
}

func testAliasHistory(t *testing.T, h *harness) {
	a, b := h.version("1.0.0"), h.version("2.0.0")
	da := core.Digest("sha256:" + strings.Repeat("a", 64))
	ok(t, h.cat.PinDigest(ctx, a.ID, da, 1))
	set := func(alias string, v core.Version) {
		ok(t, h.cat.SetAlias(ctx, core.VersionAlias{PackageID: v.PackageID, Alias: alias, VersionID: v.ID}))
	}
	set("latest", a)
	h.now = t0.Add(time.Hour)
	set("stable", a)
	set("latest", a)
	h.now = t0.Add(2 * time.Hour)
	set("latest", b)
	moves := 0
	for _, act := range h.audit.actions() {
		if act == "version.alias" {
			moves++
		}
	}
	if moves != 3 {
		t.Fatalf("version.alias events = %d, want 3 (re-observing latest->a is not a move)", moves)
	}

	got := must(h.cat.ListAliases(ctx, a.PackageID))
	want := []core.VersionAlias{{PackageID: a.PackageID, Alias: "latest", VersionID: b.ID}, {PackageID: a.PackageID, Alias: "stable", VersionID: a.ID}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("aliases = %v, want %v", got, want)
	}
	if got := must(h.cat.ListAliases(ctx, a.PackageID+100)); len(got) != 0 {
		t.Fatalf("other package aliases = %v", got)
	}

	hist := must(h.cat.AliasHistory(ctx, a.PackageID, "latest"))
	if len(hist) != 2 {
		t.Fatalf("history = %+v", hist)
	}
	if o := hist[0]; o.VersionID != b.ID || o.VersionName != "2.0.0" || o.Digest != "" || !o.FirstSeen.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("newest = %+v", o)
	}
	if o := hist[1]; o.VersionID != a.ID || o.Digest != da || !o.FirstSeen.Equal(t0) || !o.LastSeen.Equal(t0.Add(time.Hour)) {
		t.Fatalf("older = %+v", o)
	}
	if all := must(h.cat.AliasHistory(ctx, a.PackageID, "")); len(all) != 3 {
		t.Fatalf("all history = %+v", all)
	}
}

func testFeedApprovals(t *testing.T, h *harness) {
	v := h.approve("1.0.0", "staging", "prod")
	if got := must(h.cat.FeedApprovals(ctx, h.version("9.9.9").ID)); len(got) != 0 {
		t.Fatalf("unapproved version rows = %v", got)
	}
	h.now = t0.Add(time.Hour)
	ok(t, h.cat.RevokeInFeed(ctx, h.feeds["staging"].ID, v.ID, time.Time{}))
	got := must(h.cat.FeedApprovals(ctx, v.ID))
	if len(got) != 2 {
		t.Fatalf("approvals = %+v", got)
	}
	byName := map[string]core.FeedApproval{}
	for _, a := range got {
		if a.VersionID != v.ID || a.DecisionID == 0 || a.ApprovedAt.IsZero() || a.FeedID != h.feeds[a.FeedName].ID {
			t.Fatalf("row = %+v", a)
		}
		byName[a.FeedName] = a
	}
	if !byName["prod"].Active() {
		t.Fatalf("prod = %+v", byName["prod"])
	}
	if s := byName["staging"]; s.Active() || !s.RevokedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("staging = %+v", s)
	}
}

func testRequestByItem(t *testing.T, h *harness) {
	a, b := h.version("1.0.0"), h.version("1.0.1")
	req := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"},
		Items: []core.RequestItem{{VersionID: a.ID}, {VersionID: b.ID}}}))
	for _, it := range req.Items {
		got := must(h.cat.GetRequestByItem(ctx, it.ID))
		if got.ID != req.ID || len(got.Items) != 2 {
			t.Fatalf("request by item %d = %+v", it.ID, got)
		}
	}
	if _, err := h.cat.GetRequestByItem(ctx, 99999); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func testFileAndPinAudit(t *testing.T, h *harness) {
	v := h.version("1.0.0")
	dg := core.Digest("sha256:" + strings.Repeat("a", 64))
	url := "https://registry.npmjs.org/lodash/-/lodash-1.0.0.tgz"
	if must(h.cat.DigestReferenced(ctx, dg)) {
		t.Fatal("unpinned digest referenced")
	}
	ok(t, h.cat.PinFile(ctx, v.ID, core.VersionFile{Path: "lodash-1.0.0.tgz", URL: url, Digest: dg, Size: 3}))
	pin := h.audit.last("version.pin")
	if pin.Data["path"] != "lodash-1.0.0.tgz" || pin.Data["url"] != url || pin.Data["digest"] != string(dg) {
		t.Fatalf("version.pin data = %v", pin.Data)
	}
	if !must(h.cat.DigestReferenced(ctx, dg)) {
		t.Fatal("pinned digest not referenced")
	}

	fd := core.Digest("sha256:" + strings.Repeat("b", 64))
	f := core.VersionFile{Path: "lodash-1.0.0.tgz", URL: url, Digest: fd, Size: 3, MediaType: "application/gzip"}
	ok(t, h.cat.PutFiles(ctx, v.ID, []core.VersionFile{f}))
	ev := h.audit.last("version.files")
	files, _ := ev.Data["files"].([]any)
	if ev.Subject != "version:npm:lodash@1.0.0" || len(files) != 1 {
		t.Fatalf("version.files = %+v", ev)
	}
	if m := files[0].(map[string]any); m["path"] != f.Path || m["url"] != url || m["digest"] != string(fd) {
		t.Fatalf("file entry = %v", m)
	}
	before := len(h.audit.actions())
	ok(t, h.cat.PutFiles(ctx, v.ID, []core.VersionFile{f}))
	if len(h.audit.actions()) != before {
		t.Fatal("idempotent PutFiles wrote audit")
	}
	if got := must(h.cat.ListFiles(ctx, v.ID)); len(got) != 1 || got[0].URL != url || got[0].MediaType != f.MediaType {
		t.Fatalf("files = %+v", got)
	}
	if !must(h.cat.DigestReferenced(ctx, fd)) {
		t.Fatal("file digest not referenced")
	}
	pd := core.Digest("sha256:" + strings.Repeat("c", 64))
	ok(t, h.cat.PutProvenance(ctx, v.ID, []core.Provenance{{Kind: core.ProvNPMVersion, Digest: pd, Size: 3}}))
	if !must(h.cat.DigestReferenced(ctx, pd)) {
		t.Fatal("provenance digest not referenced")
	}
}
