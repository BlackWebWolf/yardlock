//go:build integration

package raw_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/raw"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

var (
	ctx       = context.Background()
	reviewer  = core.Principal{Subject: "oidc:reviewer", Kind: core.PrincipalUser}
	requester = core.Principal{Subject: "oidc:requester", Kind: core.PrincipalUser}
	t0        = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type env struct {
	t       *testing.T
	pool    *pgxpool.Pool
	cat     *catalog.Catalog
	blobs   *fs.Store
	fetcher *pinning.Fetcher
	feeds   map[string]core.Feed
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	check(t, err)
	t.Cleanup(pool.Close)
	check(t, catalog.Migrate(ctx, pool))
	blobs, err := fs.New(t.TempDir())
	check(t, err)
	cat := catalog.New(pool, catalog.WithAudit(audit.AppendTx), catalog.WithClock(func() time.Time { return t0 }))
	f, err := pinning.New(pinning.Config{Catalog: cat, Blobs: blobs, Audit: audit.New(pool), Registerer: prometheus.NewRegistry()})
	check(t, err)
	e := &env{t: t, pool: pool, cat: cat, blobs: blobs, fetcher: f, feeds: map[string]core.Feed{}}
	feeds, err := cat.ListFeeds(ctx)
	check(t, err)
	for _, fd := range feeds {
		e.feeds[fd.Name] = fd
	}
	return e
}

func (e *env) adapter(arts ...raw.Artifact) *raw.Adapter {
	a, err := raw.New(raw.Config{Artifacts: arts, Fetcher: e.fetcher, BaseURL: "https://yardlock.example"},
		core.AdapterDeps{Catalog: e.cat, Blobs: e.blobs, Now: func() time.Time { return t0 }})
	check(e.t, err)
	return a
}

func (e *env) handler(a *raw.Adapter) http.Handler {
	r := chi.NewRouter()
	a.Mount(r)
	return r
}

// approve promotes every file of the version and walks it to approved in feeds.
func (e *env) approve(k core.VersionKey, feeds ...string) core.Version {
	t := e.t
	v, err := e.cat.GetVersion(ctx, k)
	check(t, err)
	files, err := e.cat.ListFiles(ctx, v.ID)
	check(t, err)
	for _, f := range files {
		check(t, e.blobs.Promote(ctx, f.Digest))
	}
	step := func(from, to core.VersionState) {
		var err error
		v, err = e.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: from, To: to, Actor: reviewer})
		check(t, err)
	}
	step(core.StateDiscovered, core.StateRequested)
	req, err := e.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: feeds, Items: []core.RequestItem{{VersionID: v.ID}}})
	check(t, err)
	step(core.StateRequested, core.StateQuarantined)
	d, err := e.cat.RecordDecision(ctx, core.Decision{RequestItemID: req.Items[0].ID, VersionID: v.ID,
		Kind: core.DecisionApprove, Decider: reviewer, Feeds: feeds})
	check(t, err)
	step(core.StateQuarantined, core.StateApproved)
	for _, name := range feeds {
		check(t, e.cat.ApproveInFeed(ctx, core.FeedApproval{FeedID: e.feeds[name].ID, VersionID: v.ID, DecisionID: d.ID}))
	}
	return v
}

func get(t *testing.T, h http.Handler, path string) (int, []byte, http.Header) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec.Code, rec.Body.Bytes(), rec.Header()
}

func (e *env) blobExists(d core.Digest) bool {
	_, err := e.blobs.Stat(ctx, d)
	return err == nil
}

func fixtureFile(t *testing.T) ([]byte, core.Digest) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "upstream", "files", fakeupstream.FileName))
	check(t, err)
	s := sha256.Sum256(b)
	return b, core.Digest("sha256:" + hex.EncodeToString(s[:]))
}

func checksumArtifact(up *fakeupstream.Files) raw.Artifact {
	return raw.Artifact{
		Package:   "example/tool",
		URL:       up.URL + "/" + fakeupstream.FileName,
		Platforms: []raw.Platform{{OS: "linux", Arch: "amd64"}},
		Checksum:  up.URL + "/" + fakeupstream.FileName + ".sha256",
	}
}

func key(pkg string) core.VersionKey {
	return core.VersionKey{Ref: core.PackageRef{Format: core.FormatRaw, Name: pkg}, Version: "1.0.0"}
}

func TestFetchServeChecksum(t *testing.T) {
	e := newEnv(t)
	body, digest := fixtureFile(t)
	up := fakeupstream.NewFiles(t)
	a := e.adapter(checksumArtifact(up))
	h := e.handler(a)
	k := key("example/tool")
	path := "/prod/raw/example/tool/1.0.0/" + fakeupstream.FileName

	uv, err := a.FetchUpstream(ctx, k)
	check(t, err)
	if len(uv.Files) != 1 || uv.Files[0].Digest != digest || uv.Files[0].Size != int64(len(body)) {
		t.Fatalf("files = %+v", uv.Files)
	}
	v, err := e.cat.GetVersion(ctx, k)
	check(t, err)
	files, err := e.cat.ListFiles(ctx, v.ID)
	check(t, err)
	if len(files) != 1 || files[0].Digest != digest || files[0].Size != int64(len(body)) {
		t.Fatalf("pinned files = %+v", files)
	}
	check(t, e.fetcher.VerifyServe(ctx, v.ID, digest))
	_, err = a.FetchUpstream(ctx, k)
	check(t, err)

	code, msg, hdr := get(t, h, path)
	if code != 404 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain") ||
		!strings.HasPrefix(hdr.Get("X-Yardlock-Request-URL"), "https://yardlock.example/requests/new?") ||
		!bytes.Contains(msg, []byte(hdr.Get("X-Yardlock-Request-URL"))) {
		t.Fatalf("unapproved = %d %s %v", code, msg, hdr)
	}

	e.approve(k, "prod")
	code, got, _ := get(t, h, path)
	if code != 200 || !bytes.Equal(got, body) {
		t.Fatalf("approved = %d, %d bytes want %d", code, len(got), len(body))
	}
	if code, _, _ := get(t, h, path+"?sha256="+strings.ToUpper(strings.TrimPrefix(string(digest), "sha256:"))); code != 200 {
		t.Fatalf("matching sha256 = %d", code)
	}
	code, msg, _ = get(t, h, path+"?sha256="+strings.Repeat("0", 64))
	if code != 409 || !strings.Contains(string(msg), string(digest)) {
		t.Fatalf("mismatching sha256 = %d %s", code, msg)
	}
	if code, _, _ := get(t, h, path+"?sha256=zz"); code != 400 {
		t.Fatalf("bad sha256 = %d", code)
	}
	for _, p := range []string{
		"/staging/raw/example/tool/1.0.0/" + fakeupstream.FileName,
		"/prod/raw/example/tool/2.0.0/" + fakeupstream.FileName,
		"/prod/raw/example/tool/1.0.0/other",
		"/prod/raw/example/nope/1.0.0/" + fakeupstream.FileName,
	} {
		if code, _, _ := get(t, h, p); code != 404 {
			t.Fatalf("GET %s = %d", p, code)
		}
	}
	var served int
	check(t, e.pool.QueryRow(ctx, `SELECT count(*) FROM pull_log WHERE served`).Scan(&served))
	if served != 2 {
		t.Fatalf("served pulls = %d", served)
	}
}

func TestChecksumMismatchRefused(t *testing.T) {
	e := newEnv(t)
	_, digest := fixtureFile(t)
	up := fakeupstream.NewFiles(t)
	up.SetTampered(true)
	a := e.adapter(checksumArtifact(up))

	_, err := a.FetchUpstream(ctx, key("example/tool"))
	if !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("err = %v", err)
	}
	if e.blobExists(digest) {
		t.Fatal("expected blob exists")
	}
}

type signedUpstream struct {
	srv    *httptest.Server
	pubKey string
	body   []byte
	sums   []byte
	sig    []byte
}

func armoredPublic(t *testing.T, ent *openpgp.Entity) string {
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	check(t, err)
	check(t, ent.Serialize(w))
	check(t, w.Close())
	return buf.String()
}

func newSignedUpstream(t *testing.T, signer *openpgp.Entity, shown *openpgp.Entity, name string, sumAlgo string) *signedUpstream {
	t.Helper()
	u := &signedUpstream{body: []byte("#!/bin/sh\necho signed tool\n"), pubKey: armoredPublic(t, shown)}
	switch sumAlgo {
	case "sha512":
		s := sha512.Sum512(u.body)
		u.sums = []byte(hex.EncodeToString(s[:]) + "  " + name + "\n")
	default:
		s := sha256.Sum256(u.body)
		u.sums = []byte(hex.EncodeToString(s[:]) + "  " + name + "\n")
	}
	var sig bytes.Buffer
	check(t, openpgp.ArmoredDetachSign(&sig, signer, bytes.NewReader(u.sums), nil))
	u.sig = sig.Bytes()
	mux := http.NewServeMux()
	mux.HandleFunc("/"+name, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(u.body) })
	mux.HandleFunc("/SUMS", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(u.sums) })
	mux.HandleFunc("/SUMS.sig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(u.sig) })
	u.srv = httptest.NewServer(mux)
	t.Cleanup(u.srv.Close)
	return u
}

func (u *signedUpstream) artifact(name string) raw.Artifact {
	return raw.Artifact{
		Package: "example/signed", URL: u.srv.URL + "/" + name, Platforms: []raw.Platform{{OS: "linux", Arch: "amd64"}},
		Checksum: u.srv.URL + "/SUMS", Signature: u.srv.URL + "/SUMS.sig", PublisherKey: u.pubKey,
	}
}

func newEntity(t *testing.T) *openpgp.Entity {
	ent, err := openpgp.NewEntity("publisher", "", "pub@example.test", nil)
	check(t, err)
	return ent
}

func TestSignedChecksum(t *testing.T) {
	e := newEnv(t)
	pub := newEntity(t)
	u := newSignedUpstream(t, pub, pub, "tool.bin", "sha256")
	a := e.adapter(u.artifact("tool.bin"))
	uv, err := a.FetchUpstream(ctx, key("example/signed"))
	check(t, err)
	if len(uv.Files) != 1 || !e.blobExists(uv.Files[0].Digest) {
		t.Fatalf("files = %+v", uv.Files)
	}
}

func TestBadSignatureRefused(t *testing.T) {
	e := newEnv(t)
	pinned, attacker := newEntity(t), newEntity(t)
	u := newSignedUpstream(t, attacker, pinned, "tool.bin", "sha256")
	a := e.adapter(u.artifact("tool.bin"))

	_, err := a.FetchUpstream(ctx, key("example/signed"))
	if !errors.Is(err, raw.ErrSignature) {
		t.Fatalf("err = %v", err)
	}
	s := sha256.Sum256(u.body)
	if e.blobExists(core.Digest("sha256:" + hex.EncodeToString(s[:]))) {
		t.Fatal("blob stored despite bad signature")
	}
	v, err := e.cat.GetVersion(ctx, key("example/signed"))
	check(t, err)
	if files, _ := e.cat.ListFiles(ctx, v.ID); len(files) != 0 {
		t.Fatalf("files recorded: %+v", files)
	}
}

func TestSHA512Checksum(t *testing.T) {
	e := newEnv(t)
	pub := newEntity(t)
	u := newSignedUpstream(t, pub, pub, "tool.bin", "sha512")
	a := e.adapter(u.artifact("tool.bin"))
	if _, err := a.FetchUpstream(ctx, key("example/signed")); err != nil {
		t.Fatal(err)
	}
	u.body = []byte("tampered")
	if _, err := e.adapter(u.artifact("tool.bin")).FetchUpstream(ctx, core.VersionKey{Ref: key("example/signed").Ref, Version: "1.0.1"}); !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("err = %v", err)
	}
}

func TestSHA512FailedVerifyLeavesNoPin(t *testing.T) {
	e := newEnv(t)
	pub := newEntity(t)
	u := newSignedUpstream(t, pub, pub, "tool.bin", "sha512")
	a := e.adapter(u.artifact("tool.bin"))
	k := key("example/signed")
	genuine := u.body

	u.body = []byte("tampered")
	if _, err := a.FetchUpstream(ctx, k); !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("err = %v", err)
	}
	v, err := e.cat.GetVersion(ctx, k)
	check(t, err)
	if files, _ := e.cat.ListFiles(ctx, v.ID); len(files) != 0 || v.Digest != "" {
		t.Fatalf("pinned after failed verify: %+v %q", files, v.Digest)
	}

	u.body = genuine
	uv, err := a.FetchUpstream(ctx, k)
	check(t, err)
	if len(uv.Files) != 1 || uv.Files[0].Size != int64(len(genuine)) {
		t.Fatalf("files = %+v", uv.Files)
	}
	files, err := e.cat.ListFiles(ctx, v.ID)
	check(t, err)
	if len(files) != 1 || files[0].Size != int64(len(genuine)) {
		t.Fatalf("pinned files = %+v", files)
	}
}
