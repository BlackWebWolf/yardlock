//go:build integration

package provenance_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
	"github.com/BlackWebWolf/yardlock/internal/formats/raw"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform/upstream"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/provenance"
	"github.com/BlackWebWolf/yardlock/internal/scan/integrity"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

var ctx = context.Background()

type env struct {
	t       *testing.T
	pool    *pgxpool.Pool
	cat     *catalog.Catalog
	root    string
	blobs   *fs.Store
	store   *provenance.Store
	keys    *provenance.KeyStore
	deps    core.AdapterDeps
	scanner *integrity.Scanner
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	check(t, err)
	t.Cleanup(pool.Close)
	check(t, catalog.Migrate(ctx, pool))
	root := t.TempDir()
	blobs, err := fs.New(root)
	check(t, err)
	cat := catalog.New(pool, catalog.WithAudit(audit.AppendTx))
	e := &env{t: t, pool: pool, cat: cat, root: root, blobs: blobs,
		store: provenance.New(cat, blobs), keys: provenance.NewKeyStore(cat)}
	e.deps = core.AdapterDeps{Catalog: cat, Blobs: blobs, Audit: audit.New(pool), Now: time.Now}
	e.scanner = integrity.New(integrity.Config{Source: e.store})
	return e
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// scan runs the integrity scanner over the pinned files of k, pinning the first file if the adapter did not.
func (e *env) scan(k core.VersionKey) core.ScanVerdict {
	t := e.t
	v, err := e.cat.GetVersion(ctx, k)
	check(t, err)
	files, err := e.cat.ListFiles(ctx, v.ID)
	check(t, err)
	if v.Digest == "" {
		check(t, e.cat.PinFile(ctx, v.ID, files[0]))
		v, err = e.cat.GetVersion(ctx, k)
		check(t, err)
	}
	art := core.Artifact{Version: v, Files: files, Open: func(ctx context.Context, f core.VersionFile) (io.ReadCloser, error) {
		rc, _, err := e.blobs.Get(ctx, core.ZoneQuarantine, f.Digest)
		return rc, err
	}}
	verdict, err := e.scanner.Scan(ctx, art)
	check(t, err)
	return verdict
}

func (e *env) wantStatus(k core.VersionKey, st core.VerdictStatus) {
	e.t.Helper()
	if v := e.scan(k); v.Status != st {
		e.t.Fatalf("%s: status %s (%s), want %s: %+v", k, v.Status, v.Summary, st, v.Findings)
	}
}

func (e *env) provenance(k core.VersionKey) []core.Provenance {
	v, err := e.cat.GetVersion(ctx, k)
	check(e.t, err)
	rows, err := e.cat.ListProvenance(ctx, v.ID)
	check(e.t, err)
	return rows
}

func kinds(rows []core.Provenance) map[core.ProvenanceKind]int {
	m := map[core.ProvenanceKind]int{}
	for _, r := range rows {
		m[r.Kind]++
	}
	return m
}

// tamper rewrites the blob behind a provenance row in place.
func (e *env) tamper(rows []core.Provenance, kind core.ProvenanceKind) {
	for _, r := range rows {
		if r.Kind != kind {
			continue
		}
		key, err := blob.Key(core.ZoneQuarantine, r.Digest)
		check(e.t, err)
		p := filepath.Join(e.root, filepath.FromSlash(key))
		b, err := os.ReadFile(p)
		check(e.t, err)
		b[len(b)/2] ^= 1
		check(e.t, os.WriteFile(p, b, 0o600))
		return
	}
	e.t.Fatalf("no %s row", kind)
}

func auditActions(t *testing.T, pool *pgxpool.Pool, action string) int {
	t.Helper()
	var n int
	check(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = $1`, action).Scan(&n))
	return n
}

func TestTerraformIngest(t *testing.T) {
	e := newEnv(t)
	fake := fakeupstream.NewTerraform(t)
	cl := upstream.New(fake.URL, e.keys)
	ad := terraform.New(terraform.Config{Upstream: cl, Provenance: e.store}, e.deps)
	ref := core.PackageRef{Format: core.FormatTerraform, Name: fakeupstream.TerraformNamespace + "/" + fakeupstream.TerraformType}
	k := core.VersionKey{Ref: ref, Version: "1.0.0"}

	uv, err := ad.FetchUpstream(ctx, k)
	check(t, err)
	v, err := e.cat.GetVersion(ctx, k)
	check(t, err)
	check(t, e.cat.PutFiles(ctx, v.ID, uv.Files))

	rows := e.provenance(k)
	if got := kinds(rows); got[core.ProvTFShasums] != 1 || got[core.ProvTFShasumsSig] != 1 || got[core.ProvTFSigningKey] != 1 {
		t.Fatalf("provenance rows = %v", got)
	}
	for _, r := range rows {
		if r.SourceURL == "" || r.FetchedAt.IsZero() || r.Digest == "" {
			t.Fatalf("incomplete row %+v", r)
		}
	}
	if n := auditActions(t, e.pool, "version.provenance"); n != 1 {
		t.Fatalf("version.provenance events = %d", n)
	}
	pinned, err := e.cat.SigningKeys(ctx, fakeupstream.TerraformNamespace)
	check(t, err)
	if len(pinned) != 1 || pinned[0].KeyDigest == "" {
		t.Fatalf("pinned keys = %+v", pinned)
	}

	e.wantStatus(k, core.VerdictPass)

	e.tamper(rows, core.ProvTFShasums)
	e.wantStatus(k, core.VerdictFail)
}

func TestTerraformTamperedKeyBlob(t *testing.T) {
	e := newEnv(t)
	fake := fakeupstream.NewTerraform(t)
	ad := terraform.New(terraform.Config{Upstream: upstream.New(fake.URL, e.keys), Provenance: e.store}, e.deps)
	k := core.VersionKey{Ref: core.PackageRef{Format: core.FormatTerraform,
		Name: fakeupstream.TerraformNamespace + "/" + fakeupstream.TerraformType}, Version: "1.0.0"}
	uv, err := ad.FetchUpstream(ctx, k)
	check(t, err)
	v, err := e.cat.GetVersion(ctx, k)
	check(t, err)
	check(t, e.cat.PutFiles(ctx, v.ID, uv.Files))
	e.tamper(e.provenance(k), core.ProvTFShasumsSig)
	e.wantStatus(k, core.VerdictFail)
}

func TestKeyStorePersistsAndAcceptKey(t *testing.T) {
	e := newEnv(t)
	fake := fakeupstream.NewTerraform(t)
	fetch := func(ks upstream.KeyStore, version string) error {
		ad := terraform.New(terraform.Config{Upstream: upstream.New(fake.URL, ks)}, e.deps)
		_, err := ad.FetchUpstream(ctx, core.VersionKey{Ref: core.PackageRef{Format: core.FormatTerraform,
			Name: fakeupstream.TerraformNamespace + "/" + fakeupstream.TerraformType}, Version: version})
		return err
	}
	check(t, fetch(e.keys, "1.0.0"))

	// A new store instance sees the pinned key and refuses the rotated one.
	fresh := provenance.NewKeyStore(e.cat)
	var changed *upstream.ErrSigningKeyChanged
	if err := fetch(fresh, "2.0.0"); !errors.As(err, &changed) || changed.Namespace != fakeupstream.TerraformNamespace || len(changed.Old) != 1 {
		t.Fatalf("rotated key err = %v", err)
	}
	check(t, fetch(fresh, "1.1.0"))

	if err := fresh.AcceptKey(ctx, fakeupstream.TerraformNamespace, changed.New[0], "", "x"); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("accept without actor = %v", err)
	}
	if err := fresh.AcceptKey(ctx, fakeupstream.TerraformNamespace, changed.New[0], "oidc:ops", "announced in security advisory, verified out of band"); err != nil {
		t.Fatal(err)
	}
	check(t, fetch(provenance.NewKeyStore(e.cat), "2.0.0"))

	keys, err := e.cat.SigningKeys(ctx, fakeupstream.TerraformNamespace)
	check(t, err)
	if len(keys) != 2 || keys[0].AcceptedBy != "" || keys[1].AcceptedBy != "oidc:ops" || keys[1].Reason == "" {
		t.Fatalf("keys = %+v", keys)
	}
	if n := auditActions(t, e.pool, "signing_key.accept"); n != 1 {
		t.Fatalf("signing_key.accept events = %d", n)
	}
	if n := auditActions(t, e.pool, "signing_key.first_seen"); n != 1 {
		t.Fatalf("signing_key.first_seen events = %d", n)
	}
	var actor, data string
	check(t, e.pool.QueryRow(ctx, `SELECT actor, data::text FROM audit_events WHERE action = 'signing_key.accept'`).Scan(&actor, &data))
	if actor != "oidc:ops" || !strings.Contains(data, changed.New[0]) {
		t.Fatalf("audit actor %q data %s", actor, data)
	}
	if err := e.cat.AcceptSigningKey(ctx, fakeupstream.TerraformNamespace, changed.New[0], "oidc:ops", "again"); err != nil {
		t.Fatal(err)
	}
	if n := auditActions(t, e.pool, "signing_key.accept"); n != 1 {
		t.Fatalf("repeat accept audited again: %d", n)
	}
}

// registry fronts the fake npm registry with dist.signatures and /-/npm/v1/keys.
type registry struct {
	*httptest.Server
	key npm.RegistryKey
}

func newRegistry(t *testing.T, up *fakeupstream.NPM) *registry {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	check(t, err)
	r := &registry{key: npm.RegistryKey{KeyID: "SHA256:test", Key: base64.StdEncoding.EncodeToString(der)}}
	target, _ := url.Parse(up.URL)
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.ModifyResponse = func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK || strings.Contains(resp.Request.URL.Path, "/-/") {
			return nil
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			return err
		}
		name, _ := doc["name"].(string)
		versions, _ := doc["versions"].(map[string]any)
		for v, raw := range versions {
			d := raw.(map[string]any)["dist"].(map[string]any)
			sum := sha256.Sum256([]byte(name + "@" + v + ":" + d["integrity"].(string)))
			sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
			if err != nil {
				return err
			}
			d["signatures"] = []npm.Signature{{KeyID: r.key.KeyID, Sig: base64.StdEncoding.EncodeToString(sig)}}
		}
		out, _ := json.Marshal(doc)
		resp.Body = io.NopCloser(strings.NewReader(string(out)))
		resp.ContentLength = int64(len(out))
		resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
		resp.Header.Del("Etag")
		return nil
	}
	r.Server = httptest.NewServer(rp)
	t.Cleanup(r.Close)
	return r
}

func TestNPMIngest(t *testing.T) {
	e := newEnv(t)
	up := fakeupstream.NewNPM(t)
	reg := newRegistry(t, up)
	ad := npm.New(e.deps, npm.Config{Upstream: reg.URL, BaseURL: "https://yardlock.example",
		Keys: []npm.RegistryKey{reg.key}, Provenance: e.store})
	k := core.VersionKey{Ref: core.PackageRef{Format: core.FormatNPM, Name: "tiny-a"}, Version: "2.0.0"}

	_, err := ad.FetchUpstream(ctx, k)
	check(t, err)
	rows := e.provenance(k)
	if got := kinds(rows); got[core.ProvNPMVersion] != 1 || got[core.ProvNPMRegistryKeys] != 1 {
		t.Fatalf("provenance rows = %v", got)
	}
	e.wantStatus(k, core.VerdictPass)

	e.tamper(rows, core.ProvNPMVersion)
	if v := e.scan(k); v.Status == core.VerdictPass {
		t.Fatalf("tampered packument entry passed: %+v", v)
	}
}

func TestRawIngest(t *testing.T) {
	e := newEnv(t)
	up := fakeupstream.NewFiles(t)
	f, err := pinning.New(pinning.Config{Catalog: e.cat, Blobs: e.blobs, Audit: e.deps.Audit, Registerer: nil})
	check(t, err)
	ad, err := raw.New(raw.Config{
		Artifacts: []raw.Artifact{{
			Package: "example/tool", URL: up.URL + "/" + fakeupstream.FileName,
			Platforms: []raw.Platform{{OS: "linux", Arch: "amd64"}},
			Checksum:  up.URL + "/" + fakeupstream.FileName + ".sha256",
		}},
		Fetcher: f, Provenance: e.store,
	}, e.deps)
	check(t, err)
	k := core.VersionKey{Ref: core.PackageRef{Format: core.FormatRaw, Name: "example/tool"}, Version: "1.0.0"}

	_, err = ad.FetchUpstream(ctx, k)
	check(t, err)
	rows := e.provenance(k)
	if got := kinds(rows); got[core.ProvRawChecksum] != 1 || len(got) != 1 || rows[0].Name != fakeupstream.FileName {
		t.Fatalf("provenance rows = %+v", rows)
	}
	e.wantStatus(k, core.VerdictPass)

	e.tamper(rows, core.ProvRawChecksum)
	e.wantStatus(k, core.VerdictFail)
}
