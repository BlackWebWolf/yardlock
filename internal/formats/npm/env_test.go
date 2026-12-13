//go:build integration

package npm_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	blobfs "github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

const testKeyID = "SHA256:test-registry-key"

// signingProxy fronts the fake npm registry, adding dist.signatures and /-/npm/v1/keys.
type signingProxy struct {
	*httptest.Server
	priv    *ecdsa.PrivateKey
	wrong   *ecdsa.PrivateKey
	BadSig  bool
	Key     npm.RegistryKey
	keysDoc []byte

	mu     sync.Mutex
	mutate map[string]func(entry map[string]any) // "name@version" -> edit applied before signing
	sigs   map[string]npm.Signature
}

// SetEntry makes the registry serve name@version's packument entry edited by fn.
func (p *signingProxy) SetEntry(name, version string, fn func(entry map[string]any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mutate == nil {
		p.mutate = map[string]func(map[string]any){}
	}
	p.mutate[name+"@"+version] = fn
}

func newSigningProxy(t *testing.T, up *fakeupstream.NPM) *signingProxy {
	t.Helper()
	gen := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	p := &signingProxy{priv: gen(), wrong: gen(), sigs: map[string]npm.Signature{}}
	der, err := x509.MarshalPKIXPublicKey(&p.priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	p.Key = npm.RegistryKey{KeyID: testKeyID, Key: base64.StdEncoding.EncodeToString(der)}
	p.keysDoc, _ = json.Marshal(map[string]any{"keys": []map[string]any{{
		"expires": nil, "keyid": testKeyID, "keytype": "ecdsa-sha2-nistp256", "scheme": "ecdsa-sha2-nistp256", "key": p.Key.Key,
	}}})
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
			p.mu.Lock()
			fn := p.mutate[name+"@"+v]
			p.mu.Unlock()
			if fn != nil {
				fn(raw.(map[string]any))
			}
			d := raw.(map[string]any)["dist"].(map[string]any)
			d["signatures"] = []npm.Signature{p.sign(name + "@" + v + ":" + d["integrity"].(string))}
		}
		out, _ := json.Marshal(doc)
		resp.Body = io.NopCloser(strings.NewReader(string(out)))
		resp.ContentLength = int64(len(out))
		resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
		resp.Header.Del("Etag")
		return nil
	}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/-/npm/v1/keys" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(p.keysDoc)
			return
		}
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

// sign caches good signatures: ECDSA is randomized and a real registry serves one stable signature per version.
func (p *signingProxy) sign(msg string) npm.Signature {
	key := p.priv
	if p.BadSig {
		key = p.wrong
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if s, ok := p.sigs[msg]; ok && !p.BadSig {
		return s
	}
	d := sha256.Sum256([]byte(msg))
	sig, err := ecdsa.SignASN1(rand.Reader, key, d[:])
	if err != nil {
		panic(err)
	}
	s := npm.Signature{KeyID: testKeyID, Sig: base64.StdEncoding.EncodeToString(sig)}
	if !p.BadSig {
		p.sigs[msg] = s
	}
	return s
}

type env struct {
	pool  *pgxpool.Pool
	cat   *catalog.Catalog
	blobs core.BlobStore
	up    *fakeupstream.NPM
	proxy *signingProxy
	ad    *npm.Adapter
	srv   *httptest.Server
}

func newEnv(t *testing.T, tweak func(*env, *npm.Config)) *env {
	t.Helper()
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := catalog.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	blobs, err := blobfs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &env{pool: pool, cat: catalog.New(pool, catalog.WithAudit(audit.AppendTx)), blobs: blobs, up: fakeupstream.NewNPM(t)}
	e.proxy = newSigningProxy(t, e.up)
	mux := http.NewServeMux()
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	cfg := npm.Config{Upstream: e.proxy.URL, BaseURL: e.srv.URL, Keys: []npm.RegistryKey{e.proxy.Key}}
	if tweak != nil {
		tweak(e, &cfg)
	}
	e.ad = npm.New(core.AdapterDeps{Catalog: e.cat, Blobs: blobs, Audit: audit.New(pool), Now: time.Now}, cfg)
	e.ad.Mount(mux)
	return e
}

func (e *env) key(name, version string) core.VersionKey {
	return core.VersionKey{Ref: core.PackageRef{Format: core.FormatNPM, Name: name}, Version: version}
}

// fetchApprove fetches, approves in feed and promotes the blob, as the pipeline would.
func (e *env) fetchApprove(t *testing.T, name, version, feed string) {
	t.Helper()
	k := e.key(name, version)
	if _, err := e.ad.FetchUpstream(context.Background(), k); err != nil {
		t.Fatalf("fetch %s@%s: %v", name, version, err)
	}
	approve(t, e.cat, k.Ref, version, feed)
	v, err := e.cat.GetVersion(context.Background(), k)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.blobs.Promote(context.Background(), v.Digest); err != nil {
		t.Fatal(err)
	}
}

func fixtureTarball(t *testing.T, name, version string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "upstream", "npm", name, version+".tgz"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func approve(t *testing.T, cat *catalog.Catalog, ref core.PackageRef, version, feed string) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	v, err := cat.GetVersion(ctx, core.VersionKey{Ref: ref, Version: version})
	must(err)
	reviewer := core.Principal{Subject: "oidc:reviewer", Kind: core.PrincipalUser}
	requester := core.Principal{Subject: "oidc:requester", Kind: core.PrincipalUser}
	step := func(from, to core.VersionState) {
		t.Helper()
		_, err := cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: from, To: to, Actor: reviewer})
		must(err)
	}
	step(core.StateDiscovered, core.StateRequested)
	req, err := cat.CreateRequest(ctx, core.Request{Requester: requester, Reason: "test", Feeds: []string{feed},
		Items: []core.RequestItem{{VersionID: v.ID}}})
	must(err)
	step(core.StateRequested, core.StateQuarantined)
	d, err := cat.RecordDecision(ctx, core.Decision{RequestItemID: req.Items[0].ID, VersionID: v.ID,
		Kind: core.DecisionApprove, Decider: reviewer, Feeds: []string{feed}})
	must(err)
	step(core.StateQuarantined, core.StateApproved)
	f, err := cat.GetFeed(ctx, feed)
	must(err)
	must(cat.ApproveInFeed(ctx, core.FeedApproval{FeedID: f.ID, VersionID: v.ID, DecisionID: d.ID}))
}
