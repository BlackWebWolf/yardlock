//go:build integration

package oci_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/blob"
	blobfs "github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/oci"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

var (
	ctx       = context.Background()
	reviewer  = core.Principal{Subject: "oidc:reviewer", Kind: core.PrincipalUser}
	requester = core.Principal{Subject: "oidc:requester", Kind: core.PrincipalUser}
)

type tagCatalog struct {
	*catalog.Catalog
	pool *pgxpool.Pool
}

func (c tagCatalog) ListAliases(ctx context.Context, id core.ID) ([]core.VersionAlias, error) {
	rows, err := c.pool.Query(ctx, `SELECT package_id, alias, version_id FROM version_aliases WHERE package_id = $1`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[core.VersionAlias])
}

type env struct {
	t     *testing.T
	cat   tagCatalog
	blobs core.BlobStore
	feeds map[string]core.Feed
	srv   *httptest.Server
	// authSrv serves the same catalog behind the Docker token handshake; token is a valid ylk_ API token.
	authSrv *httptest.Server
	token   string
	// presignSrv redirects blob GETs through presignStore.
	presignSrv *httptest.Server
}

// presignStore hands out URLs for approved blobs only, as the S3 store does.
type presignStore struct{ core.BlobStore }

func (p presignStore) PresignGet(ctx context.Context, d core.Digest, ttl time.Duration) (string, error) {
	info, err := p.Stat(ctx, d)
	if err != nil {
		return "", err
	}
	if info.Zone != core.ZoneApproved {
		return "", core.ErrNotFound
	}
	key, err := blob.Key(core.ZoneApproved, d)
	if err != nil {
		return "", err
	}
	return "https://s3.test/blobs/" + key + "?X-Amz-Expires=" + itoa(int(ttl.Seconds())), nil
}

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

func newEnv(t *testing.T) *env {
	t.Helper()
	dsn := testutil.StartPostgres(t)
	pool, err := pgxpool.New(ctx, dsn)
	ok(t, err)
	t.Cleanup(pool.Close)
	ok(t, catalog.Migrate(ctx, pool))
	e := &env{t: t, cat: tagCatalog{catalog.New(pool), pool}, feeds: map[string]core.Feed{}}
	bs, err := blobfs.New(t.TempDir())
	ok(t, err)
	e.blobs = bs
	for _, f := range must(e.cat.ListFeeds(ctx)) {
		e.feeds[f.Name] = f
	}
	deps := core.AdapterDeps{
		Catalog: e.cat,
		Blobs:   e.blobs,
		RequestURL: func(feed string, k core.VersionKey) string {
			return "https://yardlock.test/request?feed=" + feed + "&pkg=" + k.Ref.Name + "&version=" + k.Version
		},
	}
	serve := func(opts ...oci.Option) *httptest.Server {
		return e.serveWith(deps, opts...)
	}
	e.srv = serve()
	pdeps := deps
	pdeps.Blobs = presignStore{e.blobs}
	e.presignSrv = e.serveWith(pdeps, oci.WithPresign(time.Minute))
	tokens := auth.NewMemTokenStore()
	e.token = must(auth.GenerateToken())
	ok(t, tokens.Put(ctx, auth.TokenRecord{Hash: auth.HashToken(e.token), Principal: core.Principal{Subject: "token:ci"}}))
	e.authSrv = serve(oci.WithAuth(oci.AuthConfig{Verifier: &auth.Authenticator{Tokens: tokens}, Key: []byte(strings.Repeat("k", 32))}))
	return e
}

func (e *env) serveWith(deps core.AdapterDeps, opts ...oci.Option) *httptest.Server {
	mux := http.NewServeMux()
	oci.New(deps, nil, opts...).Mount(mux)
	srv := httptest.NewServer(mux)
	e.t.Cleanup(srv.Close)
	return srv
}

type seeded struct {
	version core.Version
	digest  string
	layers  []string
}

// seed registers an image or index as a version of repo; approved ones are promoted and approved in prod.
func (e *env) seed(repo string, img any, tags []string, approve bool) seeded {
	return e.seedBlobs(repo, img, tags, approve, approve)
}

func (e *env) seedBlobs(repo string, img any, tags []string, approve, promote bool) seeded {
	e.t.Helper()
	t := e.t
	ref := core.PackageRef{Format: core.FormatOCI, Name: repo}
	pkg := must(e.cat.UpsertPackage(ctx, ref, "https://registry-1.docker.io"))
	var raw []byte
	var mt types.MediaType
	var digest v1.Hash
	type blobSrc struct {
		path string
		h    v1.Hash
		mt   string
		open func() (io.ReadCloser, error)
		size int64
	}
	var srcs []blobSrc
	var layers []string
	switch x := img.(type) {
	case v1.Image:
		raw, mt, digest = must(x.RawManifest()), must(x.MediaType()), must(x.Digest())
		cfg := must(x.ConfigName())
		rawCfg := must(x.RawConfigFile())
		srcs = append(srcs, blobSrc{path: "config", h: cfg, mt: string(types.DockerConfigJSON), size: int64(len(rawCfg)),
			open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(string(rawCfg))), nil }})
		for i, l := range must(x.Layers()) {
			mtl := must(l.MediaType())
			srcs = append(srcs, blobSrc{path: "layer-" + string(rune('0'+i)), h: must(l.Digest()), mt: string(mtl), size: must(l.Size()), open: l.Compressed})
			layers = append(layers, must(l.Digest()).String())
		}
	case v1.ImageIndex:
		raw, mt, digest = must(x.RawManifest()), must(x.MediaType()), must(x.Digest())
	}
	srcs = append(srcs, blobSrc{path: "manifest", h: digest, mt: string(mt), size: int64(len(raw)),
		open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(string(raw))), nil }})

	v := must(e.cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: digest.String()}))
	ok(t, e.cat.PinDigest(ctx, v.ID, core.Digest(digest.String()), int64(len(raw))))
	var files []core.VersionFile
	for _, s := range srcs {
		rc := must(s.open())
		_, err := e.blobs.Put(ctx, core.Digest(s.h.String()), rc)
		ok(t, err)
		_ = rc.Close()
		files = append(files, core.VersionFile{VersionID: v.ID, Path: s.path, Digest: core.Digest(s.h.String()), Size: s.size, MediaType: s.mt})
		if promote {
			ok(t, e.blobs.Promote(ctx, core.Digest(s.h.String())))
		}
	}
	ok(t, e.cat.PutFiles(ctx, v.ID, files))
	for _, tag := range tags {
		ok(t, e.cat.SetAlias(ctx, core.VersionAlias{PackageID: pkg.ID, Alias: tag, VersionID: v.ID}))
	}
	if approve {
		v = e.approve(v, "prod")
	}
	return seeded{version: v, digest: digest.String(), layers: layers}
}

func (e *env) approve(v core.Version, feed string) core.Version {
	t := e.t
	step := func(from, to core.VersionState) {
		v = must(e.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: from, To: to, Actor: reviewer}))
	}
	step(core.StateDiscovered, core.StateRequested)
	req := must(e.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{feed}, Items: []core.RequestItem{{VersionID: v.ID}}}))
	step(core.StateRequested, core.StateQuarantined)
	d := must(e.cat.RecordDecision(ctx, core.Decision{RequestItemID: req.Items[0].ID, VersionID: v.ID, Kind: core.DecisionApprove, Decider: reviewer, Feeds: []string{feed}}))
	step(core.StateQuarantined, core.StateApproved)
	ok(t, e.cat.ApproveInFeed(ctx, core.FeedApproval{FeedID: e.feeds[feed].ID, VersionID: v.ID, DecisionID: d.ID}))
	return v
}

func (e *env) do(method, path string) (*http.Response, []byte) {
	e.t.Helper()
	req := must(http.NewRequest(method, e.srv.URL+path, nil))
	resp := must(http.DefaultClient.Do(req))
	defer func() { _ = resp.Body.Close() }()
	return resp, must(io.ReadAll(resp.Body))
}

type errBody struct {
	Errors []struct {
		Code   string         `json:"code"`
		Detail map[string]any `json:"detail"`
	} `json:"errors"`
}

func (e *env) wantErr(method, path string, status int, code string, requestURL bool) {
	e.t.Helper()
	resp, body := e.do(method, path)
	if resp.StatusCode != status {
		e.t.Fatalf("%s %s = %d, want %d: %s", method, path, resp.StatusCode, status, body)
	}
	if method == http.MethodHead {
		return
	}
	var eb errBody
	ok(e.t, json.Unmarshal(body, &eb))
	if len(eb.Errors) != 1 || eb.Errors[0].Code != code {
		e.t.Fatalf("%s %s errors = %s, want %s", method, path, body, code)
	}
	got, _ := eb.Errors[0].Detail["request_url"].(string)
	if requestURL && (got == "" || resp.Header.Get("X-Yardlock-Request-URL") != got) {
		e.t.Fatalf("%s %s: missing request_url: %s", method, path, body)
	}
}

func TestOCIRead(t *testing.T) {
	e := newEnv(t)
	const repo = "docker.io/library/tiny"
	v1img := must(random.Image(512, 2))
	v2img := must(random.Image(512, 1))
	good := e.seed(repo, v1img, []string{"v1", "latest"}, true)
	bad := e.seed(repo, v2img, []string{"v2"}, false)

	a, b := must(random.Image(256, 1)), must(random.Image(256, 1))
	idx := mutate.IndexMediaType(empty.Index, types.OCIImageIndex)
	idx = mutate.AppendManifests(idx,
		mutate.IndexAddendum{Add: a, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: b, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}})
	childA := e.seedBlobs("docker.io/library/multi", a, nil, false, true)
	childB := e.seedBlobs("docker.io/library/multi", b, nil, false, true)
	index := e.seed("docker.io/library/multi", idx, []string{"multi"}, true)

	e.seed("ghcr.io/org/app", must(random.Image(128, 1)), []string{"1.0"}, true)
	e.seed("docker.io/library/hidden", must(random.Image(128, 1)), []string{"x"}, false)

	run(t, "version check", func(t *testing.T) {
		resp, body := e.do("GET", "/v2/")
		if resp.StatusCode != 200 || strings.TrimSpace(string(body)) != "{}" || resp.Header.Get("Docker-Distribution-API-Version") != "registry/2.0" {
			t.Fatalf("%d %s %v", resp.StatusCode, body, resp.Header)
		}
	})

	run(t, "tags list only approved", func(t *testing.T) {
		resp, body := e.do("GET", "/v2/prod/library/tiny/tags/list")
		if resp.StatusCode != 200 {
			t.Fatalf("%d %s", resp.StatusCode, body)
		}
		var tl struct {
			Name string
			Tags []string
		}
		ok(t, json.Unmarshal(body, &tl))
		if tl.Name != "prod/library/tiny" || strings.Join(tl.Tags, ",") != "latest,v1" {
			t.Fatalf("tags = %+v", tl)
		}
		resp, body = e.do("GET", "/v2/prod/library/tiny/tags/list?n=1")
		ok(t, json.Unmarshal(body, &tl))
		if len(tl.Tags) != 1 || tl.Tags[0] != "latest" || !strings.Contains(resp.Header.Get("Link"), "last=latest") {
			t.Fatalf("page 1 = %+v %q", tl, resp.Header.Get("Link"))
		}
		_, body = e.do("GET", "/v2/prod/library/tiny/tags/list?n=5&last=latest")
		ok(t, json.Unmarshal(body, &tl))
		if strings.Join(tl.Tags, ",") != "v1" {
			t.Fatalf("page 2 = %+v", tl)
		}
		e.wantErr("GET", "/v2/prod/library/hidden/tags/list", 404, "NAME_UNKNOWN", true)
		e.wantErr("GET", "/v2/prod/library/nope/tags/list", 404, "NAME_UNKNOWN", true)
	})

	run(t, "manifest by tag and digest", func(t *testing.T) {
		want := must(v1img.RawManifest())
		for _, ref := range []string{"v1", good.digest} {
			for _, method := range []string{"GET", "HEAD"} {
				resp, body := e.do(method, "/v2/prod/library/tiny/manifests/"+ref)
				if resp.StatusCode != 200 {
					t.Fatalf("%s %s = %d %s", method, ref, resp.StatusCode, body)
				}
				h := resp.Header
				if h.Get("Content-Type") != string(types.DockerManifestSchema2) || h.Get("Docker-Content-Digest") != good.digest ||
					h.Get("Content-Length") != itoa(len(want)) {
					t.Fatalf("%s %s headers = %v", method, ref, h)
				}
				if method == "GET" && string(body) != string(want) {
					t.Fatal("manifest bytes differ")
				}
				if method == "HEAD" && len(body) != 0 {
					t.Fatal("HEAD returned a body")
				}
			}
		}
	})

	run(t, "unapproved digest and tag", func(t *testing.T) {
		for _, m := range []string{"GET", "HEAD"} {
			e.wantErr(m, "/v2/prod/library/tiny/manifests/"+bad.digest, 404, "MANIFEST_UNKNOWN", true)
			e.wantErr(m, "/v2/prod/library/tiny/manifests/v2", 404, "MANIFEST_UNKNOWN", true)
		}
		e.wantErr("GET", "/v2/prod/library/tiny/manifests/nope", 404, "MANIFEST_UNKNOWN", true)
		e.wantErr("GET", "/v2/prod/library/tiny/manifests/sha256:"+strings.Repeat("0", 64), 404, "MANIFEST_UNKNOWN", true)
		e.wantErr("GET", "/v2/prod/library/tiny/manifests/bad:ref", 400, "MANIFEST_INVALID", false)
		e.wantErr("PUT", "/v2/prod/library/tiny/manifests/v1", 403, "DENIED", false)
	})

	run(t, "blobs", func(t *testing.T) {
		layer := good.layers[0]
		l := must(v1img.LayerByDigest(must(v1.NewHash(layer))))
		want := must(io.ReadAll(must(l.Compressed())))
		resp, body := e.do("GET", "/v2/prod/library/tiny/blobs/"+layer)
		if resp.StatusCode != 200 || string(body) != string(want) || resp.Header.Get("Docker-Content-Digest") != layer {
			t.Fatalf("blob = %d len %d", resp.StatusCode, len(body))
		}
		resp, _ = e.do("HEAD", "/v2/prod/library/tiny/blobs/"+layer)
		if resp.StatusCode != 200 || resp.Header.Get("Content-Length") != itoa(len(want)) {
			t.Fatalf("HEAD blob = %d %v", resp.StatusCode, resp.Header)
		}
		cfg := must(v1img.ConfigName()).String()
		if resp, _ = e.do("GET", "/v2/prod/library/tiny/blobs/"+cfg); resp.StatusCode != 200 {
			t.Fatalf("config blob = %d", resp.StatusCode)
		}
		e.wantErr("GET", "/v2/prod/library/tiny/blobs/"+bad.layers[0], 404, "BLOB_UNKNOWN", true)
		e.wantErr("HEAD", "/v2/prod/library/tiny/blobs/"+bad.layers[0], 404, "BLOB_UNKNOWN", true)
		e.wantErr("GET", "/v2/prod/library/other/blobs/"+layer, 404, "NAME_UNKNOWN", true)
		e.wantErr("GET", "/v2/prod/library/multi/blobs/"+layer, 404, "BLOB_UNKNOWN", true)
	})

	run(t, "blob range", func(t *testing.T) {
		layer := good.layers[0]
		want := must(io.ReadAll(must(must(v1img.LayerByDigest(must(v1.NewHash(layer)))).Compressed())))
		req := must(http.NewRequest("GET", e.srv.URL+"/v2/prod/library/tiny/blobs/"+layer, nil))
		req.Header.Set("Range", "bytes=10-19")
		resp := must(http.DefaultClient.Do(req))
		body := must(io.ReadAll(resp.Body))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusPartialContent || string(body) != string(want[10:20]) ||
			resp.Header.Get("Content-Range") != "bytes 10-19/"+itoa(len(want)) {
			t.Fatalf("range = %d %q %v", resp.StatusCode, body, resp.Header)
		}
	})

	run(t, "blob presign", func(t *testing.T) {
		layer := good.layers[0]
		noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		get := func(method, digest string) *http.Response {
			req := must(http.NewRequest(method, e.presignSrv.URL+"/v2/prod/library/tiny/blobs/"+digest, nil))
			resp := must(noFollow.Do(req))
			_ = resp.Body.Close()
			return resp
		}
		resp := get("GET", layer)
		loc := resp.Header.Get("Location")
		if resp.StatusCode != http.StatusTemporaryRedirect || !strings.HasPrefix(loc, "https://s3.test/blobs/approved/sha256/"+strings.TrimPrefix(layer, "sha256:")) ||
			resp.Header.Get("Docker-Content-Digest") != layer {
			t.Fatalf("presign = %d %q", resp.StatusCode, loc)
		}
		if resp = get("HEAD", layer); resp.StatusCode != 200 {
			t.Fatalf("HEAD under presign = %d", resp.StatusCode)
		}
		if resp = get("GET", bad.layers[0]); resp.StatusCode != 404 {
			t.Fatalf("unapproved under presign = %d", resp.StatusCode)
		}
	})

	run(t, "index serves its children", func(t *testing.T) {
		resp, body := e.do("GET", "/v2/prod/library/multi/manifests/multi")
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != string(types.OCIImageIndex) || resp.Header.Get("Docker-Content-Digest") != index.digest {
			t.Fatalf("index = %d %v", resp.StatusCode, resp.Header)
		}
		if string(body) != string(must(idx.RawManifest())) {
			t.Fatal("index bytes differ")
		}
		resp, _ = e.do("GET", "/v2/prod/library/multi/manifests/"+childA.digest)
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != string(types.DockerManifestSchema2) {
			t.Fatalf("child = %d %v", resp.StatusCode, resp.Header)
		}
		if resp, _ = e.do("GET", "/v2/prod/library/multi/blobs/"+childA.layers[0]); resp.StatusCode != 200 {
			t.Fatalf("child layer = %d", resp.StatusCode)
		}
		e.wantErr("GET", "/v2/prod/library/multi/manifests/"+bad.digest, 404, "MANIFEST_UNKNOWN", true)
	})

	run(t, "catalog and nested names", func(t *testing.T) {
		_, body := e.do("GET", "/v2/_catalog")
		var c struct{ Repositories []string }
		ok(t, json.Unmarshal(body, &c))
		if strings.Join(c.Repositories, ",") != "prod/ghcr.io/org/app,prod/library/multi,prod/library/tiny" {
			t.Fatalf("catalog = %s", body)
		}
		_, body = e.do("GET", "/v2/_catalog?n=1&last=prod/ghcr.io/org/app")
		ok(t, json.Unmarshal(body, &c))
		if strings.Join(c.Repositories, ",") != "prod/library/multi" {
			t.Fatalf("catalog page = %s", body)
		}
		if resp, _ := e.do("GET", "/v2/prod/ghcr.io/org/app/manifests/1.0"); resp.StatusCode != 200 {
			t.Fatalf("ghcr manifest = %d", resp.StatusCode)
		}
		if resp, _ := e.do("GET", "/v2/prod/docker.io/library/tiny/manifests/v1"); resp.StatusCode != 200 {
			t.Fatalf("explicit docker.io = %d", resp.StatusCode)
		}
		resp, _ := e.do("GET", "/v2/staging/library/tiny/manifests/v1")
		if resp.StatusCode != 404 {
			t.Fatalf("staging serves prod-only image: %d", resp.StatusCode)
		}
	})

	run(t, "registry client", func(t *testing.T) {
		host := strings.TrimPrefix(e.srv.URL, "http://")
		tiny, err := name.NewRepository(host+"/prod/library/tiny", name.Insecure)
		ok(t, err)
		tags := must(remote.List(tiny))
		if strings.Join(tags, ",") != "latest,v1" {
			t.Fatalf("remote.List = %v", tags)
		}
		img := must(remote.Image(tiny.Tag("v1")))
		if got := must(img.Digest()).String(); got != good.digest {
			t.Fatalf("digest = %s", got)
		}
		for _, l := range must(img.Layers()) {
			n := must(io.Copy(io.Discard, must(l.Compressed())))
			if n == 0 {
				t.Fatal("empty layer")
			}
		}
		if _, err := remote.Image(tiny.Tag("v2")); err == nil {
			t.Fatal("pulled unapproved tag")
		}
		multi, err := name.NewRepository(host+"/prod/library/multi", name.Insecure)
		ok(t, err)
		ri := must(remote.Index(multi.Tag("multi")))
		im := must(ri.IndexManifest())
		for _, d := range im.Manifests {
			child := must(ri.Image(d.Digest))
			for _, l := range must(child.Layers()) {
				must(io.Copy(io.Discard, must(l.Compressed())))
			}
		}
	})

	run(t, "registry client with token auth", func(t *testing.T) {
		host := strings.TrimPrefix(e.authSrv.URL, "http://")
		tiny, err := name.NewRepository(host+"/prod/library/tiny", name.Insecure)
		ok(t, err)
		if _, err := remote.Image(tiny.Tag("v1")); err == nil {
			t.Fatal("anonymous pull succeeded")
		}
		if _, err := remote.Image(tiny.Tag("v1"), remote.WithAuth(&authn.Basic{Username: "u", Password: "ylk_wrong"})); err == nil {
			t.Fatal("wrong token pulled")
		}
		basic := remote.WithAuth(&authn.Basic{Username: "ci", Password: e.token})
		img := must(remote.Image(tiny.Tag("v1"), basic))
		if got := must(img.Digest()).String(); got != good.digest {
			t.Fatalf("digest = %s", got)
		}
		for _, l := range must(img.Layers()) {
			must(io.Copy(io.Discard, must(l.Compressed())))
		}
		if tags := must(remote.List(tiny, basic)); strings.Join(tags, ",") != "latest,v1" {
			t.Fatalf("remote.List = %v", tags)
		}
		multi, err := name.NewRepository(host+"/prod/library/multi", name.Insecure)
		ok(t, err)
		ri := must(remote.Index(multi.Tag("multi"), basic))
		for _, d := range must(ri.IndexManifest()).Manifests {
			for _, l := range must(must(ri.Image(d.Digest)).Layers()) {
				must(io.Copy(io.Discard, must(l.Compressed())))
			}
		}
		stg, err := name.NewTag(host+"/staging/library/tiny:v1", name.Insecure)
		ok(t, err)
		if _, err := remote.Image(stg, basic); err == nil {
			t.Fatal("staging served a prod-only image")
		}
	})

	run(t, "tag move to unapproved digest", func(t *testing.T) {
		pkg := must(e.cat.GetPackage(ctx, core.PackageRef{Format: core.FormatOCI, Name: repo}))
		ok(t, e.cat.SetAlias(ctx, core.VersionAlias{PackageID: pkg.ID, Alias: "latest", VersionID: bad.version.ID}))
		e.wantErr("GET", "/v2/prod/library/tiny/manifests/latest", 404, "MANIFEST_UNKNOWN", true)
		_, body := e.do("GET", "/v2/prod/library/tiny/tags/list")
		if strings.Contains(string(body), "latest") {
			t.Fatalf("moved tag still listed: %s", body)
		}
		if resp, _ := e.do("GET", "/v2/prod/library/tiny/manifests/"+good.digest); resp.StatusCode != 200 {
			t.Fatalf("approved digest no longer served: %d", resp.StatusCode)
		}
	})

	run(t, "expired approval stops serving", func(t *testing.T) {
		ok(t, e.cat.RevokeInFeed(ctx, e.feeds["prod"].ID, good.version.ID, time.Now()))
		e.wantErr("GET", "/v2/prod/library/tiny/manifests/v1", 404, "MANIFEST_UNKNOWN", true)
	})

	run(t, "revoked child is not served through its index", func(t *testing.T) {
		v := e.approve(childB.version, "staging")
		must(e.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: core.StateApproved, To: core.StateRevoked, Actor: reviewer}))
		// Ingest lists every child blob under the index version too.
		ok(t, e.cat.PutFiles(ctx, index.version.ID, []core.VersionFile{{VersionID: index.version.ID, Path: "child/layer-0",
			Digest: core.Digest(childB.layers[0]), MediaType: string(types.DockerLayer)}}))
		if resp, _ := e.do("GET", "/v2/prod/library/multi/manifests/multi"); resp.StatusCode != 200 {
			t.Fatalf("index = %d", resp.StatusCode)
		}
		e.wantErr("GET", "/v2/prod/library/multi/manifests/"+childB.digest, 404, "MANIFEST_UNKNOWN", true)
		e.wantErr("GET", "/v2/prod/library/multi/blobs/"+childB.layers[0], 404, "BLOB_UNKNOWN", true)
		if resp, _ := e.do("GET", "/v2/prod/library/multi/manifests/"+childA.digest); resp.StatusCode != 200 {
			t.Fatalf("sibling manifest = %d", resp.StatusCode)
		}
		if resp, _ := e.do("GET", "/v2/prod/library/multi/blobs/"+childA.layers[0]); resp.StatusCode != 200 {
			t.Fatalf("sibling layer = %d", resp.StatusCode)
		}
	})
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
