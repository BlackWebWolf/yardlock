//go:build integration

package oci_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/oci"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

const logicalHost = "fake.registry.test"

// hookRT sits under the upstream stack and misbehaves on demand.
type hookRT struct {
	mu       sync.Mutex
	corrupt  map[string]bool // blob digest -> flip a byte of the body
	throttle int             // next N blob GETs answer 429
	sleeps   []time.Duration
}

func (h *hookRT) RoundTrip(req *http.Request) (*http.Response, error) {
	h.mu.Lock()
	throttle := h.throttle > 0 && strings.Contains(req.URL.Path, "/blobs/")
	if throttle {
		h.throttle--
	}
	h.mu.Unlock()
	if throttle {
		return &http.Response{StatusCode: 429, Status: "429 Too Many Requests", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
			Header: http.Header{"Retry-After": {"3"}, "Ratelimit-Remaining": {"0;w=21600"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	bad := false
	if _, d, ok := strings.Cut(req.URL.Path, "/blobs/"); ok {
		bad = h.corrupt[d]
	}
	h.mu.Unlock()
	if bad {
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		b[len(b)/2] ^= 0xff
		resp.Body = io.NopCloser(bytes.NewReader(b))
	}
	resp.Header.Set("Ratelimit-Remaining", "97;w=21600")
	return resp, nil
}

type upEnv struct {
	*env
	fake *fakeupstream.OCI
	hook *hookRT
	ad   *oci.Adapter
	reg  *prometheus.Registry
}

func newUpEnv(t *testing.T, platforms ...string) *upEnv {
	t.Helper()
	e := newEnv(t)
	u := &upEnv{env: e, fake: fakeupstream.NewOCI(t), hook: &hookRT{corrupt: map[string]bool{}}, reg: prometheus.NewRegistry()}
	up, err := oci.NewUpstream(oci.UpstreamConfig{
		Endpoints: map[string]string{logicalHost: u.fake.Host}, Transport: u.hook, Platforms: platforms, Concurrency: 2,
		Registerer: u.reg,
		Sleep: func(_ context.Context, d time.Duration) error {
			u.hook.mu.Lock()
			u.hook.sleeps = append(u.hook.sleeps, d)
			u.hook.mu.Unlock()
			return nil
		},
	})
	ok(t, err)
	log := audit.New(e.cat.pool)
	f, err := pinning.New(pinning.Config{Catalog: e.cat, Blobs: e.blobs, Audit: log, HTTP: up.Client(), Registerer: prometheus.NewRegistry()})
	ok(t, err)
	u.ad = oci.New(core.AdapterDeps{Catalog: e.cat, Blobs: e.blobs, Audit: log}, e.cat, oci.WithUpstream(up, f))
	return u
}

func (u *upEnv) key(version string) core.VersionKey {
	return core.VersionKey{Ref: core.PackageRef{Format: core.FormatOCI, Name: logicalHost + "/" + fakeupstream.OCIRepo}, Version: version}
}

func (u *upEnv) quarantineBytes(d core.Digest) []byte {
	u.t.Helper()
	rc, _, err := u.blobs.Get(ctx, core.ZoneQuarantine, d)
	ok(u.t, err)
	defer func() { _ = rc.Close() }()
	return must(io.ReadAll(rc))
}

func (u *upEnv) count(action string) (n int) {
	ok(u.t, u.cat.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = $1`, action).Scan(&n))
	return n
}

func rawOf(t *testing.T, ref name.Reference) []byte {
	t.Helper()
	d, err := remote.Get(ref)
	ok(t, err)
	return d.Manifest
}

func TestUpstreamFetch(t *testing.T) {
	u := newUpEnv(t)

	run(t, "single arch image pinned with identical bytes", func(t *testing.T) {
		uv, err := u.ad.FetchUpstream(ctx, u.key("v1"))
		ok(t, err)
		want := u.fake.Digests["v1"].String()
		if uv.Name != want || len(uv.Aliases) != 1 || uv.Aliases[0] != "v1" {
			t.Fatalf("got %+v, want digest %s", uv, want)
		}
		img := must(remote.Image(u.fake.Ref("v1")))
		if got := u.quarantineBytes(core.Digest(want)); !bytes.Equal(got, rawOf(t, u.fake.Ref("v1"))) {
			t.Fatal("manifest bytes differ")
		}
		layers := must(img.Layers())
		if len(uv.Files) != 2+len(layers) {
			t.Fatalf("files = %+v", uv.Files)
		}
		for _, l := range layers {
			d := must(l.Digest())
			rc := must(l.Compressed())
			if want := must(io.ReadAll(rc)); !bytes.Equal(u.quarantineBytes(core.Digest(d.String())), want) {
				t.Fatalf("layer %s differs", d)
			}
		}
		ver := must(u.cat.GetVersion(ctx, u.key(want)))
		if ver.Digest != core.Digest(want) {
			t.Fatalf("version digest = %s", ver.Digest)
		}
		pkg := must(u.cat.GetPackage(ctx, u.key("").Ref))
		if a := must(u.cat.ResolveAlias(ctx, pkg.ID, "v1")); a.ID != ver.ID {
			t.Fatalf("alias -> %d, want %d", a.ID, ver.ID)
		}
		files := must(u.cat.ListFiles(ctx, ver.ID))
		for _, f := range files {
			if err := must(pinning.New(pinning.Config{Catalog: u.cat, Blobs: u.blobs, Audit: audit.New(u.cat.pool)})).VerifyServe(ctx, ver.ID, f.Digest); err != nil {
				t.Fatal(err)
			}
		}
	})

	run(t, "multi-arch index pins every platform", func(t *testing.T) {
		uv, err := u.ad.FetchUpstream(ctx, u.key("multi"))
		ok(t, err)
		want := u.fake.Digests["multi"].String()
		if uv.Name != want {
			t.Fatalf("name %s != %s", uv.Name, want)
		}
		if got := u.quarantineBytes(core.Digest(want)); !bytes.Equal(got, rawOf(t, u.fake.Ref("multi"))) {
			t.Fatal("index bytes differ")
		}
		idx := must(remote.Index(u.fake.Ref("multi")))
		im := must(idx.IndexManifest())
		if len(im.Manifests) != 2 {
			t.Fatal("fixture changed")
		}
		blobs := 0
		for _, m := range im.Manifests {
			img := must(idx.Image(m.Digest))
			if got := u.quarantineBytes(core.Digest(m.Digest.String())); !bytes.Equal(got, must(img.RawManifest())) {
				t.Fatalf("child %s differs", m.Digest)
			}
			child := must(u.cat.GetVersion(ctx, u.key(m.Digest.String())))
			if len(must(u.cat.ListFiles(ctx, child.ID))) != 3 {
				t.Fatalf("child %s files", m.Digest)
			}
			for _, l := range must(img.Layers()) {
				rc := must(l.Compressed())
				d := must(l.Digest())
				if !bytes.Equal(u.quarantineBytes(core.Digest(d.String())), must(io.ReadAll(rc))) {
					t.Fatalf("layer %s differs", d)
				}
				blobs++
			}
		}
		root := must(u.cat.GetVersion(ctx, u.key(want)))
		if n := len(must(u.cat.ListFiles(ctx, root.ID))); n != 1+2*3 || len(uv.Files) != n || blobs != 2 {
			t.Fatalf("root files = %d (uv %d)", n, len(uv.Files))
		}
	})

	run(t, "429 with Retry-After is retried and rate limit exported", func(t *testing.T) {
		u.fake.Tamper("v2")
		u.hook.mu.Lock()
		u.hook.throttle = 2
		u.hook.mu.Unlock()
		_, err := u.ad.FetchUpstream(ctx, u.key("v2"))
		ok(t, err)
		if len(u.hook.sleeps) != 2 || u.hook.sleeps[0] != 3*time.Second {
			t.Fatalf("sleeps = %v", u.hook.sleeps)
		}
		mfs := must(u.reg.Gather())
		found := false
		for _, mf := range mfs {
			if mf.GetName() == "yardlock_upstream_ratelimit_remaining" {
				m := mf.GetMetric()[0]
				found = m.GetLabel()[0].GetValue() == logicalHost && m.GetGauge().GetValue() == 97
			}
		}
		if !found {
			t.Fatalf("ratelimit gauge missing: %v", mfs)
		}
	})

	run(t, "tampered layer is refused by pinning", func(t *testing.T) {
		fresh := newUpEnv(t)
		img := must(remote.Image(fresh.fake.Ref("v1")))
		layer := must(must(img.Layers())[0].Digest())
		fresh.hook.corrupt[layer.String()] = true
		_, err := fresh.ad.FetchUpstream(ctx, fresh.key("v1"))
		if !errors.Is(err, core.ErrDigestMismatch) {
			t.Fatalf("err = %v", err)
		}
		if _, err := fresh.blobs.Stat(ctx, core.Digest(layer.String())); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("tampered blob stored: %v", err)
		}
		pkg := must(fresh.cat.GetPackage(ctx, fresh.key("").Ref))
		if _, err := fresh.cat.ResolveAlias(ctx, pkg.ID, "v1"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("alias set after refusal: %v", err)
		}
		if fresh.count("version.digest_mismatch") != 1 {
			t.Fatal("mismatch not audited")
		}
	})
}

func TestUpstreamMovedTagAndServing(t *testing.T) {
	u := newUpEnv(t)
	first, err := u.ad.FetchUpstream(ctx, u.key("v1"))
	ok(t, err)
	u.approve(must(u.cat.GetVersion(ctx, u.key(first.Name))), "prod")
	repoPath := "/v2/prod/" + logicalHost + "/" + fakeupstream.OCIRepo

	run(t, "approved but unpromoted blobs are not served", func(t *testing.T) {
		for _, p := range []string{"/manifests/v1", "/manifests/" + first.Name} {
			for _, m := range []string{"GET", "HEAD"} {
				if resp, _ := u.do(m, repoPath+p); resp.StatusCode != 404 {
					t.Fatalf("%s %s = %d", m, p, resp.StatusCode)
				}
			}
		}
		for _, f := range first.Files[1:] {
			for _, m := range []string{"GET", "HEAD"} {
				if resp, _ := u.do(m, repoPath+"/blobs/"+string(f.Digest)); resp.StatusCode != 404 {
					t.Fatalf("%s blob %s = %d", m, f.Digest, resp.StatusCode)
				}
			}
		}
	})

	run(t, "approved image pulls with identical bytes", func(t *testing.T) {
		for _, f := range first.Files {
			ok(t, u.blobs.Promote(ctx, f.Digest))
		}
		srvHost := strings.TrimPrefix(u.srv.URL, "http://")
		ref := must(name.ParseReference(srvHost + "/prod/" + logicalHost + "/" + fakeupstream.OCIRepo + ":v1"))
		got := must(remote.Image(ref))
		want := must(remote.Image(u.fake.Ref("v1")))
		if string(must(got.RawManifest())) != string(must(want.RawManifest())) {
			t.Fatal("manifest bytes differ")
		}
		gl, wl := must(got.Layers()), must(want.Layers())
		for i := range wl {
			a, b := must(gl[i].Compressed()), must(wl[i].Compressed())
			if !bytes.Equal(must(io.ReadAll(a)), must(io.ReadAll(b))) {
				t.Fatalf("layer %d differs", i)
			}
		}
	})

	run(t, "moved tag is observed and the approved digest is unaffected", func(t *testing.T) {
		moved := u.fake.Tamper("v1")
		second, err := u.ad.FetchUpstream(ctx, u.key("v1"))
		ok(t, err)
		if second.Name != moved.String() || second.Name == first.Name {
			t.Fatalf("second = %s, first %s", second.Name, first.Name)
		}
		if u.count("oci.tag_moved") != 1 {
			t.Fatal("tag move not audited")
		}
		var data string
		ok(t, u.cat.pool.QueryRow(ctx, `SELECT data::text FROM audit_events WHERE action = 'oci.tag_moved'`).Scan(&data))
		if !strings.Contains(data, first.Name) || !strings.Contains(data, second.Name) {
			t.Fatalf("event data = %s", data)
		}
		pkg := must(u.cat.GetPackage(ctx, u.key("").Ref))
		if a := must(u.cat.ResolveAlias(ctx, pkg.ID, "v1")); a.Name != second.Name {
			t.Fatalf("alias = %s", a.Name)
		}
		vs := must(u.cat.ApprovedVersions(ctx, "prod", pkg.ID, time.Now()))
		if len(vs) != 1 || vs[0].Name != first.Name {
			t.Fatalf("approved = %+v", vs)
		}
		if resp, _ := u.do("GET", repoPath+"/manifests/v1"); resp.StatusCode != 404 {
			t.Fatalf("moved tag served: %d", resp.StatusCode)
		}
		if resp, _ := u.do("GET", repoPath+"/manifests/"+first.Name); resp.StatusCode != 200 {
			t.Fatalf("approved digest = %d", resp.StatusCode)
		}
	})
}

func TestUpstreamPlatformAllowList(t *testing.T) {
	u := newUpEnv(t, "linux/arm64")
	uv, err := u.ad.FetchUpstream(ctx, u.key("multi"))
	ok(t, err)
	if len(uv.Files) != 1+3 {
		t.Fatalf("files = %d", len(uv.Files))
	}
	idx := must(remote.Index(u.fake.Ref("multi")))
	for _, m := range must(idx.IndexManifest()).Manifests {
		_, err := u.blobs.Stat(ctx, core.Digest(m.Digest.String()))
		if want := m.Platform.Architecture == "arm64"; want != (err == nil) {
			t.Fatalf("%s stored=%v", m.Platform.Architecture, err == nil)
		}
	}
}
