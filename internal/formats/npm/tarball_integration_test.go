//go:build integration

package npm_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
)

func (e *env) get(t *testing.T, path string) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.Get(e.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func (e *env) assertNothingPinned(t *testing.T, name, version string) {
	t.Helper()
	v, err := e.cat.GetVersion(context.Background(), e.key(name, version))
	if errors.Is(err, core.ErrNotFound) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	files, err := e.cat.ListFiles(context.Background(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if v.Digest != "" || len(files) != 0 || v.State != core.StateDiscovered {
		t.Fatalf("version modified after refused fetch: %+v files=%v", v, files)
	}
}

func TestFetchPinsAndServes(t *testing.T) {
	e := newEnv(t, nil)
	ctx := context.Background()
	k := e.key("tiny-a", "1.1.0")
	uv, err := e.ad.FetchUpstream(ctx, k)
	if err != nil {
		t.Fatal(err)
	}
	want := fixtureTarball(t, "tiny-a", "1.1.0")
	v, err := e.cat.GetVersion(ctx, k)
	if err != nil {
		t.Fatal(err)
	}
	if v.Digest == "" || v.Size != int64(len(want)) || len(uv.Files) != 1 || uv.Files[0].Digest != v.Digest ||
		uv.Files[0].Path != "tiny-a-1.1.0.tgz" || uv.PublishedAt == nil {
		t.Fatalf("version %+v, upstream %+v", v, uv)
	}
	files, _ := e.cat.ListFiles(ctx, v.ID)
	if len(files) != 1 || files[0].Path != "tiny-a-1.1.0.tgz" || files[0].Digest != v.Digest {
		t.Fatalf("files = %+v", files)
	}
	if _, err := e.ad.FetchUpstream(ctx, k); err != nil {
		t.Fatalf("refetch: %v", err)
	}

	const path = "/prod/npm/tiny-a/-/tiny-a-1.1.0.tgz"
	resp, body := e.get(t, path)
	if resp.StatusCode != 404 {
		t.Fatalf("unapproved served: %d", resp.StatusCode)
	}
	var ej map[string]string
	if err := json.Unmarshal(body, &ej); err != nil || ej["request_url"] == "" || resp.Header.Get("X-Yardlock-Request-URL") != ej["request_url"] {
		t.Fatalf("404 body %s (%v)", body, err)
	}

	approve(t, e.cat, k.Ref, "1.1.0", "prod")
	if resp, _ := e.get(t, path); resp.StatusCode != 404 {
		t.Fatalf("approved but not promoted: %d", resp.StatusCode)
	}
	if err := e.blobs.Promote(ctx, v.Digest); err != nil {
		t.Fatal(err)
	}
	resp, body = e.get(t, path)
	if resp.StatusCode != 200 || !bytes.Equal(body, want) || resp.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("serve: %d %s len=%d", resp.StatusCode, resp.Header.Get("Content-Type"), len(body))
	}
	for _, p := range []string{"/staging/npm/tiny-a/-/tiny-a-1.1.0.tgz", "/prod/npm/tiny-a/-/tiny-a-1.0.0.tgz", "/prod/npm/tiny-a/-/other-1.1.0.tgz"} {
		if resp, _ := e.get(t, p); resp.StatusCode != 404 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}

	var served, refused int
	rows, err := e.pool.Query(ctx, `SELECT served FROM pull_log WHERE version_id = $1`, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s bool
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		if s {
			served++
		} else {
			refused++
		}
	}
	if served != 1 || refused != 2 {
		t.Fatalf("pull_log served=%d refused=%d", served, refused)
	}
}

func TestScopedTarball(t *testing.T) {
	e := newEnv(t, nil)
	e.fetchApprove(t, "@yardlock/tiny-c", "1.0.0", "prod")
	want := fixtureTarball(t, "@yardlock/tiny-c", "1.0.0")
	for _, p := range []string{
		"/prod/npm/@yardlock/tiny-c/-/tiny-c-1.0.0.tgz",
		"/prod/npm/@yardlock%2ftiny-c/-/tiny-c-1.0.0.tgz",
	} {
		resp, body := e.get(t, p)
		if resp.StatusCode != 200 || !bytes.Equal(body, want) {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
}

func TestTamperedTarballRefused(t *testing.T) {
	e := newEnv(t, nil)
	e.up.SetTampered("tiny-a", "2.0.0", true)
	_, err := e.ad.FetchUpstream(context.Background(), e.key("tiny-a", "2.0.0"))
	if !errors.Is(err, npm.ErrIntegrity) {
		t.Fatalf("err = %v", err)
	}
	e.assertNothingPinned(t, "tiny-a", "2.0.0")

	e.up.SetTampered("tiny-a", "2.0.0", false)
	if _, err := e.ad.FetchUpstream(context.Background(), e.key("tiny-a", "2.0.0")); err != nil {
		t.Fatalf("clean retry: %v", err)
	}
}

func TestBadSignatureRefused(t *testing.T) {
	e := newEnv(t, nil)
	e.proxy.BadSig = true
	_, err := e.ad.FetchUpstream(context.Background(), e.key("tiny-b", "0.1.0"))
	if !errors.Is(err, npm.ErrSignature) {
		t.Fatalf("err = %v", err)
	}
	e.assertNothingPinned(t, "tiny-b", "0.1.0")
}

func TestUnknownKeyIDRefused(t *testing.T) {
	e := newEnv(t, func(_ *env, c *npm.Config) {
		c.Keys = []npm.RegistryKey{{KeyID: "SHA256:other", Key: c.Keys[0].Key}}
	})
	_, err := e.ad.FetchUpstream(context.Background(), e.key("tiny-b", "0.1.0"))
	if !errors.Is(err, npm.ErrUnknownKey) {
		t.Fatalf("err = %v", err)
	}
	e.assertNothingPinned(t, "tiny-b", "0.1.0")
}

func TestUnsignedRefusedUnlessAllowed(t *testing.T) {
	direct := func(allow bool) *env {
		return newEnv(t, func(e *env, c *npm.Config) { c.Upstream = e.up.URL; c.AllowUnsigned = allow })
	}
	e := direct(false)
	if _, err := e.ad.FetchUpstream(context.Background(), e.key("tiny-b", "0.1.0")); !errors.Is(err, npm.ErrSignature) {
		t.Fatalf("err = %v", err)
	}
	e.assertNothingPinned(t, "tiny-b", "0.1.0")
	e = direct(true)
	if _, err := e.ad.FetchUpstream(context.Background(), e.key("tiny-b", "0.1.0")); err != nil {
		t.Fatal(err)
	}
}

func TestKeysEndpointParses(t *testing.T) {
	e := newEnv(t, nil)
	resp, body := func() (*http.Response, []byte) {
		r, err := http.Get(e.proxy.URL + "/-/npm/v1/keys")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }()
		b, _ := io.ReadAll(r.Body)
		return r, b
	}()
	keys, err := npm.ParseKeys(body)
	if resp.StatusCode != 200 || err != nil || len(keys) != 1 || keys[0] != e.proxy.Key {
		t.Fatalf("keys = %+v, %v", keys, err)
	}
}
