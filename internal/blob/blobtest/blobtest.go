package blobtest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

type Factory func(t *testing.T) core.BlobStore

func digestOf(b []byte) core.Digest {
	h := sha256.Sum256(b)
	return core.Digest("sha256:" + hex.EncodeToString(h[:]))
}

func Run(t *testing.T, newStore Factory) {
	ctx := context.Background()
	data := []byte("hello yardlock")
	d := digestOf(data)

	t.Run("put get stat", func(t *testing.T) {
		s := newStore(t)
		info, err := s.Put(ctx, d, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if info.Digest != d || info.Size != int64(len(data)) || info.Zone != core.ZoneQuarantine {
			t.Fatalf("info = %+v", info)
		}
		rc, gi, err := s.Get(ctx, core.ZoneQuarantine, d)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !bytes.Equal(got, data) || gi.Size != int64(len(data)) {
			t.Fatalf("got %q %+v", got, gi)
		}
		si, err := s.Stat(ctx, d)
		if err != nil || si.Zone != core.ZoneQuarantine || si.Size != int64(len(data)) {
			t.Fatalf("stat = %+v, %v", si, err)
		}
		if _, err := s.Put(ctx, d, bytes.NewReader(data)); err != nil {
			t.Fatalf("idempotent put: %v", err)
		}
	})

	t.Run("put without want computes digest", func(t *testing.T) {
		s := newStore(t)
		info, err := s.Put(ctx, "", bytes.NewReader(data))
		if err != nil || info.Digest != d {
			t.Fatalf("info = %+v, %v", info, err)
		}
	})

	t.Run("digest mismatch stores nothing", func(t *testing.T) {
		s := newStore(t)
		wrong := digestOf([]byte("other"))
		_, err := s.Put(ctx, wrong, bytes.NewReader(data))
		if !errors.Is(err, core.ErrDigestMismatch) {
			t.Fatalf("err = %v", err)
		}
		for _, dd := range []core.Digest{wrong, d} {
			if _, err := s.Stat(ctx, dd); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("stat %s: %v", dd, err)
			}
		}
	})

	t.Run("not found", func(t *testing.T) {
		s := newStore(t)
		if _, _, err := s.Get(ctx, core.ZoneQuarantine, d); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("get: %v", err)
		}
		if _, err := s.Stat(ctx, d); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("stat: %v", err)
		}
		if err := s.Promote(ctx, d); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("promote: %v", err)
		}
	})

	t.Run("invalid digest", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Stat(ctx, core.Digest("../../etc/passwd")); !errors.Is(err, core.ErrInvalid) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("promote", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Put(ctx, d, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Get(ctx, core.ZoneApproved, d); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("approved before promote: %v", err)
		}
		for range 2 {
			if err := s.Promote(ctx, d); err != nil {
				t.Fatal(err)
			}
		}
		rc, _, err := s.Get(ctx, core.ZoneApproved, d)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !bytes.Equal(got, data) {
			t.Fatalf("got %q", got)
		}
		if _, _, err := s.Get(ctx, core.ZoneQuarantine, d); err != nil {
			t.Fatalf("quarantine copy must be kept: %v", err)
		}
		if si, err := s.Stat(ctx, d); err != nil || si.Zone != core.ZoneApproved {
			t.Fatalf("stat = %+v, %v", si, err)
		}
	})

	t.Run("delete", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Put(ctx, d, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		if err := s.Promote(ctx, d); err != nil {
			t.Fatal(err)
		}
		if err := s.Delete(ctx, core.ZoneQuarantine, d); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Get(ctx, core.ZoneQuarantine, d); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("quarantine after delete: %v", err)
		}
		if si, err := s.Stat(ctx, d); err != nil || si.Zone != core.ZoneApproved {
			t.Fatalf("approved copy must stay: %+v, %v", si, err)
		}
		if err := s.Delete(ctx, core.ZoneApproved, d); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Stat(ctx, d); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("stat after delete: %v", err)
		}
		if err := s.Delete(ctx, core.ZoneQuarantine, d); err != nil {
			t.Fatalf("delete of missing blob: %v", err)
		}
		if err := s.Delete(ctx, core.ZoneQuarantine, core.Digest("../x")); !errors.Is(err, core.ErrInvalid) {
			t.Fatalf("invalid digest: %v", err)
		}
		if _, err := s.Put(ctx, d, bytes.NewReader(data)); err != nil {
			t.Fatalf("put after delete: %v", err)
		}
		if si, err := s.Stat(ctx, d); err != nil || si.Zone != core.ZoneQuarantine {
			t.Fatalf("re-put: %+v, %v", si, err)
		}
	})

	t.Run("serve range", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Put(ctx, d, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ rng, want, contentRange string }{
			{"bytes=6-12", "yardloc", "bytes 6-12/14"},
			{"bytes=-4", "lock", "bytes 10-13/14"},
		} {
			rc, info, err := s.Get(ctx, core.ZoneQuarantine, d)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/blob", nil)
			req.Header.Set("Range", tc.rng)
			rec := httptest.NewRecorder()
			blob.Serve(rec, req, rc, info.Size)
			_ = rc.Close()
			if rec.Code != http.StatusPartialContent || rec.Body.String() != tc.want || rec.Header().Get("Content-Range") != tc.contentRange {
				t.Fatalf("%s: %d %q %q", tc.rng, rec.Code, rec.Body.String(), rec.Header().Get("Content-Range"))
			}
		}
	})

	t.Run("presign", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Put(ctx, d, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PresignGet(ctx, d, time.Minute); err == nil {
			t.Fatal("presign of quarantined blob must fail")
		}
		if err := s.Promote(ctx, d); err != nil {
			t.Fatal(err)
		}
		u, err := s.PresignGet(ctx, d, time.Minute)
		if errors.Is(err, errors.ErrUnsupported) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(u, "http") || !strings.Contains(u, "/approved/sha256/") {
			t.Fatalf("url = %q", u)
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		got, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || !bytes.Equal(got, data) {
			t.Fatalf("status %d body %q", resp.StatusCode, got)
		}
	})

	t.Run("list", func(t *testing.T) {
		s := newStore(t)
		l, ok := s.(blob.Lister)
		if !ok {
			t.Skip("store does not list")
		}
		other := []byte("second blob")
		od := digestOf(other)
		for _, b := range [][]byte{data, other} {
			if _, err := s.Put(ctx, "", bytes.NewReader(b)); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Promote(ctx, d); err != nil {
			t.Fatal(err)
		}
		list := func(z core.Zone) map[core.Digest]blob.Entry {
			got := map[core.Digest]blob.Entry{}
			if err := l.List(ctx, z, func(e blob.Entry) error { got[e.Digest] = e; return nil }); err != nil {
				t.Fatal(err)
			}
			return got
		}
		q := list(core.ZoneQuarantine)
		if len(q) != 2 || q[d].Size != int64(len(data)) || q[od].Size != int64(len(other)) || q[d].ModTime.IsZero() {
			t.Fatalf("quarantine = %+v", q)
		}
		if a := list(core.ZoneApproved); len(a) != 1 || a[d].Size != int64(len(data)) {
			t.Fatalf("approved = %+v", a)
		}
		stop := errors.New("stop")
		if err := l.List(ctx, core.ZoneQuarantine, func(blob.Entry) error { return stop }); !errors.Is(err, stop) {
			t.Fatalf("callback error = %v", err)
		}
	})
}
