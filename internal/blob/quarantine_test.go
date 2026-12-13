package blob_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// recorder fails every approved-zone access, like S3 does for a role limited to quarantine/*.
type recorder struct {
	core.BlobStore
	approved int
}

func (r *recorder) Get(ctx context.Context, z core.Zone, d core.Digest) (io.ReadCloser, core.BlobInfo, error) {
	if z == core.ZoneApproved {
		r.approved++
		return nil, core.BlobInfo{}, errors.New("AccessDenied")
	}
	return r.BlobStore.Get(ctx, z, d)
}

func (r *recorder) Stat(context.Context, core.Digest) (core.BlobInfo, error) {
	r.approved++
	return core.BlobInfo{}, errors.New("AccessDenied")
}

func TestQuarantineOnly(t *testing.T) {
	ctx := context.Background()
	inner, err := fs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("quarantined")
	info, err := inner.Put(ctx, "", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := inner.Promote(ctx, info.Digest); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{BlobStore: inner}
	q := blob.QuarantineOnly(rec)

	got, err := q.Stat(ctx, info.Digest)
	if err != nil || got.Zone != core.ZoneQuarantine || got.Size != int64(len(data)) {
		t.Fatalf("Stat = %+v, %v", got, err)
	}
	rc, _, err := q.Get(ctx, got.Zone, info.Digest)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(b, data) {
		t.Fatalf("Get = %q", b)
	}
	if _, err := q.Stat(ctx, blob.ProbeDigest); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("Stat(missing) = %v, want ErrNotFound", err)
	}
	if err := blob.Probe(ctx, q); err != nil {
		t.Fatalf("Probe = %v", err)
	}
	if rec.approved != 0 {
		t.Fatalf("approved zone consulted %d times", rec.approved)
	}

	forbidden := map[string]error{}
	_, _, forbidden["get approved"] = q.Get(ctx, core.ZoneApproved, info.Digest)
	_, forbidden["put"] = q.Put(ctx, "", bytes.NewReader(data))
	forbidden["promote"] = q.Promote(ctx, info.Digest)
	_, forbidden["presign"] = q.PresignGet(ctx, info.Digest, time.Minute)
	forbidden["delete"] = q.Delete(ctx, core.ZoneQuarantine, info.Digest)
	for name, err := range forbidden {
		if !errors.Is(err, core.ErrForbidden) {
			t.Errorf("%s: err = %v, want ErrForbidden", name, err)
		}
	}
	if _, err := inner.Stat(ctx, info.Digest); err != nil {
		t.Fatalf("blob gone after refused delete: %v", err)
	}
}

type prober struct {
	core.BlobStore
	err error
}

func (p prober) Probe(context.Context) error { return p.err }

func TestProbePrefersProber(t *testing.T) {
	want := errors.New("down")
	if err := blob.Probe(context.Background(), blob.QuarantineOnly(prober{err: want})); !errors.Is(err, want) {
		t.Fatalf("Probe = %v", err)
	}
	if err := blob.Probe(context.Background(), prober{}); err != nil {
		t.Fatalf("Probe = %v", err)
	}
}
