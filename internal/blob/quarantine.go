package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// ProbeDigest is never stored; looking it up proves a store is reachable.
const ProbeDigest = core.Digest("sha256:0000000000000000000000000000000000000000000000000000000000000000")

// Prober is implemented by stores that tell "answered but not permitted" apart from "unreachable".
type Prober interface {
	Probe(ctx context.Context) error
}

// ZoneStatter is implemented by stores that can stat one zone without opening the blob.
type ZoneStatter interface {
	StatZone(ctx context.Context, z core.Zone, d core.Digest) (core.BlobInfo, error)
}

// Entry is one listed blob.
type Entry struct {
	Digest  core.Digest
	Size    int64
	ModTime time.Time
}

// Lister is implemented by stores that can enumerate a zone; keys that are not valid digests are skipped.
type Lister interface {
	List(ctx context.Context, z core.Zone, fn func(Entry) error) error
}

// Probe reports whether s answers; a missing probe blob counts as answering.
func Probe(ctx context.Context, s core.BlobStore) error {
	if p, ok := s.(Prober); ok {
		return p.Probe(ctx)
	}
	if _, err := s.Stat(ctx, ProbeDigest); err != nil && !errors.Is(err, core.ErrNotFound) {
		return err
	}
	return nil
}

var errQuarantineOnly = fmt.Errorf("%w: blob store is limited to reading quarantine", core.ErrForbidden)

// QuarantineOnly limits s to reading the quarantine zone, for identities that may only read
// quarantine/* (S3 answers AccessDenied, not NotFound, for approved/* keys they cannot read).
func QuarantineOnly(s core.BlobStore) core.BlobStore { return quarantineOnly{s} }

type quarantineOnly struct{ s core.BlobStore }

func (q quarantineOnly) Get(ctx context.Context, z core.Zone, d core.Digest) (io.ReadCloser, core.BlobInfo, error) {
	if z != core.ZoneQuarantine {
		return nil, core.BlobInfo{}, errQuarantineOnly
	}
	return q.s.Get(ctx, z, d)
}

func (q quarantineOnly) Stat(ctx context.Context, d core.Digest) (core.BlobInfo, error) {
	if zs, ok := q.s.(ZoneStatter); ok {
		return zs.StatZone(ctx, core.ZoneQuarantine, d)
	}
	rc, info, err := q.s.Get(ctx, core.ZoneQuarantine, d)
	if err != nil {
		return core.BlobInfo{}, err
	}
	_ = rc.Close()
	return info, nil
}

func (q quarantineOnly) Probe(ctx context.Context) error {
	if p, ok := q.s.(Prober); ok {
		return p.Probe(ctx)
	}
	if _, err := q.Stat(ctx, ProbeDigest); err != nil && !errors.Is(err, core.ErrNotFound) {
		return err
	}
	return nil
}

func (quarantineOnly) Put(context.Context, core.Digest, io.Reader) (core.BlobInfo, error) {
	return core.BlobInfo{}, errQuarantineOnly
}

func (quarantineOnly) Promote(context.Context, core.Digest) error { return errQuarantineOnly }

func (quarantineOnly) PresignGet(context.Context, core.Digest, time.Duration) (string, error) {
	return "", errQuarantineOnly
}

func (quarantineOnly) Delete(context.Context, core.Zone, core.Digest) error { return errQuarantineOnly }
