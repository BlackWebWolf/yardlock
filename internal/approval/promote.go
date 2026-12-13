// Package approval holds the follow-up work of approvals: copying blobs to the approved zone and
// telling metadata caches that a feed changed.
package approval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/riverqueue/river"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/queue"
)

// Store is the catalog surface the promote job needs; *catalog.Catalog implements it.
type Store interface {
	GetVersionByID(ctx context.Context, id core.ID) (core.Version, error)
	ListFiles(ctx context.Context, versionID core.ID) ([]core.VersionFile, error)
	MarkBlobsPromoted(ctx context.Context, versionID core.ID) (bool, error)
}

// Promoter handles JobPromote: it copies every blob of an approved version from quarantine to approved,
// verifies each copy against its pinned digest and only then clears Version.BlobsPending, which makes
// the version servable. Every step is idempotent, so River retries are safe.
type Promoter struct {
	Store Store
	Blobs core.BlobStore
	Log   *slog.Logger
}

// Register adds the promote worker.
func (p *Promoter) Register(w *river.Workers) error {
	return queue.Register(w, core.JobPromote, p.Handle)
}

func (p *Promoter) Handle(ctx context.Context, j core.Job) error {
	v, err := p.Store.GetVersionByID(ctx, j.VersionID)
	if err != nil {
		return err
	}
	if v.State != core.StateApproved {
		p.log().InfoContext(ctx, "promote skipped: version no longer approved", "version", v.ID, "state", v.State)
		return nil
	}
	files, err := p.Store.ListFiles(ctx, v.ID)
	if err != nil {
		return err
	}
	seen := map[core.Digest]bool{}
	digests := make([]core.Digest, 0, len(files)+1)
	if v.Digest != "" {
		seen[v.Digest] = true
		digests = append(digests, v.Digest)
	}
	for _, f := range files {
		if !seen[f.Digest] {
			seen[f.Digest] = true
			digests = append(digests, f.Digest)
		}
	}
	for _, d := range digests {
		if err := p.promoteOne(ctx, d); err != nil {
			return fmt.Errorf("version %d blob %s: %w", v.ID, d, err)
		}
	}
	_, err = p.Store.MarkBlobsPromoted(ctx, v.ID)
	return err
}

// promoteOne retries once after dropping an approved copy whose bytes do not match, since Promote
// treats any existing approved blob as done.
func (p *Promoter) promoteOne(ctx context.Context, d core.Digest) error {
	for attempt := 0; ; attempt++ {
		if err := p.Blobs.Promote(ctx, d); err != nil {
			return err
		}
		err := p.verify(ctx, d)
		if err == nil || !errors.Is(err, core.ErrDigestMismatch) || attempt == 1 {
			return err
		}
		p.log().WarnContext(ctx, "approved blob corrupt, re-promoting", "digest", d)
		if err := p.Blobs.Delete(ctx, core.ZoneApproved, d); err != nil {
			return err
		}
	}
}

func (p *Promoter) verify(ctx context.Context, d core.Digest) error {
	rc, _, err := p.Blobs.Get(ctx, core.ZoneApproved, d)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, rc); err != nil {
		return err
	}
	if got := core.Digest("sha256:" + hex.EncodeToString(h.Sum(nil))); got != d {
		return fmt.Errorf("%w: approved copy hashes to %s", core.ErrDigestMismatch, got)
	}
	return nil
}

func (p *Promoter) log() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.Default()
}
