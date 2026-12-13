package fs

import (
	"context"
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

type Store struct{ root string }

var (
	_ core.BlobStore = (*Store)(nil)
	_ blob.Lister    = (*Store)(nil)
)

func New(root string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(root, ".tmp"), 0o750); err != nil {
		return nil, err
	}
	return &Store{root: root}, nil
}

func (s *Store) path(z core.Zone, d core.Digest) (string, error) {
	k, err := blob.Key(z, d)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.root, filepath.FromSlash(k)), nil
}

func (s *Store) Put(ctx context.Context, want core.Digest, r io.Reader) (core.BlobInfo, error) {
	if err := ctx.Err(); err != nil {
		return core.BlobInfo{}, err
	}
	f, got, size, err := blob.Spool(filepath.Join(s.root, ".tmp"), want, r)
	if err != nil {
		return core.BlobInfo{}, err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	defer func() { _ = f.Close() }()
	if info, err := s.Stat(ctx, got); err == nil {
		return info, nil
	}
	dst, err := s.path(core.ZoneQuarantine, got)
	if err != nil {
		return core.BlobInfo{}, err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return core.BlobInfo{}, err
	}
	if err := os.Rename(f.Name(), dst); err != nil {
		return core.BlobInfo{}, err
	}
	return core.BlobInfo{Digest: got, Size: size, Zone: core.ZoneQuarantine}, nil
}

func (s *Store) Get(_ context.Context, z core.Zone, d core.Digest) (io.ReadCloser, core.BlobInfo, error) {
	p, err := s.path(z, d)
	if err != nil {
		return nil, core.BlobInfo{}, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, core.BlobInfo{}, notFound(err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, core.BlobInfo{}, err
	}
	return f, core.BlobInfo{Digest: d, Size: st.Size(), Zone: z}, nil
}

func (s *Store) Stat(_ context.Context, d core.Digest) (core.BlobInfo, error) {
	for _, z := range []core.Zone{core.ZoneApproved, core.ZoneQuarantine} {
		p, err := s.path(z, d)
		if err != nil {
			return core.BlobInfo{}, err
		}
		st, err := os.Stat(p)
		if err == nil {
			return core.BlobInfo{Digest: d, Size: st.Size(), Zone: z}, nil
		}
		if !errors.Is(err, iofs.ErrNotExist) {
			return core.BlobInfo{}, err
		}
	}
	return core.BlobInfo{}, fmt.Errorf("blob %s: %w", d, core.ErrNotFound)
}

func (s *Store) Promote(_ context.Context, d core.Digest) error {
	dst, err := s.path(core.ZoneApproved, d)
	if err != nil {
		return err
	}
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	src, err := s.path(core.ZoneQuarantine, d)
	if err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return notFound(err)
	}
	defer func() { _ = in.Close() }()
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Join(s.root, ".tmp"), "promote-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func (s *Store) Delete(_ context.Context, z core.Zone, d core.Digest) error {
	p, err := s.path(z, d)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, iofs.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Store) List(ctx context.Context, z core.Zone, fn func(blob.Entry) error) error {
	dir := filepath.Join(s.root, string(z), "sha256")
	f, err := os.Open(dir)
	if errors.Is(err, iofs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ents, err := f.ReadDir(256)
		for _, e := range ents {
			d := core.Digest("sha256:" + e.Name())
			if _, _, perr := blob.Parse(d); perr != nil || !e.Type().IsRegular() {
				continue
			}
			info, ierr := e.Info()
			if errors.Is(ierr, iofs.ErrNotExist) {
				continue
			}
			if ierr != nil {
				return ierr
			}
			if ferr := fn(blob.Entry{Digest: d, Size: info.Size(), ModTime: info.ModTime()}); ferr != nil {
				return ferr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// PresignGet is unsupported: the filesystem store has no URL scheme.
func (s *Store) PresignGet(context.Context, core.Digest, time.Duration) (string, error) {
	return "", errors.ErrUnsupported
}

func notFound(err error) error {
	if errors.Is(err, iofs.ErrNotExist) {
		return fmt.Errorf("%w: %w", core.ErrNotFound, err)
	}
	return err
}
