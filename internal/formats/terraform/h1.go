package terraform

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// H1Store records a file's h1: hash computed after ingest; *catalog.Catalog implements it.
type H1Store interface {
	SetFileH1(ctx context.Context, versionID core.ID, path, h1 string) error
}

// h1Of returns the h1: hash stored with f. Files ingested before it was stored are hashed from the
// blob once and the result is written back (or cached per process if the catalog cannot store it).
func (a *Adapter) h1Of(ctx context.Context, f core.VersionFile) (string, error) {
	if f.H1 != "" {
		return f.H1, nil
	}
	if v, ok := a.h1.Load(f.Digest); ok {
		return v.(string), nil
	}
	rc, _, err := a.deps.Blobs.Get(ctx, core.ZoneApproved, f.Digest)
	if errors.Is(err, core.ErrNotFound) {
		rc, _, err = a.deps.Blobs.Get(ctx, core.ZoneQuarantine, f.Digest)
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()
	h, err := hashZipStream(rc)
	if err != nil {
		return "", err
	}
	if st, ok := a.deps.Catalog.(H1Store); ok {
		if err := st.SetFileH1(ctx, f.VersionID, f.Path, h); err != nil {
			return "", err
		}
	}
	a.h1.Store(f.Digest, h)
	return h, nil
}

// hashZipStream spools r to a temporary file (zip needs random access) and hashes it.
func hashZipStream(r io.Reader) (string, error) {
	tmp, err := os.CreateTemp("", "yardlock-h1-*.zip")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = io.Copy(tmp, r)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	return hashZipH1(tmp.Name())
}

func hashZipH1(path string) (string, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = zr.Close() }()
	files := make([]*zip.File, 0, len(zr.File))
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		if strings.Contains(f.Name, "\n") {
			return "", fmt.Errorf("%w: filename with newline in archive", core.ErrInvalid)
		}
		files = append(files, f)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	sum := sha256.New()
	for _, f := range files {
		rc, err := f.Open()
		if err != nil {
			return "", err
		}
		h := sha256.New()
		_, err = io.Copy(h, rc)
		_ = rc.Close()
		if err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(sum, "%x  %s\n", h.Sum(nil), f.Name)
	}
	return "h1:" + base64.StdEncoding.EncodeToString(sum.Sum(nil)), nil
}
