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

// h1Of returns Terraform's h1: hash (dirhash "h1" of the unpacked archive), cached per digest.
func (a *Adapter) h1Of(ctx context.Context, d core.Digest) (string, error) {
	if v, ok := a.h1.Load(d); ok {
		return v.(string), nil
	}
	rc, _, err := a.deps.Blobs.Get(ctx, core.ZoneApproved, d)
	if errors.Is(err, core.ErrNotFound) {
		rc, _, err = a.deps.Blobs.Get(ctx, core.ZoneQuarantine, d)
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()
	tmp, err := os.CreateTemp("", "yardlock-h1-*.zip")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = io.Copy(tmp, rc)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	h, err := hashZipH1(tmp.Name())
	if err != nil {
		return "", err
	}
	a.h1.Store(d, h)
	return h, nil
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
