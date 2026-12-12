package vuln

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func CopyFile(ctx context.Context, a core.Artifact, f core.VersionFile, dst string) error {
	rc, err := a.Open(ctx, f)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, rc); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// writeBlob writes a content-addressed blob through a temporary file and a rename: a blob already
// present under its digest is kept, and a partial write is never visible under the final name.
func writeBlob(ctx context.Context, a core.Artifact, f core.VersionFile, dst string) error {
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	rc, err := a.Open(ctx, f)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".partial-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := io.Copy(tmp, rc); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

// StageNPM unpacks the package tarball under dir/pkg and writes a lockfile naming the
// package itself under dir/self, so the scanners judge this exact version.
func StageNPM(ctx context.Context, a core.Artifact, dir string, maxBytes int64) error {
	var tgz *core.VersionFile
	for i, f := range a.Files {
		if strings.HasSuffix(f.Path, ".tgz") || strings.HasSuffix(f.Path, ".tar.gz") {
			tgz = &a.Files[i]
			break
		}
	}
	if tgz == nil {
		return fmt.Errorf("%w: no npm tarball in artifact", core.ErrInvalid)
	}
	rc, err := a.Open(ctx, *tgz)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	if err := untar(rc, filepath.Join(dir, "pkg"), maxBytes); err != nil {
		return err
	}
	return WriteSelfLock(filepath.Join(dir, "self"), a.Version.Ref.Name, a.Version.Name)
}

func untar(r io.Reader, dst string, maxBytes int64) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("npm tarball: %w", err)
	}
	defer func() { _ = gz.Close() }()
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	var total int64
	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("npm tarball: %w", err)
		}
		if n >= maxUnpackFiles {
			return fmt.Errorf("%w: npm tarball has too many entries", core.ErrInvalid)
		}
		if !filepath.IsLocal(h.Name) {
			return fmt.Errorf("%w: npm tarball entry %q escapes the archive", core.ErrInvalid, h.Name)
		}
		target := filepath.Join(dst, h.Name)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			total += h.Size
			if total > maxBytes {
				return fmt.Errorf("%w: npm tarball unpacks beyond %d bytes", core.ErrInvalid, maxBytes)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			_, err = io.Copy(out, io.LimitReader(tr, h.Size))
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		}
	}
}

func WriteSelfLock(dir, name, version string) error {
	if name == "" || version == "" {
		return fmt.Errorf("%w: npm version has no name or version", core.ErrInvalid)
	}
	lock := map[string]any{
		"name":            "yardlock-self",
		"lockfileVersion": 3,
		"requires":        true,
		"packages": map[string]any{
			"":                     map[string]any{"name": "yardlock-self", "dependencies": map[string]string{name: version}},
			"node_modules/" + name: map[string]any{"version": version},
		},
	}
	b, err := json.Marshal(lock)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "package-lock.json"), b, 0o600)
}

// WriteSelfGoMod writes a go.mod requiring exactly path@version, so the scanners judge that module version.
// It has no go directive: one would make the scanners report the Go standard library of that release.
func WriteSelfGoMod(dir, path, version string) error {
	if path == "" || version == "" || strings.ContainsAny(path+version, " \t\n\"") {
		return fmt.Errorf("%w: go module %q version %q", core.ErrInvalid, path, version)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "go.mod"), fmt.Appendf(nil, "module yardlock-self\n\nrequire %s %s\n", path, version), 0o600)
}

// StageOCI lays the version's blobs out as an OCI image layout; the manifest is the file
// whose digest is Version.Name. An index lists the blobs of all its children, so a digest
// shared between platforms appears more than once; it is written once.
func StageOCI(ctx context.Context, a core.Artifact, dir string) error {
	var manifest *core.VersionFile
	written := map[core.Digest]bool{}
	for i, f := range a.Files {
		algo, hex, ok := strings.Cut(string(f.Digest), ":")
		if !ok || algo == "" || hex == "" || !filepath.IsLocal(algo) || !filepath.IsLocal(hex) || strings.ContainsAny(algo+hex, "/\\") {
			return fmt.Errorf("%w: bad blob digest %q", core.ErrInvalid, f.Digest)
		}
		if string(f.Digest) == a.Version.Name && manifest == nil {
			manifest = &a.Files[i]
		}
		if written[f.Digest] {
			continue
		}
		if err := writeBlob(ctx, a, f, filepath.Join(dir, "blobs", algo, hex)); err != nil {
			return err
		}
		written[f.Digest] = true
	}
	if manifest == nil {
		return fmt.Errorf("%w: no manifest blob %s in artifact", core.ErrInvalid, a.Version.Name)
	}
	idx, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests": []map[string]any{{
			"mediaType": manifest.MediaType,
			"digest":    string(manifest.Digest),
			"size":      manifest.Size,
		}},
	})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), idx, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600)
}
