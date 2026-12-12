package eol

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

const Name = "eol"

// Check reads the base OS (os-release in the image layers) and the runtime (image config env) and flags them from
// the dated table, so end-of-life detection does not depend on a vulnerability scanner.
var Check = check.Descriptor{
	Name:    Name,
	Kinds:   []check.Kind{check.KindEOL},
	Formats: []core.Format{core.FormatOCI},
	Doc:     "end-of-life base OS (debian, ubuntu, alpine, rhel/ubi, amazonlinux) and official-image runtime from the pinned endoflife.date table",
	New:     func(check.Deps) (core.Scanner, error) { return &Scanner{Now: time.Now}, nil },
}

const (
	maxManifest   = 4 << 20
	maxOSRelease  = 64 << 10
	maxLayerBytes = 8 << 30
)

type Scanner struct{ Now func() time.Time }

func (*Scanner) Name() string { return Name }

func (*Scanner) Applies(f core.Format) bool { return f == core.FormatOCI }

func (s *Scanner) Scan(ctx context.Context, a core.Artifact) (core.ScanVerdict, error) {
	start := s.Now()
	if a.Version.Ref.Format != core.FormatOCI {
		return core.ScanVerdict{}, fmt.Errorf("%w: eol does not scan %s", core.ErrInvalid, a.Version.Ref.Format)
	}
	img, err := inspect(ctx, a)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	repo := a.Version.Ref.Name
	var fs []core.Finding
	if f, ok := Distro(img.osID, img.osVersion, repo, start); ok {
		fs = append(fs, f)
	}
	if f, ok := Runtime(repo, img.env, "", start); ok {
		fs = append(fs, f)
	}
	v := core.ScanVerdict{Scanner: Name, Status: core.VerdictPass, Findings: fs, StartedAt: start}
	var parts []string
	for _, f := range fs {
		parts = append(parts, f.Title)
	}
	switch {
	case len(fs) > 0:
		v.Status = core.VerdictWarn
		v.Summary = "eol: " + strings.Join(parts, "; ")
	case img.osID == "":
		v.Summary = "eol: operating system not identified (no os-release)"
	default:
		v.Summary = fmt.Sprintf("eol: %s %s not end of life", img.osID, img.osVersion)
	}
	v.FinishedAt = s.Now()
	return v, nil
}

type imageInfo struct {
	env             []string
	osID, osVersion string
}

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
}

type manifestDoc struct {
	Manifests []descriptor `json:"manifests"`
	Config    descriptor   `json:"config"`
	Layers    []descriptor `json:"layers"`
}

func readBlob(ctx context.Context, a core.Artifact, files map[string]core.VersionFile, digest string, limit int64) ([]byte, error) {
	f, ok := files[digest]
	if !ok {
		return nil, fmt.Errorf("%w: blob %s not in artifact", core.ErrInvalid, digest)
	}
	rc, err := a.Open(ctx, f)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w: blob %s exceeds %d bytes", core.ErrInvalid, digest, limit)
	}
	return b, nil
}

// inspect resolves the manifest (the first child of an index present in the artifact), reads the config env and
// looks for os-release from the top layer down.
func inspect(ctx context.Context, a core.Artifact) (imageInfo, error) {
	files := map[string]core.VersionFile{}
	for _, f := range a.Files {
		files[string(f.Digest)] = f
	}
	var m manifestDoc
	digest := a.Version.Name
	for range 2 {
		b, err := readBlob(ctx, a, files, digest, maxManifest)
		if err != nil {
			return imageInfo{}, err
		}
		m = manifestDoc{}
		if err := json.Unmarshal(b, &m); err != nil {
			return imageInfo{}, fmt.Errorf("%w: manifest %s: %v", core.ErrInvalid, digest, err)
		}
		if len(m.Manifests) == 0 {
			break
		}
		i := slices.IndexFunc(m.Manifests, func(d descriptor) bool { _, ok := files[d.Digest]; return ok })
		if i < 0 {
			return imageInfo{}, fmt.Errorf("%w: no child manifest of %s in artifact", core.ErrInvalid, digest)
		}
		digest = m.Manifests[i].Digest
	}
	var info imageInfo
	if m.Config.Digest != "" {
		b, err := readBlob(ctx, a, files, m.Config.Digest, maxManifest)
		if err != nil {
			return imageInfo{}, err
		}
		var cfg struct {
			Config struct{ Env []string } `json:"config"`
		}
		if err := json.Unmarshal(b, &cfg); err != nil {
			return imageInfo{}, fmt.Errorf("%w: image config: %v", core.ErrInvalid, err)
		}
		info.env = cfg.Config.Env
	}
	budget := int64(maxLayerBytes)
	deleted := map[string]bool{}
	for i := len(m.Layers) - 1; i >= 0; i-- {
		f, ok := files[m.Layers[i].Digest]
		if !ok {
			return imageInfo{}, fmt.Errorf("%w: layer %s not in artifact", core.ErrInvalid, m.Layers[i].Digest)
		}
		rel, found, err := scanLayer(ctx, a, f, &budget, deleted)
		if err != nil {
			return imageInfo{}, err
		}
		if found {
			info.osID, info.osVersion = parseOSRelease(rel)
			break
		}
	}
	return info, nil
}

var osReleasePaths = []string{"etc/os-release", "usr/lib/os-release"}

type countingReader struct {
	r      io.Reader
	budget *int64
}

func (c countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	*c.budget -= int64(n)
	if *c.budget < 0 {
		return n, fmt.Errorf("%w: image layers exceed %d bytes", core.ErrInvalid, int64(maxLayerBytes))
	}
	return n, err
}

// scanLayer returns the os-release content of one layer; etc/os-release wins over usr/lib/os-release, symlinks are
// skipped (the target is looked up instead), and whiteouts hide the path in lower layers.
func scanLayer(ctx context.Context, a core.Artifact, f core.VersionFile, budget *int64, deleted map[string]bool) ([]byte, bool, error) {
	rc, err := a.Open(ctx, f)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rc.Close() }()
	br := bufio.NewReader(rc)
	magic, _ := br.Peek(4)
	var r io.Reader = br
	switch {
	case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, false, fmt.Errorf("layer %s: %w", f.Digest, err)
		}
		defer func() { _ = gz.Close() }()
		r = gz
	case bytes.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return nil, false, nil
	}
	tr := tar.NewReader(countingReader{r, budget})
	got := map[string][]byte{}
	hidden := map[string]bool{}
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false, fmt.Errorf("layer %s: %w", f.Digest, err)
		}
		name := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		dir, base := path.Split(name)
		if w, ok := strings.CutPrefix(base, ".wh."); ok {
			hidden[dir+w] = true
			continue
		}
		if !slices.Contains(osReleasePaths, name) || deleted[name] || h.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxOSRelease))
		if err != nil {
			return nil, false, fmt.Errorf("layer %s: %w", f.Digest, err)
		}
		got[name] = b
	}
	for _, p := range osReleasePaths {
		if b, ok := got[p]; ok {
			return b, true, nil
		}
	}
	for p := range hidden {
		deleted[p] = true
	}
	return nil, false, nil
}

func parseOSRelease(b []byte) (id, version string) {
	for line := range strings.SplitSeq(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "VERSION_ID":
			version = v
		}
	}
	return id, version
}
