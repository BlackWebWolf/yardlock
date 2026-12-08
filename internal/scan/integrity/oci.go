package integrity

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const (
	maxManifest  = 4 << 20
	maxIndexNest = 4
)

func (s *Scanner) oci(ctx context.Context, a core.Artifact, rep *report) error {
	byDigest := map[core.Digest]core.VersionFile{}
	var root *core.VersionFile
	for i, f := range a.Files {
		byDigest[f.Digest] = f
		if f.Path == "manifest" {
			root = &a.Files[i]
		}
	}
	loc := a.Version.Ref.String()
	if root == nil {
		rep.fail(RuleOCI, loc, "no root manifest file")
		return nil
	}
	if core.Digest(a.Version.Name) != root.Digest {
		rep.fail(RuleOCI, loc, "version name %s differs from manifest digest %s", a.Version.Name, root.Digest)
	}
	return s.walkManifest(ctx, a, byDigest, *root, root.MediaType, 0, rep)
}

func (s *Scanner) walkManifest(ctx context.Context, a core.Artifact, byDigest map[core.Digest]core.VersionFile, f core.VersionFile, mt string, depth int, rep *report) error {
	raw, err := readAll(ctx, a, f, maxManifest)
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read manifest %s: %w", f.Digest, err)
	}
	if types.MediaType(mt).IsIndex() {
		if depth >= maxIndexNest {
			rep.fail(RuleOCI, string(f.Digest), "index nesting deeper than %d", maxIndexNest)
			return nil
		}
		idx, err := v1.ParseIndexManifest(bytes.NewReader(raw))
		if err != nil {
			rep.fail(RuleOCI, string(f.Digest), "unparseable index: %v", err)
			return nil
		}
		for _, d := range idx.Manifests {
			child, ok := byDigest[core.Digest(d.Digest.String())]
			if !ok {
				if !s.cfg.AllowMissingChildren {
					rep.fail(RuleOCI, string(f.Digest), "index child %s is not stored", d.Digest)
				}
				continue
			}
			if err := s.walkManifest(ctx, a, byDigest, child, string(d.MediaType), depth+1, rep); err != nil {
				return err
			}
		}
		return nil
	}
	m, err := v1.ParseManifest(bytes.NewReader(raw))
	if err != nil {
		rep.fail(RuleOCI, string(f.Digest), "unparseable manifest: %v", err)
		return nil
	}
	for _, d := range append([]v1.Descriptor{m.Config}, m.Layers...) {
		b, ok := byDigest[core.Digest(d.Digest.String())]
		switch {
		case !ok:
			rep.fail(RuleOCI, string(f.Digest), "referenced blob %s is not stored", d.Digest)
		case b.Size != 0 && b.Size != d.Size:
			rep.fail(RuleOCI, string(f.Digest), "blob %s is %d bytes, descriptor says %d", d.Digest, b.Size, d.Size)
		}
	}
	return nil
}
