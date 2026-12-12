package integrity

import (
	"context"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/helm"
	"github.com/BlackWebWolf/yardlock/internal/formats/oci"
)

// HelmMaterial is what a chart version was checked against at ingest.
type HelmMaterial struct {
	// IndexDigest is the archive digest the HTTP repository's index.yaml published; "" when it published none.
	IndexDigest core.Digest
	// Keyring verified the .prov file; nil when no keyring was configured.
	Keyring []byte
}

// HelmSource is the optional Source part for Helm charts.
type HelmSource interface {
	Helm(ctx context.Context, v core.Version) (HelmMaterial, error)
}

func (s *Scanner) helm(ctx context.Context, a core.Artifact, rep *report) error {
	loc := a.Version.Ref.String()
	var chart, prov, manifest *core.VersionFile
	for i, f := range a.Files {
		switch {
		case f.Path == "manifest":
			manifest = &a.Files[i]
		case strings.HasSuffix(f.Path, ".prov"):
			prov = &a.Files[i]
		case oci.IsChartLayer(f.MediaType) || strings.HasSuffix(f.Path, ".tgz"):
			chart = &a.Files[i]
		}
	}
	if chart == nil {
		rep.fail(RuleDigest, loc, "no chart archive stored")
		return nil
	}
	var m HelmMaterial
	if src, ok := s.cfg.Source.(HelmSource); ok {
		var err error
		if m, err = src.Helm(ctx, a.Version); err != nil {
			return err
		}
	}
	if manifest != nil {
		if a.Version.Digest != manifest.Digest {
			rep.fail(RuleOCI, loc, "pinned digest %s is not the chart manifest %s", a.Version.Digest, manifest.Digest)
		}
		byDigest := map[core.Digest]core.VersionFile{}
		for _, f := range a.Files {
			byDigest[f.Digest] = f
			if f.Path == "config" && f.MediaType != oci.HelmConfigMediaType {
				rep.fail(RuleOCI, loc, "config media type %q is not a Helm chart config", f.MediaType)
			}
		}
		if err := s.walkManifest(ctx, a, byDigest, *manifest, manifest.MediaType, 0, rep); err != nil {
			return err
		}
	} else {
		switch {
		case !isHelmSource(s.cfg.Source):
			rep.gap(chart.Path, "no material source configured")
		case m.IndexDigest == "":
			rep.gap(chart.Path, "index.yaml published no digest for the chart archive")
		case m.IndexDigest != chart.Digest:
			rep.fail(RuleChecksum, chart.Path, "index.yaml digest %s, pinned %s", m.IndexDigest, chart.Digest)
		}
	}
	if prov == nil || len(m.Keyring) == 0 {
		return nil
	}
	ring, err := helm.ReadKeyring(m.Keyring)
	if err != nil {
		rep.gap(prov.Path, "stored keyring unreadable: %v", err)
		return nil
	}
	b, err := readAll(ctx, a, *prov, 1<<20)
	if err != nil {
		rep.gap(prov.Path, "read: %v", err)
		return nil
	}
	if _, err := helm.VerifyProv(ring, b, chart.Path, chart.Digest); err != nil {
		rep.fail(RuleSig, prov.Path, "%v", err)
	}
	return nil
}

func isHelmSource(s Source) bool {
	_, ok := s.(HelmSource)
	return ok
}
