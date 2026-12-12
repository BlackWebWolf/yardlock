package npmheur

import (
	"context"
	"io"
	"strings"

	"github.com/Masterminds/semver/v3"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// VersionStore is the read-only catalog slice CatalogPrevious needs; *catalog.ScanStore implements it.
type VersionStore interface {
	ApprovedVersions(ctx context.Context, packageID core.ID, limit int) ([]core.Version, error)
	ListFiles(ctx context.Context, versionID core.ID) ([]core.VersionFile, error)
}

const maxApprovedCandidates = 1000

// CatalogPrevious picks the highest approved version below the scanned one and opens its tarball from the
// quarantine zone, so the comparison never leaves the scan worker. Only approved versions are a baseline:
// a rejected or unreviewed version must not make its own behaviour look established.
type CatalogPrevious struct {
	Versions VersionStore
	Blobs    core.BlobStore
}

func (c CatalogPrevious) Previous(ctx context.Context, a core.Artifact) (*PreviousArtifact, error) {
	cur, err := semver.NewVersion(a.Version.Name)
	if err != nil {
		return nil, nil
	}
	vs, err := c.Versions.ApprovedVersions(ctx, a.Version.PackageID, maxApprovedCandidates)
	if err != nil {
		return nil, err
	}
	var best *core.Version
	var bestV *semver.Version
	for i := range vs {
		sv, err := semver.NewVersion(vs[i].Name)
		if err != nil || vs[i].ID == a.Version.ID || !sv.LessThan(cur) || (bestV != nil && !sv.GreaterThan(bestV)) {
			continue
		}
		best, bestV = &vs[i], sv
	}
	if best == nil {
		return nil, nil
	}
	files, err := c.Versions.ListFiles(ctx, best.ID)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if strings.HasSuffix(f.Path, ".tgz") || strings.HasSuffix(f.Path, ".tar.gz") {
			return &PreviousArtifact{Version: *best, Open: func(ctx context.Context) (io.ReadCloser, error) {
				rc, _, err := c.Blobs.Get(ctx, core.ZoneQuarantine, f.Digest)
				return rc, err
			}}, nil
		}
	}
	return nil, nil
}
