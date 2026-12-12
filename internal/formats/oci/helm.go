package oci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// Helm charts in OCI registries are packages of the helm format, not oci: one version per chart version holding
// the manifest, the chart config, the chart archive and the optional provenance layer. A chart requested as oci is
// refused at fetch (ErrHelmChart), so image checks never see one and required_scanners stay per artifact kind.
const (
	HelmConfigMediaType = "application/vnd.cncf.helm.config.v1+json"
	HelmChartMediaType  = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"
	HelmProvMediaType   = "application/vnd.cncf.helm.chart.provenance.v1.prov"
	helmLegacyChartType = "application/tar+gzip"
	maxChartConfig      = 1 << 20
	chartProbeTimeout   = 10 * time.Second
)

// ErrHelmChart marks an OCI artifact that is a Helm chart; it must be requested as helm.
var ErrHelmChart = errors.New("artifact is a Helm chart")

// ChartVerifier checks the provenance file of a chart archive with digest chart, stored for version v.
type ChartVerifier func(ctx context.Context, v core.Version, chartFile string, chart core.Digest, prov []byte) error

// WithCharts serves and fetches Helm charts (packages of the helm format) next to images; verify may be nil.
func WithCharts(verify ChartVerifier) Option {
	return func(a *Adapter) { a.charts, a.chartVerify = true, verify }
}

var chartVersionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]{0,127}$`)

// ChartTag is the OCI tag of a chart version: Helm pushes "+" as "_", which tags cannot hold.
func ChartTag(version string) (string, bool) {
	if !chartVersionRe.MatchString(version) || strings.Contains(version, "..") {
		return "", false
	}
	tag := strings.ReplaceAll(version, "+", "_")
	return tag, tagRe.MatchString(tag)
}

func chartVersion(tag string) string { return strings.ReplaceAll(tag, "_", "+") }

// CanonicalName maps a client repository name to its catalog name ("bitnamicharts/nginx" -> "docker.io/bitnamicharts/nginx").
func CanonicalName(name string) (string, bool) { return canonicalName(name) }

func helmRef(canonical string) core.PackageRef {
	return core.PackageRef{Format: core.FormatHelm, Name: canonical}
}

// IsChartLayer reports the media types Helm stores the chart archive under.
func IsChartLayer(mt string) bool { return mt == HelmChartMediaType || mt == helmLegacyChartType }

// FetchChart pins one chart version (k.Version is the chart version, not a tag or digest) into quarantine.
func (a *Adapter) FetchChart(ctx context.Context, k core.VersionKey) (core.UpstreamVersion, error) {
	if a.fetcher == nil {
		return core.UpstreamVersion{}, fmt.Errorf("%w: oci upstream pulling is not configured", core.ErrUpstream)
	}
	if k.Ref.Format != core.FormatHelm {
		return core.UpstreamVersion{}, fmt.Errorf("%w: not a helm package", core.ErrInvalid)
	}
	tag, ok := ChartTag(k.Version)
	if !ok {
		return core.UpstreamVersion{}, fmt.Errorf("%w: invalid chart version %q", core.ErrInvalid, k.Version)
	}
	h, err := a.head(ctx, core.VersionKey{Ref: k.Ref, Version: tag})
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	if types.MediaType(h.desc.MediaType).IsIndex() {
		return core.UpstreamVersion{}, fmt.Errorf("%w: %s is an image index, not a Helm chart", core.ErrInvalid, k)
	}
	if _, err := a.deps.Catalog.UpsertPackage(ctx, k.Ref, h.upstream); err != nil {
		return core.UpstreamVersion{}, err
	}
	ver, err := a.deps.Catalog.DiscoverVersion(ctx, core.Version{Ref: k.Ref, Name: k.Version})
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	run := &fetchRun{a: a, ref: k.Ref, repo: h.repo, seen: map[core.Digest]bool{}, sem: make(chan struct{}, a.up.cfg.Concurrency)}
	d := core.Digest(h.desc.Digest.String())
	if h.desc.Size > maxManifestSize {
		return core.UpstreamVersion{}, fmt.Errorf("%w: manifest %s too large", core.ErrUpstream, d)
	}
	if err := a.deps.Catalog.PinDigest(ctx, ver.ID, d, h.desc.Size); err != nil {
		return core.UpstreamVersion{}, err
	}
	self, err := run.pin(ctx, ver, "manifest", "manifests", d, h.desc.Size, string(h.desc.MediaType))
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	raw, err := run.readManifest(ctx, d)
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	m, err := v1.ParseManifest(strings.NewReader(string(raw)))
	if err != nil {
		return core.UpstreamVersion{}, fmt.Errorf("%w: manifest %s: %v", core.ErrUpstream, d, err)
	}
	if m.Config.MediaType != HelmConfigMediaType {
		return core.UpstreamVersion{}, fmt.Errorf("%w: %s is not a Helm chart (config media type %q)", core.ErrInvalid, k, m.Config.MediaType)
	}
	chartName := path.Base(k.Ref.Name)
	file := chartName + "-" + k.Version + ".tgz"
	type blobRef struct {
		path string
		desc v1.Descriptor
	}
	refs := []blobRef{{"config", m.Config}}
	var chart, prov *v1.Descriptor
	for i, l := range m.Layers {
		switch {
		case IsChartLayer(string(l.MediaType)) && chart == nil:
			chart = &m.Layers[i]
			refs = append(refs, blobRef{file, l})
		case l.MediaType == HelmProvMediaType && prov == nil:
			prov = &m.Layers[i]
			refs = append(refs, blobRef{file + ".prov", l})
		default:
			return core.UpstreamVersion{}, fmt.Errorf("%w: %s has an unexpected layer %s (%s)", core.ErrInvalid, k, l.Digest, l.MediaType)
		}
	}
	if chart == nil {
		return core.UpstreamVersion{}, fmt.Errorf("%w: %s has no chart layer", core.ErrInvalid, k)
	}
	rows := []core.VersionFile{self}
	for _, b := range refs {
		if b.desc.Digest.Algorithm != "sha256" {
			return core.UpstreamVersion{}, fmt.Errorf("%w: unsupported digest %s in %s", core.ErrUpstream, b.desc.Digest, d)
		}
		vf, err := run.pin(ctx, ver, b.path, "blobs", core.Digest(b.desc.Digest.String()), b.desc.Size, string(b.desc.MediaType))
		if err != nil {
			return core.UpstreamVersion{}, err
		}
		rows = append(rows, vf)
	}
	if err := checkChartConfig(run, ctx, core.Digest(m.Config.Digest.String()), chartName, k.Version); err != nil {
		return core.UpstreamVersion{}, err
	}
	if prov != nil && a.chartVerify != nil {
		b, err := run.readManifest(ctx, core.Digest(prov.Digest.String()))
		if err != nil {
			return core.UpstreamVersion{}, err
		}
		if err := a.chartVerify(ctx, ver, file, core.Digest(chart.Digest.String()), b); err != nil {
			return core.UpstreamVersion{}, err
		}
	}
	a.audit(ctx, "helm.fetched", "version:"+k.String(), map[string]any{"reference": tag, "manifest": string(d), "files": len(rows)})
	return core.UpstreamVersion{Name: k.Version, Files: rows}, nil
}

// checkChartConfig refuses a tag whose chart metadata names another chart or version.
func checkChartConfig(run *fetchRun, ctx context.Context, d core.Digest, name, version string) error {
	raw, err := run.readManifest(ctx, d)
	if err != nil {
		return err
	}
	if len(raw) > maxChartConfig {
		return fmt.Errorf("%w: chart config %s too large", core.ErrUpstream, d)
	}
	var cfg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("%w: chart config %s: %v", core.ErrInvalid, d, err)
	}
	if cfg.Name != name || cfg.Version != version {
		return fmt.Errorf("%w: chart config says %s %s, requested %s %s", core.ErrInvalid, cfg.Name, cfg.Version, name, version)
	}
	return nil
}

// DiscoverChart records a chart version the registry serves so it can be requested; it fetches nothing.
func (a *Adapter) DiscoverChart(ctx context.Context, k core.VersionKey) (core.Version, error) {
	tag, ok := ChartTag(k.Version)
	if !ok || k.Ref.Format != core.FormatHelm {
		return core.Version{}, fmt.Errorf("%w: invalid chart version %q", core.ErrInvalid, k.Version)
	}
	h, err := a.head(ctx, core.VersionKey{Ref: k.Ref, Version: tag})
	if err != nil {
		return core.Version{}, err
	}
	if _, err := a.deps.Catalog.UpsertPackage(ctx, k.Ref, h.upstream); err != nil {
		return core.Version{}, err
	}
	return a.deps.Catalog.DiscoverVersion(ctx, core.Version{Ref: k.Ref, Name: k.Version})
}

// lookupPackage finds the chart package of a canonical name, else its image package. The chart wins: a chart
// requested as oci leaves an oci package behind whose fetch was refused.
func (a *Adapter) lookupPackage(ctx context.Context, canon string) (core.Package, error) {
	if a.charts {
		pkg, err := a.deps.Catalog.GetPackage(ctx, helmRef(canon))
		if !errors.Is(err, core.ErrNotFound) {
			return pkg, err
		}
	}
	return a.deps.Catalog.GetPackage(ctx, ociRef(canon))
}

// unknownRef is the package a refused pull of an unknown repository is recorded under: a chart when the
// registry says so, so the request link names the right format.
func (a *Adapter) unknownRef(ctx context.Context, canon, reference string) core.PackageRef {
	if !a.charts || a.up == nil || reference == "" {
		return ociRef(canon)
	}
	if _, isDigest := parseDigest(reference); isDigest {
		return ociRef(canon)
	}
	if a.upstreamIsChart(ctx, canon, reference) {
		return helmRef(canon)
	}
	return ociRef(canon)
}

func (a *Adapter) upstreamIsChart(ctx context.Context, canon, tag string) bool {
	ctx, cancel := context.WithTimeout(ctx, chartProbeTimeout)
	defer cancel()
	h, err := a.head(ctx, core.VersionKey{Ref: helmRef(canon), Version: tag})
	if err != nil || types.MediaType(h.desc.MediaType).IsIndex() {
		return false
	}
	au, err := a.up.auth(h.repo.RegistryStr())
	if err != nil {
		return false
	}
	desc, err := remote.Get(h.repo.Digest(h.desc.Digest.String()), remote.WithContext(ctx), remote.WithAuth(au), remote.WithTransport(a.up.limited))
	if err != nil {
		return false
	}
	m, err := v1.ParseManifest(strings.NewReader(string(desc.Manifest)))
	return err == nil && m.Config.MediaType == HelmConfigMediaType
}

// resolveTag finds the version a tag names: an image tag alias, or the chart version a chart tag spells.
func (a *Adapter) resolveTag(ctx context.Context, pkg core.Package, tag string) (core.Version, error) {
	if pkg.Ref.Format == core.FormatHelm {
		return a.deps.Catalog.GetVersion(ctx, core.VersionKey{Ref: pkg.Ref, Version: chartVersion(tag)})
	}
	return a.deps.Catalog.ResolveAlias(ctx, pkg.ID, tag)
}

// knownByDigest finds the version whose root manifest is d; chart versions are named by version, not digest.
func (a *Adapter) knownByDigest(ctx context.Context, pkg core.Package, vw *view, d core.Digest) (core.Version, error) {
	if pkg.Ref.Format != core.FormatHelm {
		return a.deps.Catalog.GetVersion(ctx, core.VersionKey{Ref: pkg.Ref, Version: string(d)})
	}
	for _, v := range vw.approved {
		if v.Digest == d {
			return v, nil
		}
	}
	return core.Version{}, core.ErrNotFound
}

// refVersion is the version a reference is recorded under in blocked pulls and request links.
func refVersion(ref core.PackageRef, reference string) string {
	if _, isDigest := parseDigest(reference); ref.Format == core.FormatHelm && !isDigest {
		return chartVersion(reference)
	}
	return reference
}

// rootDigest is the root manifest of a version: its name for images, its pinned digest for charts.
func rootDigest(v core.Version) core.Digest {
	if v.Ref.Format == core.FormatHelm {
		return v.Digest
	}
	return core.Digest(v.Name)
}

// chartTags lists the tags of approved chart versions.
func chartTags(approved []core.Version) []string {
	out := make([]string, 0, len(approved))
	for _, v := range approved {
		if t, ok := ChartTag(v.Name); ok {
			out = append(out, t)
		}
	}
	return out
}
