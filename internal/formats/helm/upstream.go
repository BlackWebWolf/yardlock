package helm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
)

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w: exceeds %d bytes", core.ErrUpstream, limit)
	}
	return b, nil
}

// get downloads a small upstream document; a 404 is core.ErrNotFound.
func (a *Adapter) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	resp, err := a.cfg.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("%w: GET %s: %s", core.ErrNotFound, u, resp.Status)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%w: GET %s: %s", core.ErrUpstream, u, resp.Status)
	}
	b, err := readLimited(resp.Body, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: GET %s: %v", core.ErrUpstream, u, err)
	}
	return b, nil
}

// index returns the upstream index.yaml of alias, cached for IndexTTL.
func (a *Adapter) index(ctx context.Context, alias, repo string) (*indexFile, error) {
	a.mu.Lock()
	c, ok := a.indexes[alias]
	a.mu.Unlock()
	if ok && a.deps.Now().Sub(c.at) < a.cfg.IndexTTL {
		return c.ix, nil
	}
	b, err := a.get(ctx, strings.TrimSuffix(repo, "/")+"/index.yaml", maxIndex)
	if err != nil {
		return nil, err
	}
	ix, err := parseIndex(b)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.indexes[alias] = cachedIndex{at: a.deps.Now(), ix: ix}
	a.mu.Unlock()
	return ix, nil
}

// upstreamEntry finds k in its repository's index.
func (a *Adapter) upstreamEntry(ctx context.Context, k core.VersionKey) (alias, chart, repo string, e Entry, err error) {
	alias, chart, ok := splitHTTP(k.Ref.Name)
	if !ok || !validVersion(k.Version) {
		return "", "", "", nil, fmt.Errorf("%w: helm %s version %q", core.ErrInvalid, k.Ref.Name, k.Version)
	}
	repo, ok = a.cfg.Repositories[alias]
	if !ok {
		return "", "", "", nil, fmt.Errorf("%w: helm repository alias %q is not configured", core.ErrNotFound, alias)
	}
	ix, err := a.index(ctx, alias, repo)
	if err != nil {
		return "", "", "", nil, err
	}
	e, ok = ix.find(chart, k.Version)
	if !ok {
		return "", "", "", nil, fmt.Errorf("%w: %s is not in %s/index.yaml", core.ErrNotFound, k, strings.TrimSuffix(repo, "/"))
	}
	return alias, chart, repo, e, nil
}

// Discover records a chart version upstream publishes so it can be requested; it downloads no archive. The
// name may be any form canonical accepts; the returned version carries the package name.
func (a *Adapter) Discover(ctx context.Context, k core.VersionKey) (core.Version, error) {
	ref, err := a.canonical(k.Ref.Name)
	if err != nil {
		return core.Version{}, err
	}
	k.Ref = ref
	if IsOCIName(ref.Name) {
		return a.cfg.OCI.DiscoverChart(ctx, k)
	}
	if v, err := a.deps.Catalog.GetVersion(ctx, k); err == nil {
		return v, nil
	}
	_, _, repo, e, err := a.upstreamEntry(ctx, k)
	if err != nil {
		return core.Version{}, err
	}
	if _, err := a.deps.Catalog.UpsertPackage(ctx, ref, repo); err != nil {
		return core.Version{}, err
	}
	return a.deps.Catalog.DiscoverVersion(ctx, core.Version{Ref: ref, Name: k.Version, UpstreamPublishedAt: e.Created()})
}

// FetchUpstream pins a chart version. For an HTTP repository the archive must hash to the digest index.yaml
// publishes, and a .prov file next to it is pinned and, with a keyring, must verify; both happen before any
// archive byte is pinned. OCI charts are pinned by the oci adapter.
func (a *Adapter) FetchUpstream(ctx context.Context, k core.VersionKey) (core.UpstreamVersion, error) {
	if IsOCIName(k.Ref.Name) {
		if a.cfg.OCI == nil {
			return core.UpstreamVersion{}, fmt.Errorf("%w: OCI Helm charts need the oci format enabled", core.ErrInvalid)
		}
		return a.cfg.OCI.FetchChart(ctx, k)
	}
	if a.cfg.Fetcher == nil {
		return core.UpstreamVersion{}, fmt.Errorf("%w: no fetcher configured", core.ErrUpstream)
	}
	_, chart, repo, e, err := a.upstreamEntry(ctx, k)
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	chartURL, err := e.URL(repo)
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	if _, err := a.deps.Catalog.UpsertPackage(ctx, k.Ref, repo); err != nil {
		return core.UpstreamVersion{}, err
	}
	v, err := a.deps.Catalog.DiscoverVersion(ctx, core.Version{Ref: k.Ref, Name: k.Version, UpstreamPublishedAt: e.Created()})
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	file := fileName(chart, k.Version)
	want := e.Digest()
	prov, err := a.get(ctx, chartURL+".prov", maxProv)
	switch {
	case err == nil:
		listed, err := provDigest(provPlain(prov), file)
		switch {
		case err != nil && a.cfg.Verifier.Enabled():
			return core.UpstreamVersion{}, fmt.Errorf("%w: %w", core.ErrInvalid, err)
		case err != nil:
		case want == "":
			want = listed
		case listed != want:
			return core.UpstreamVersion{}, fmt.Errorf("%w: %s lists %s, index.yaml %s", core.ErrDigestMismatch, file+".prov", listed, want)
		}
		if err := a.cfg.Verifier.Check(ctx, v, file, want, prov); err != nil {
			return core.UpstreamVersion{}, err
		}
	case errors.Is(err, core.ErrNotFound):
		prov = nil
	default:
		return core.UpstreamVersion{}, err
	}

	req := pinning.Request{VersionID: v.ID, Path: file, URL: chartURL, MediaType: ChartMediaType, Primary: true}
	var opts []pinning.Option
	if want != "" {
		opts = append(opts, pinning.WithExpected(want))
	}
	res, err := a.cfg.Fetcher.Fetch(ctx, req, opts...)
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	files := []core.VersionFile{{VersionID: v.ID, Path: file, Digest: res.Info.Digest, Size: res.Info.Size, MediaType: ChartMediaType, URL: chartURL}}
	if prov != nil {
		sum := sha256.Sum256(prov)
		pr := pinning.Request{VersionID: v.ID, Path: file + ".prov", URL: chartURL + ".prov", MediaType: ProvMediaType}
		pres, err := a.cfg.Fetcher.Fetch(ctx, pr, pinning.WithExpected(core.Digest("sha256:"+hex.EncodeToString(sum[:]))))
		if err != nil {
			return core.UpstreamVersion{}, err
		}
		files = append(files, core.VersionFile{VersionID: v.ID, Path: pr.Path, Digest: pres.Info.Digest, Size: pres.Info.Size, MediaType: ProvMediaType, URL: pr.URL})
	}
	if a.cfg.Provenance != nil {
		b, err := entryJSON(e)
		if err != nil {
			return core.UpstreamVersion{}, fmt.Errorf("%w: index entry: %v", core.ErrUpstream, err)
		}
		if err := a.cfg.Provenance.RecordProvenance(ctx, v.ID, core.ProvenanceInput{Kind: core.ProvHelmIndexEntry,
			SourceURL: strings.TrimSuffix(repo, "/") + "/index.yaml", Data: b}); err != nil {
			return core.UpstreamVersion{}, fmt.Errorf("record provenance: %w", err)
		}
	}
	return core.UpstreamVersion{Name: k.Version, PublishedAt: e.Created(), Files: slices.Clip(files)}, nil
}
