package gomod

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"golang.org/x/mod/module"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
)

const maxMeta = 1 << 20

// upstreamGet reads a small metadata document <upstream>/<escaped module>/<suffix>; suffix is already escaped.
func (a *Adapter) upstreamGet(ctx context.Context, path, suffix string) ([]byte, int, error) {
	ep, _, err := Escape(path, "")
	if err != nil {
		return nil, 0, err
	}
	u := a.cfg.Upstream + "/" + ep + "/" + suffix
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	resp, err := a.cfg.HTTP.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxMeta+1))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	if len(b) > maxMeta {
		return nil, 0, fmt.Errorf("%w: %s exceeds %d bytes", core.ErrUpstream, u, maxMeta)
	}
	return b, resp.StatusCode, nil
}

// upstreamInfo resolves version (canonical or a query such as a branch name) to the upstream .info.
func (a *Adapter) upstreamInfo(ctx context.Context, path, version string) (info, error) {
	_, ev, err := Escape(path, version)
	if err != nil {
		return info{}, err
	}
	b, status, err := a.upstreamGet(ctx, path, "@v/"+ev+".info")
	if err != nil {
		return info{}, err
	}
	switch {
	case status == http.StatusNotFound || status == http.StatusGone:
		return info{}, fmt.Errorf("%w: %s@%s is not published upstream", core.ErrNotFound, path, version)
	case status != http.StatusOK:
		return info{}, fmt.Errorf("%w: %s@%s: upstream answered %d", core.ErrUpstream, path, version, status)
	}
	return parseInfo(b)
}

// Discover records a version the catalog has not seen after checking the upstream proxy publishes it. A query
// (branch, tag or commit) resolves to the canonical version upstream names; nothing is downloaded here.
func (a *Adapter) Discover(ctx context.Context, k core.VersionKey) (core.Version, error) {
	if err := CheckPath(k.Ref.Name); err != nil {
		return core.Version{}, err
	}
	if k.Version == "" {
		return core.Version{}, fmt.Errorf("%w: %s: version is required", core.ErrInvalid, k.Ref.Name)
	}
	i, err := a.upstreamInfo(ctx, k.Ref.Name, k.Version)
	if err != nil {
		return core.Version{}, err
	}
	if err := CheckVersion(k.Ref.Name, i.Version); err != nil {
		return core.Version{}, fmt.Errorf("upstream named %s for %s: %w", i.Version, k.Version, err)
	}
	if _, err := a.deps.Catalog.UpsertPackage(ctx, k.Ref, a.cfg.Upstream); err != nil {
		return core.Version{}, err
	}
	v := core.Version{Ref: k.Ref, Name: i.Version}
	if !i.Time.IsZero() {
		t := i.Time.UTC()
		v.UpstreamPublishedAt = &t
	}
	return a.deps.Catalog.DiscoverVersion(ctx, v)
}

// FetchUpstream pins the .mod, .zip and .info of k. The go.mod and zip hashes come from the checksum database
// (signed tree head and inclusion proof verified) before any byte is pinned; bytes that hash differently are
// refused with core.ErrDigestMismatch. The lookup response and the database key are stored as provenance.
func (a *Adapter) FetchUpstream(ctx context.Context, k core.VersionKey) (core.UpstreamVersion, error) {
	uv := core.UpstreamVersion{Name: k.Version}
	if err := CheckVersion(k.Ref.Name, k.Version); err != nil {
		return uv, err
	}
	zipHash, modHash, lookup, err := a.cfg.SumDB.Lookup(ctx, k.Ref.Name, k.Version)
	if err != nil {
		return uv, err
	}
	i, err := a.upstreamInfo(ctx, k.Ref.Name, k.Version)
	if err != nil {
		return uv, err
	}
	if i.Version != k.Version {
		return uv, fmt.Errorf("%w: upstream .info for %s names %s", core.ErrUpstream, k, i.Version)
	}
	if _, err := a.deps.Catalog.UpsertPackage(ctx, k.Ref, a.cfg.Upstream); err != nil {
		return uv, err
	}
	dv := core.Version{Ref: k.Ref, Name: k.Version}
	if !i.Time.IsZero() {
		t := i.Time.UTC()
		dv.UpstreamPublishedAt, uv.PublishedAt = &t, &t
	}
	v, err := a.deps.Catalog.DiscoverVersion(ctx, dv)
	if err != nil {
		return uv, err
	}
	ep, ev, err := Escape(k.Ref.Name, k.Version)
	if err != nil {
		return uv, err
	}
	base := a.cfg.Upstream + "/" + ep + "/@v/" + ev
	files := []struct {
		kind   string
		verify pinning.VerifyFunc
	}{
		{reqMod, a.verifyHash(k, "go.mod", modHash, func(r io.Reader) (string, error) {
			b, err := io.ReadAll(io.LimitReader(r, 16<<20))
			if err != nil {
				return "", err
			}
			return HashMod(b)
		})},
		{reqZip, a.verifyHash(k, "zip", zipHash, func(r io.Reader) (string, error) { return HashZip(r, a.cfg.TempDir) })},
		{reqInfo, verifyInfo(k)},
	}
	for _, f := range files {
		name := fileName(k.Version, f.kind)
		req := pinning.Request{VersionID: v.ID, Path: name, URL: base + f.kind, MediaType: mediaType(name), Primary: f.kind == reqZip}
		res, err := a.cfg.Fetcher.Fetch(ctx, req, pinning.WithVerify(f.verify))
		if err != nil {
			return uv, err
		}
		uv.Files = append(uv.Files, core.VersionFile{VersionID: v.ID, Path: name, Digest: res.Info.Digest, Size: res.Info.Size, MediaType: req.MediaType, URL: req.URL})
	}
	if a.cfg.Provenance != nil {
		err := a.cfg.Provenance.RecordProvenance(ctx, v.ID,
			core.ProvenanceInput{Kind: core.ProvGoSumDBLookup, SourceURL: a.cfg.SumDB.URL + "/lookup/" + ep + "@" + ev, Data: lookup},
			core.ProvenanceInput{Kind: core.ProvGoSumDBKey, Data: []byte(a.cfg.SumDB.Key)})
		if err != nil {
			return uv, fmt.Errorf("record provenance: %w", err)
		}
	}
	return uv, nil
}

func (a *Adapter) verifyHash(k core.VersionKey, what, want string, hash func(io.Reader) (string, error)) pinning.VerifyFunc {
	return func(r io.Reader, _ int64) error {
		got, err := hash(r)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("%w: %s %s: checksum database %s, bytes hash to %s", core.ErrDigestMismatch, k, what, want, got)
		}
		return nil
	}
}

func verifyInfo(k core.VersionKey) pinning.VerifyFunc {
	return func(r io.Reader, _ int64) error {
		b, err := io.ReadAll(io.LimitReader(r, maxMeta))
		if err != nil {
			return err
		}
		i, err := parseInfo(b)
		if err != nil {
			return err
		}
		if i.Version != k.Version {
			return fmt.Errorf("%w: %s .info names version %s", core.ErrDigestMismatch, k, i.Version)
		}
		return nil
	}
}

// CheckPath accepts a valid module path.
func CheckPath(path string) error {
	if err := module.CheckPath(path); err != nil {
		return fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	return nil
}
