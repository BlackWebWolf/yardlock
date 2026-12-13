package raw

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
)

const maxSmall = 1 << 20

// versionRe keeps the version, which is substituted verbatim into the artifact, checksum and signature
// URL templates, from adding path segments, dot-segments, queries or fragments ("1.0/../../evil").
var versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_+~-]*(\.[A-Za-z0-9_+~-]+)*$`)

// FetchUpstream pins every platform file of k through the pinning fetcher. A
// sha256 publisher checksum (signature-checked when one is configured) is
// recorded as the expected digest before any artifact byte is stored, so
// mismatching bytes never enter the blob store.
func (a *Adapter) FetchUpstream(ctx context.Context, k core.VersionKey) (core.UpstreamVersion, error) {
	uv := core.UpstreamVersion{Name: k.Version}
	if !versionRe.MatchString(k.Version) {
		return uv, fmt.Errorf("%w: raw version %q", core.ErrInvalid, k.Version)
	}
	art, ok := a.artifacts[k.Ref.Name]
	if !ok {
		return uv, fmt.Errorf("%w: raw package %s not configured", core.ErrNotFound, k.Ref.Name)
	}
	if a.cfg.Fetcher == nil {
		return uv, fmt.Errorf("%w: no fetcher configured", core.ErrUpstream)
	}
	if _, err := a.deps.Catalog.UpsertPackage(ctx, k.Ref, art.URL); err != nil {
		return uv, err
	}
	v, err := a.deps.Catalog.DiscoverVersion(ctx, core.Version{Ref: k.Ref, Name: k.Version})
	if err != nil {
		return uv, err
	}
	primary, err := primaryPlatform(art, v.Name)
	if err != nil {
		return uv, err
	}
	for _, p := range art.Platforms {
		f, err := a.fetchFile(ctx, art, v, p, p == primary)
		if err != nil {
			return uv, err
		}
		uv.Files = append(uv.Files, f)
	}
	return uv, nil
}

// primaryPlatform picks the platform whose file name sorts first; its digest is versions.digest.
func primaryPlatform(art *Artifact, version string) (Platform, error) {
	var best Platform
	bestName := ""
	for _, p := range art.Platforms {
		n, err := fileName(expand(art.URL, version, p))
		if err != nil {
			return Platform{}, err
		}
		if bestName == "" || n < bestName {
			best, bestName = p, n
		}
	}
	return best, nil
}

func (a *Adapter) fetchFile(ctx context.Context, art *Artifact, v core.Version, p Platform, primary bool) (core.VersionFile, error) {
	fileURL := expand(art.URL, v.Name, p)
	name, err := fileName(fileURL)
	if err != nil {
		return core.VersionFile{}, err
	}

	var want string
	var sums, sig []byte
	sumsURL, sigURL := expand(art.Checksum, v.Name, p), expand(art.Signature, v.Name, p)
	if art.Signature != "" {
		var err error
		if sig, err = a.small(ctx, sigURL); err != nil {
			return core.VersionFile{}, err
		}
	}
	if art.Checksum != "" {
		var err error
		if sums, err = a.small(ctx, sumsURL); err != nil {
			return core.VersionFile{}, err
		}
		if art.Signature != "" {
			if err := art.verifySig(sums, sig); err != nil {
				return core.VersionFile{}, err
			}
		}
		if want, err = ChecksumFor(sums, name); err != nil {
			return core.VersionFile{}, err
		}
	}

	req := pinning.Request{VersionID: v.ID, Path: name, URL: fileURL, MediaType: "application/octet-stream", Primary: primary}
	var opts []pinning.Option
	switch {
	case len(want) == 64:
		opts = append(opts, pinning.WithExpected(core.Digest("sha256:"+want)))
	case want != "" || art.Signature != "":
		opts = append(opts, pinning.WithVerify(a.verifier(art, sig, want)))
	}
	res, err := a.cfg.Fetcher.Fetch(ctx, req, opts...)
	if err != nil {
		return core.VersionFile{}, err
	}
	if a.cfg.Provenance != nil {
		in := []core.ProvenanceInput{
			{Kind: core.ProvRawChecksum, Name: name, SourceURL: sumsURL, Data: sums},
			{Kind: core.ProvRawSignature, Name: name, SourceURL: sigURL, Data: sig},
		}
		if art.Signature != "" {
			in = append(in, core.ProvenanceInput{Kind: core.ProvRawPublisherKey, Data: []byte(art.PublisherKey)})
		}
		in = slices.DeleteFunc(in, func(p core.ProvenanceInput) bool { return len(p.Data) == 0 })
		if err := a.cfg.Provenance.RecordProvenance(ctx, v.ID, in...); err != nil {
			return core.VersionFile{}, fmt.Errorf("record provenance: %w", err)
		}
	}
	return core.VersionFile{
		VersionID: v.ID, Path: name, Digest: res.Info.Digest, Size: res.Info.Size, MediaType: req.MediaType,
	}, nil
}

// verifier covers what cannot be known before download: sha512 checksums and signatures of the artifact itself.
func (*Adapter) verifier(art *Artifact, sig []byte, want string) pinning.VerifyFunc {
	if want != "" {
		return func(r io.Reader, _ int64) error {
			h := hasher(len(want))
			if _, err := io.Copy(h, r); err != nil {
				return err
			}
			if got := hex.EncodeToString(h.Sum(nil)); got != want {
				return fmt.Errorf("%w: publisher checksum %s, bytes hash to %s", core.ErrDigestMismatch, want, got)
			}
			return nil
		}
	}
	return func(r io.Reader, _ int64) error {
		body, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		return art.verifySig(body, sig)
	}
}

func (a *Adapter) small(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	resp, err := a.cfg.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: GET %s: %s", core.ErrUpstream, u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxSmall+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	if len(b) > maxSmall {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", core.ErrUpstream, u, maxSmall)
	}
	return b, nil
}

// FilterMetadata is a no-op: raw packages have no upstream metadata document.
func (a *Adapter) FilterMetadata(_ context.Context, _ string, _ core.PackageRef, raw []byte, _ []core.Version) ([]byte, error) {
	return raw, nil
}

// Register records every configured tool as a package, so the catalog (search, the web UI, agents) lists what
// can be requested before anyone has downloaded a version. It records no version and approves nothing.
func (a *Adapter) Register(ctx context.Context) error {
	for _, art := range a.artifacts {
		ref := core.PackageRef{Format: core.FormatRaw, Name: art.Package}
		if _, err := a.deps.Catalog.UpsertPackage(ctx, ref, art.URL); err != nil {
			return fmt.Errorf("register raw %s: %w", art.Package, err)
		}
	}
	return nil
}

// Discover records k in the catalog when the publisher has it, so a version nobody has downloaded can be
// requested. Raw tools have no version list: the checksum file (or, without one, the artifact URL) of the
// primary platform must answer 200. Nothing is pinned here; the fetch job does that with the publisher checks.
func (a *Adapter) Discover(ctx context.Context, k core.VersionKey) (core.Version, error) {
	if !versionRe.MatchString(k.Version) {
		return core.Version{}, fmt.Errorf("%w: raw version %q", core.ErrInvalid, k.Version)
	}
	art, ok := a.artifacts[k.Ref.Name]
	if !ok {
		return core.Version{}, fmt.Errorf("%w: raw package %s is not configured", core.ErrNotFound, k.Ref.Name)
	}
	p, err := primaryPlatform(art, k.Version)
	if err != nil {
		return core.Version{}, err
	}
	if err := a.exists(ctx, art, k.Version, p); err != nil {
		return core.Version{}, err
	}
	if _, err := a.deps.Catalog.UpsertPackage(ctx, k.Ref, art.URL); err != nil {
		return core.Version{}, err
	}
	if _, err := a.deps.Catalog.DiscoverVersion(ctx, core.Version{Ref: k.Ref, Name: k.Version}); err != nil {
		return core.Version{}, err
	}
	return a.deps.Catalog.GetVersion(ctx, k)
}

// exists answers ErrNotFound when the publisher does not serve version; a checksum file must also list the file.
func (a *Adapter) exists(ctx context.Context, art *Artifact, version string, p Platform) error {
	u := expand(art.URL, version, p)
	if art.Checksum != "" {
		sums, err := a.small(ctx, expand(art.Checksum, version, p))
		if err != nil {
			return fmt.Errorf("%w: %s %s is not published (%v)", core.ErrNotFound, art.Package, version, err)
		}
		name, err := fileName(u)
		if err != nil {
			return err
		}
		if _, err := ChecksumFor(sums, name); err != nil {
			return fmt.Errorf("%w: %s %s: %v", core.ErrNotFound, art.Package, version, err)
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
	if err != nil {
		return fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	resp, err := a.cfg.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s %s is not published (HEAD %s: %s)", core.ErrNotFound, art.Package, version, u, resp.Status)
	}
	return nil
}
