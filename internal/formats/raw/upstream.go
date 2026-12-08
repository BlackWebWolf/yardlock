package raw

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
)

const maxSmall = 1 << 20

// FetchUpstream pins every platform file of k through the pinning fetcher. A
// sha256 publisher checksum (signature-checked when one is configured) is
// recorded as the expected digest before any artifact byte is stored, so
// mismatching bytes never enter the blob store.
func (a *Adapter) FetchUpstream(ctx context.Context, k core.VersionKey) (core.UpstreamVersion, error) {
	uv := core.UpstreamVersion{Name: k.Version}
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
	for _, p := range art.Platforms {
		f, err := a.fetchFile(ctx, art, v, p)
		if err != nil {
			return uv, err
		}
		uv.Files = append(uv.Files, f)
	}
	return uv, nil
}

func (a *Adapter) fetchFile(ctx context.Context, art *Artifact, v core.Version, p Platform) (core.VersionFile, error) {
	fileURL := expand(art.URL, v.Name, p)
	name, err := fileName(fileURL)
	if err != nil {
		return core.VersionFile{}, err
	}

	var want string
	if art.Checksum != "" {
		sums, err := a.small(ctx, expand(art.Checksum, v.Name, p))
		if err != nil {
			return core.VersionFile{}, err
		}
		if art.Signature != "" {
			sig, err := a.small(ctx, expand(art.Signature, v.Name, p))
			if err != nil {
				return core.VersionFile{}, err
			}
			if err := art.verifySig(sums, sig); err != nil {
				return core.VersionFile{}, err
			}
		}
		if want, err = checksumFor(sums, name); err != nil {
			return core.VersionFile{}, err
		}
	}

	req := pinning.Request{VersionID: v.ID, Path: name, URL: fileURL, MediaType: "application/octet-stream"}
	var opts []pinning.Option
	switch {
	case len(want) == 64:
		opts = append(opts, pinning.WithExpected(core.Digest("sha256:"+want)))
	case want != "" || art.Signature != "":
		verify, err := a.verifier(ctx, art, v, p, want)
		if err != nil {
			return core.VersionFile{}, err
		}
		opts = append(opts, pinning.WithVerify(verify))
	}
	res, err := a.cfg.Fetcher.Fetch(ctx, req, opts...)
	if err != nil {
		return core.VersionFile{}, err
	}
	return core.VersionFile{
		VersionID: v.ID, Path: name, Digest: res.Info.Digest, Size: res.Info.Size, MediaType: req.MediaType,
	}, nil
}

// verifier covers what cannot be known before download: sha512 checksums and signatures of the artifact itself.
func (a *Adapter) verifier(ctx context.Context, art *Artifact, v core.Version, p Platform, want string) (pinning.VerifyFunc, error) {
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
		}, nil
	}
	sig, err := a.small(ctx, expand(art.Signature, v.Name, p))
	if err != nil {
		return nil, err
	}
	return func(r io.Reader, _ int64) error {
		body, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		return art.verifySig(body, sig)
	}, nil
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
func (a *Adapter) FilterMetadata(_ context.Context, _ core.PackageRef, raw []byte, _ []core.Version) ([]byte, error) {
	return raw, nil
}
