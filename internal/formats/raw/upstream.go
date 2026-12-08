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
	if len(want) == 64 {
		err := a.deps.Catalog.PutFiles(ctx, v.ID, []core.VersionFile{{
			VersionID: v.ID, Path: name, Digest: core.Digest("sha256:" + want),
			Size: a.contentLength(ctx, fileURL), MediaType: req.MediaType,
		}})
		if err != nil {
			return core.VersionFile{}, err
		}
	}
	res, err := a.cfg.Fetcher.Fetch(ctx, req)
	if err != nil {
		return core.VersionFile{}, err
	}
	if err := a.verifyStored(ctx, art, v, p, res.Info, want); err != nil {
		return core.VersionFile{}, err
	}
	return core.VersionFile{
		VersionID: v.ID, Path: name, Digest: res.Info.Digest, Size: res.Info.Size, MediaType: req.MediaType,
	}, nil
}

// verifyStored covers what cannot be checked before download: sha512 checksums and signatures of the artifact itself.
func (a *Adapter) verifyStored(ctx context.Context, art *Artifact, v core.Version, p Platform, info core.BlobInfo, want string) error {
	if len(want) == 64 {
		if info.Digest != core.Digest("sha256:"+want) {
			return fmt.Errorf("%w: publisher checksum %s, stored %s", core.ErrDigestMismatch, want, info.Digest)
		}
		return nil
	}
	if want == "" && art.Signature == "" {
		return nil
	}
	rc, _, err := a.deps.Blobs.Get(ctx, core.ZoneQuarantine, info.Digest)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()

	if want != "" {
		h := hasher(len(want))
		if _, err := io.Copy(h, rc); err != nil {
			return err
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != want {
			return fmt.Errorf("%w: publisher checksum %s, bytes hash to %s", core.ErrDigestMismatch, want, got)
		}
		return nil
	}
	sig, err := a.small(ctx, expand(art.Signature, v.Name, p))
	if err != nil {
		return err
	}
	body, err := io.ReadAll(rc)
	if err != nil {
		return err
	}
	return art.verifySig(body, sig)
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

// contentLength is a best-effort size for the expected-digest row; 0 when unknown.
func (a *Adapter) contentLength(ctx context.Context, u string) int64 {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
	if err != nil {
		return 0
	}
	resp, err := a.cfg.HTTP.Do(req)
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength < 0 {
		return 0
	}
	return resp.ContentLength
}

// FilterMetadata is a no-op: raw packages have no upstream metadata document.
func (a *Adapter) FilterMetadata(_ context.Context, _ core.PackageRef, raw []byte, _ []core.Version) ([]byte, error) {
	return raw, nil
}
