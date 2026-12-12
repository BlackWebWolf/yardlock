package terraform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform/upstream"
)

// FetchUpstream streams every platform archive of k into quarantine, verifying signatures via the upstream client.
func (a *Adapter) FetchUpstream(ctx context.Context, k core.VersionKey) (core.UpstreamVersion, error) {
	uv := core.UpstreamVersion{Name: k.Version}
	if a.cfg.Upstream == nil {
		return uv, fmt.Errorf("%w: no upstream configured", core.ErrUpstream)
	}
	ns, typ, ok := strings.Cut(k.Ref.Name, "/")
	if !ok {
		return uv, fmt.Errorf("%w: provider name %q", core.ErrInvalid, k.Ref.Name)
	}
	versions, err := a.cfg.Upstream.ListVersions(ctx, ns, typ)
	if err != nil {
		return uv, err
	}
	for _, v := range versions {
		if v.Version != k.Version {
			continue
		}
		versionID, err := a.discover(ctx, k)
		if err != nil {
			return uv, err
		}
		for _, p := range v.Platforms {
			f, dl, err := a.fetchPlatform(ctx, ns, typ, k.Version, p)
			if err != nil {
				return uv, err
			}
			f.VersionID = versionID
			uv.Files = append(uv.Files, f)
			if a.cfg.Provenance == nil {
				continue
			}
			if err := a.cfg.Provenance.RecordProvenance(ctx, versionID, provenanceInputs(dl)...); err != nil {
				return uv, fmt.Errorf("record provenance: %w", err)
			}
			if kd, ok := a.cfg.Upstream.Keys.(KeyDigester); ok {
				sum := sha256.Sum256(keysBlob(dl))
				if err := kd.SetKeyDigest(ctx, ns, dl.SigningKeyFpr, core.Digest("sha256:"+hex.EncodeToString(sum[:]))); err != nil {
					return uv, fmt.Errorf("record signing key digest: %w", err)
				}
			}
		}
		if len(uv.Files) == 0 {
			return uv, fmt.Errorf("%w: %s has no platforms", core.ErrNotFound, k)
		}
		if err := a.pin(ctx, versionID, uv.Files); err != nil {
			return uv, err
		}
		return uv, nil
	}
	return uv, fmt.Errorf("%w: %s", core.ErrNotFound, k)
}

// pin sets versions.digest from the primary file, the archive whose name sorts first (platform
// order from the registry is not stable), and records every archive as a version file.
func (a *Adapter) pin(ctx context.Context, versionID core.ID, files []core.VersionFile) error {
	primary := slices.MinFunc(files, func(x, y core.VersionFile) int { return strings.Compare(x.Path, y.Path) })
	if err := a.deps.Catalog.PinFile(ctx, versionID, primary); err != nil {
		return err
	}
	return a.deps.Catalog.PutFiles(ctx, versionID, files)
}

func (a *Adapter) discover(ctx context.Context, k core.VersionKey) (core.ID, error) {
	if _, err := a.deps.Catalog.UpsertPackage(ctx, k.Ref, a.cfg.Upstream.Base); err != nil {
		return 0, err
	}
	v, err := a.deps.Catalog.DiscoverVersion(ctx, core.Version{Ref: k.Ref, Name: k.Version})
	return v.ID, err
}

// KeyDigester is implemented by key stores that also record the digest of the armored key material.
type KeyDigester interface {
	SetKeyDigest(ctx context.Context, namespace, fingerprint string, d core.Digest) error
}

// keysBlob is the stored form of tf_signing_key: a JSON array of armored keys.
func keysBlob(dl *upstream.Download) []byte {
	b, _ := json.Marshal(dl.SigningKeys)
	return b
}

func provenanceInputs(dl *upstream.Download) []core.ProvenanceInput {
	keys := keysBlob(dl)
	return []core.ProvenanceInput{
		{Kind: core.ProvTFShasums, SourceURL: dl.ShasumsURL, Data: dl.SHA256SUMS},
		{Kind: core.ProvTFShasumsSig, SourceURL: dl.SignatureURL, Data: dl.Signature},
		{Kind: core.ProvTFSigningKey, SourceURL: dl.InfoURL, Data: keys},
	}
}

func (a *Adapter) fetchPlatform(ctx context.Context, ns, typ, version string, p upstream.Platform) (core.VersionFile, *upstream.Download, error) {
	spool, err := os.CreateTemp("", "yardlock-tf-*.zip")
	if err != nil {
		return core.VersionFile{}, nil, err
	}
	defer func() { _ = spool.Close(); _ = os.Remove(spool.Name()) }()
	pr, pw := io.Pipe()
	type putResult struct {
		info core.BlobInfo
		err  error
	}
	done := make(chan putResult, 1)
	go func() {
		info, err := a.deps.Blobs.Put(ctx, "", pr)
		_, _ = io.Copy(io.Discard, pr)
		done <- putResult{info, err}
	}()
	dl, err := a.cfg.Upstream.Fetch(ctx, ns, typ, version, p, io.MultiWriter(pw, spool))
	_ = pw.CloseWithError(err)
	res := <-done
	if err != nil {
		return core.VersionFile{}, nil, err
	}
	if res.err != nil {
		return core.VersionFile{}, nil, res.err
	}
	d := core.Digest("sha256:" + dl.SHA256)
	if res.info.Digest != d {
		return core.VersionFile{}, nil, fmt.Errorf("%w: stored %s, verified %s", core.ErrDigestMismatch, res.info.Digest, d)
	}
	if err := spool.Close(); err != nil {
		return core.VersionFile{}, nil, err
	}
	h1, err := hashZipH1(spool.Name())
	if err != nil {
		return core.VersionFile{}, nil, fmt.Errorf("h1 of %s: %w", dl.Filename, err)
	}
	return core.VersionFile{Path: dl.Filename, Digest: d, Size: dl.Size, MediaType: "application/zip", H1: h1}, dl, nil
}

// FilterMetadata keeps only approved versions in a registry "versions" document.
func (a *Adapter) FilterMetadata(_ context.Context, _ string, _ core.PackageRef, raw []byte, approved []core.Version) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%w: terraform metadata: %v", core.ErrInvalid, err)
	}
	var all []json.RawMessage
	if err := json.Unmarshal(doc["versions"], &all); err != nil {
		return nil, fmt.Errorf("%w: terraform versions: %v", core.ErrInvalid, err)
	}
	ok := map[string]bool{}
	for _, v := range approved {
		ok[v.Name] = true
	}
	kept := make([]json.RawMessage, 0, len(all))
	for _, e := range all {
		var one struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal(e, &one); err != nil {
			return nil, fmt.Errorf("%w: terraform version entry: %v", core.ErrInvalid, err)
		}
		if ok[one.Version] {
			kept = append(kept, e)
		}
	}
	b, err := json.Marshal(kept)
	if err != nil {
		return nil, err
	}
	doc["versions"] = b
	return json.Marshal(doc)
}

// Discover records k in the catalog when the upstream registry publishes it, so it can be requested; it
// downloads nothing (the fetch job does, with signature checks).
func (a *Adapter) Discover(ctx context.Context, k core.VersionKey) (core.Version, error) {
	if a.cfg.Upstream == nil {
		return core.Version{}, fmt.Errorf("%w: %s", core.ErrNotFound, k)
	}
	ns, typ, ok := strings.Cut(k.Ref.Name, "/")
	if !ok || ns == "" || typ == "" || strings.Contains(typ, "/") || k.Version == "" {
		return core.Version{}, fmt.Errorf("%w: provider %q version %q", core.ErrInvalid, k.Ref.Name, k.Version)
	}
	versions, err := a.cfg.Upstream.ListVersions(ctx, ns, typ)
	if err != nil {
		return core.Version{}, err
	}
	if !slices.ContainsFunc(versions, func(v upstream.VersionInfo) bool { return v.Version == k.Version }) {
		return core.Version{}, fmt.Errorf("%w: %s is not published upstream", core.ErrNotFound, k)
	}
	if _, err := a.discover(ctx, k); err != nil {
		return core.Version{}, err
	}
	return a.deps.Catalog.GetVersion(ctx, k)
}
