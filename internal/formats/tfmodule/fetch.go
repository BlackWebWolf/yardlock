package tfmodule

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

const (
	actor      = "system:gateway"
	maxArchive = 512 << 20
)

func archivePath(a Address, version, archive string) string {
	return a.Name + "-" + version + "." + archive
}

// FetchUpstream pins the module archive of k into quarantine and records where it came from. A version that is
// already pinned keeps its bytes and source record; the live upstream is only compared against them.
func (a *Adapter) FetchUpstream(ctx context.Context, k core.VersionKey) (core.UpstreamVersion, error) {
	uv := core.UpstreamVersion{Name: k.Version}
	if a.cfg.Upstream == nil || a.cfg.Fetcher == nil {
		return uv, fmt.Errorf("%w: no module upstream configured", core.ErrUpstream)
	}
	addr, err := ParseName(k.Ref.Name)
	if err != nil {
		return uv, err
	}
	if err := a.published(ctx, addr, k); err != nil {
		return uv, err
	}
	loc, endpoint, err := a.cfg.Upstream.Location(ctx, addr, k.Version)
	if err != nil {
		return uv, err
	}
	p, err := parseLocation(loc)
	if err != nil {
		return uv, err
	}
	if u, err := url.Parse(p.archiveURL); err != nil {
		return uv, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	} else if err := upstreamhttp.CheckScheme(u); err != nil {
		return uv, fmt.Errorf("%w: %w: %w", core.ErrInvalid, ErrUnsupportedSource, err)
	}
	v, err := a.discover(ctx, k)
	if err != nil {
		return uv, err
	}
	stored, err := a.storedSource(ctx, v)
	if err != nil {
		return uv, err
	}
	if stored != nil && v.Digest != "" {
		if _, err := a.deps.Blobs.Stat(ctx, v.Digest); err == nil {
			a.compareLive(ctx, v, *stored, p)
			uv.Files, err = a.deps.Catalog.ListFiles(ctx, v.ID)
			return uv, err
		}
	}
	var insp inspection
	opts := []pinning.Option{pinning.WithVerify(func(r io.Reader, _ int64) error {
		var err error
		insp, err = inspect(r, p)
		return err
	})}
	if p.checksum != "" {
		opts = append(opts, pinning.WithExpected(p.checksum))
	}
	res, err := a.cfg.Fetcher.Fetch(ctx, pinning.Request{
		VersionID: v.ID, Path: archivePath(addr, k.Version, p.archive), URL: p.archiveURL, MediaType: mediaType(p.archive), Primary: true,
	}, opts...)
	if err != nil {
		return uv, err
	}
	if stored == nil {
		src := Source{Location: loc, DownloadURL: endpoint, ArchiveURL: p.archiveURL, Archive: p.archive, Root: insp.root,
			Repository: p.repo, Ref: p.ref, Commit: insp.commit, ArchiveDigest: res.Info.Digest}
		if err := a.record(ctx, v, src); err != nil {
			return uv, err
		}
	}
	uv.Files, err = a.deps.Catalog.ListFiles(ctx, v.ID)
	return uv, err
}

func (a *Adapter) published(ctx context.Context, addr Address, k core.VersionKey) error {
	versions, err := a.cfg.Upstream.Versions(ctx, addr)
	if err != nil {
		return err
	}
	if !slices.Contains(versions, k.Version) {
		return fmt.Errorf("%w: %s is not published upstream", core.ErrNotFound, k)
	}
	return nil
}

func (a *Adapter) record(ctx context.Context, v core.Version, src Source) error {
	if a.cfg.Provenance == nil {
		return errors.New("tfmodule: no provenance recorder configured")
	}
	b, err := json.Marshal(src)
	if err != nil {
		return err
	}
	if err := a.cfg.Provenance.RecordProvenance(ctx, v.ID, core.ProvenanceInput{
		Kind: core.ProvTFModuleSource, SourceURL: src.DownloadURL, Data: b,
	}); err != nil {
		return fmt.Errorf("record provenance: %w", err)
	}
	return nil
}

func (a *Adapter) storedSource(ctx context.Context, v core.Version) (*Source, error) {
	if a.cfg.Sources == nil {
		return nil, nil
	}
	b, err := a.cfg.Sources.TerraformModule(ctx, v)
	if errors.Is(err, core.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s, err := ParseSource(b)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// compareLive downloads the archive upstream serves now and reports a source that moved: another location, a
// re-tagged ref (other commit) or other bytes. The pinned archive and source record stay as they are.
func (a *Adapter) compareLive(ctx context.Context, v core.Version, stored Source, p plan) {
	digest, commit, err := a.probe(ctx, p)
	if err != nil {
		a.cfg.Log.WarnContext(ctx, "terraform module: compare with upstream failed", "version", v.Ref.String()+"@"+v.Name, "err", err)
		return
	}
	changed := stored.Location != p.location
	if stored.Commit != "" || commit != "" {
		changed = changed || stored.Commit != commit
	} else {
		changed = changed || stored.ArchiveDigest != digest
	}
	if !changed {
		return
	}
	subject := "version:" + v.Ref.String() + "@" + v.Name
	a.cfg.Log.WarnContext(ctx, "terraform module: upstream source of a pinned version changed; keeping the pinned archive",
		"version", v.Ref.String()+"@"+v.Name, "pinned_commit", stored.Commit, "live_commit", commit)
	if a.deps.Audit != nil {
		_, err := a.deps.Audit.Append(ctx, core.AuditEvent{
			At: a.deps.Now(), Actor: actor, Action: "version.source_changed", Subject: subject,
			Data: map[string]any{
				"pinned_location": stored.Location, "live_location": p.location,
				"pinned_commit": stored.Commit, "live_commit": commit,
				"pinned_digest": string(stored.ArchiveDigest), "live_digest": string(digest),
			},
		})
		if err != nil {
			a.cfg.Log.ErrorContext(ctx, "terraform module: audit source change", "subject", subject, "err", err)
		}
	}
	if a.cfg.Alerter != nil {
		if err := a.cfg.Alerter.Alert(ctx, pinning.Mismatch{
			Format: core.FormatTerraformModule, Subject: subject, VersionID: v.ID, URL: p.archiveURL,
			Expected: stored.ArchiveDigest, Actual: digest,
		}); err != nil {
			a.cfg.Log.ErrorContext(ctx, "terraform module: source change alert", "subject", subject, "err", err)
		}
	}
}

// probe hashes the live archive and, for git sources, reads the commit it names, without storing anything.
func (a *Adapter) probe(ctx context.Context, p plan) (core.Digest, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.archiveURL, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := a.cfg.Upstream.HTTP.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("%w: GET %s: %s", core.ErrUpstream, p.archiveURL, resp.Status)
	}
	h := sha256.New()
	body := io.TeeReader(io.LimitReader(resp.Body, maxArchive), h)
	commit := ""
	if p.repo != "" {
		if commit, err = ArchiveCommit(body); err != nil {
			return "", "", err
		}
	}
	if _, err := io.Copy(io.Discard, body); err != nil {
		return "", "", fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	return core.Digest("sha256:" + hex.EncodeToString(h.Sum(nil))), commit, nil
}

func (a *Adapter) discover(ctx context.Context, k core.VersionKey) (core.Version, error) {
	if _, err := a.deps.Catalog.UpsertPackage(ctx, k.Ref, a.cfg.Upstream.Base); err != nil {
		return core.Version{}, err
	}
	return a.deps.Catalog.DiscoverVersion(ctx, core.Version{Ref: k.Ref, Name: k.Version})
}

// Discover records k when the upstream registry publishes it, so it can be requested; nothing is downloaded.
func (a *Adapter) Discover(ctx context.Context, k core.VersionKey) (core.Version, error) {
	if a.cfg.Upstream == nil {
		return core.Version{}, fmt.Errorf("%w: %s", core.ErrNotFound, k)
	}
	addr, err := ParseName(k.Ref.Name)
	if err != nil {
		return core.Version{}, err
	}
	if k.Version == "" {
		return core.Version{}, fmt.Errorf("%w: version is required", core.ErrInvalid)
	}
	if err := a.published(ctx, addr, k); err != nil {
		return core.Version{}, err
	}
	return a.discover(ctx, k)
}

// FilterMetadata keeps only approved versions in a registry "versions" document.
func (a *Adapter) FilterMetadata(_ context.Context, _ string, _ core.PackageRef, raw []byte, approved []core.Version) ([]byte, error) {
	var doc struct {
		Modules []map[string]json.RawMessage `json:"modules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%w: module versions: %v", core.ErrInvalid, err)
	}
	ok := map[string]bool{}
	for _, v := range approved {
		ok[v.Name] = true
	}
	for _, m := range doc.Modules {
		var all []json.RawMessage
		if err := json.Unmarshal(m["versions"], &all); err != nil {
			return nil, fmt.Errorf("%w: module versions: %v", core.ErrInvalid, err)
		}
		kept := make([]json.RawMessage, 0, len(all))
		for _, e := range all {
			var one struct {
				Version string `json:"version"`
			}
			if err := json.Unmarshal(e, &one); err != nil {
				return nil, fmt.Errorf("%w: module version entry: %v", core.ErrInvalid, err)
			}
			if ok[one.Version] {
				kept = append(kept, e)
			}
		}
		b, err := json.Marshal(kept)
		if err != nil {
			return nil, err
		}
		m["versions"] = b
	}
	return json.Marshal(doc)
}

// shadowDownload serves an unapproved version in a shadow feed from its pinned archive, pinning it on first use.
func (a *Adapter) shadowDownload(w http.ResponseWriter, r *http.Request, t target, ver string) {
	ctx := r.Context()
	k := core.VersionKey{Ref: t.ref, Version: ver}
	v, err := a.deps.Catalog.GetVersion(ctx, k)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		a.fail(w, err)
		return
	}
	if err == nil && blocked.Denied(v.State) {
		a.refuse(w, r, t, ver)
		return
	}
	if err != nil || v.Digest == "" {
		if _, err := a.FetchUpstream(ctx, k); errors.Is(err, core.ErrNotFound) {
			a.NotFound(w, r, k, a.requestURL(t, ver))
			return
		} else if err != nil {
			a.fail(w, err)
			return
		}
		if v, err = a.deps.Catalog.GetVersion(ctx, k); err != nil {
			a.fail(w, err)
			return
		}
	}
	f, err := a.primary(ctx, v)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.handOut(w, r, t, v, f, true)
}
