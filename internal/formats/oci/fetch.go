package oci

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"golang.org/x/sync/errgroup"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
)

// structureStore records image structure and pending tags; *catalog.Catalog implements it. Without
// it, index children, image creation times and tags resolved before the fetch are not recorded.
type structureStore interface {
	RecordIndexChildren(ctx context.Context, indexID core.ID, children []catalog.IndexChild) error
	RecordImageCreated(ctx context.Context, versionID core.ID, created time.Time) error
	ObserveAlias(ctx context.Context, a core.VersionAlias) error
}

// Fetcher is satisfied by *pinning.Fetcher.
type Fetcher interface {
	Fetch(ctx context.Context, req pinning.Request, opts ...pinning.Option) (pinning.Result, error)
}

// WithUpstream enables FetchUpstream. f must be built with HTTP: u.Client() so blob requests
// carry registry credentials and rate-limit handling.
func WithUpstream(u *Upstream, f Fetcher) Option {
	return func(a *Adapter) { a.up, a.fetcher = u, f }
}

const (
	auditActor      = "system:gateway"
	maxManifestSize = maxIndexSize
)

// FetchUpstream pins one image (k.Version is a tag or a sha256 digest) into quarantine.
//
// Layout: every manifest is its own catalog version named by its digest, holding the manifest,
// config and layer blobs. An index version additionally lists every blob of its children, so
// scanning and promoting the index covers the whole image. A tag only becomes an alias after the
// whole image is pinned; a moved tag is audited as "oci.tag_moved". A fetch by digest also applies
// the tags Discover resolved to that digest (see applyObservedTags).
func (a *Adapter) FetchUpstream(ctx context.Context, k core.VersionKey) (core.UpstreamVersion, error) {
	if a.fetcher == nil {
		return core.UpstreamVersion{}, fmt.Errorf("%w: oci upstream pulling is not configured", core.ErrUpstream)
	}
	h, err := a.head(ctx, k)
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	repo, desc, tag := h.repo, h.desc, h.tag
	pkg, err := a.deps.Catalog.UpsertPackage(ctx, k.Ref, h.upstream)
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	run := &fetchRun{a: a, ref: k.Ref, repo: repo, seen: map[core.Digest]bool{}, sem: make(chan struct{}, a.up.cfg.Concurrency)}
	root, rows, _, err := run.manifest(ctx, core.Digest(desc.Digest.String()), string(desc.MediaType), desc.Size, 0)
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	var aliases []string
	if tag != "" {
		aliases = []string{tag}
		if err := a.recordTag(ctx, k.Ref, pkg.ID, tag, root); err != nil {
			return core.UpstreamVersion{}, err
		}
	} else if aliases, err = a.applyObservedTags(ctx, k.Ref, pkg.ID, root); err != nil {
		return core.UpstreamVersion{}, err
	}
	a.audit(ctx, "oci.fetched", "version:"+k.Ref.String()+"@"+root.Name, map[string]any{
		"reference": k.Version, "files": len(rows), "bytes": run.total,
	})
	return core.UpstreamVersion{Name: root.Name, Files: rows, Aliases: aliases}, nil
}

type upstreamHead struct {
	repo     name.Repository
	upstream string
	tag      string
	desc     *v1.Descriptor
}

// head validates k and resolves it upstream with one HEAD request.
func (a *Adapter) head(ctx context.Context, k core.VersionKey) (upstreamHead, error) {
	if a.up == nil {
		return upstreamHead{}, fmt.Errorf("%w: oci upstream pulling is not configured", core.ErrUpstream)
	}
	if k.Ref.Format != core.FormatOCI && k.Ref.Format != core.FormatHelm {
		return upstreamHead{}, fmt.Errorf("%w: not an oci package", core.ErrInvalid)
	}
	if canon, ok := canonicalName(k.Ref.Name); !ok || canon != k.Ref.Name {
		return upstreamHead{}, fmt.Errorf("%w: invalid repository name %q", core.ErrInvalid, k.Ref.Name)
	}
	host, path, _ := strings.Cut(k.Ref.Name, "/")
	if !a.up.allowedRegistry(host) {
		return upstreamHead{}, fmt.Errorf("%w: registry %q is not allowed (add it to the OCI endpoints)", core.ErrInvalid, host)
	}
	endpoint := a.up.endpoint(host)
	repo, err := name.NewRepository(endpoint + "/" + path)
	if err != nil {
		return upstreamHead{}, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	au, err := a.up.auth(endpoint)
	if err != nil {
		return upstreamHead{}, fmt.Errorf("%w: credentials for %s: %v", core.ErrUpstream, host, err)
	}
	var ref name.Reference
	tag := ""
	if d, isDigest := parseDigest(k.Version); isDigest {
		ref = repo.Digest(string(d))
	} else if tagRe.MatchString(k.Version) {
		tag = k.Version
		ref = repo.Tag(tag)
	} else {
		return upstreamHead{}, fmt.Errorf("%w: invalid reference %q", core.ErrInvalid, k.Version)
	}
	desc, err := remote.Head(ref, remote.WithContext(ctx), remote.WithAuth(au), remote.WithTransport(a.up.limited))
	if err != nil {
		return upstreamHead{}, fmt.Errorf("%w: resolve %s: %v", core.ErrUpstream, k, err)
	}
	if desc.Digest.Algorithm != "sha256" || desc.MediaType == "" {
		return upstreamHead{}, fmt.Errorf("%w: unusable descriptor for %s", core.ErrUpstream, k)
	}
	return upstreamHead{repo: repo, upstream: repo.Scheme() + "://" + endpoint, tag: tag, desc: desc}, nil
}

// Discover records the digest k resolves to upstream as a discovered version so it can be requested.
// It fetches nothing. A tag becomes the alias at once when the digest is already pinned; otherwise it
// is recorded in the alias history and applied when the fetch job has pinned the image.
func (a *Adapter) Discover(ctx context.Context, k core.VersionKey) (core.Version, error) {
	h, err := a.head(ctx, k)
	if err != nil {
		return core.Version{}, err
	}
	pkg, err := a.deps.Catalog.UpsertPackage(ctx, k.Ref, h.upstream)
	if err != nil {
		return core.Version{}, err
	}
	v, err := a.deps.Catalog.DiscoverVersion(ctx, core.Version{Ref: k.Ref, Name: h.desc.Digest.String()})
	if err != nil || h.tag == "" {
		return v, err
	}
	if v.Digest != "" {
		return v, a.recordTag(ctx, k.Ref, pkg.ID, h.tag, v)
	}
	if st, ok := a.deps.Catalog.(structureStore); ok {
		return v, st.ObserveAlias(ctx, core.VersionAlias{PackageID: pkg.ID, Alias: h.tag, VersionID: v.ID})
	}
	return v, nil
}

// applyObservedTags makes v the current target of every tag whose newest observation is v.
func (a *Adapter) applyObservedTags(ctx context.Context, ref core.PackageRef, pkgID core.ID, v core.Version) ([]string, error) {
	hist, err := a.deps.Catalog.AliasHistory(ctx, pkgID, "")
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, o := range hist {
		if seen[o.Alias] {
			continue
		}
		seen[o.Alias] = true
		if o.VersionID != v.ID {
			continue
		}
		if err := a.recordTag(ctx, ref, pkgID, o.Alias, v); err != nil {
			return nil, err
		}
		out = append(out, o.Alias)
	}
	return out, nil
}

func (a *Adapter) recordTag(ctx context.Context, ref core.PackageRef, pkgID core.ID, tag string, v core.Version) error {
	prev, err := a.deps.Catalog.ResolveAlias(ctx, pkgID, tag)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return err
	}
	if err := a.deps.Catalog.SetAlias(ctx, core.VersionAlias{PackageID: pkgID, Alias: tag, VersionID: v.ID}); err != nil {
		return err
	}
	if err == nil && prev.ID != v.ID {
		a.up.moved.Inc()
		a.log.WarnContext(ctx, "upstream tag moved", "package", ref.Name, "tag", tag, "from", prev.Name, "to", v.Name)
		a.audit(ctx, "oci.tag_moved", "version:"+ref.String()+"@"+v.Name, map[string]any{
			"tag": tag, "from": prev.Name, "to": v.Name,
		})
	}
	return nil
}

func (a *Adapter) audit(ctx context.Context, action, subject string, data map[string]any) {
	if a.deps.Audit == nil {
		return
	}
	_, err := a.deps.Audit.Append(ctx, core.AuditEvent{At: a.deps.Now(), Actor: auditActor, Action: action, Subject: subject, Data: data})
	if err != nil {
		a.log.ErrorContext(ctx, "audit append failed", "action", action, "err", err)
	}
}

type fetchRun struct {
	a    *Adapter
	ref  core.PackageRef
	repo name.Repository
	sem  chan struct{}

	mu    sync.Mutex
	seen  map[core.Digest]bool
	total int64
}

func (r *fetchRun) claim(d core.Digest, size int64) error {
	cfg := r.a.up.cfg
	if size < 0 || size > cfg.MaxBlobSize {
		return fmt.Errorf("%w: blob %s is %d bytes, limit %d", pinning.ErrTooLarge, d, size, cfg.MaxBlobSize)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen[d] {
		return nil
	}
	if r.total+size > cfg.MaxImageSize {
		return fmt.Errorf("%w: image exceeds %d bytes at %s", pinning.ErrTooLarge, cfg.MaxImageSize, d)
	}
	r.seen[d] = true
	r.total += size
	return nil
}

func (r *fetchRun) url(kind string, d core.Digest) string {
	return r.repo.Scheme() + "://" + r.repo.RegistryStr() + "/v2/" + r.repo.RepositoryStr() + "/" + kind + "/" + string(d)
}

// pin registers the expected digest before downloading, so the pinning fetcher rejects any other bytes.
func (r *fetchRun) pin(ctx context.Context, ver core.Version, path, kind string, d core.Digest, size int64, mt string) (core.VersionFile, error) {
	vf := core.VersionFile{VersionID: ver.ID, Path: path, Digest: d, Size: size, MediaType: mt}
	if err := r.claim(d, size); err != nil {
		return vf, err
	}
	cat := r.a.deps.Catalog
	if err := cat.PutFiles(ctx, ver.ID, []core.VersionFile{vf}); err != nil {
		return vf, err
	}
	if _, err := r.a.deps.Blobs.Stat(ctx, d); err == nil {
		return vf, nil
	} else if !errors.Is(err, core.ErrNotFound) {
		return vf, err
	}
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-ctx.Done():
		return vf, ctx.Err()
	}
	req := pinning.Request{VersionID: ver.ID, Path: path, URL: r.url(kind, d), MediaType: mt, Primary: kind == "manifests"}
	if kind == "manifests" {
		req.Header = map[string][]string{"Accept": {mt}}
	}
	res, err := r.a.fetcher.Fetch(ctx, req)
	if err != nil {
		return vf, err
	}
	if res.Info.Size != size {
		return vf, fmt.Errorf("%w: %s is %d bytes, descriptor says %d", core.ErrUpstream, d, res.Info.Size, size)
	}
	return vf, nil
}

func (r *fetchRun) readManifest(ctx context.Context, d core.Digest) ([]byte, error) {
	rc, _, err := r.a.deps.Blobs.Get(ctx, core.ZoneQuarantine, d)
	if errors.Is(err, core.ErrNotFound) {
		rc, _, err = r.a.deps.Blobs.Get(ctx, core.ZoneApproved, d)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, maxManifestSize+1))
}

// manifest pins one manifest version and everything below it, returning the version, its file rows
// and the image creation time from the config (the newest of the children for an index).
func (r *fetchRun) manifest(ctx context.Context, d core.Digest, mt string, size int64, depth int) (core.Version, []core.VersionFile, *time.Time, error) {
	if size > maxManifestSize || depth > maxIndexDepth {
		return core.Version{}, nil, nil, fmt.Errorf("%w: manifest %s too large or too deeply nested", core.ErrUpstream, d)
	}
	cat := r.a.deps.Catalog
	ver, err := cat.DiscoverVersion(ctx, core.Version{Ref: r.ref, Name: string(d)})
	if err != nil {
		return ver, nil, nil, err
	}
	if err := cat.PinDigest(ctx, ver.ID, d, size); err != nil {
		return ver, nil, nil, err
	}
	self, err := r.pin(ctx, ver, "manifest", "manifests", d, size, mt)
	if err != nil {
		return ver, nil, nil, err
	}
	rows := []core.VersionFile{self}
	raw, err := r.readManifest(ctx, d)
	if err != nil {
		return ver, nil, nil, err
	}
	if int64(len(raw)) > maxManifestSize {
		return ver, nil, nil, fmt.Errorf("%w: manifest %s too large", core.ErrUpstream, d)
	}

	if types.MediaType(mt).IsIndex() {
		idx, err := v1.ParseIndexManifest(strings.NewReader(string(raw)))
		if err != nil {
			return ver, nil, nil, fmt.Errorf("%w: index %s: %v", core.ErrUpstream, d, err)
		}
		children, err := r.children(ctx, idx, depth)
		if err != nil {
			return ver, nil, nil, err
		}
		var created *time.Time
		for _, c := range children {
			if c.created != nil && (created == nil || c.created.After(*created)) {
				created = c.created
			}
			for _, f := range c.rows {
				f.VersionID = ver.ID
				f.Path = strings.TrimPrefix(c.digest, "sha256:")[:12] + "/" + f.Path
				rows = append(rows, f)
			}
		}
		if err := cat.PutFiles(ctx, ver.ID, rows[1:]); err != nil {
			return ver, nil, nil, err
		}
		if err := r.recordIndex(ctx, ver, children, created); err != nil {
			return ver, nil, nil, err
		}
		return ver, rows, created, nil
	}

	m, err := v1.ParseManifest(strings.NewReader(string(raw)))
	if err != nil {
		return ver, nil, nil, fmt.Errorf("%w: manifest %s: %v", core.ErrUpstream, d, err)
	}
	if m.Config.MediaType == HelmConfigMediaType {
		return ver, nil, nil, fmt.Errorf("%w: %w: request it as helm:%s with the chart version", core.ErrInvalid, ErrHelmChart, r.ref.Name)
	}
	type blobRef struct {
		path string
		desc v1.Descriptor
	}
	refs := []blobRef{{"config", m.Config}}
	for i, l := range m.Layers {
		refs = append(refs, blobRef{"layer-" + strconv.Itoa(i), l})
	}
	out := make([]core.VersionFile, len(refs))
	g, gctx := errgroup.WithContext(ctx)
	for i, b := range refs {
		g.Go(func() error {
			if b.desc.Digest.Algorithm != "sha256" {
				return fmt.Errorf("%w: unsupported digest %s in %s", core.ErrUpstream, b.desc.Digest, d)
			}
			vf, err := r.pin(gctx, ver, b.path, "blobs", core.Digest(b.desc.Digest.String()), b.desc.Size, string(b.desc.MediaType))
			out[i] = vf
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return ver, nil, nil, err
	}
	created, err := r.recordCreated(ctx, ver, core.Digest(m.Config.Digest.String()))
	return ver, append(rows, out...), created, err
}

type childRows struct {
	digest   string
	version  core.Version
	platform *v1.Platform
	created  *time.Time
	rows     []core.VersionFile
}

func (r *fetchRun) children(ctx context.Context, idx *v1.IndexManifest, depth int) ([]childRows, error) {
	var want []v1.Descriptor
	for _, m := range idx.Manifests {
		if p := m.Platform; len(r.a.up.cfg.Platforms) > 0 && (p == nil || !r.a.up.allowed(p.OS, p.Architecture, p.Variant)) {
			continue
		}
		if m.Digest.Algorithm != "sha256" {
			return nil, fmt.Errorf("%w: unsupported digest %s", core.ErrUpstream, m.Digest)
		}
		want = append(want, m)
	}
	if len(want) == 0 {
		return nil, fmt.Errorf("%w: no manifest matches the platform allow-list %v", core.ErrInvalid, r.a.up.cfg.Platforms)
	}
	out := make([]childRows, len(want))
	g, gctx := errgroup.WithContext(ctx)
	for i, m := range want {
		g.Go(func() error {
			ver, rows, created, err := r.manifest(gctx, core.Digest(m.Digest.String()), string(m.MediaType), m.Size, depth+1)
			out[i] = childRows{digest: m.Digest.String(), version: ver, platform: m.Platform, created: created, rows: rows}
			return err
		})
	}
	return out, g.Wait()
}

func (r *fetchRun) recordIndex(ctx context.Context, ver core.Version, children []childRows, created *time.Time) error {
	st, ok := r.a.deps.Catalog.(structureStore)
	if !ok {
		return nil
	}
	list := make([]catalog.IndexChild, 0, len(children))
	for _, c := range children {
		ch := catalog.IndexChild{VersionID: c.version.ID, Digest: core.Digest(c.digest)}
		if p := c.platform; p != nil {
			ch.OS, ch.Arch, ch.Variant = p.OS, p.Architecture, p.Variant
		}
		list = append(list, ch)
	}
	if err := st.RecordIndexChildren(ctx, ver.ID, list); err != nil {
		return err
	}
	if created == nil {
		return nil
	}
	return st.RecordImageCreated(ctx, ver.ID, *created)
}

// recordCreated reads the pinned image config for its `created` time. The config is publisher
// controlled, so the time is display only; an unparsable config or a time at or before the Unix
// epoch (reproducible builds) records nothing.
func (r *fetchRun) recordCreated(ctx context.Context, ver core.Version, config core.Digest) (*time.Time, error) {
	st, ok := r.a.deps.Catalog.(structureStore)
	if !ok {
		return nil, nil
	}
	raw, err := r.readManifest(ctx, config)
	if err != nil {
		return nil, err
	}
	cf, err := v1.ParseConfigFile(strings.NewReader(string(raw)))
	if err != nil || cf.Created.Unix() <= 0 {
		return nil, nil
	}
	t := cf.Created.UTC()
	return &t, st.RecordImageCreated(ctx, ver.ID, t)
}
