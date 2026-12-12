package npm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

const (
	presignTTL  = 5 * time.Minute
	tarballType = "application/octet-stream"
)

type runtime struct {
	fetcher *pinning.Fetcher
	keys    keyring
}

func (a *Adapter) runtime() (*runtime, error) {
	a.once.Do(func() {
		kr, err := newKeyring(a.cfg.Keys)
		if err != nil {
			a.rtErr = err
			return
		}
		pc := a.cfg.Pinning
		if pc.Catalog == nil {
			pc.Catalog = a.deps.Catalog
		}
		if pc.Blobs == nil {
			pc.Blobs = a.deps.Blobs
		}
		if pc.Audit == nil {
			pc.Audit = a.deps.Audit
		}
		if pc.Now == nil {
			pc.Now = a.deps.Now
		}
		hc := *upstreamhttp.Default()
		if pc.HTTP != nil {
			hc = *pc.HTTP
		}
		base := hc.Transport
		if base == nil {
			base = upstreamhttp.DefaultTransport()
		}
		hc.Transport = integrityTransport{base: base}
		pc.HTTP = &hc
		f, err := pinning.New(pc)
		if err != nil {
			a.rtErr = err
			return
		}
		a.rt = &runtime{fetcher: f, keys: kr}
	})
	return a.rt, a.rtErr
}

// tarballName is the file name npm serves for a version: the unscoped name plus the version.
func tarballName(pkg, version string) string { return path.Base(pkg) + "-" + version + ".tgz" }

func versionFromFile(pkg, file string) (string, bool) {
	v, ok := strings.CutPrefix(file, path.Base(pkg)+"-")
	if !ok {
		return "", false
	}
	v, ok = strings.CutSuffix(v, ".tgz")
	return v, ok && v != ""
}

type dist struct {
	Tarball    string      `json:"tarball"`
	Integrity  string      `json:"integrity"`
	Signatures []Signature `json:"signatures"`
}

// FetchUpstream verifies the registry signature and the sha512 integrity of the
// version's tarball, then pins it into quarantine. On any failure nothing is pinned.
func (a *Adapter) FetchUpstream(ctx context.Context, k core.VersionKey) (core.UpstreamVersion, error) {
	rt, err := a.runtime()
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	name := k.Ref.Name
	body, _, err := a.cl.Packument(ctx, name)
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	var doc struct {
		Versions map[string]json.RawMessage `json:"versions"`
		DistTags map[string]string          `json:"dist-tags"`
		Time     map[string]string          `json:"time"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return core.UpstreamVersion{}, fmt.Errorf("%w: packument: %v", core.ErrUpstream, err)
	}
	raw, ok := doc.Versions[k.Version]
	if !ok {
		return core.UpstreamVersion{}, fmt.Errorf("%w: %s@%s upstream", core.ErrNotFound, name, k.Version)
	}
	var ver struct {
		Dist dist `json:"dist"`
	}
	if err := json.Unmarshal(raw, &ver); err != nil {
		return core.UpstreamVersion{}, fmt.Errorf("%w: %s@%s: %v", core.ErrUpstream, name, k.Version, err)
	}
	if u, err := url.Parse(ver.Dist.Tarball); err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return core.UpstreamVersion{}, fmt.Errorf("%w: %s@%s: bad dist.tarball", core.ErrUpstream, name, k.Version)
	}
	want, err := SHA512FromSRI(ver.Dist.Integrity)
	if err != nil {
		return core.UpstreamVersion{}, fmt.Errorf("%s@%s: %w", name, k.Version, err)
	}
	var published *time.Time
	if t, err := time.Parse(time.RFC3339, doc.Time[k.Version]); err == nil {
		published = &t
	}
	at := a.deps.Now()
	if published != nil {
		at = *published
	}
	if len(ver.Dist.Signatures) > 0 || !a.cfg.AllowUnsigned {
		if err := rt.keys.verify(name, k.Version, ver.Dist.Integrity, ver.Dist.Signatures, at); err != nil {
			return core.UpstreamVersion{}, err
		}
	}

	v, err := a.deps.Catalog.GetVersion(ctx, k)
	if errors.Is(err, core.ErrNotFound) {
		pkg, perr := a.deps.Catalog.UpsertPackage(ctx, k.Ref, a.cl.Base)
		if perr != nil {
			return core.UpstreamVersion{}, perr
		}
		v, err = a.deps.Catalog.DiscoverVersion(ctx, core.Version{PackageID: pkg.ID, Ref: k.Ref, Name: k.Version, UpstreamPublishedAt: published})
	}
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	file := tarballName(name, k.Version)
	res, err := rt.fetcher.Fetch(context.WithValue(ctx, sriKey{}, want), pinning.Request{
		VersionID: v.ID, Path: file, URL: ver.Dist.Tarball, MediaType: tarballType, Primary: true,
	})
	if err != nil {
		return core.UpstreamVersion{}, err
	}
	if a.cfg.Provenance != nil {
		keys, err := json.Marshal(struct {
			Keys []RegistryKey `json:"keys"`
		}{a.cfg.Keys})
		if err != nil {
			return core.UpstreamVersion{}, err
		}
		in := []core.ProvenanceInput{{Kind: core.ProvNPMRegistryKeys, SourceURL: a.cl.Base + "/-/npm/v1/keys", Data: keys}}
		var stored []byte
		if a.pinned != nil {
			if stored, err = a.pinned.entry(ctx, v.ID); err != nil {
				return core.UpstreamVersion{}, err
			}
		}
		if stored == nil {
			in = append(in, core.ProvenanceInput{Kind: core.ProvNPMVersion, SourceURL: a.cl.PackumentURL(name), Data: raw})
		} else {
			a.reportChange(ctx, name, k.Version, stored, raw)
		}
		if err := a.cfg.Provenance.RecordProvenance(ctx, v.ID, in...); err != nil {
			return core.UpstreamVersion{}, fmt.Errorf("record provenance: %w", err)
		}
	}
	out := core.UpstreamVersion{
		Name: k.Version, PublishedAt: published,
		Files: []core.VersionFile{{VersionID: v.ID, Path: file, Digest: res.Info.Digest, Size: res.Info.Size, MediaType: tarballType}},
	}
	for tag, tv := range doc.DistTags {
		if tv == k.Version {
			out.Aliases = append(out.Aliases, tag)
		}
	}
	return out, nil
}

func (a *Adapter) serveTarball(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	feed := r.PathValue("feed")
	name, ok := packageName(r)
	if !ok {
		a.NotFound(w, r, core.VersionKey{}, "")
		return
	}
	ref := core.PackageRef{Format: core.FormatNPM, Name: name}
	file := r.PathValue("file")
	ver, ok := versionFromFile(name, file)
	k := core.VersionKey{Ref: ref, Version: ver}
	if !ok {
		a.NotFound(w, r, core.VersionKey{Ref: ref}, a.requestURL(feed, core.VersionKey{Ref: ref}))
		return
	}
	rt, err := a.runtime()
	if err != nil {
		a.fail(w, err)
		return
	}
	if _, err := a.deps.Catalog.GetFeed(ctx, feed); err != nil {
		if errors.Is(err, core.ErrNotFound) {
			a.NotFound(w, r, core.VersionKey{}, "")
			return
		}
		a.fail(w, err)
		return
	}
	v, err := a.deps.Catalog.GetVersion(ctx, k)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			if a.cfg.Mode.IsShadow() {
				a.serveShadow(w, r, feed, k, file)
				return
			}
			a.refuse(w, r, feed, k)
			return
		}
		a.fail(w, err)
		return
	}
	rec := core.PullRecord{At: a.deps.Now(), Feed: feed, VersionID: v.ID}
	if p, ok := auth.PrincipalFrom(ctx); ok {
		rec.Client = p.Subject
	}
	approved, err := a.deps.Catalog.ApprovedVersions(ctx, feed, v.PackageID, a.deps.Now())
	if err != nil {
		a.fail(w, err)
		return
	}
	servable := false
	for _, av := range approved {
		servable = servable || av.ID == v.ID
	}
	if !servable && a.cfg.Mode.IsShadow() {
		a.serveShadow(w, r, feed, k, file)
		return
	}
	var f core.VersionFile
	if servable {
		files, err := a.deps.Catalog.ListFiles(ctx, v.ID)
		if err != nil {
			a.fail(w, err)
			return
		}
		servable = false
		for _, vf := range files {
			if vf.Path == file {
				f, servable = vf, true
			}
		}
	}
	rec.Digest = f.Digest
	if servable {
		if err := rt.fetcher.VerifyServe(ctx, v.ID, f.Digest); err != nil {
			a.log.Error("npm verify serve", "version", v.ID, "err", err)
			servable = false
		}
	}
	if !servable {
		_ = a.deps.Catalog.LogPull(ctx, rec)
		a.refuse(w, r, feed, k)
		return
	}
	rec.Served = true
	if u, err := a.deps.Blobs.PresignGet(ctx, f.Digest, presignTTL); err == nil {
		_ = a.deps.Catalog.LogPull(ctx, rec)
		http.Redirect(w, r, u, http.StatusFound)
		return
	}
	rc, info, err := a.deps.Blobs.Get(ctx, core.ZoneApproved, f.Digest)
	if errors.Is(err, core.ErrNotFound) {
		a.log.Error("npm approved blob missing", "version", v.ID, "digest", f.Digest)
		a.NotFound(w, r, k, a.requestURL(feed, k))
		return
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	defer func() { _ = rc.Close() }()
	_ = a.deps.Catalog.LogPull(ctx, rec)
	w.Header().Set("Content-Type", tarballType)
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size, 10))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.Copy(w, rc)
}

// serveShadow fetches an unapproved version through the pinning path (signature and integrity checks
// included), serves it from quarantine and records it as would-block.
func (a *Adapter) serveShadow(w http.ResponseWriter, r *http.Request, feed string, k core.VersionKey, file string) {
	ctx := r.Context()
	rt, err := a.runtime()
	if err != nil {
		a.fail(w, err)
		return
	}
	v, err := a.deps.Catalog.GetVersion(ctx, k)
	if err == nil && blocked.Denied(v.State) {
		a.refuse(w, r, feed, k)
		return
	}
	var files []core.VersionFile
	if err == nil {
		if files, err = a.deps.Catalog.ListFiles(ctx, v.ID); err != nil {
			a.fail(w, err)
			return
		}
	}
	// A pinned version is served from its pinned files: refetching would re-read live upstream metadata.
	if len(files) == 0 {
		uv, err := a.FetchUpstream(ctx, k)
		if errors.Is(err, core.ErrNotFound) {
			a.NotFound(w, r, k, a.requestURL(feed, k))
			return
		}
		if err != nil {
			a.fail(w, err)
			return
		}
		files = uv.Files
	}
	var f core.VersionFile
	for _, uf := range files {
		if uf.Path == file {
			f = uf
		}
	}
	if f.Digest == "" {
		a.NotFound(w, r, k, a.requestURL(feed, k))
		return
	}
	if err := rt.fetcher.VerifyServe(ctx, f.VersionID, f.Digest); err != nil {
		a.fail(w, err)
		return
	}
	bi, err := a.deps.Blobs.Stat(ctx, f.Digest)
	if err != nil {
		a.fail(w, err)
		return
	}
	rc, info, err := a.deps.Blobs.Get(ctx, bi.Zone, f.Digest)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer func() { _ = rc.Close() }()
	rec := core.PullRecord{At: a.deps.Now(), Feed: feed, VersionID: f.VersionID, Digest: f.Digest, Served: true}
	if p, ok := auth.PrincipalFrom(ctx); ok {
		rec.Client = p.Subject
	}
	_ = a.deps.Catalog.LogPull(ctx, rec)
	blocked.Log(ctx, a.deps.Catalog, a.log, a.deps.Now(), feed, k, true)
	w.Header().Set("Content-Type", tarballType)
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size, 10))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.Copy(w, rc)
}
