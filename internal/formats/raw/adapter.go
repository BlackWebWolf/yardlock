// Package raw serves approved raw binaries (tool downloads) verified against publisher checksums or signatures.
package raw

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

const presignTTL = 5 * time.Minute

type Config struct {
	Artifacts []Artifact
	Fetcher   *pinning.Fetcher
	// HTTP downloads checksum and signature files; the artifact itself goes through Fetcher.
	HTTP *http.Client
	// BaseURL builds request_url when AdapterDeps.RequestURL is nil.
	BaseURL string
	// Provenance, when set, stores the publisher checksum, signature and key of each fetched file.
	Provenance core.ProvenanceRecorder
	// Mode is blocked.Enforce (default) or blocked.Shadow: shadow fetches unapproved versions
	// through the pinning path, serves them and records would-block entries.
	Mode blocked.Mode
}

type Adapter struct {
	cfg       Config
	deps      core.AdapterDeps
	artifacts map[string]*Artifact
}

var _ core.FormatAdapter = (*Adapter)(nil)

func New(cfg Config, deps core.AdapterDeps) (*Adapter, error) {
	if cfg.HTTP == nil {
		cfg.HTTP = upstreamhttp.Default()
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	a := &Adapter{cfg: cfg, deps: deps, artifacts: map[string]*Artifact{}}
	for i := range cfg.Artifacts {
		art := cfg.Artifacts[i]
		if err := art.prepare(); err != nil {
			return nil, err
		}
		a.artifacts[art.Package] = &art
	}
	return a, nil
}

func (a *Adapter) Format() core.Format { return core.FormatRaw }

func (a *Adapter) Mount(r core.Router) {
	r.Handle("/{feed}/raw/*", http.HandlerFunc(a.get))
}

func param(r *http.Request, name string) string {
	if v := r.PathValue(name); v != "" {
		return v
	}
	return chi.URLParam(r, name)
}

// split reads "<package...>/<version>/<file>" from the wildcard.
func split(rest string) (pkg, version, file string, ok bool) {
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 3 {
		return "", "", "", false
	}
	n := len(parts)
	return strings.Join(parts[:n-2], "/"), parts[n-2], parts[n-1], true
}

func (a *Adapter) get(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	feed := param(r, "feed")
	pkg, version, file, ok := split(param(r, "*"))
	k := core.VersionKey{Ref: core.PackageRef{Format: core.FormatRaw, Name: pkg}, Version: version}
	if !ok {
		a.NotFound(w, r, k, a.requestURL(feed, k))
		return
	}
	want := strings.ToLower(r.URL.Query().Get("sha256"))
	if want != "" && (len(want) != 64 || !isHash(want)) {
		http.Error(w, "sha256 must be 64 hex characters", http.StatusBadRequest)
		return
	}

	v, f, found, err := a.lookup(ctx, feed, k, file)
	if err != nil {
		a.fail(w, err)
		return
	}
	if !found {
		if a.cfg.Mode.IsShadow() {
			a.serveShadow(w, r, feed, k, file, want)
			return
		}
		a.refuse(w, r, feed, k)
		return
	}
	rec := core.PullRecord{At: a.deps.Now(), Feed: feed, VersionID: v.ID, Digest: f.Digest}
	if p, ok := auth.PrincipalFrom(ctx); ok {
		rec.Client, rec.ClientDisplay = p.Subject, p.Display
	}
	if err := a.verifyServe(ctx, v.ID, f.Digest); err != nil {
		_ = a.deps.Catalog.LogPull(ctx, rec)
		if errors.Is(err, core.ErrDigestMismatch) || errors.Is(err, core.ErrNotFound) {
			a.NotFound(w, r, k, a.requestURL(feed, k))
			return
		}
		a.fail(w, err)
		return
	}
	servable, err := a.deps.Catalog.IsServable(ctx, feed, f.Digest, a.deps.Now())
	if err != nil {
		a.fail(w, err)
		return
	}
	if !servable {
		_ = a.deps.Catalog.LogPull(ctx, rec)
		a.refuse(w, r, feed, k)
		return
	}
	if want != "" && "sha256:"+want != string(f.Digest) {
		_ = a.deps.Catalog.LogPull(ctx, rec)
		http.Error(w, fmt.Sprintf("expected sha256 %s, pinned %s", want, f.Digest), http.StatusConflict)
		return
	}
	a.serve(w, r, rec, f)
}

func (a *Adapter) verifyServe(ctx context.Context, id core.ID, d core.Digest) error {
	if a.cfg.Fetcher == nil {
		return fmt.Errorf("%w: no fetcher configured", core.ErrUpstream)
	}
	return a.cfg.Fetcher.VerifyServe(ctx, id, d)
}

func (a *Adapter) lookup(ctx context.Context, feed string, k core.VersionKey, file string) (core.Version, core.VersionFile, bool, error) {
	pkg, err := a.deps.Catalog.GetPackage(ctx, k.Ref)
	if errors.Is(err, core.ErrNotFound) {
		return core.Version{}, core.VersionFile{}, false, nil
	}
	if err != nil {
		return core.Version{}, core.VersionFile{}, false, err
	}
	versions, err := a.deps.Catalog.ApprovedVersions(ctx, feed, pkg.ID, a.deps.Now())
	if err != nil {
		return core.Version{}, core.VersionFile{}, false, err
	}
	for _, v := range versions {
		if v.Name != k.Version {
			continue
		}
		files, err := a.deps.Catalog.ListFiles(ctx, v.ID)
		if err != nil {
			return core.Version{}, core.VersionFile{}, false, err
		}
		for _, f := range files {
			if f.Path == file {
				return v, f, true, nil
			}
		}
	}
	return core.Version{}, core.VersionFile{}, false, nil
}

func (a *Adapter) serve(w http.ResponseWriter, r *http.Request, rec core.PullRecord, f core.VersionFile) {
	ctx := r.Context()
	rec.Served = true
	if u, err := a.deps.Blobs.PresignGet(ctx, f.Digest, presignTTL); err == nil {
		_ = a.deps.Catalog.LogPull(ctx, rec)
		http.Redirect(w, r, u, http.StatusFound)
		return
	}
	rc, info, err := a.deps.Blobs.Get(ctx, core.ZoneApproved, f.Digest)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer func() { _ = rc.Close() }()
	_ = a.deps.Catalog.LogPull(ctx, rec)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Yardlock-Digest", string(f.Digest))
	blob.Serve(w, r, rc, info.Size)
}

func (a *Adapter) requestURL(feed string, k core.VersionKey) string {
	if a.deps.RequestURL != nil {
		return a.deps.RequestURL(feed, k)
	}
	return blocked.RequestURL(a.cfg.BaseURL, feed, k)
}

// refuse answers a not-approved request and records it.
func (a *Adapter) refuse(w http.ResponseWriter, r *http.Request, feed string, k core.VersionKey) {
	blocked.Log(r.Context(), a.deps.Catalog, nil, a.deps.Now(), feed, k, false)
	a.NotFound(w, r, k, a.requestURL(feed, k))
}

// serveShadow pins an unapproved version through the fetcher, serves it from quarantine and records it as would-block.
func (a *Adapter) serveShadow(w http.ResponseWriter, r *http.Request, feed string, k core.VersionKey, file, want string) {
	ctx := r.Context()
	v, err := a.deps.Catalog.GetVersion(ctx, k)
	if err == nil && blocked.Denied(v.State) {
		a.refuse(w, r, feed, k)
		return
	}
	var f core.VersionFile
	if err == nil {
		// Bytes pinned by an earlier request are served as stored, without another upstream download.
		if f, err = a.storedFile(ctx, v.ID, file); err != nil {
			a.fail(w, err)
			return
		}
	}
	if f.Digest == "" {
		uv, err := a.FetchUpstream(ctx, k)
		if errors.Is(err, core.ErrNotFound) {
			a.NotFound(w, r, k, a.requestURL(feed, k))
			return
		}
		if err != nil {
			a.fail(w, err)
			return
		}
		for _, uf := range uv.Files {
			if uf.Path == file {
				f = uf
			}
		}
	}
	if f.Digest == "" {
		a.NotFound(w, r, k, a.requestURL(feed, k))
		return
	}
	if err := a.verifyServe(ctx, f.VersionID, f.Digest); err != nil {
		a.fail(w, err)
		return
	}
	if want != "" && "sha256:"+want != string(f.Digest) {
		http.Error(w, fmt.Sprintf("expected sha256 %s, pinned %s", want, f.Digest), http.StatusConflict)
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
		rec.Client, rec.ClientDisplay = p.Subject, p.Display
	}
	_ = a.deps.Catalog.LogPull(ctx, rec)
	blocked.Log(ctx, a.deps.Catalog, nil, a.deps.Now(), feed, k, true)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Yardlock-Digest", string(f.Digest))
	blob.Serve(w, r, rc, info.Size)
}

// storedFile returns the pinned file of the version when its blob is still stored, else a zero file.
func (a *Adapter) storedFile(ctx context.Context, id core.ID, file string) (core.VersionFile, error) {
	files, err := a.deps.Catalog.ListFiles(ctx, id)
	if err != nil {
		return core.VersionFile{}, err
	}
	for _, f := range files {
		if f.Path != file {
			continue
		}
		if _, err := a.deps.Blobs.Stat(ctx, f.Digest); errors.Is(err, core.ErrNotFound) {
			return core.VersionFile{}, nil
		} else if err != nil {
			return core.VersionFile{}, err
		}
		return f, nil
	}
	return core.VersionFile{}, nil
}

// NotFound answers 404 in plain text with the request hint.
func (a *Adapter) NotFound(w http.ResponseWriter, _ *http.Request, k core.VersionKey, requestURL string) {
	if requestURL != "" {
		w.Header().Set("X-Yardlock-Request-URL", requestURL)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = fmt.Fprintf(w, "not approved in this feed: %s\nrequest it at: %s\n", k, requestURL)
}

func (a *Adapter) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, core.ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	http.Error(w, "internal server error", http.StatusInternalServerError)
}
