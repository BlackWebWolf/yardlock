// Package helm serves Helm chart repositories per feed: an index.yaml listing only approved chart versions, the
// chart archives and their provenance files. Charts in OCI registries are packages of this format too; the oci
// adapter serves them under /v2 and FetchChart pins them.
package helm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

const (
	ChartMediaType   = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"
	ProvMediaType    = "application/vnd.cncf.helm.chart.provenance.v1.prov"
	defaultIndexTTL  = 5 * time.Minute
	maxIndex         = 64 << 20
	maxProv          = 1 << 20
	maxEntryCache    = 4096
	presignTTL       = 5 * time.Minute
	headerRequestURL = "X-Yardlock-Request-URL"
)

// ChartSource pins and discovers charts stored in OCI registries; *oci.Adapter implements it.
type ChartSource interface {
	FetchChart(ctx context.Context, k core.VersionKey) (core.UpstreamVersion, error)
	DiscoverChart(ctx context.Context, k core.VersionKey) (core.Version, error)
}

// ProvenanceLister lists the material stored at ingest, oldest first (*catalog.Catalog does).
type ProvenanceLister interface {
	ListProvenance(ctx context.Context, versionID core.ID) ([]core.Provenance, error)
}

type Config struct {
	// Repositories maps an alias to an upstream chart repository URL (the directory holding index.yaml).
	Repositories map[string]string
	Fetcher      *pinning.Fetcher
	// HTTP downloads index.yaml and .prov files; chart archives go through Fetcher.
	HTTP *http.Client
	// OCI pins charts stored in OCI registries; nil = only HTTP repositories.
	OCI ChartSource
	// Verifier checks .prov files when a keyring is configured; nil = none.
	Verifier *Verifier
	// BaseURL builds request URLs when AdapterDeps.RequestURL is nil.
	BaseURL    string
	Provenance core.ProvenanceRecorder
	// Stored lists the index entries recorded at ingest; the served index.yaml is built from them.
	Stored   ProvenanceLister
	Mode     blocked.Mode
	Logger   *slog.Logger
	IndexTTL time.Duration
}

type cachedIndex struct {
	at time.Time
	ix *indexFile
}

type Adapter struct {
	cfg  Config
	deps core.AdapterDeps
	log  *slog.Logger

	mu      sync.Mutex
	indexes map[string]cachedIndex
	entries map[core.Digest]Entry
}

var _ core.FormatAdapter = (*Adapter)(nil)

func New(cfg Config, deps core.AdapterDeps) (*Adapter, error) {
	if cfg.HTTP == nil {
		cfg.HTTP = upstreamhttp.Default()
	}
	if cfg.IndexTTL <= 0 {
		cfg.IndexTTL = defaultIndexTTL
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	for alias, u := range cfg.Repositories {
		if !AliasRe.MatchString(alias) {
			return nil, fmt.Errorf("%w: helm repository alias %q (lowercase letters, digits, - and _)", core.ErrInvalid, alias)
		}
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			return nil, fmt.Errorf("%w: helm repository %s: %q is not an http(s) URL", core.ErrInvalid, alias, u)
		}
	}
	return &Adapter{cfg: cfg, deps: deps, log: cfg.Logger, indexes: map[string]cachedIndex{}, entries: map[core.Digest]Entry{}}, nil
}

func (a *Adapter) Format() core.Format { return core.FormatHelm }

// Mount serves "helm repo add <name> https://<host>/<feed>/helm/<alias>".
func (a *Adapter) Mount(r core.Router) {
	r.Handle("/{feed}/helm/{alias}/index.yaml", http.HandlerFunc(a.serveIndex))
	r.Handle("/{feed}/helm/{alias}/charts/{chart}/{version}/{file}", http.HandlerFunc(a.serveChart))
}

func param(r *http.Request, name string) string {
	if v := r.PathValue(name); v != "" {
		return v
	}
	return chi.URLParam(r, name)
}

// FilterMetadata keeps the approved versions of ref's chart in an upstream index.yaml, rewritten to the feed.
func (a *Adapter) FilterMetadata(_ context.Context, _ string, ref core.PackageRef, upstream []byte, approved []core.Version) ([]byte, error) {
	_, chart, ok := splitHTTP(ref.Name)
	if !ok {
		return nil, fmt.Errorf("%w: %s is not an HTTP repository chart", core.ErrInvalid, ref)
	}
	ix, err := parseIndex(upstream)
	if err != nil {
		return nil, err
	}
	out := map[string][]Entry{}
	for _, v := range approved {
		if e, ok := ix.find(chart, v.Name); ok {
			out[chart] = append(out[chart], served(e, chart, v.Name, v.Digest))
		}
	}
	return renderIndex(out, a.deps.Now())
}

func (a *Adapter) NotFound(w http.ResponseWriter, _ *http.Request, k core.VersionKey, requestURL string) {
	if requestURL != "" {
		w.Header().Set(headerRequestURL, requestURL)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = fmt.Fprintf(w, "not approved in this feed: %s\nrequest it at: %s\nor run: yardlock why helm %s %s\n", k, requestURL, k.Ref.Name, k.Version)
}

func (a *Adapter) requestURL(feed string, k core.VersionKey) string {
	if a.deps.RequestURL != nil {
		return a.deps.RequestURL(feed, k)
	}
	return blocked.RequestURL(a.cfg.BaseURL, feed, k)
}

func (a *Adapter) refuse(w http.ResponseWriter, r *http.Request, feed string, k core.VersionKey) {
	blocked.Log(r.Context(), a.deps.Catalog, a.log, a.deps.Now(), feed, k, false)
	a.NotFound(w, r, k, a.requestURL(feed, k))
}

func (a *Adapter) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, core.ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	a.log.ErrorContext(r.Context(), "helm request failed", "path", r.URL.Path, "err", err)
	status := http.StatusInternalServerError
	if errors.Is(err, core.ErrUpstream) {
		status = http.StatusBadGateway
	}
	http.Error(w, http.StatusText(status), status)
}

func readOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

// feedAndRepo validates the feed and alias of a request; it writes the error response when either is unknown.
func (a *Adapter) feedAndRepo(w http.ResponseWriter, r *http.Request) (feed, alias, repo string, ok bool) {
	feed, alias = param(r, "feed"), param(r, "alias")
	if _, err := a.deps.Catalog.GetFeed(r.Context(), feed); err != nil {
		if errors.Is(err, core.ErrNotFound) {
			http.Error(w, "unknown feed", http.StatusNotFound)
			return "", "", "", false
		}
		a.fail(w, r, err)
		return "", "", "", false
	}
	repo, ok = a.cfg.Repositories[alias]
	if !ok {
		http.Error(w, fmt.Sprintf("unknown helm repository alias %q (configured: %s)", alias, strings.Join(a.aliases(), ", ")), http.StatusNotFound)
		return "", "", "", false
	}
	return feed, alias, repo, true
}

// serveIndex lists the approved versions of every chart of the repository, from the index entries pinned at
// ingest, so upstream is not contacted. A shadow feed also lists every upstream version that was not refused.
func (a *Adapter) serveIndex(w http.ResponseWriter, r *http.Request) {
	if !readOnly(w, r) {
		return
	}
	feed, alias, repo, ok := a.feedAndRepo(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	pkgs, err := a.packages(ctx, alias)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	entries := map[string][]Entry{}
	listed := map[string]bool{}
	denied := map[string]bool{}
	for _, p := range pkgs {
		_, chart, _ := splitHTTP(p.Ref.Name)
		vs, err := a.deps.Catalog.ApprovedVersions(ctx, feed, p.ID, a.deps.Now())
		if err != nil {
			a.fail(w, r, err)
			return
		}
		for _, v := range vs {
			e, err := a.storedEntry(ctx, v)
			if err != nil {
				a.fail(w, r, err)
				return
			}
			entries[chart] = append(entries[chart], served(e, chart, v.Name, v.Digest))
			listed[chart+"@"+v.Name] = true
		}
		if a.cfg.Mode.IsShadow() {
			if err := a.deniedVersions(ctx, p, chart, denied); err != nil {
				a.fail(w, r, err)
				return
			}
		}
	}
	if a.cfg.Mode.IsShadow() {
		ix, err := a.index(ctx, alias, repo)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		for chart, es := range ix.Entries {
			for _, e := range es {
				key := chart + "@" + e.Version()
				if listed[key] || denied[key] || !validChart(chart) || !validVersion(e.Version()) {
					continue
				}
				entries[chart] = append(entries[chart], served(e, chart, e.Version(), e.Digest()))
			}
		}
	}
	out, err := renderIndex(entries, a.deps.Now())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-yaml")
	w.Header().Set("Cache-Control", "private, no-cache")
	if r.Method == http.MethodGet {
		_, _ = w.Write(out)
	}
}

// packages lists the catalog packages of one repository alias.
func (a *Adapter) packages(ctx context.Context, alias string) ([]core.Package, error) {
	var out []core.Package
	cursor := ""
	for {
		ps, next, err := a.deps.Catalog.SearchPackages(ctx, core.PackageFilter{Format: core.FormatHelm, Query: alias + "/", Page: core.Page{Limit: 200, Cursor: cursor}})
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			if al, _, ok := splitHTTP(p.Ref.Name); ok && al == alias {
				out = append(out, p)
			}
		}
		if next == "" {
			return out, nil
		}
		cursor = next
	}
}

func (a *Adapter) deniedVersions(ctx context.Context, p core.Package, chart string, into map[string]bool) error {
	cursor := ""
	for {
		vs, next, err := a.deps.Catalog.ListVersions(ctx, core.VersionFilter{PackageID: p.ID, Page: core.Page{Limit: 200, Cursor: cursor}})
		if err != nil {
			return err
		}
		for _, v := range vs {
			if blocked.Denied(v.State) {
				into[chart+"@"+v.Name] = true
			}
		}
		if next == "" {
			return nil
		}
		cursor = next
	}
}

// storedEntry is the index entry recorded when v was pinned; the oldest one wins, like npm's packument entries.
func (a *Adapter) storedEntry(ctx context.Context, v core.Version) (Entry, error) {
	minimal := Entry{"apiVersion": "v2"}
	if a.cfg.Stored == nil {
		return minimal, nil
	}
	rows, err := a.cfg.Stored.ListProvenance(ctx, v.ID)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.Kind != core.ProvHelmIndexEntry {
			continue
		}
		a.mu.Lock()
		e, ok := a.entries[row.Digest]
		a.mu.Unlock()
		if ok {
			return e, nil
		}
		b, err := a.readBlob(ctx, row.Digest, maxIndex)
		if err != nil {
			return nil, fmt.Errorf("index entry of %s@%s: %w", v.Ref, v.Name, err)
		}
		if e, err = entryFromJSON(b); err != nil {
			return nil, fmt.Errorf("index entry of %s@%s: %w", v.Ref, v.Name, err)
		}
		a.mu.Lock()
		if len(a.entries) >= maxEntryCache {
			a.entries = map[core.Digest]Entry{}
		}
		a.entries[row.Digest] = e
		a.mu.Unlock()
		return e, nil
	}
	return minimal, nil
}

func (a *Adapter) readBlob(ctx context.Context, d core.Digest, limit int64) ([]byte, error) {
	info, err := a.deps.Blobs.Stat(ctx, d)
	if err != nil {
		return nil, err
	}
	rc, _, err := a.deps.Blobs.Get(ctx, info.Zone, d)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return readLimited(rc, limit)
}

// serveChart serves an approved chart archive or provenance file.
func (a *Adapter) serveChart(w http.ResponseWriter, r *http.Request) {
	if !readOnly(w, r) {
		return
	}
	feed, alias, _, ok := a.feedAndRepo(w, r)
	if !ok {
		return
	}
	chart, version, file := param(r, "chart"), param(r, "version"), param(r, "file")
	base := fileName(chart, version)
	if !validChart(chart) || !validVersion(version) || (file != base && file != base+".prov") {
		http.Error(w, "want charts/<chart>/<version>/<chart>-<version>.tgz[.prov]", http.StatusNotFound)
		return
	}
	ctx := r.Context()
	k := core.VersionKey{Ref: core.PackageRef{Format: core.FormatHelm, Name: alias + "/" + chart}, Version: version}
	v, f, found, err := a.lookup(ctx, feed, k, file)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !found {
		if a.cfg.Mode.IsShadow() {
			a.serveShadow(w, r, feed, k, file)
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
		a.fail(w, r, err)
		return
	}
	servable, err := a.deps.Catalog.IsServable(ctx, feed, f.Digest, a.deps.Now())
	if err != nil {
		a.fail(w, r, err)
		return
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
	a.stream(w, r, core.ZoneApproved, f, rec)
}

func (a *Adapter) stream(w http.ResponseWriter, r *http.Request, zone core.Zone, f core.VersionFile, rec core.PullRecord) {
	ctx := r.Context()
	rc, info, err := a.deps.Blobs.Get(ctx, zone, f.Digest)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	defer func() { _ = rc.Close() }()
	_ = a.deps.Catalog.LogPull(ctx, rec)
	ct := "application/gzip"
	if strings.HasSuffix(f.Path, ".prov") {
		ct = "application/pgp-signature"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Yardlock-Digest", string(f.Digest))
	blob.Serve(w, r, rc, info.Size)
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

// serveShadow pins an unapproved version, serves it from quarantine and records it as would-block.
func (a *Adapter) serveShadow(w http.ResponseWriter, r *http.Request, feed string, k core.VersionKey, file string) {
	ctx := r.Context()
	if v, err := a.deps.Catalog.GetVersion(ctx, k); err == nil && blocked.Denied(v.State) {
		a.refuse(w, r, feed, k)
		return
	}
	uv, err := a.FetchUpstream(ctx, k)
	if errors.Is(err, core.ErrNotFound) {
		a.NotFound(w, r, k, a.requestURL(feed, k))
		return
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var f core.VersionFile
	for _, uf := range uv.Files {
		if uf.Path == file {
			f = uf
		}
	}
	if f.Digest == "" {
		a.NotFound(w, r, k, a.requestURL(feed, k))
		return
	}
	if err := a.verifyServe(ctx, f.VersionID, f.Digest); err != nil {
		a.fail(w, r, err)
		return
	}
	rec := core.PullRecord{At: a.deps.Now(), Feed: feed, VersionID: f.VersionID, Digest: f.Digest, Served: true}
	if p, ok := auth.PrincipalFrom(ctx); ok {
		rec.Client, rec.ClientDisplay = p.Subject, p.Display
	}
	blocked.Log(ctx, a.deps.Catalog, a.log, a.deps.Now(), feed, k, true)
	a.stream(w, r, core.ZoneQuarantine, f, rec)
}
