// Package tfmodule serves approved Terraform/OpenTofu modules over the module registry protocol.
package tfmodule

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
)

// SourceStore returns the first module source record stored for a version (core.ErrNotFound if none);
// *provenance.Store implements it.
type SourceStore interface {
	TerraformModule(ctx context.Context, v core.Version) ([]byte, error)
}

type Config struct {
	// Upstream and Fetcher are used to fetch versions (pipeline, shadow mode); approved versions never touch upstream.
	Upstream *Upstream
	Fetcher  *pinning.Fetcher
	// Provenance records the module source record of each fetched version; Sources reads it back.
	Provenance core.ProvenanceRecorder
	Sources    SourceStore
	// Alerter is told when the upstream source of a pinned version moved (re-tagged ref, other bytes).
	Alerter pinning.Alerter
	// BaseURL is the public origin: request links and archive URLs. Empty = path-only archive URLs.
	BaseURL string
	// URLKey signs the archive URLs handed to clients (terraform downloads them without credentials).
	// Every gateway replica must share it.
	URLKey []byte
	// DefaultFeed, when set, is advertised at /.well-known/terraform.json for sources that name Yardlock's host.
	DefaultFeed string
	Mode        blocked.Mode
	Log         *slog.Logger
}

type Adapter struct {
	cfg     Config
	deps    core.AdapterDeps
	sources sync.Map // core.ID -> Source
}

var _ core.FormatAdapter = (*Adapter)(nil)

func New(cfg Config, deps core.AdapterDeps) *Adapter {
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Adapter{cfg: cfg, deps: deps}
}

func (a *Adapter) Format() core.Format { return core.FormatTerraformModule }

const prefix = "/{feed}/terraform-module"

// Mount registers the authenticated module registry routes; MountPublic registers the archive route.
func (a *Adapter) Mount(r core.Router) {
	base := prefix + "/v1/{namespace}/{name}/{system}"
	r.Handle(base+"/versions", http.HandlerFunc(a.versions))
	r.Handle(base+"/{version}/download", http.HandlerFunc(a.download))
	if a.cfg.DefaultFeed != "" {
		r.Handle("/.well-known/terraform.json", http.HandlerFunc(a.discovery))
	}
}

func param(r *http.Request, name string) string {
	if v := r.PathValue(name); v != "" {
		return v
	}
	return chi.URLParam(r, name)
}

type target struct {
	feed string
	addr Address
	ref  core.PackageRef
}

func (a *Adapter) target(r *http.Request) (target, bool) {
	addr := Address{strings.ToLower(param(r, "namespace")), strings.ToLower(param(r, "name")), strings.ToLower(param(r, "system"))}
	_, err := ParseName(addr.String())
	return target{feed: param(r, "feed"), addr: addr, ref: core.PackageRef{Format: core.FormatTerraformModule, Name: addr.String()}}, err == nil
}

func (a *Adapter) discovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"modules.v1": "/" + a.cfg.DefaultFeed + "/terraform-module/v1/"})
}

func (a *Adapter) approved(ctx context.Context, t target) ([]core.Version, error) {
	pkg, err := a.deps.Catalog.GetPackage(ctx, t.ref)
	if errors.Is(err, core.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return a.deps.Catalog.ApprovedVersions(ctx, t.feed, pkg.ID, a.deps.Now())
}

func getOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

func (a *Adapter) versions(w http.ResponseWriter, r *http.Request) {
	if !getOnly(w, r) {
		return
	}
	t, ok := a.target(r)
	if !ok {
		a.NotFound(w, r, core.VersionKey{Ref: t.ref}, a.requestURL(t, ""))
		return
	}
	approved, err := a.approved(r.Context(), t)
	if err != nil {
		a.fail(w, err)
		return
	}
	names := make([]string, 0, len(approved))
	for _, v := range approved {
		names = append(names, v.Name)
	}
	if a.cfg.Mode.IsShadow() && a.cfg.Upstream != nil {
		up, err := a.cfg.Upstream.Versions(r.Context(), t.addr)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			a.fail(w, err)
			return
		}
		for _, v := range up {
			if !slices.Contains(names, v) {
				names = append(names, v)
			}
		}
	}
	if len(names) == 0 {
		k := core.VersionKey{Ref: t.ref}
		blocked.Log(r.Context(), a.deps.Catalog, a.cfg.Log, a.deps.Now(), t.feed, k, false)
		a.NotFound(w, r, k, a.requestURL(t, ""))
		return
	}
	vs := make([]map[string]string, len(names))
	for i, n := range names {
		vs[i] = map[string]string{"version": n}
	}
	writeJSON(w, http.StatusOK, map[string]any{"modules": []any{map[string]any{"source": t.addr.String(), "versions": vs}}})
}

func (a *Adapter) download(w http.ResponseWriter, r *http.Request) {
	if !getOnly(w, r) {
		return
	}
	ctx := r.Context()
	t, ok := a.target(r)
	ver := param(r, "version")
	if !ok || ver == "" {
		a.NotFound(w, r, core.VersionKey{Ref: t.ref, Version: ver}, a.requestURL(t, ver))
		return
	}
	approved, err := a.approved(ctx, t)
	if err != nil {
		a.fail(w, err)
		return
	}
	for _, v := range approved {
		if v.Name != ver {
			continue
		}
		f, err := a.primary(ctx, v)
		if err != nil {
			a.fail(w, err)
			return
		}
		a.handOut(w, r, t, v, f, false)
		return
	}
	if a.cfg.Mode.IsShadow() && a.cfg.Upstream != nil {
		a.shadowDownload(w, r, t, ver)
		return
	}
	a.refuse(w, r, t, ver)
}

// primary is the pinned archive of a version.
func (a *Adapter) primary(ctx context.Context, v core.Version) (core.VersionFile, error) {
	files, err := a.deps.Catalog.ListFiles(ctx, v.ID)
	if err != nil {
		return core.VersionFile{}, err
	}
	for _, f := range files {
		if f.Digest == v.Digest || v.Digest == "" {
			return f, nil
		}
	}
	return core.VersionFile{}, core.ErrNotFound
}

// handOut answers /download with X-Terraform-Get: a signed Yardlock archive URL plus the module directory.
func (a *Adapter) handOut(w http.ResponseWriter, r *http.Request, t target, v core.Version, f core.VersionFile, shadow bool) {
	ctx := r.Context()
	src, err := a.source(ctx, v)
	if err != nil {
		a.fail(w, err)
		return
	}
	loc := a.archiveURL(t.feed, v, f, shadow)
	if src.Root != "" {
		loc += "//" + src.Root
	}
	rec := core.PullRecord{At: a.deps.Now(), Feed: t.feed, VersionID: v.ID, Digest: f.Digest, Served: true}
	if p, ok := auth.PrincipalFrom(ctx); ok {
		rec.Client, rec.ClientDisplay = p.Subject, p.Display
	}
	_ = a.deps.Catalog.LogPull(ctx, rec)
	if shadow {
		blocked.Log(ctx, a.deps.Catalog, a.cfg.Log, a.deps.Now(), t.feed, core.VersionKey{Ref: t.ref, Version: v.Name}, true)
	}
	w.Header().Set("X-Terraform-Get", loc)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// source returns the stored source record of v; it never changes once stored, so it is cached.
func (a *Adapter) source(ctx context.Context, v core.Version) (Source, error) {
	if s, ok := a.sources.Load(v.ID); ok {
		return s.(Source), nil
	}
	if a.cfg.Sources == nil {
		return Source{}, errors.New("tfmodule: no source store configured")
	}
	b, err := a.cfg.Sources.TerraformModule(ctx, v)
	if err != nil {
		return Source{}, err
	}
	s, err := ParseSource(b)
	if err != nil {
		return Source{}, err
	}
	a.sources.Store(v.ID, s)
	return s, nil
}

func (a *Adapter) requestURL(t target, version string) string {
	k := core.VersionKey{Ref: t.ref, Version: version}
	if a.deps.RequestURL != nil {
		return a.deps.RequestURL(t.feed, k)
	}
	return blocked.RequestURL(a.cfg.BaseURL, t.feed, k)
}

// refuse answers a download of an unapproved version and records it. The status is 403, not 404: terraform and
// tofu print the response body for any other 4xx, so the request link reaches the user.
func (a *Adapter) refuse(w http.ResponseWriter, r *http.Request, t target, version string) {
	k := core.VersionKey{Ref: t.ref, Version: version}
	blocked.Log(r.Context(), a.deps.Catalog, a.cfg.Log, a.deps.Now(), t.feed, k, false)
	u := a.requestURL(t, version)
	w.Header().Set("X-Yardlock-Request-URL", u)
	writeJSON(w, http.StatusForbidden, map[string]any{
		"errors":      []string{notApproved(t, version, u)},
		"request_url": u,
	})
}

func notApproved(t target, version, u string) string {
	return "Yardlock: " + t.addr.String() + " " + version + " is not approved in feed " + t.feed + "; request it at " + u
}

// NotFound answers 404 in the registry error format with request_url and the X-Yardlock-Request-URL header.
// terraform shows only the status of a 404, so `yardlock why` is the way to see the details.
func (a *Adapter) NotFound(w http.ResponseWriter, _ *http.Request, k core.VersionKey, requestURL string) {
	w.Header().Set("X-Yardlock-Request-URL", requestURL)
	writeJSON(w, http.StatusNotFound, map[string]any{
		"errors":      []string{"not approved in this feed: " + k.String() + "; request it at " + requestURL},
		"request_url": requestURL,
	})
}

func (a *Adapter) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, core.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{"not found"}})
		return
	}
	a.cfg.Log.Error("terraform module request", "err", err)
	writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{"internal server error"}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false) // terraform prints error bodies verbatim; keep "&" in request links readable
	_ = enc.Encode(v)
}
