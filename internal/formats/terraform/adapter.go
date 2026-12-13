// Package terraform serves approved Terraform providers over the provider network mirror protocol.
package terraform

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform/upstream"
)

const (
	DefaultHostname = "registry.terraform.io"
	presignTTL      = 5 * time.Minute
)

type Config struct {
	// Hostname is the only provider registry hostname this mirror answers for.
	Hostname string
	// BaseURL builds request_url when AdapterDeps.RequestURL is nil.
	BaseURL string
	// Upstream is used by FetchUpstream only; the mirror routes never touch it.
	Upstream *upstream.Client
	// Provenance, when set, stores the verified SHA256SUMS, signature and signing keys of each fetched version.
	Provenance core.ProvenanceRecorder
	// Mode is blocked.Enforce (default) or blocked.Shadow: shadow fetches unapproved versions
	// through signature-verified pinning, serves them and records would-block entries.
	Mode blocked.Mode
	// URLKey signs the archive URLs handed out when the blob store cannot presign; terraform sends no
	// credentials for archive downloads. Nil leaves them relative, for clients that do.
	URLKey []byte
}

type Adapter struct {
	cfg  Config
	deps core.AdapterDeps
	h1   sync.Map // core.Digest -> string
}

var _ core.FormatAdapter = (*Adapter)(nil)

func New(cfg Config, deps core.AdapterDeps) *Adapter {
	if cfg.Hostname == "" {
		cfg.Hostname = DefaultHostname
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	return &Adapter{cfg: cfg, deps: deps}
}

func (a *Adapter) Format() core.Format { return core.FormatTerraform }

func (a *Adapter) Mount(r core.Router) {
	base := "/{feed}/terraform/providers/{hostname}/{namespace}/{type}"
	r.Handle(base+"/{file}", http.HandlerFunc(a.metadata))
	r.Handle(base+"/archives/{filename}", http.HandlerFunc(a.archive))
}

func param(r *http.Request, name string) string {
	if v := r.PathValue(name); v != "" {
		return v
	}
	return chi.URLParam(r, name)
}

type target struct {
	feed string
	ref  core.PackageRef
}

func (a *Adapter) target(r *http.Request) (target, bool) {
	return target{
		feed: param(r, "feed"),
		ref:  core.PackageRef{Format: core.FormatTerraform, Name: param(r, "namespace") + "/" + param(r, "type")},
	}, param(r, "hostname") == a.cfg.Hostname
}

func (a *Adapter) approved(ctx context.Context, t target) ([]core.Version, error) {
	pkg, err := a.deps.Catalog.GetPackage(ctx, t.ref)
	if err != nil {
		return nil, err
	}
	return a.deps.Catalog.ApprovedVersions(ctx, t.feed, pkg.ID, a.deps.Now())
}

func (a *Adapter) metadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, ok := a.target(r)
	file := param(r, "file")
	if !ok || !strings.HasSuffix(file, ".json") {
		a.NotFound(w, r, core.VersionKey{Ref: t.ref}, a.requestURL(t, ""))
		return
	}
	versions, err := a.approved(r.Context(), t)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		a.fail(w, err)
		return
	}
	name := strings.TrimSuffix(file, ".json")
	if a.cfg.Mode.IsShadow() {
		a.shadowMetadata(w, r, t, name, versions)
		return
	}
	if name == "index" {
		if len(versions) == 0 {
			a.refuse(w, r, t, "")
			return
		}
		out := make(map[string]struct{}, len(versions))
		for _, v := range versions {
			out[v.Name] = struct{}{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"versions": out})
		return
	}
	for _, v := range versions {
		if v.Name == name {
			a.versionJSON(w, r, t, v)
			return
		}
	}
	a.refuse(w, r, t, name)
}

type archiveEntry struct {
	URL    string   `json:"url"`
	Hashes []string `json:"hashes"`
}

func (a *Adapter) versionJSON(w http.ResponseWriter, r *http.Request, t target, v core.Version) {
	ctx := r.Context()
	files, err := a.deps.Catalog.ListFiles(ctx, v.ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	archives := map[string]archiveEntry{}
	for _, f := range files {
		platform, ok := platformOf(f.Path, v.Name)
		zh, isSHA := strings.CutPrefix(string(f.Digest), "sha256:")
		if !ok || !isSHA {
			continue
		}
		servable, err := a.deps.Catalog.IsServable(ctx, t.feed, f.Digest, a.deps.Now())
		if err != nil {
			a.fail(w, err)
			return
		}
		if !servable {
			continue
		}
		h1, err := a.h1Of(ctx, f)
		if err != nil {
			a.fail(w, err)
			return
		}
		archives[platform] = archiveEntry{URL: a.archiveURL(r, t, v, f), Hashes: []string{"zh:" + zh, h1}}
	}
	if len(archives) == 0 {
		a.refuse(w, r, t, v.Name)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"archives": archives})
}

func (a *Adapter) archive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	t, ok := a.target(r)
	filename := param(r, "filename")
	ver, vok := versionOf(filename)
	if !ok || !vok {
		a.NotFound(w, r, core.VersionKey{Ref: t.ref, Version: ver}, a.requestURL(t, ver))
		return
	}
	versions, err := a.approved(ctx, t)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		a.fail(w, err)
		return
	}
	for _, v := range versions {
		if v.Name != ver {
			continue
		}
		files, err := a.deps.Catalog.ListFiles(ctx, v.ID)
		if err != nil {
			a.fail(w, err)
			return
		}
		for _, f := range files {
			if f.Path == filename {
				a.serve(w, r, t, v, f)
				return
			}
		}
	}
	if a.cfg.Mode.IsShadow() {
		a.shadowArchive(w, r, t, ver, filename)
		return
	}
	a.refuse(w, r, t, ver)
}

// archiveURL hands out a presigned blob URL when the store supports it, else a signed gateway URL: terraform
// sends no credentials when it downloads an archive from a network mirror. The pull is logged here, where the
// client is known.
func (a *Adapter) archiveURL(r *http.Request, t target, v core.Version, f core.VersionFile) string {
	ctx := r.Context()
	u, err := a.deps.Blobs.PresignGet(ctx, f.Digest, presignTTL)
	if err != nil {
		if len(a.cfg.URLKey) == 0 {
			return "archives/" + url.PathEscape(f.Path)
		}
		u = a.signedArchiveURL(t, v, f)
	}
	rec := core.PullRecord{At: a.deps.Now(), Feed: t.feed, VersionID: v.ID, Digest: f.Digest, Served: true}
	if p, ok := auth.PrincipalFrom(ctx); ok {
		rec.Client, rec.ClientDisplay = p.Subject, p.Display
	}
	_ = a.deps.Catalog.LogPull(ctx, rec)
	return u
}

func (a *Adapter) serve(w http.ResponseWriter, r *http.Request, t target, v core.Version, f core.VersionFile) {
	ctx := r.Context()
	rec := core.PullRecord{At: a.deps.Now(), Feed: t.feed, VersionID: v.ID, Digest: f.Digest}
	if p, ok := auth.PrincipalFrom(ctx); ok {
		rec.Client, rec.ClientDisplay = p.Subject, p.Display
	}
	servable, err := a.deps.Catalog.IsServable(ctx, t.feed, f.Digest, a.deps.Now())
	if err != nil {
		a.fail(w, err)
		return
	}
	if !servable {
		_ = a.deps.Catalog.LogPull(ctx, rec)
		a.refuse(w, r, t, v.Name)
		return
	}
	rec.Served = true
	if u, err := a.deps.Blobs.PresignGet(ctx, f.Digest, presignTTL); err == nil {
		_ = a.deps.Catalog.LogPull(ctx, rec)
		http.Redirect(w, r, u, http.StatusFound)
		return
	}
	a.stream(w, r, f, func() { _ = a.deps.Catalog.LogPull(ctx, rec) })
}

func (a *Adapter) stream(w http.ResponseWriter, r *http.Request, f core.VersionFile, opened func()) {
	rc, info, err := a.deps.Blobs.Get(r.Context(), core.ZoneApproved, f.Digest)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer func() { _ = rc.Close() }()
	if opened != nil {
		opened()
	}
	w.Header().Set("Content-Type", "application/zip")
	blob.Serve(w, r, rc, info.Size)
}

func (a *Adapter) requestURL(t target, version string) string {
	k := core.VersionKey{Ref: t.ref, Version: version}
	if a.deps.RequestURL != nil {
		return a.deps.RequestURL(t.feed, k)
	}
	return blocked.RequestURL(a.cfg.BaseURL, t.feed, k)
}

// refuse answers a not-approved request and records it.
func (a *Adapter) refuse(w http.ResponseWriter, r *http.Request, t target, version string) {
	k := core.VersionKey{Ref: t.ref, Version: version}
	blocked.Log(r.Context(), a.deps.Catalog, nil, a.deps.Now(), t.feed, k, false)
	a.NotFound(w, r, k, a.requestURL(t, version))
}

// NotFound answers 404 with a JSON error that carries request_url. terraform init prints only the
// status (not the body), so the URL is also in the X-Yardlock-Request-URL header and docs/clients/terraform.md.
func (a *Adapter) NotFound(w http.ResponseWriter, _ *http.Request, k core.VersionKey, requestURL string) {
	w.Header().Set("X-Yardlock-Request-URL", requestURL)
	writeJSON(w, http.StatusNotFound, map[string]string{
		"error":       "not approved in this feed: " + k.String() + "; request it at " + requestURL,
		"request_url": requestURL,
	})
}

func (a *Adapter) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, core.ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	http.Error(w, "internal server error", http.StatusInternalServerError)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// platformOf extracts "os_arch" from terraform-provider-<type>_<version>_<os>_<arch>.zip.
func platformOf(path, version string) (string, bool) {
	ver, ok := versionOf(path)
	if !ok || ver != version {
		return "", false
	}
	parts := strings.Split(strings.TrimSuffix(path, ".zip"), "_")
	return parts[len(parts)-2] + "_" + parts[len(parts)-1], true
}

func versionOf(path string) (string, bool) {
	parts := strings.Split(strings.TrimSuffix(path, ".zip"), "_")
	if len(parts) < 4 || !strings.HasSuffix(path, ".zip") {
		return "", false
	}
	return parts[len(parts)-3], true
}
