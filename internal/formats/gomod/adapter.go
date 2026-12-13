// Package gomod serves approved Go module versions over the GOPROXY protocol, verified against the Go checksum database.
package gomod

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

const (
	DefaultUpstream = "https://proxy.golang.org"
	presignTTL      = 5 * time.Minute
)

type Config struct {
	// Upstream is the GOPROXY the gateway fetches from.
	Upstream string
	// SumDB verifies every pinned zip and go.mod; it is required.
	SumDB   *SumDB
	Fetcher *pinning.Fetcher
	// HTTP reads upstream metadata (.info, list, @latest) and proxies checksum database reads for clients.
	HTTP *http.Client
	// BaseURL builds request_url when AdapterDeps.RequestURL is nil.
	BaseURL    string
	Provenance core.ProvenanceRecorder
	// Mode is blocked.Enforce (default) or blocked.Shadow.
	Mode    blocked.Mode
	TempDir string
	Logger  *slog.Logger
}

type Adapter struct {
	cfg  Config
	deps core.AdapterDeps
}

var _ core.FormatAdapter = (*Adapter)(nil)

func New(cfg Config, deps core.AdapterDeps) (*Adapter, error) {
	if cfg.SumDB == nil {
		return nil, fmt.Errorf("%w: go modules need a checksum database", core.ErrInvalid)
	}
	if cfg.Fetcher == nil {
		return nil, fmt.Errorf("%w: go modules need a pinning fetcher", core.ErrInvalid)
	}
	if cfg.Upstream == "" {
		cfg.Upstream = DefaultUpstream
	}
	cfg.Upstream = strings.TrimRight(cfg.Upstream, "/")
	if cfg.HTTP == nil {
		cfg.HTTP = upstreamhttp.Default()
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	return &Adapter{cfg: cfg, deps: deps}, nil
}

func (a *Adapter) Format() core.Format { return core.FormatGo }

func (a *Adapter) Mount(r core.Router) {
	r.Handle("/{feed}/go/*", http.HandlerFunc(a.get))
}

func param(r *http.Request, name string) string {
	if v := r.PathValue(name); v != "" {
		return v
	}
	return chi.URLParam(r, name)
}

// Request kinds of the GOPROXY protocol.
const (
	reqList   = "list"
	reqLatest = "latest"
	reqInfo   = ".info"
	reqMod    = ".mod"
	reqZip    = ".zip"
)

// proxyRequest is one parsed GOPROXY path: <module>/@v/list, <module>/@v/<version>.<ext> or <module>/@latest.
type proxyRequest struct {
	Module  string
	Version string
	Kind    string
}

// ParsePath decodes the case-encoded ("!x" for "X") module path and version of a GOPROXY request.
func ParsePath(rest string) (proxyRequest, error) {
	rest = strings.TrimPrefix(rest, "/")
	var p proxyRequest
	var escMod, escVer string
	if m, ok := strings.CutSuffix(rest, "/@latest"); ok {
		escMod, p.Kind = m, reqLatest
	} else if m, file, ok := strings.Cut(rest, "/@v/"); ok {
		escMod = m
		if file == reqList {
			p.Kind = reqList
		} else {
			for _, ext := range []string{reqInfo, reqMod, reqZip} {
				if v, ok := strings.CutSuffix(file, ext); ok && v != "" {
					escVer, p.Kind = v, ext
					break
				}
			}
		}
	}
	if p.Kind == "" {
		return p, fmt.Errorf("%w: not a GOPROXY path: %q", core.ErrInvalid, rest)
	}
	var err error
	if p.Module, err = module.UnescapePath(escMod); err != nil {
		return p, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	if escVer != "" {
		if p.Version, err = module.UnescapeVersion(escVer); err != nil {
			return p, fmt.Errorf("%w: %v", core.ErrInvalid, err)
		}
	}
	return p, nil
}

// CheckVersion accepts a canonical module version that matches the path's major version suffix.
func CheckVersion(path, version string) error {
	if err := module.Check(path, version); err != nil {
		return fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	if module.CanonicalVersion(version) != version {
		return fmt.Errorf("%w: %s@%s: version is not canonical (want %s)", core.ErrInvalid, path, version, module.CanonicalVersion(version))
	}
	return nil
}

func fileName(version, kind string) string { return version + kind }

func (a *Adapter) get(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	feed := param(r, "feed")
	rest := param(r, "*")
	if s, ok := strings.CutPrefix(rest, "sumdb/"); ok {
		a.sumdbProxy(w, r, s)
		return
	}
	p, err := ParsePath(rest)
	if err != nil {
		plain(w, http.StatusNotFound, err.Error()+"\n")
		return
	}
	switch p.Kind {
	case reqList:
		a.list(w, r, feed, p)
	case reqLatest:
		a.latest(w, r, feed, p)
	default:
		a.file(w, r, feed, p)
	}
}

func plain(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func ref(path string) core.PackageRef { return core.PackageRef{Format: core.FormatGo, Name: path} }

// approved returns the versions of path servable in feed.
func (a *Adapter) approved(ctx context.Context, feed, path string) ([]core.Version, error) {
	pkg, err := a.deps.Catalog.GetPackage(ctx, ref(path))
	if errors.Is(err, core.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return a.deps.Catalog.ApprovedVersions(ctx, feed, pkg.ID, a.deps.Now())
}

// list answers the tagged versions approved in the feed; pseudo-versions are never listed, as on proxy.golang.org.
func (a *Adapter) list(w http.ResponseWriter, r *http.Request, feed string, p proxyRequest) {
	ctx := r.Context()
	vs, err := a.approved(ctx, feed, p.Module)
	if err != nil {
		a.fail(w, err)
		return
	}
	if a.cfg.Mode.IsShadow() {
		body, status, err := a.upstreamGet(ctx, p.Module, "@v/list")
		if err == nil && status == http.StatusOK {
			out, err := a.FilterMetadata(ctx, feed, ref(p.Module), body, nil)
			if err == nil {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = w.Write(mergeList(out, vs))
				return
			}
		}
	}
	if len(vs) == 0 {
		a.refuse(w, r, feed, core.VersionKey{Ref: ref(p.Module)})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(mergeList(nil, vs))
}

func mergeList(upstream []byte, vs []core.Version) []byte {
	var names []string
	for l := range strings.SplitSeq(string(upstream), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			names = append(names, l)
		}
	}
	for _, v := range vs {
		if !module.IsPseudoVersion(v.Name) && !slices.Contains(names, v.Name) {
			names = append(names, v.Name)
		}
	}
	semver.Sort(names)
	var b bytes.Buffer
	for _, n := range names {
		b.WriteString(n + "\n")
	}
	return b.Bytes()
}

// FilterMetadata keeps the lines of an upstream @v/list that name approved versions; a nil approved set keeps
// every well-formed version (shadow mode).
func (a *Adapter) FilterMetadata(_ context.Context, _ string, _ core.PackageRef, upstream []byte, approved []core.Version) ([]byte, error) {
	var b bytes.Buffer
	for l := range strings.SplitSeq(string(upstream), "\n") {
		v, _, _ := strings.Cut(strings.TrimSpace(l), " ")
		if !semver.IsValid(v) {
			continue
		}
		if approved != nil && !slices.ContainsFunc(approved, func(x core.Version) bool { return x.Name == v }) {
			continue
		}
		b.WriteString(v + "\n")
	}
	return b.Bytes(), nil
}

// Latest picks what the go command would: the highest release, else the highest pre-release, else the newest pseudo-version.
func Latest(names []string) string {
	best := ""
	rank := func(v string) int {
		switch {
		case module.IsPseudoVersion(v):
			return 0
		case semver.Prerelease(v) != "":
			return 1
		}
		return 2
	}
	for _, n := range names {
		if best == "" || rank(n) > rank(best) || (rank(n) == rank(best) && semver.Compare(n, best) > 0) {
			best = n
		}
	}
	return best
}

func (a *Adapter) latest(w http.ResponseWriter, r *http.Request, feed string, p proxyRequest) {
	ctx := r.Context()
	vs, err := a.approved(ctx, feed, p.Module)
	if err != nil {
		a.fail(w, err)
		return
	}
	if len(vs) == 0 && a.cfg.Mode.IsShadow() {
		body, status, err := a.upstreamGet(ctx, p.Module, "@latest")
		if err == nil && status == http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
			return
		}
	}
	names := make([]string, len(vs))
	for i, v := range vs {
		names[i] = v.Name
	}
	best := Latest(names)
	if best == "" {
		a.refuse(w, r, feed, core.VersionKey{Ref: ref(p.Module)})
		return
	}
	a.file(w, r, feed, proxyRequest{Module: p.Module, Version: best, Kind: reqInfo})
}

func (a *Adapter) file(w http.ResponseWriter, r *http.Request, feed string, p proxyRequest) {
	ctx := r.Context()
	k := core.VersionKey{Ref: ref(p.Module), Version: p.Version}
	if CheckVersion(p.Module, p.Version) != nil {
		// Queries such as @v/master.info are never resolved: only canonical approved versions exist here.
		a.refuse(w, r, feed, k)
		return
	}
	name := fileName(p.Version, p.Kind)
	v, f, found, err := a.lookup(ctx, feed, k, name)
	if err != nil {
		a.fail(w, err)
		return
	}
	if !found {
		if a.cfg.Mode.IsShadow() {
			a.serveShadow(w, r, feed, k, name)
			return
		}
		a.refuse(w, r, feed, k)
		return
	}
	rec := core.PullRecord{At: a.deps.Now(), Feed: feed, VersionID: v.ID, Digest: f.Digest}
	if pr, ok := auth.PrincipalFrom(ctx); ok {
		rec.Client, rec.ClientDisplay = pr.Subject, pr.Display
	}
	if err := a.cfg.Fetcher.VerifyServe(ctx, v.ID, f.Digest); err != nil {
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
	rec.Served = true
	a.serve(w, r, rec, f, core.ZoneApproved, p.Kind == reqZip)
}

func (a *Adapter) lookup(ctx context.Context, feed string, k core.VersionKey, name string) (core.Version, core.VersionFile, bool, error) {
	vs, err := a.approved(ctx, feed, k.Ref.Name)
	if err != nil {
		return core.Version{}, core.VersionFile{}, false, err
	}
	i := slices.IndexFunc(vs, func(v core.Version) bool { return v.Name == k.Version })
	if i < 0 {
		return core.Version{}, core.VersionFile{}, false, nil
	}
	f, ok, err := a.fileOf(ctx, vs[i].ID, name)
	return vs[i], f, ok, err
}

func (a *Adapter) fileOf(ctx context.Context, id core.ID, name string) (core.VersionFile, bool, error) {
	files, err := a.deps.Catalog.ListFiles(ctx, id)
	if err != nil {
		return core.VersionFile{}, false, err
	}
	for _, f := range files {
		if f.Path == name {
			return f, true, nil
		}
	}
	return core.VersionFile{}, false, nil
}

func mediaType(name string) string {
	switch {
	case strings.HasSuffix(name, reqZip):
		return "application/zip"
	case strings.HasSuffix(name, reqInfo):
		return "application/json"
	}
	return "text/plain; charset=utf-8"
}

// serve writes the blob; approved zips redirect to a presigned URL when the blob store offers one.
func (a *Adapter) serve(w http.ResponseWriter, r *http.Request, rec core.PullRecord, f core.VersionFile, zone core.Zone, presign bool) {
	ctx := r.Context()
	if presign && zone == core.ZoneApproved {
		if u, err := a.deps.Blobs.PresignGet(ctx, f.Digest, presignTTL); err == nil {
			_ = a.deps.Catalog.LogPull(ctx, rec)
			http.Redirect(w, r, u, http.StatusFound)
			return
		}
	}
	rc, info, err := a.deps.Blobs.Get(ctx, zone, f.Digest)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer func() { _ = rc.Close() }()
	_ = a.deps.Catalog.LogPull(ctx, rec)
	w.Header().Set("Content-Type", mediaType(f.Path))
	w.Header().Set("X-Yardlock-Digest", string(f.Digest))
	blob.Serve(w, r, rc, info.Size)
}

// serveShadow pins an unapproved version, serves the file from quarantine and records a would-block.
func (a *Adapter) serveShadow(w http.ResponseWriter, r *http.Request, feed string, k core.VersionKey, name string) {
	ctx := r.Context()
	v, err := a.deps.Catalog.GetVersion(ctx, k)
	if err == nil && blocked.Denied(v.State) {
		a.refuse(w, r, feed, k)
		return
	}
	var f core.VersionFile
	ok := false
	if err == nil {
		// Files pinned by an earlier request are served as stored, without another upstream round.
		if f, ok, err = a.fileOf(ctx, v.ID, name); err != nil {
			a.fail(w, err)
			return
		}
		if ok {
			if _, err := a.deps.Blobs.Stat(ctx, f.Digest); err != nil {
				ok = false
			}
		}
	}
	if !ok {
		if _, err := a.FetchUpstream(ctx, k); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				a.NotFound(w, r, k, a.requestURL(feed, k))
				return
			}
			a.cfg.Logger.WarnContext(ctx, "shadow fetch", "key", k.String(), "err", err)
			a.fail(w, err)
			return
		}
		if v, err = a.deps.Catalog.GetVersion(ctx, k); err != nil {
			a.fail(w, err)
			return
		}
		if f, ok, err = a.fileOf(ctx, v.ID, name); err != nil || !ok {
			a.fail(w, errors.Join(core.ErrNotFound, err))
			return
		}
	}
	if err := a.cfg.Fetcher.VerifyServe(ctx, v.ID, f.Digest); err != nil {
		a.fail(w, err)
		return
	}
	bi, err := a.deps.Blobs.Stat(ctx, f.Digest)
	if err != nil {
		a.fail(w, err)
		return
	}
	rec := core.PullRecord{At: a.deps.Now(), Feed: feed, VersionID: v.ID, Digest: f.Digest, Served: true}
	if pr, ok := auth.PrincipalFrom(ctx); ok {
		rec.Client, rec.ClientDisplay = pr.Subject, pr.Display
	}
	blocked.Log(ctx, a.deps.Catalog, a.cfg.Logger, a.deps.Now(), feed, k, true)
	a.serve(w, r, rec, f, bi.Zone, false)
}

func (a *Adapter) requestURL(feed string, k core.VersionKey) string {
	if a.deps.RequestURL != nil {
		return a.deps.RequestURL(feed, k)
	}
	return blocked.RequestURL(a.cfg.BaseURL, feed, k)
}

func (a *Adapter) refuse(w http.ResponseWriter, r *http.Request, feed string, k core.VersionKey) {
	blocked.Log(r.Context(), a.deps.Catalog, a.cfg.Logger, a.deps.Now(), feed, k, false)
	a.NotFound(w, r, k, a.requestURL(feed, k))
}

// NotFound answers 404 so the go command can still try a shorter module path; it prints the plain-text body.
func (a *Adapter) NotFound(w http.ResponseWriter, _ *http.Request, k core.VersionKey, requestURL string) {
	if requestURL != "" {
		w.Header().Set("X-Yardlock-Request-URL", requestURL)
	}
	what := k.Ref.Name
	if k.Version != "" {
		what += "@" + k.Version
	}
	plain(w, http.StatusNotFound, fmt.Sprintf("yardlock: %s is not approved in this feed; request it at %s\n", what, requestURL))
}

func (a *Adapter) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, core.ErrNotFound) {
		plain(w, http.StatusNotFound, "not found\n")
		return
	}
	plain(w, http.StatusInternalServerError, "internal server error\n")
}

// sumdbProxy lets clients reach the configured checksum database through the gateway (GOPROXY /sumdb/ protocol),
// so GOSUMDB keeps working where sum.golang.org itself is not reachable.
func (a *Adapter) sumdbProxy(w http.ResponseWriter, r *http.Request, rest string) {
	name, path, _ := strings.Cut(rest, "/")
	if name != a.cfg.SumDB.Name {
		plain(w, http.StatusNotFound, "unknown checksum database\n")
		return
	}
	if path == "supported" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if path != "latest" && !strings.HasPrefix(path, "lookup/") && !strings.HasPrefix(path, "tile/") {
		plain(w, http.StatusNotFound, "not found\n")
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, a.cfg.SumDB.URL+"/"+path, nil)
	if err != nil {
		plain(w, http.StatusBadRequest, "bad checksum database path\n")
		return
	}
	resp, err := a.cfg.HTTP.Do(req)
	if err != nil {
		plain(w, http.StatusBadGateway, "checksum database unreachable\n")
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, maxSumDBBody))
}

// info is the JSON a GOPROXY serves for @v/<version>.info and @latest.
type info struct {
	Version string
	Time    time.Time
}

func parseInfo(b []byte) (info, error) {
	var i info
	if err := json.Unmarshal(b, &i); err != nil {
		return i, fmt.Errorf("%w: .info: %v", core.ErrUpstream, err)
	}
	return i, nil
}
