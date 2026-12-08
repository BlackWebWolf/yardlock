// Package oci serves the read side of the OCI Distribution Spec v1.1 at the host root.
//
// The feed is the first element of the repository name: "/v2/prod/ghcr.io/org/app/manifests/1.0".
// Authentication follows the Docker token spec (see WithAuth).
//
// Naming below the feed: a client repository "ghcr.io/org/app" maps to package "ghcr.io/org/app"; a name whose
// first element has no dot or colon is a Docker Hub repository ("alpine" -> "docker.io/library/alpine").
//
// Tags are mutable aliases. A tag whose CURRENT digest is not approved in the feed is hidden from
// tags/list and answers 404 MANIFEST_UNKNOWN with the request URL of the new digest. The older
// approved digest is not served under the tag: the catalog keeps one digest per tag, and a
// silently stale tag is worse than a visible refusal. Pulls by digest keep working.
//
// An approved image index serves its child manifests and their blobs.
package oci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const (
	maxIndexSize  = 4 << 20
	maxIndexDepth = 4
	maxPageSize   = 1000
)

// TagSource lists every tag of a package; core.Catalog has no such method yet.
type TagSource interface {
	ListAliases(ctx context.Context, packageID core.ID) ([]core.VersionAlias, error)
}

type Option func(*Adapter)

// WithPresign redirects blob GETs to a presigned URL when the store supports it.
func WithPresign(ttl time.Duration) Option { return func(a *Adapter) { a.presignTTL = ttl } }

func WithLogger(l *slog.Logger) Option { return func(a *Adapter) { a.log = l } }

type Adapter struct {
	deps       core.AdapterDeps
	tags       TagSource
	presignTTL time.Duration
	log        *slog.Logger
	up         *Upstream
	fetcher    Fetcher
	auth       *AuthConfig
}

var _ core.FormatAdapter = (*Adapter)(nil)

// New builds the adapter; tags defaults to deps.Catalog when that implements TagSource.
func New(deps core.AdapterDeps, tags TagSource, opts ...Option) *Adapter {
	a := &Adapter{deps: deps, tags: tags, log: slog.Default()}
	if a.tags == nil {
		a.tags, _ = deps.Catalog.(TagSource)
	}
	if a.deps.Now == nil {
		a.deps.Now = time.Now
	}
	for _, o := range opts {
		o(a)
	}
	return a
}

func (*Adapter) Format() core.Format { return core.FormatOCI }

// Mount registers the registry at the host root: clients always request "/v2/...".
func (a *Adapter) Mount(r core.Router) {
	r.Handle("/v2", http.HandlerFunc(a.serve))
	r.Handle("/v2/", http.HandlerFunc(a.serve))
	r.Handle("/v2/*", http.HandlerFunc(a.serve))
}

// FilterMetadata is not used: tag lists are rendered from the catalog per request.
func (*Adapter) FilterMetadata(context.Context, string, core.PackageRef, []byte, []core.Version) ([]byte, error) {
	return nil, fmt.Errorf("%w: oci metadata is rendered from the catalog", core.ErrInvalid)
}

func (*Adapter) NotFound(w http.ResponseWriter, _ *http.Request, _ core.VersionKey, requestURL string) {
	writeError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "not approved in this feed", requestURL)
}

type ociError struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Detail  map[string]any `json:"detail,omitempty"`
}

func writeError(w http.ResponseWriter, status int, code, msg, requestURL string) {
	e := ociError{Code: code, Message: msg}
	if requestURL != "" {
		e.Detail = map[string]any{"request_url": requestURL}
		w.Header().Set("X-Yardlock-Request-URL", requestURL)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []ociError{e}})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// route returns the registry path below "/v2/".
func route(r *http.Request) (string, bool) {
	p := r.URL.Path
	if p == "/v2" {
		return "", true
	}
	return strings.CutPrefix(p, "/v2/")
}

// splitName separates the feed (first element) from the repository name.
func splitName(name string) (feed, repo string, ok bool) {
	feed, repo, ok = strings.Cut(name, "/")
	return feed, repo, ok && feed != "" && repo != ""
}

func (a *Adapter) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	rest, ok := route(r)
	if !ok {
		writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "not found", "")
		return
	}
	if rest == "token" {
		a.token(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusForbidden, "DENIED", "registry is read-only", "")
		return
	}
	if rest == "" {
		if a.authorize(w, r, "", false) {
			writeJSON(w, map[string]any{})
		}
		return
	}
	if rest == "_catalog" {
		if a.authorize(w, r, "", true) {
			a.catalog(w, r)
		}
		return
	}
	segs := strings.Split(rest, "/")
	n := len(segs)
	if n < 3 {
		writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "unsupported path", "")
		return
	}
	kind, ref, full := segs[n-2], segs[n-1], strings.Join(segs[:n-2], "/")
	if kind != "tags" && kind != "manifests" && kind != "blobs" || kind == "tags" && ref != "list" {
		writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "unsupported path", "")
		return
	}
	if !a.authorize(w, r, full, false) {
		return
	}
	feedName, name, ok := splitName(full)
	if !ok {
		writeError(w, http.StatusBadRequest, "NAME_INVALID", "repository name must be {feed}/{repo}", "")
		return
	}
	feed, err := a.deps.Catalog.GetFeed(r.Context(), feedName)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "unknown feed", "")
			return
		}
		a.fail(w, r, err)
		return
	}
	switch kind {
	case "tags":
		a.tagList(w, r, feed, name)
	case "manifests":
		a.manifest(w, r, feed, name, ref)
	default:
		a.blob(w, r, feed, name, ref)
	}
}

func (a *Adapter) fail(w http.ResponseWriter, r *http.Request, err error) {
	a.log.ErrorContext(r.Context(), "oci request failed", "path", r.URL.Path, "err", err)
	writeError(w, http.StatusInternalServerError, "UNKNOWN", "internal error", "")
}

func (a *Adapter) requestURL(feed string, ref core.PackageRef, version string) string {
	if a.deps.RequestURL == nil {
		return ""
	}
	return a.deps.RequestURL(feed, core.VersionKey{Ref: ref, Version: version})
}

// repo resolves a client name to its package; it writes the error response when absent.
func (a *Adapter) repo(w http.ResponseWriter, r *http.Request, feed core.Feed, name, reference string) (core.Package, bool) {
	canon, ok := canonicalName(name)
	if !ok {
		writeError(w, http.StatusBadRequest, "NAME_INVALID", "invalid repository name", "")
		return core.Package{}, false
	}
	pkg, err := a.deps.Catalog.GetPackage(r.Context(), ociRef(canon))
	switch {
	case errors.Is(err, core.ErrNotFound):
		writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository not approved in this feed", a.requestURL(feed.Name, ociRef(canon), reference))
		return core.Package{}, false
	case err != nil:
		a.fail(w, r, err)
		return core.Package{}, false
	}
	return pkg, true
}

func (a *Adapter) approved(ctx context.Context, feed string, pkgID core.ID) ([]core.Version, error) {
	return a.deps.Catalog.ApprovedVersions(ctx, feed, pkgID, a.deps.Now())
}

// paginate applies the n and last query parameters to a sorted copy of items.
func paginate(r *http.Request, items []string) (out []string, next string, err error) {
	sort.Strings(items)
	if last := r.URL.Query().Get("last"); last != "" {
		i, _ := slices.BinarySearch(items, last)
		for i < len(items) && items[i] <= last {
			i++
		}
		items = items[i:]
	}
	n := min(len(items), maxPageSize)
	if s := r.URL.Query().Get("n"); s != "" {
		limit, perr := strconv.Atoi(s)
		if perr != nil || limit < 0 {
			return nil, "", fmt.Errorf("invalid n %q", s)
		}
		n = min(n, limit)
	}
	if n < len(items) && n > 0 {
		next = items[n-1]
	}
	return items[:n], next, nil
}

func linkNext(w http.ResponseWriter, r *http.Request, last string) {
	if last == "" {
		return
	}
	q := r.URL.Query()
	q.Set("last", last)
	u := url.URL{Path: r.URL.Path, RawQuery: q.Encode()}
	w.Header().Set("Link", `<`+u.String()+`>; rel="next"`)
}

func (a *Adapter) tagList(w http.ResponseWriter, r *http.Request, feed core.Feed, name string) {
	pkg, ok := a.repo(w, r, feed, name, "")
	if !ok {
		return
	}
	if a.tags == nil {
		writeError(w, http.StatusNotImplemented, "UNSUPPORTED", "tag listing unavailable", "")
		return
	}
	approved, err := a.approved(r.Context(), feed.Name, pkg.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if len(approved) == 0 {
		writeError(w, http.StatusNotFound, "NAME_UNKNOWN", "no approved images", a.requestURL(feed.Name, pkg.Ref, ""))
		return
	}
	ids := map[core.ID]bool{}
	for _, v := range approved {
		ids[v.ID] = true
	}
	tagRows, err := a.tags.ListAliases(r.Context(), pkg.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	tags := []string{}
	for _, t := range tagRows {
		if ids[t.VersionID] {
			tags = append(tags, t.Alias)
		}
	}
	out, next, perr := paginate(r, tags)
	if perr != nil {
		writeError(w, http.StatusBadRequest, "PAGINATION_NUMBER_INVALID", perr.Error(), "")
		return
	}
	linkNext(w, r, next)
	writeJSON(w, map[string]any{"name": feed.Name + "/" + name, "tags": out})
}

func (a *Adapter) catalog(w http.ResponseWriter, r *http.Request) {
	feeds, err := a.deps.Catalog.ListFeeds(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	names := []string{}
	cursor := ""
	for {
		pkgs, next, err := a.deps.Catalog.SearchPackages(r.Context(), core.PackageFilter{Format: core.FormatOCI, Page: core.Page{Limit: 200, Cursor: cursor}})
		if err != nil {
			a.fail(w, r, err)
			return
		}
		for _, p := range pkgs {
			for _, f := range feeds {
				vs, err := a.approved(r.Context(), f.Name, p.ID)
				if err != nil {
					a.fail(w, r, err)
					return
				}
				if len(vs) > 0 {
					names = append(names, f.Name+"/"+clientName(p.Ref.Name))
				}
			}
		}
		if next == "" {
			break
		}
		cursor = next
	}
	out, next, perr := paginate(r, names)
	if perr != nil {
		writeError(w, http.StatusBadRequest, "PAGINATION_NUMBER_INVALID", perr.Error(), "")
		return
	}
	linkNext(w, r, next)
	writeJSON(w, map[string]any{"repositories": out})
}

// view answers "is this digest servable in this repository" for one request.
type view struct {
	a        *Adapter
	pkg      core.Package
	approved []core.Version
	expanded bool
	// manifests maps every servable manifest digest to its media type; blobs holds every servable blob.
	manifests map[core.Digest]string
	blobs     map[core.Digest]struct{}
}

func (a *Adapter) newView(ctx context.Context, feed string, pkg core.Package) (*view, error) {
	vs, err := a.approved(ctx, feed, pkg.ID)
	if err != nil {
		return nil, err
	}
	return &view{a: a, pkg: pkg, approved: vs, manifests: map[core.Digest]string{}, blobs: map[core.Digest]struct{}{}}, nil
}

func (v *view) has(id core.ID) bool {
	return slices.ContainsFunc(v.approved, func(x core.Version) bool { return x.ID == id })
}

// expand collects the manifests and blobs of every approved version, descending into indexes.
func (v *view) expand(ctx context.Context) error {
	if v.expanded {
		return nil
	}
	cat := v.a.deps.Catalog
	for _, ver := range v.approved {
		files, err := cat.ListFiles(ctx, ver.ID)
		if err != nil {
			return err
		}
		root := core.Digest(ver.Name)
		mt := ""
		for _, f := range files {
			v.blobs[f.Digest] = struct{}{}
			if f.Digest == root {
				mt = f.MediaType
			}
		}
		v.blobs[root] = struct{}{}
		v.manifests[root] = mt
		if err := v.walk(ctx, root, mt, 0); err != nil {
			return err
		}
	}
	v.expanded = true
	return nil
}

func (v *view) walk(ctx context.Context, d core.Digest, mt string, depth int) error {
	if !types.MediaType(mt).IsIndex() || depth >= maxIndexDepth {
		return nil
	}
	rc, _, err := v.a.deps.Blobs.Get(ctx, core.ZoneApproved, d)
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	idx, err := v1.ParseIndexManifest(io.LimitReader(rc, maxIndexSize))
	if err != nil {
		return nil
	}
	for _, desc := range idx.Manifests {
		cd := core.Digest(desc.Digest.String())
		v.manifests[cd] = string(desc.MediaType)
		v.blobs[cd] = struct{}{}
		child, err := v.a.deps.Catalog.GetVersion(ctx, core.VersionKey{Ref: v.pkg.Ref, Version: string(cd)})
		switch {
		case err == nil:
			files, err := v.a.deps.Catalog.ListFiles(ctx, child.ID)
			if err != nil {
				return err
			}
			for _, f := range files {
				v.blobs[f.Digest] = struct{}{}
			}
		case !errors.Is(err, core.ErrNotFound):
			return err
		}
		if err := v.walk(ctx, cd, string(desc.MediaType), depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (v *view) manifest(ctx context.Context, d core.Digest) (mediaType string, ok bool, err error) {
	if err := v.expand(ctx); err != nil {
		return "", false, err
	}
	mt, ok := v.manifests[d]
	return mt, ok, nil
}

func (v *view) blob(ctx context.Context, d core.Digest) (bool, error) {
	if err := v.expand(ctx); err != nil {
		return false, err
	}
	_, ok := v.blobs[d]
	return ok, nil
}

func parseDigest(s string) (core.Digest, bool) {
	h, err := v1.NewHash(s)
	if err != nil || h.Algorithm != "sha256" {
		return "", false
	}
	return core.Digest(h.String()), true
}

func (a *Adapter) logPull(ctx context.Context, feed string, v core.Version, served bool) {
	err := a.deps.Catalog.LogPull(ctx, core.PullRecord{At: a.deps.Now(), Feed: feed, VersionID: v.ID, Digest: core.Digest(v.Name), Served: served})
	if err != nil {
		a.log.WarnContext(ctx, "log pull", "err", err)
	}
}

func (a *Adapter) manifest(w http.ResponseWriter, r *http.Request, feed core.Feed, name, reference string) {
	ctx := r.Context()
	if _, isDigest := parseDigest(reference); !isDigest && (strings.Contains(reference, ":") || !tagRe.MatchString(reference)) {
		writeError(w, http.StatusBadRequest, "MANIFEST_INVALID", "invalid reference", "")
		return
	}
	pkg, ok := a.repo(w, r, feed, name, reference)
	if !ok {
		return
	}
	vw, err := a.newView(ctx, feed.Name, pkg)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	deny := func(version string, known core.Version) {
		if known.ID != 0 && r.Method == http.MethodGet {
			a.logPull(ctx, feed.Name, known, false)
		}
		writeError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest not approved in this feed", a.requestURL(feed.Name, pkg.Ref, version))
	}

	var digest core.Digest
	var mt string
	var known core.Version
	if d, isDigest := parseDigest(reference); isDigest {
		digest = d
		known, err = a.deps.Catalog.GetVersion(ctx, core.VersionKey{Ref: pkg.Ref, Version: string(d)})
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			a.fail(w, r, err)
			return
		}
		if mt, ok, err = vw.manifest(ctx, d); err != nil {
			a.fail(w, r, err)
			return
		} else if !ok {
			deny(string(d), known)
			return
		}
	} else {
		known, err = a.deps.Catalog.ResolveAlias(ctx, pkg.ID, reference)
		if errors.Is(err, core.ErrNotFound) {
			deny(reference, core.Version{})
			return
		}
		if err != nil {
			a.fail(w, r, err)
			return
		}
		if !vw.has(known.ID) {
			deny(known.Name, known)
			return
		}
		digest = core.Digest(known.Name)
		if mt, _, err = vw.manifest(ctx, digest); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	rc, info, err := a.deps.Blobs.Get(ctx, core.ZoneApproved, digest)
	if errors.Is(err, core.ErrNotFound) {
		writeError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest not yet promoted", "")
		return
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	defer func() { _ = rc.Close() }()
	if mt == "" {
		mt = string(types.OCIManifestSchema1)
	}
	h := w.Header()
	h.Set("Content-Type", mt)
	h.Set("Docker-Content-Digest", string(digest))
	h.Set("Content-Length", strconv.FormatInt(info.Size, 10))
	h.Set("Etag", `"`+string(digest)+`"`)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = io.Copy(w, rc)
		if known.ID != 0 {
			a.logPull(ctx, feed.Name, known, true)
		}
	}
}

func (a *Adapter) blob(w http.ResponseWriter, r *http.Request, feed core.Feed, name, reference string) {
	ctx := r.Context()
	d, isDigest := parseDigest(reference)
	if !isDigest {
		writeError(w, http.StatusBadRequest, "DIGEST_INVALID", "invalid digest", "")
		return
	}
	pkg, ok := a.repo(w, r, feed, name, reference)
	if !ok {
		return
	}
	vw, err := a.newView(ctx, feed.Name, pkg)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if ok, err = vw.blob(ctx, d); err != nil {
		a.fail(w, r, err)
		return
	} else if !ok {
		writeError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob not part of an approved image", a.requestURL(feed.Name, pkg.Ref, string(d)))
		return
	}
	if a.presignTTL > 0 && r.Method == http.MethodGet {
		if u, perr := a.deps.Blobs.PresignGet(ctx, d, a.presignTTL); perr == nil {
			w.Header().Set("Docker-Content-Digest", string(d))
			http.Redirect(w, r, u, http.StatusTemporaryRedirect)
			return
		}
	}
	rc, info, err := a.deps.Blobs.Get(ctx, core.ZoneApproved, d)
	if errors.Is(err, core.ErrNotFound) {
		writeError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob not yet promoted", "")
		return
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	defer func() { _ = rc.Close() }()
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Docker-Content-Digest", string(d))
	if rs, seekable := rc.(io.ReadSeeker); seekable {
		http.ServeContent(w, r, "", time.Time{}, rs)
		return
	}
	h.Set("Content-Length", strconv.FormatInt(info.Size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = io.Copy(w, rc)
	}
}
