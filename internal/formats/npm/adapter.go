package npm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
)

const (
	abbreviatedType = "application/vnd.npm.install-v1+json"
	headerRequest   = "X-Yardlock-Request-URL"
)

type Config struct {
	// Upstream is the registry base URL; empty means registry.npmjs.org.
	Upstream string
	// BaseURL is Yardlock's public URL, used for rewritten tarball URLs and request hints.
	BaseURL string
	Client  *Client
	Logger  *slog.Logger
	// Keys are the pinned registry signing keys (from /-/npm/v1/keys).
	Keys []RegistryKey
	// AllowUnsigned accepts versions without dist.signatures; integrity is still enforced.
	AllowUnsigned bool
	// Pinning overrides the pinning.Fetcher config; Catalog, Blobs and Audit default to the adapter deps.
	Pinning pinning.Config
	// Provenance, when set, stores the verified packument version entry and registry keys of each fetched version.
	Provenance core.ProvenanceRecorder
	// StoredProvenance, when set, makes approved versions serve the packument entry stored at ingest
	// instead of the live upstream one; the live packument then only drives discovery, dist-tags and time.
	StoredProvenance ProvenanceLister
	// Mode is blocked.Enforce (default) or blocked.Shadow: shadow fetches unapproved versions
	// through the pinning path, serves them and records would-block entries.
	Mode blocked.Mode
}

// Adapter serves filtered npm metadata and approved tarballs.
type Adapter struct {
	deps core.AdapterDeps
	cfg  Config
	cl   *Client
	log  *slog.Logger

	pinned *pinnedStore

	once  sync.Once
	rt    *runtime
	rtErr error

	mu         sync.Mutex
	discovered map[string]string // package -> upstream ETag already recorded
}

var _ core.FormatAdapter = (*Adapter)(nil)

func New(deps core.AdapterDeps, cfg Config) *Adapter {
	cl := cfg.Client
	if cl == nil {
		cl = NewClient(cfg.Upstream)
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	a := &Adapter{deps: deps, cfg: cfg, cl: cl, log: log, discovered: map[string]string{}}
	if cfg.StoredProvenance != nil {
		a.pinned = newPinnedStore(cfg.StoredProvenance, deps.Blobs)
	}
	return a
}

func (a *Adapter) Format() core.Format { return core.FormatNPM }

// Mount registers "/{feed}/npm/..." routes; scoped names arrive as "@scope/name" or "@scope%2fname".
func (a *Adapter) Mount(r core.Router) {
	r.Handle("/{feed}/npm/{package}", http.HandlerFunc(a.servePackage))
	r.Handle("/{feed}/npm/{scope}/{name}", http.HandlerFunc(a.servePackage))
	r.Handle("/{feed}/npm/{package}/-/{file}", http.HandlerFunc(a.serveTarball))
	r.Handle("/{feed}/npm/{scope}/{name}/-/{file}", http.HandlerFunc(a.serveTarball))
}

func (a *Adapter) FilterMetadata(_ context.Context, feed string, ref core.PackageRef, upstream []byte, approved []core.Version) ([]byte, error) {
	if feed == "" {
		return nil, fmt.Errorf("%w: npm FilterMetadata needs a feed", core.ErrInvalid)
	}
	return Filter(a.cfg.BaseURL, feed, ref.Name, upstream, approved)
}

func (a *Adapter) NotFound(w http.ResponseWriter, r *http.Request, k core.VersionKey, requestURL string) {
	msg := "Not found"
	switch {
	case k.Version != "":
		msg = fmt.Sprintf("version %s of %s is not approved in this feed", k.Version, k.Ref.Name)
	case k.Ref.Name != "":
		msg = fmt.Sprintf("no approved version of %s in this feed", k.Ref.Name)
	}
	body := map[string]string{}
	if requestURL != "" {
		body["request_url"] = requestURL
		msg += "; request it at " + requestURL
		w.Header().Set(headerRequest, requestURL)
	}
	body["error"] = msg
	writeJSON(w, http.StatusNotFound, "application/json", mustJSON(body))
}

// refuse answers a not-approved request and records it.
func (a *Adapter) refuse(w http.ResponseWriter, r *http.Request, feed string, k core.VersionKey) {
	blocked.Log(r.Context(), a.deps.Catalog, a.log, a.deps.Now(), feed, k, false)
	a.NotFound(w, r, k, a.requestURL(feed, k))
}

func (a *Adapter) requestURL(feed string, k core.VersionKey) string {
	if a.deps.RequestURL != nil {
		return a.deps.RequestURL(feed, k)
	}
	return blocked.RequestURL(a.cfg.BaseURL, feed, k)
}

func (a *Adapter) servePackage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	feed := r.PathValue("feed")
	name, ok := packageName(r)
	if !ok {
		a.NotFound(w, r, core.VersionKey{}, "")
		return
	}
	ref := core.PackageRef{Format: core.FormatNPM, Name: name}
	k := core.VersionKey{Ref: ref}
	ctx := r.Context()

	if _, err := a.deps.Catalog.GetFeed(ctx, feed); err != nil {
		if errors.Is(err, core.ErrNotFound) {
			a.NotFound(w, r, core.VersionKey{}, "")
			return
		}
		a.fail(w, err)
		return
	}
	body, etag, upErr := a.cl.Packument(ctx, name)
	var pkg core.Package
	var err error
	switch {
	case upErr == nil:
		pkg, err = a.record(ctx, ref, body, etag)
	case errors.Is(upErr, core.ErrNotFound):
		a.refuse(w, r, feed, k)
		return
	case errors.Is(upErr, core.ErrInvalid):
		err = upErr
	default:
		// Upstream down or slow: approved versions are still served from what was stored at ingest.
		a.log.Warn("npm: upstream packument unavailable, serving stored metadata", "package", name, "err", upErr)
		body = a.cl.Cached(name)
		if pkg, err = a.deps.Catalog.GetPackage(ctx, ref); errors.Is(err, core.ErrNotFound) {
			err = upErr
		}
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	approved, err := a.deps.Catalog.ApprovedVersions(ctx, feed, pkg.ID, a.deps.Now())
	if err != nil {
		a.fail(w, err)
		return
	}
	if a.cfg.Mode.IsShadow() {
		if approved, err = a.allVersions(ctx, pkg.ID); err != nil {
			a.fail(w, err)
			return
		}
	}
	if len(approved) == 0 {
		a.refuse(w, r, feed, k)
		return
	}
	var served []byte
	if body != nil {
		served, err = a.pin(ctx, name, body, approved)
	} else {
		served, err = a.storedPackument(ctx, name, pkg.ID, approved, upErr)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	out, err := a.FilterMetadata(ctx, feed, ref, served, approved)
	if err == nil && acceptsAbbreviated(r) {
		out, err = Abbreviate(out)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	ct := "application/json"
	if acceptsAbbreviated(r) {
		ct = abbreviatedType
	}
	sum := sha256.Sum256(out)
	tag := `"` + hex.EncodeToString(sum[:16]) + `"`
	w.Header().Set("ETag", tag)
	w.Header().Set("Vary", "Accept")
	w.Header().Set("Cache-Control", "private, no-cache")
	if r.Header.Get("If-None-Match") == tag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeJSON(w, http.StatusOK, ct, out)
}

func acceptsAbbreviated(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), abbreviatedType)
}

func packageName(r *http.Request) (string, bool) {
	name := r.PathValue("package")
	if scope := r.PathValue("scope"); scope != "" {
		name = scope + "/" + r.PathValue("name")
	}
	if u, err := url.PathUnescape(name); err == nil {
		name = u
	}
	if strings.Contains(name, "/") && !strings.HasPrefix(name, "@") {
		return "", false
	}
	return name, ValidName(name)
}

// Discover records k in the catalog when the upstream registry publishes it, so a version no client has fetched
// yet (a lockfile request, the web form, an agent) can be requested; it downloads no tarball (the fetch job does,
// with signature and integrity checks).
func (a *Adapter) Discover(ctx context.Context, k core.VersionKey) (core.Version, error) {
	if !ValidName(k.Ref.Name) || k.Version == "" {
		return core.Version{}, fmt.Errorf("%w: npm package %q version %q", core.ErrInvalid, k.Ref.Name, k.Version)
	}
	body, etag, err := a.cl.Packument(ctx, k.Ref.Name)
	if err != nil {
		return core.Version{}, err
	}
	var doc struct {
		Versions map[string]json.RawMessage `json:"versions"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return core.Version{}, fmt.Errorf("%w: packument: %v", core.ErrUpstream, err)
	}
	if _, ok := doc.Versions[k.Version]; !ok {
		return core.Version{}, fmt.Errorf("%w: %s is not published upstream", core.ErrNotFound, k)
	}
	if _, err := a.record(ctx, k.Ref, body, etag); err != nil {
		return core.Version{}, err
	}
	return a.deps.Catalog.GetVersion(ctx, k)
}

// record registers the package and its upstream versions as discovered; it never approves anything.
func (a *Adapter) record(ctx context.Context, ref core.PackageRef, body []byte, etag string) (core.Package, error) {
	upstream := a.cl.Base
	pkg, err := a.deps.Catalog.UpsertPackage(ctx, ref, upstream)
	if err != nil {
		return pkg, err
	}
	a.mu.Lock()
	done := etag != "" && a.discovered[ref.Name] == etag
	a.mu.Unlock()
	if done {
		return pkg, nil
	}
	var doc struct {
		Versions map[string]json.RawMessage `json:"versions"`
		Time     map[string]string          `json:"time"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return pkg, fmt.Errorf("%w: packument: %v", core.ErrUpstream, err)
	}
	for v := range doc.Versions {
		cv := core.Version{PackageID: pkg.ID, Ref: ref, Name: v}
		if t, err := time.Parse(time.RFC3339, doc.Time[v]); err == nil {
			cv.UpstreamPublishedAt = &t
		}
		if _, err := a.deps.Catalog.DiscoverVersion(ctx, cv); err != nil {
			return pkg, err
		}
	}
	if etag != "" {
		a.mu.Lock()
		a.discovered[ref.Name] = etag
		a.mu.Unlock()
	}
	return pkg, nil
}

func (a *Adapter) fail(w http.ResponseWriter, err error) {
	a.log.Error("npm metadata", "err", err)
	status := http.StatusInternalServerError
	if errors.Is(err, core.ErrUpstream) || errors.Is(err, ErrTooLarge) {
		status = http.StatusBadGateway
	}
	writeJSON(w, status, "application/json", mustJSON(map[string]string{"error": http.StatusText(status)}))
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func writeJSON(w http.ResponseWriter, status int, ct string, body []byte) {
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (a *Adapter) allVersions(ctx context.Context, pkgID core.ID) ([]core.Version, error) {
	var out []core.Version
	cursor := ""
	for {
		vs, next, err := a.deps.Catalog.ListVersions(ctx, core.VersionFilter{PackageID: pkgID, Page: core.Page{Limit: 200, Cursor: cursor}})
		if err != nil {
			return nil, err
		}
		out = append(out, vs...)
		if next == "" {
			return out, nil
		}
		cursor = next
	}
}
