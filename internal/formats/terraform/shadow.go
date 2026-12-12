package terraform

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
)

var errDenied = errors.New("version rejected or revoked")

// shadowFiles returns the pinned files of an unapproved version, fetching them from upstream on first use.
// Signatures and checksums are verified by FetchUpstream and PutFiles refuses a digest that differs from an earlier pin.
func (a *Adapter) shadowFiles(r *http.Request, t target, ver string) (core.Version, []core.VersionFile, error) {
	ctx := r.Context()
	k := core.VersionKey{Ref: t.ref, Version: ver}
	if v, err := a.deps.Catalog.GetVersion(ctx, k); err == nil {
		if blocked.Denied(v.State) {
			return v, nil, errDenied
		}
		files, err := a.deps.Catalog.ListFiles(ctx, v.ID)
		if err != nil || len(files) > 0 {
			return v, files, err
		}
	} else if !errors.Is(err, core.ErrNotFound) {
		return core.Version{}, nil, err
	}
	uv, err := a.FetchUpstream(ctx, k)
	if err != nil {
		return core.Version{}, nil, err
	}
	if _, err := a.deps.Catalog.UpsertPackage(ctx, t.ref, a.cfg.Upstream.Base); err != nil {
		return core.Version{}, nil, err
	}
	v, err := a.deps.Catalog.DiscoverVersion(ctx, core.Version{Ref: t.ref, Name: ver})
	if err != nil {
		return v, nil, err
	}
	files := slices.Clone(uv.Files)
	for i := range files {
		files[i].VersionID = v.ID
	}
	return v, files, a.deps.Catalog.PutFiles(ctx, v.ID, files)
}

func (a *Adapter) shadowMetadata(w http.ResponseWriter, r *http.Request, t target, name string, approved []core.Version) {
	ctx := r.Context()
	if name == "index" {
		names := map[string]struct{}{}
		for _, v := range approved {
			names[v.Name] = struct{}{}
		}
		if a.cfg.Upstream != nil {
			vs, err := a.cfg.Upstream.ListVersions(ctx, namespaceOf(t), typeOf(t))
			if err != nil && !errors.Is(err, core.ErrNotFound) {
				a.fail(w, err)
				return
			}
			for _, v := range vs {
				names[v.Version] = struct{}{}
			}
		}
		if len(names) == 0 {
			a.refuse(w, r, t, "")
			return
		}
		out := make(map[string]struct{}, len(names))
		for n := range names {
			out[n] = struct{}{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"versions": out})
		return
	}
	for _, v := range approved {
		if v.Name == name {
			a.versionJSON(w, r, t, v)
			return
		}
	}
	if a.cfg.Upstream == nil {
		a.NotFound(w, r, core.VersionKey{Ref: t.ref, Version: name}, a.requestURL(t, name))
		return
	}
	v, files, err := a.shadowFiles(r, t, name)
	if errors.Is(err, errDenied) {
		a.refuse(w, r, t, name)
		return
	}
	if errors.Is(err, core.ErrNotFound) {
		a.NotFound(w, r, core.VersionKey{Ref: t.ref, Version: name}, a.requestURL(t, name))
		return
	}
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
		h1, err := a.h1Of(ctx, f)
		if err != nil {
			a.fail(w, err)
			return
		}
		archives[platform] = archiveEntry{URL: "archives/" + url.PathEscape(f.Path), Hashes: []string{"zh:" + zh, h1}}
	}
	if len(archives) == 0 {
		a.NotFound(w, r, core.VersionKey{Ref: t.ref, Version: name}, a.requestURL(t, name))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"archives": archives})
}

func (a *Adapter) shadowArchive(w http.ResponseWriter, r *http.Request, t target, ver, filename string) {
	ctx := r.Context()
	k := core.VersionKey{Ref: t.ref, Version: ver}
	if a.cfg.Upstream == nil {
		a.NotFound(w, r, k, a.requestURL(t, ver))
		return
	}
	v, files, err := a.shadowFiles(r, t, ver)
	if errors.Is(err, errDenied) {
		a.refuse(w, r, t, ver)
		return
	}
	if errors.Is(err, core.ErrNotFound) {
		a.NotFound(w, r, k, a.requestURL(t, ver))
		return
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	for _, f := range files {
		if f.Path != filename {
			continue
		}
		rc, info, err := a.deps.Blobs.Get(ctx, core.ZoneQuarantine, f.Digest)
		if err != nil {
			a.fail(w, err)
			return
		}
		defer func() { _ = rc.Close() }()
		rec := core.PullRecord{At: a.deps.Now(), Feed: t.feed, VersionID: v.ID, Digest: f.Digest, Served: true}
		if p, ok := auth.PrincipalFrom(ctx); ok {
			rec.Client, rec.ClientDisplay = p.Subject, p.Display
		}
		_ = a.deps.Catalog.LogPull(ctx, rec)
		blocked.Log(ctx, a.deps.Catalog, nil, a.deps.Now(), t.feed, k, true)
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Length", fmt.Sprint(info.Size))
		if r.Method != http.MethodHead {
			_, _ = io.Copy(w, rc)
		}
		return
	}
	a.NotFound(w, r, k, a.requestURL(t, ver))
}

func namespaceOf(t target) string { ns, _, _ := strings.Cut(t.ref.Name, "/"); return ns }

func typeOf(t target) string { _, typ, _ := strings.Cut(t.ref.Name, "/"); return typ }
