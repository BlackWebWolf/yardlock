package api

import (
	"context"
	"slices"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// enricher adds Version.feeds, aliases, tags, display_version, the OCI structure and last_pulled; the
// feed-name map is loaded once per response.
type enricher struct {
	a     *API
	ctx   context.Context
	names map[core.ID]string
	pulls map[core.ID]core.PullSummary
	meta  map[core.ID]catalog.VersionMeta
	aps   map[core.ID][]core.FeedApproval
}

// preload fetches last_pulled and the OCI structure of ids in one query each.
func (e *enricher) preload(ids []core.ID) error {
	if err := e.preloadPulls(ids); err != nil {
		return err
	}
	return e.preloadMeta(ids)
}

func (e *enricher) preloadMeta(ids []core.ID) error {
	if e.a.meta == nil {
		return nil
	}
	m, err := e.a.meta.VersionMeta(e.ctx, ids)
	if err != nil {
		return err
	}
	if e.meta == nil {
		e.meta = map[core.ID]catalog.VersionMeta{}
	}
	for _, id := range ids {
		e.meta[id] = m[id]
	}
	return nil
}

func (e *enricher) versionMeta(id core.ID) (catalog.VersionMeta, error) {
	if m, ok := e.meta[id]; ok || e.a.meta == nil {
		return m, nil
	}
	if err := e.preloadMeta([]core.ID{id}); err != nil {
		return catalog.VersionMeta{}, err
	}
	return e.meta[id], nil
}

// preloadPulls fetches last_pulled for ids in one query; versions not preloaded are looked up one by one.
func (e *enricher) preloadPulls(ids []core.ID) error {
	m, err := e.a.cat.LastPulled(e.ctx, ids)
	if err != nil {
		return err
	}
	if e.pulls == nil {
		e.pulls = map[core.ID]core.PullSummary{}
	}
	for _, id := range ids {
		if p, ok := m[id]; ok {
			e.pulls[id] = p
		} else {
			e.pulls[id] = core.PullSummary{}
		}
	}
	return nil
}

func (e *enricher) lastPulled(id core.ID) (any, error) {
	p, ok := e.pulls[id]
	if !ok {
		if err := e.preloadPulls([]core.ID{id}); err != nil {
			return nil, err
		}
		p = e.pulls[id]
	}
	if p.At.IsZero() {
		return nil, nil
	}
	out := map[string]any{"at": p.At.UTC(), "feed": p.Feed, "principal": nil}
	if p.Principal != "" {
		out["principal"] = p.Principal
	}
	return out, nil
}

func (a *API) enricher(ctx context.Context) *enricher { return &enricher{a: a, ctx: ctx} }

func (e *enricher) feedName(id core.ID) (string, error) {
	if e.names == nil {
		feeds, err := e.a.cat.ListFeeds(e.ctx)
		if err != nil {
			return "", err
		}
		e.names = feedNames(feeds)
	}
	return e.names[id], nil
}

func (e *enricher) version(v core.Version) (map[string]any, error) {
	out := versionView(v)
	aps, err := e.a.cat.FeedApprovals(e.ctx, v.ID)
	if err != nil {
		return nil, err
	}
	if e.aps == nil {
		e.aps = map[core.ID][]core.FeedApproval{}
	}
	e.aps[v.ID] = aps
	feeds := make([]map[string]any, 0, len(aps))
	for _, ap := range aps {
		name := ap.FeedName
		if name == "" {
			if name, err = e.feedName(ap.FeedID); err != nil {
				return nil, err
			}
		}
		m := map[string]any{"feed": name, "approved_at": ap.ApprovedAt.UTC(), "promoted_from": nil,
			"revoked_at": nullTime(ap.RevokedAt), "active": ap.Active()}
		if ap.PromotedFrom != nil {
			if m["promoted_from"], err = e.feedName(*ap.PromotedFrom); err != nil {
				return nil, err
			}
		}
		feeds = append(feeds, m)
	}
	als, err := e.a.cat.ListAliases(e.ctx, v.PackageID)
	if err != nil {
		return nil, err
	}
	aliases := []string{}
	for _, al := range als {
		if al.VersionID == v.ID {
			aliases = append(aliases, al.Alias)
		}
	}
	slices.Sort(aliases)
	out["feeds"], out["aliases"], out["tags"] = feeds, aliases, slices.Clone(aliases)
	out["display_version"] = displayVersion(v, aliases)
	meta, err := e.versionMeta(v.ID)
	if err != nil {
		return nil, err
	}
	structureView(out, v, meta)
	if out["last_pulled"], err = e.lastPulled(v.ID); err != nil {
		return nil, err
	}
	return out, nil
}

// displayVersion is the first tag of an OCI digest, else its short digest; other formats use the version.
func displayVersion(v core.Version, tags []string) string {
	if v.Ref.Format != core.FormatOCI {
		return v.Name
	}
	if len(tags) > 0 {
		return tags[0]
	}
	algo, hex, ok := strings.Cut(v.Name, ":")
	if !ok || len(hex) <= 12 {
		return v.Name
	}
	return algo + ":" + hex[:12]
}

// structureView adds platforms, parent_id and published_at. Docker attestation manifests
// (platform unknown/unknown) are index children but not platforms.
func structureView(out map[string]any, v core.Version, m catalog.VersionMeta) {
	platforms := []map[string]any{}
	for _, p := range m.Platforms {
		if p.OS == "unknown" && p.Arch == "unknown" {
			continue
		}
		pv := map[string]any{"os": p.OS, "arch": p.Arch, "digest": string(p.Digest), "version_id": p.VersionID}
		if p.Variant != "" {
			pv["variant"] = p.Variant
		}
		platforms = append(platforms, pv)
	}
	out["platforms"], out["parent_id"] = platforms, nil
	if m.ParentID != 0 {
		out["parent_id"] = m.ParentID
	}
	out["published_at"], out["published_at_source"] = nil, nil
	switch {
	case v.UpstreamPublishedAt != nil:
		out["published_at"], out["published_at_source"] = v.UpstreamPublishedAt.UTC(), "registry"
	case m.ConfigCreated != nil:
		out["published_at"], out["published_at_source"] = m.ConfigCreated.UTC(), "image_config"
	}
}
