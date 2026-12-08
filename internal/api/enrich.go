package api

import (
	"context"
	"slices"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// enricher adds Version.feeds, aliases and last_pulled; the feed-name map is loaded once per response.
type enricher struct {
	a     *API
	ctx   context.Context
	names map[core.ID]string
	pulls map[core.ID]core.PullSummary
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
	out["feeds"], out["aliases"] = feeds, aliases
	if out["last_pulled"], err = e.lastPulled(v.ID); err != nil {
		return nil, err
	}
	return out, nil
}
