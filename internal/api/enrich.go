package api

import (
	"context"
	"slices"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// enricher adds Version.feeds and Version.aliases; the feed-name map is loaded once per response.
type enricher struct {
	a     *API
	ctx   context.Context
	names map[core.ID]string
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
	return out, nil
}
