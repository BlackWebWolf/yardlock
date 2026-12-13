package api

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// OpenRequestSource lists open requests with an undecided item on a version; *catalog.Catalog implements it.
type OpenRequestSource interface {
	OpenRequestsForVersion(ctx context.Context, versionID core.ID) ([]core.Request, error)
}

// RejectedFeedSource lists the feeds whose latest decision on a version was a rejection; *catalog.Catalog
// implements it.
type RejectedFeedSource interface {
	RejectedFeedsForVersion(ctx context.Context, versionID core.ID) ([]string, error)
}

const (
	feedUnknown     = "unknown"
	feedRequestable = "requestable"
	feedPending     = "pending"
	feedApproved    = "approved"
	feedRejected    = "rejected"
	feedExpired     = "expired"
	feedRevoked     = "revoked"
)

// resolvePackageVersion answers what a request for one version into the given feeds would run into. It
// reads the catalog only: a version it does not hold is "unknown", never fetched from upstream here.
func (a *API) resolvePackageVersion(w http.ResponseWriter, r *http.Request) {
	if _, err := principal(r); err != nil {
		a.fail(w, r, err)
		return
	}
	ref, err := packageRef(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	asked := q.Get("version")
	if asked == "" {
		a.fail(w, r, badRequest("version is required"))
		return
	}
	all, err := a.cat.ListFeeds(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var feeds []core.Feed
	for _, s := range q["feed"] {
		for _, name := range strings.Split(s, ",") {
			i := slices.IndexFunc(all, func(f core.Feed) bool { return f.Name == name })
			if i < 0 {
				a.fail(w, r, badRequest("unknown feed "+name))
				return
			}
			if !slices.ContainsFunc(feeds, func(f core.Feed) bool { return f.Name == name }) {
				feeds = append(feeds, all[i])
			}
		}
	}
	out := map[string]any{"format": string(ref.Format), "package": ref.Name, "version": asked, "known": false, "resolved": nil,
		"revocation": nil, "can_request": true}
	perFeed := func(state func(core.Feed) (string, core.ID)) {
		items := make([]map[string]any, 0, len(feeds))
		for _, f := range feeds {
			s, req := state(f)
			m := map[string]any{"feed": f.Name, "state": s, "request_id": nil}
			if req != 0 {
				m["request_id"] = req
			}
			items = append(items, m)
		}
		out["feeds"] = items
	}

	v, err := a.resolveKnown(r, core.VersionKey{Ref: ref, Version: asked})
	if isNotFound(err) {
		perFeed(func(core.Feed) (string, core.ID) { return feedUnknown, 0 })
		writeJSON(w, http.StatusOK, out)
		return
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out["known"] = true
	if out["resolved"], err = a.resolvedView(r, v); err != nil {
		a.fail(w, r, err)
		return
	}
	if v.State == core.StateRevoked {
		rv, err := a.revocationOf(r, v)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		out["revocation"] = map[string]any{"revoked_at": rv.At.UTC(), "revoked_by": nullString(rv.By), "reason": rv.Reason}
		out["can_request"] = false
		perFeed(func(core.Feed) (string, core.ID) { return feedRevoked, 0 })
		writeJSON(w, http.StatusOK, out)
		return
	}
	aps, err := a.cat.FeedApprovals(r.Context(), v.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var open []core.Request
	if a.openRequests != nil {
		if open, err = a.openRequests.OpenRequestsForVersion(r.Context(), v.ID); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	var rejected []string
	if a.rejectedFeeds != nil {
		if rejected, err = a.rejectedFeeds.RejectedFeedsForVersion(r.Context(), v.ID); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	now := a.now()
	expired := v.State == core.StateExpired || (v.State == core.StateApproved && v.ExpiresAt != nil && !now.Before(*v.ExpiresAt))
	perFeed(func(f core.Feed) (string, core.ID) {
		if v.Servable(now) && slices.ContainsFunc(aps, func(ap core.FeedApproval) bool { return ap.FeedID == f.ID && ap.Active() }) {
			return feedApproved, 0
		}
		for _, req := range open {
			if slices.Contains(req.Feeds, f.Name) {
				return feedPending, req.ID
			}
		}
		switch {
		case v.State == core.StateRejected:
			return feedRejected, 0
		case expired:
			return feedExpired, 0
		case slices.Contains(rejected, f.Name):
			return feedRejected, 0
		}
		return feedRequestable, 0
	})
	if items, ok := out["feeds"].([]map[string]any); ok && v.State == core.StateApproved {
		if err := a.preflightMonitor(r.Context(), v.ID, items); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) resolvedView(r *http.Request, v core.Version) (map[string]any, error) {
	als, err := a.cat.ListAliases(r.Context(), v.PackageID)
	if err != nil {
		return nil, err
	}
	tags := []string{}
	for _, al := range als {
		if al.VersionID == v.ID {
			tags = append(tags, al.Alias)
		}
	}
	slices.Sort(tags)
	return map[string]any{"id": v.ID, "version": v.Name, "digest": nullString(string(v.Digest)), "display_version": displayVersion(v, tags),
		"state": string(v.State), "expires_at": nullTime(v.ExpiresAt)}, nil
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
