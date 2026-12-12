package app

import (
	"context"
	"fmt"
	"net/http"
	"slices"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// feedModeAdapter serves shadow-mode feeds from a second adapter instance. Adapters take one Mode
// each and read the feed from the path, so routing on {feed} avoids duplicating them per feed.
// Adapters whose routes carry no {feed} (OCI serves "/v2/<feed>/<repo>") name it through feedNamer.
type feedModeAdapter struct {
	core.FormatAdapter
	shadow      core.FormatAdapter
	shadowFeeds map[string]bool
}

type feedNamer interface {
	FeedOf(r *http.Request) string
}

type routeCapture struct {
	patterns []string
	handlers map[string]http.Handler
}

func (c *routeCapture) Handle(pattern string, h http.Handler) {
	c.patterns = append(c.patterns, pattern)
	c.handlers[pattern] = h
}

func (a *feedModeAdapter) Mount(r core.Router) {
	enforce, shadow := &routeCapture{handlers: map[string]http.Handler{}}, &routeCapture{handlers: map[string]http.Handler{}}
	a.FormatAdapter.Mount(enforce)
	a.shadow.Mount(shadow)
	feedOf := func(r *http.Request) string { return r.PathValue("feed") }
	if fn, ok := a.FormatAdapter.(feedNamer); ok {
		feedOf = fn.FeedOf
	}
	for _, p := range enforce.patterns {
		eh, sh := enforce.handlers[p], shadow.handlers[p]
		if sh == nil {
			r.Handle(p, eh)
			continue
		}
		r.Handle(p, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if a.shadowFeeds[feedOf(req)] {
				sh.ServeHTTP(w, req)
				return
			}
			eh.ServeHTTP(w, req)
		}))
	}
}

// checkFeedModes fails when FEED_MODES or OCI_DEFAULT_FEED names a feed that does not exist.
func (d *Deps) checkFeedModes(ctx context.Context) error {
	ociDefault := d.Config.OCIDefaultFeed
	if !d.Config.HasFormat("oci") {
		ociDefault = ""
	}
	moduleDefault := d.Config.TerraformModuleDefaultFeed
	if !d.Config.HasFormat(string(core.FormatTerraformModule)) {
		moduleDefault = ""
	}
	if len(d.Config.FeedModes) == 0 && ociDefault == "" && moduleDefault == "" {
		return nil
	}
	feeds, err := d.Catalog.ListFeeds(ctx)
	if err != nil {
		return fmt.Errorf("feed modes: %w", err)
	}
	known := make([]string, len(feeds))
	for i, f := range feeds {
		known[i] = f.Name
	}
	for name := range d.Config.FeedModes {
		if !slices.Contains(known, name) {
			return fmt.Errorf("YARDLOCK_FEED_MODES: unknown feed %q (feeds: %v)", name, known)
		}
	}
	if ociDefault != "" && !slices.Contains(known, ociDefault) {
		return fmt.Errorf("YARDLOCK_OCI_DEFAULT_FEED: unknown feed %q (feeds: %v)", ociDefault, known)
	}
	if moduleDefault != "" && !slices.Contains(known, moduleDefault) {
		return fmt.Errorf("YARDLOCK_TERRAFORM_MODULE_DEFAULT_FEED: unknown feed %q (feeds: %v)", moduleDefault, known)
	}
	return nil
}
